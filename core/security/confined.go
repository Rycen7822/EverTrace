package security

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"math"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"syscall"
	"unicode/utf8"

	"golang.org/x/sys/unix"
)

type ConfineMode uint8

const (
	ConfineBasic ConfineMode = iota
	ConfineOwnedPrivate
	// ConfineExternalSource requires a symlink-free path with a 0700 owner ancestor (sticky-safe above, owner-owned below);
	// root and intermediate directory mtime/ctime changes are ignored on revalidation.
	ConfineExternalSource
)

type LimitKind uint8

const (
	LimitSingleFile LimitKind = iota
	LimitUntrackedTotal
	LimitBundle
)

func (k LimitKind) String() string {
	switch k {
	case LimitSingleFile:
		return "single_file"
	case LimitUntrackedTotal:
		return "untracked_total"
	case LimitBundle:
		return "bundle"
	default:
		return "unknown"
	}
}

type ReadLimits struct {
	SingleFileRemaining     int64
	UntrackedTotalRemaining int64
	BundleRemaining         int64
}

type FileIdentity struct {
	Dev       uint64
	Ino       uint64
	Size      int64
	MtimeSec  int64
	MtimeNsec int64
	CtimeSec  int64
	CtimeNsec int64
	UID       uint32
	Mode      uint32
}

func FileIdentityFromStat(st *unix.Stat_t) FileIdentity {
	return FileIdentity{
		Dev:       st.Dev,
		Ino:       st.Ino,
		Size:      st.Size,
		MtimeSec:  int64(st.Mtim.Sec),
		MtimeNsec: int64(st.Mtim.Nsec),
		CtimeSec:  int64(st.Ctim.Sec),
		CtimeNsec: int64(st.Ctim.Nsec),
		UID:       st.Uid,
		Mode:      st.Mode,
	}
}

func fileIdentityFromInfo(info os.FileInfo) (FileIdentity, bool) {
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok || st == nil {
		return FileIdentity{}, false
	}
	return FileIdentity{
		Dev:       st.Dev,
		Ino:       st.Ino,
		Size:      st.Size,
		MtimeSec:  int64(st.Mtim.Sec),
		MtimeNsec: int64(st.Mtim.Nsec),
		CtimeSec:  int64(st.Ctim.Sec),
		CtimeNsec: int64(st.Ctim.Nsec),
		UID:       st.Uid,
		Mode:      st.Mode,
	}, true
}

func (id FileIdentity) SameFile(other FileIdentity) bool {
	return id.Dev == other.Dev && id.Ino == other.Ino
}

func (id FileIdentity) SameStamp(other FileIdentity) bool {
	return id.Dev == other.Dev &&
		id.Ino == other.Ino &&
		id.Size == other.Size &&
		id.MtimeSec == other.MtimeSec &&
		id.MtimeNsec == other.MtimeNsec &&
		id.CtimeSec == other.CtimeSec &&
		id.CtimeNsec == other.CtimeNsec
}

func (id FileIdentity) MatchesExpected(expect FileIdentity) bool {
	if !id.SameStamp(expect) {
		return false
	}
	return expect.Mode == 0 || (id.UID == expect.UID && id.Mode == expect.Mode)
}

var (
	ErrInvalidPath     = errors.New("security: invalid confined path")
	ErrDeadline        = errors.New("security: confined operation deadline expired")
	ErrLimitExceeded   = errors.New("security: confined item exceeds closed budget")
	ErrUnsupportedType = errors.New("security: confined item is not a supported file type")
	ErrChanged         = errors.New("security: confined item changed during access")
	ErrArithmetic      = errors.New("security: confined size arithmetic overflow")
	ErrIO              = errors.New("security: confined filesystem operation failed")
	ErrClosed          = errors.New("security: confined root is closed")
)

type LimitExceededError struct {
	Kind     LimitKind
	Identity FileIdentity
}

func (e *LimitExceededError) Error() string {
	return fmt.Sprintf("security: confined item exceeds %s budget (size=%d)", e.Kind, e.Identity.Size)
}

func (e *LimitExceededError) Unwrap() error { return ErrLimitExceeded }

type EntryType uint8

const (
	EntryFile EntryType = iota
	EntryDirectory
	EntryUnsupported
)

type DirectoryEntry struct {
	Name     string
	Type     EntryType
	Identity FileIdentity
}

type ConfinedRoot struct {
	mu       sync.RWMutex
	closed   bool
	root     *os.Root
	locator  string
	mode     ConfineMode
	identity FileIdentity
	owner    uint32
	rootMode uint32
}

func OpenConfined(path string, mode ConfineMode) (*ConfinedRoot, error) {
	switch mode {
	case ConfineBasic:
		if path == "" || strings.IndexByte(path, 0) >= 0 {
			return nil, ErrInvalidPath
		}
		abs, err := filepath.Abs(path)
		if err != nil {
			return nil, ErrIO
		}
		locator, err := filepath.EvalSymlinks(abs)
		if err != nil {
			return nil, ErrIO
		}
		return openRootChecked(locator, ConfineBasic, 0)
	case ConfineOwnedPrivate, ConfineExternalSource:
		parts, err := ValidateLexicalAbsolutePath(path)
		if err != nil || len(parts) == 0 {
			return nil, ErrInvalidPath
		}
		euid := uint32(os.Geteuid())
		if err := validateRootAncestors(path, parts, euid, mode); err != nil {
			return nil, err
		}
		return openRootChecked(path, mode, euid)
	default:
		return nil, ErrInvalidPath
	}
}

func OpenConfinedBasic(path string) (*ConfinedRoot, error) { return OpenConfined(path, ConfineBasic) }
func OpenOwnedPrivate(path string) (*ConfinedRoot, error) {
	return OpenConfined(path, ConfineOwnedPrivate)
}
func OpenExternalSource(path string) (*ConfinedRoot, error) {
	return OpenConfined(path, ConfineExternalSource)
}

func openRootChecked(locator string, mode ConfineMode, euid uint32) (*ConfinedRoot, error) {
	osRoot, err := os.OpenRoot(locator)
	if err != nil {
		return nil, mapOpenError(err)
	}
	info, err := osRoot.Stat(".")
	if err != nil {
		_ = osRoot.Close()
		return nil, ErrIO
	}
	id, ok := fileIdentityFromInfo(info)
	if !ok || id.Mode&unix.S_IFMT != unix.S_IFDIR {
		_ = osRoot.Close()
		return nil, ErrUnsupportedType
	}
	if mode != ConfineBasic {
		if id.UID != euid || (mode == ConfineOwnedPrivate && id.Mode&0o022 != 0) {
			_ = osRoot.Close()
			return nil, ErrUnsupportedType
		}
		curInfo, err := os.Lstat(locator)
		if err != nil {
			_ = osRoot.Close()
			return nil, ErrIO
		}
		curID, ok := fileIdentityFromInfo(curInfo)
		if !ok || !curID.SameFile(id) || curID.UID != id.UID {
			_ = osRoot.Close()
			return nil, ErrChanged
		}
	}
	return &ConfinedRoot{
		root:     osRoot,
		locator:  locator,
		mode:     mode,
		identity: id,
		owner:    id.UID,
		rootMode: id.Mode,
	}, nil
}

// validateRootAncestors verifies the lexical ancestor chain for owned/external roots at startup and revalidation.
func validateRootAncestors(locator string, parts []string, owner uint32, mode ConfineMode) error {
	external := mode == ConfineExternalSource
	private := false
	check := func(p string, isRoot bool) error {
		info, err := os.Lstat(p)
		if err != nil {
			return mapOpenError(err)
		}
		id, ok := fileIdentityFromInfo(info)
		if !ok || id.Mode&unix.S_IFMT != unix.S_IFDIR {
			return ErrUnsupportedType
		}
		if external {
			if private {
				if id.UID != owner {
					return ErrUnsupportedType
				}
			} else {
				if id.UID != 0 && id.UID != owner {
					return ErrUnsupportedType
				}
				if id.Mode&0o022 != 0 && id.Mode&0o1000 == 0 {
					return ErrUnsupportedType
				}
			}
			if id.UID == owner && id.Mode&0o077 == 0 {
				private = true
			}
		}
		if isRoot && (id.UID != owner || (!external && id.Mode&0o022 != 0) || (external && !private)) {
			return ErrUnsupportedType
		}
		return nil
	}
	if err := check("/", false); err != nil {
		return err
	}
	cur := ""
	for i, comp := range parts {
		cur += "/" + comp
		if err := check(cur, i == len(parts)-1); err != nil {
			return err
		}
	}
	return nil
}

func (r *ConfinedRoot) Path() string           { return r.locator }
func (r *ConfinedRoot) Mode() ConfineMode      { return r.mode }
func (r *ConfinedRoot) Identity() FileIdentity { return r.identity }

func (r *ConfinedRoot) Close() error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.closed {
		return nil
	}
	r.closed = true
	if r.root != nil {
		err := r.root.Close()
		r.root = nil
		return err
	}
	return nil
}

func (r *ConfinedRoot) Revalidate() error {
	r.mu.RLock()
	defer r.mu.RUnlock()
	if r.closed {
		return ErrClosed
	}
	return r.revalidateRootLocked(true)
}

// RevalidateStable verifies root (dev, ino, uid, mode) while ignoring directory timestamp changes.
func (r *ConfinedRoot) RevalidateStable() error {
	r.mu.RLock()
	defer r.mu.RUnlock()
	if r.closed {
		return ErrClosed
	}
	return r.revalidateRootLocked(false)
}

func (r *ConfinedRoot) revalidateRootLocked(strict bool) error {
	if r.mode == ConfineExternalSource {
		parts, err := ValidateLexicalAbsolutePath(r.locator)
		if err != nil {
			return ErrInvalidPath
		}
		if err := validateRootAncestors(r.locator, parts, r.owner, r.mode); err != nil {
			return err
		}
	}
	curInfo, err := os.Lstat(r.locator)
	if err != nil {
		return ErrIO
	}
	openInfo, err := r.root.Stat(".")
	if err != nil {
		return ErrIO
	}
	curID, ok1 := fileIdentityFromInfo(curInfo)
	openID, ok2 := fileIdentityFromInfo(openInfo)
	if !ok1 || !ok2 || !r.matchesRoot(curID, strict) || !r.matchesRoot(openID, strict) {
		return ErrChanged
	}
	return nil
}

func (r *ConfinedRoot) matchesRoot(id FileIdentity, strict bool) bool {
	if id.Mode&unix.S_IFMT != unix.S_IFDIR || id.Dev != r.identity.Dev || id.Ino != r.identity.Ino || id.UID != r.owner {
		return false
	}
	if r.mode != ConfineExternalSource && id.Mode != r.rootMode {
		return false
	}
	if strict && r.mode != ConfineExternalSource {
		return id.SameStamp(r.identity)
	}
	return true
}

func (r *ConfinedRoot) validateEntryOwner(id FileIdentity) error {
	if r.mode == ConfineExternalSource && id.UID != r.owner {
		return ErrUnsupportedType
	}
	return nil
}

func (r *ConfinedRoot) matchesDirID(got, expect FileIdentity) bool {
	if r.mode == ConfineExternalSource {
		return got.SameFile(expect)
	}
	return got.SameStamp(expect)
}

func (r *ConfinedRoot) statParentsLocked(parents []string) ([]FileIdentity, bool, error) {
	if len(parents) == 0 {
		return nil, true, nil
	}
	ids := make([]FileIdentity, 0, len(parents))
	prefix := ""
	for i, comp := range parents {
		if i > 0 {
			prefix += "/"
		}
		prefix += comp
		info, err := r.root.Lstat(prefix)
		if err != nil {
			if errors.Is(err, os.ErrNotExist) {
				return nil, false, nil
			}
			return nil, false, mapOpenError(err)
		}
		id, ok := fileIdentityFromInfo(info)
		if !ok || id.Mode&unix.S_IFMT != unix.S_IFDIR {
			return nil, false, ErrUnsupportedType
		}
		if err := r.validateEntryOwner(id); err != nil {
			return nil, false, err
		}
		ids = append(ids, id)
	}
	return ids, true, nil
}

func (r *ConfinedRoot) revalidateParentsLocked(parents []string, expect []FileIdentity) error {
	prefix := ""
	for i, comp := range parents {
		if i > 0 {
			prefix += "/"
		}
		prefix += comp
		info, err := r.root.Lstat(prefix)
		if err != nil {
			return mapOpenError(err)
		}
		id, ok := fileIdentityFromInfo(info)
		if !ok || id.Mode&unix.S_IFMT != unix.S_IFDIR {
			return ErrUnsupportedType
		}
		if err := r.validateEntryOwner(id); err != nil {
			return err
		}
		if !r.matchesDirID(id, expect[i]) {
			return ErrChanged
		}
	}
	return nil
}

func (r *ConfinedRoot) openRegularLocked(rel string) (*os.File, FileIdentity, []string, []FileIdentity, bool, error) {
	components, err := ValidateStrictRelativePath(rel)
	if err != nil {
		return nil, FileIdentity{}, nil, nil, false, err
	}
	parents := components[:len(components)-1]
	parentIDs, exists, err := r.statParentsLocked(parents)
	if err != nil || !exists {
		return nil, FileIdentity{}, nil, nil, false, err
	}
	linfo, err := r.root.Lstat(rel)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, FileIdentity{}, parents, parentIDs, false, nil
		}
		return nil, FileIdentity{}, nil, nil, false, mapOpenError(err)
	}
	if !linfo.Mode().IsRegular() {
		return nil, FileIdentity{}, nil, nil, false, ErrUnsupportedType
	}
	f, err := r.root.OpenFile(rel, os.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK, 0)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, FileIdentity{}, parents, parentIDs, false, nil
		}
		return nil, FileIdentity{}, nil, nil, false, mapOpenError(err)
	}
	info, err := f.Stat()
	if err != nil {
		_ = f.Close()
		return nil, FileIdentity{}, nil, nil, false, ErrIO
	}
	id, ok := fileIdentityFromInfo(info)
	if !ok || id.Mode&unix.S_IFMT != unix.S_IFREG {
		_ = f.Close()
		return nil, FileIdentity{}, nil, nil, false, ErrUnsupportedType
	}
	if err := r.validateEntryOwner(id); err != nil {
		_ = f.Close()
		return nil, FileIdentity{}, nil, nil, false, err
	}
	return f, id, parents, parentIDs, true, nil
}

// ProbeRegularFile returns (nil, nil) on ENOENT; symlinks, non-regular files, and replaced roots fail closed.
func (r *ConfinedRoot) ProbeRegularFile(ctx context.Context, rel string) (*FileIdentity, error) {
	if err := checkContext(ctx); err != nil {
		return nil, err
	}
	r.mu.RLock()
	defer r.mu.RUnlock()
	if r.closed {
		return nil, ErrClosed
	}
	if err := r.revalidateRootLocked(true); err != nil {
		return nil, err
	}
	f, id, parents, parentIDs, exists, err := r.openRegularLocked(rel)
	if err != nil {
		return nil, err
	}
	if !exists {
		return nil, nil
	}
	defer f.Close()

	linfo, err := r.root.Lstat(rel)
	if err != nil {
		return nil, ErrIO
	}
	lid, ok := fileIdentityFromInfo(linfo)
	if !ok || !lid.SameStamp(id) {
		return nil, ErrChanged
	}
	if err := r.revalidateParentsLocked(parents, parentIDs); err != nil {
		return nil, err
	}
	if err := r.revalidateRootLocked(true); err != nil {
		return nil, err
	}
	if err := checkContext(ctx); err != nil {
		return nil, err
	}
	return &id, nil
}

func (r *ConfinedRoot) ReadFile(ctx context.Context, rel string, limits ReadLimits) ([]byte, FileIdentity, error) {
	return r.readFileImpl(ctx, rel, limits, true, nil)
}

func (r *ConfinedRoot) ReadFileBounded(ctx context.Context, rel string, maxBytes int64, kind LimitKind) ([]byte, FileIdentity, error) {
	limits := ReadLimits{
		SingleFileRemaining:     math.MaxInt64,
		UntrackedTotalRemaining: math.MaxInt64,
		BundleRemaining:         math.MaxInt64,
	}
	switch kind {
	case LimitUntrackedTotal:
		limits.UntrackedTotalRemaining = maxBytes
	case LimitBundle:
		limits.BundleRemaining = maxBytes
	default:
		limits.SingleFileRemaining = maxBytes
	}
	return r.ReadFile(ctx, rel, limits)
}

func (r *ConfinedRoot) readFileImpl(
	ctx context.Context,
	rel string,
	limits ReadLimits,
	strictRoot bool,
	beforeReadHook func(),
) ([]byte, FileIdentity, error) {
	if err := checkContext(ctx); err != nil {
		return nil, FileIdentity{}, err
	}
	r.mu.RLock()
	defer r.mu.RUnlock()
	if r.closed {
		return nil, FileIdentity{}, ErrClosed
	}
	if r.mode == ConfineExternalSource {
		if err := r.revalidateRootLocked(false); err != nil {
			return nil, FileIdentity{}, err
		}
	}
	f, beforeID, parents, parentIDs, exists, err := r.openRegularLocked(rel)
	if err != nil {
		return nil, FileIdentity{}, err
	}
	if !exists {
		return nil, FileIdentity{}, ErrIO
	}
	defer f.Close()

	if beforeID.Size < 0 {
		return nil, FileIdentity{}, ErrIO
	}
	allowed := minBudget(limits)
	if allowed < 0 || beforeID.Size > allowed {
		return nil, FileIdentity{}, newLimitError(limits, beforeID)
	}
	detectionLimit := allowed + 1
	if allowed == math.MaxInt64 {
		detectionLimit = math.MaxInt64
	}
	if beforeReadHook != nil {
		beforeReadHook()
	}

	capHint := int(min(beforeID.Size, 1<<20))
	data := make([]byte, 0, capHint)
	var chunk [8192]byte
	for {
		if err := checkContext(ctx); err != nil {
			return nil, FileIdentity{}, err
		}
		rem := detectionLimit - int64(len(data))
		if rem <= 0 {
			return nil, FileIdentity{}, newLimitError(limits, beforeID)
		}
		n, readErr := f.Read(chunk[:int(min(rem, int64(len(chunk))))])
		if n > 0 {
			data = append(data, chunk[:n]...)
			if int64(len(data)) > allowed {
				return nil, FileIdentity{}, newLimitError(limits, beforeID)
			}
		}
		if errors.Is(readErr, io.EOF) {
			break
		}
		if readErr != nil {
			return nil, FileIdentity{}, ErrIO
		}
	}
	if int64(len(data)) != beforeID.Size {
		return nil, FileIdentity{}, ErrChanged
	}
	if err := checkContext(ctx); err != nil {
		return nil, FileIdentity{}, err
	}
	afterInfo, err := f.Stat()
	if err != nil {
		return nil, FileIdentity{}, ErrIO
	}
	entryInfo, err := r.root.Lstat(rel)
	if err != nil {
		return nil, FileIdentity{}, ErrIO
	}
	afterID, ok1 := fileIdentityFromInfo(afterInfo)
	entryID, ok2 := fileIdentityFromInfo(entryInfo)
	if !ok1 || !ok2 || !afterID.SameStamp(beforeID) || !entryID.SameStamp(beforeID) {
		return nil, FileIdentity{}, ErrChanged
	}
	if err := r.revalidateParentsLocked(parents, parentIDs); err != nil {
		return nil, FileIdentity{}, err
	}
	if err := r.revalidateRootLocked(strictRoot); err != nil {
		return nil, FileIdentity{}, err
	}
	return data, beforeID, nil
}

func (r *ConfinedRoot) OpenRegularFile(rel string) (*os.File, FileIdentity, error) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	if r.closed {
		return nil, FileIdentity{}, ErrClosed
	}
	f, id, parents, parentIDs, exists, err := r.openRegularLocked(rel)
	if err != nil {
		return nil, FileIdentity{}, err
	}
	if !exists {
		return nil, FileIdentity{}, ErrIO
	}
	if r.mode == ConfineExternalSource {
		linfo, err := r.root.Lstat(rel)
		if err != nil {
			_ = f.Close()
			return nil, FileIdentity{}, ErrIO
		}
		lid, ok := fileIdentityFromInfo(linfo)
		if !ok || !lid.SameStamp(id) {
			_ = f.Close()
			return nil, FileIdentity{}, ErrChanged
		}
	}
	if err := r.revalidateParentsLocked(parents, parentIDs); err != nil {
		_ = f.Close()
		return nil, FileIdentity{}, err
	}
	if err := r.revalidateRootLocked(false); err != nil {
		_ = f.Close()
		return nil, FileIdentity{}, err
	}
	return f, id, nil
}

type ConfinedRangeReader struct {
	root      *ConfinedRoot
	rel       string
	parents   []string
	parentIDs []FileIdentity
	f         *os.File
	expected  FileIdentity
	closed    bool
}

func (r *ConfinedRoot) OpenRangeReader(ctx context.Context, rel string, expect FileIdentity) (*ConfinedRangeReader, error) {
	if err := checkContext(ctx); err != nil {
		return nil, err
	}
	r.mu.RLock()
	defer r.mu.RUnlock()
	if r.closed {
		return nil, ErrClosed
	}
	f, id, parents, parentIDs, exists, err := r.openRegularLocked(rel)
	if err != nil {
		return nil, err
	}
	if !exists {
		return nil, ErrIO
	}
	if !id.MatchesExpected(expect) {
		_ = f.Close()
		return nil, ErrChanged
	}
	return &ConfinedRangeReader{
		root:      r,
		rel:       rel,
		parents:   parents,
		parentIDs: parentIDs,
		f:         f,
		expected:  expect,
	}, nil
}

func (rr *ConfinedRangeReader) ReadRange(ctx context.Context, offset int64, maxBytes int) ([]byte, bool, error) {
	if rr.closed {
		return nil, false, ErrClosed
	}
	if maxBytes <= 0 || offset < 0 {
		return nil, false, ErrInvalidPath
	}
	if err := checkContext(ctx); err != nil {
		return nil, false, err
	}
	if offset > rr.expected.Size {
		return nil, false, ErrChanged
	}
	remaining := rr.expected.Size - offset
	if remaining == 0 {
		if rr.root.mode == ConfineExternalSource {
			if err := rr.checkOpenFile(); err != nil {
				return nil, false, err
			}
		}
		return []byte{}, true, nil
	}
	buf := make([]byte, int(min(int64(maxBytes), remaining)))
	n, err := rr.f.ReadAt(buf, offset)
	if err != nil && !errors.Is(err, io.EOF) {
		return nil, false, ErrIO
	}
	if n == 0 {
		return nil, false, ErrChanged
	}
	if err := checkContext(ctx); err != nil {
		return nil, false, err
	}
	if err := rr.checkOpenFile(); err != nil {
		return nil, false, err
	}
	return buf[:n], offset+int64(n) == rr.expected.Size, nil
}

func (rr *ConfinedRangeReader) Revalidate(ctx context.Context) error {
	if rr.closed {
		return ErrClosed
	}
	if err := checkContext(ctx); err != nil {
		return err
	}
	rr.root.mu.RLock()
	if rr.root.closed {
		rr.root.mu.RUnlock()
		return ErrClosed
	}
	if err := rr.root.revalidateParentsLocked(rr.parents, rr.parentIDs); err != nil {
		rr.root.mu.RUnlock()
		return err
	}
	rr.root.mu.RUnlock()
	if err := rr.checkOpenFile(); err != nil {
		return err
	}
	rr.root.mu.RLock()
	defer rr.root.mu.RUnlock()
	if rr.root.closed {
		return ErrClosed
	}
	return rr.root.revalidateRootLocked(true)
}

func (rr *ConfinedRangeReader) checkOpenFile() error {
	afterInfo, err := rr.f.Stat()
	if err != nil {
		return ErrIO
	}
	rr.root.mu.RLock()
	if rr.root.closed {
		rr.root.mu.RUnlock()
		return ErrClosed
	}
	entryInfo, entryErr := rr.root.root.Lstat(rr.rel)
	rr.root.mu.RUnlock()
	if entryErr != nil {
		return mapOpenError(entryErr)
	}
	afterID, ok1 := fileIdentityFromInfo(afterInfo)
	entryID, ok2 := fileIdentityFromInfo(entryInfo)
	if !ok1 || !ok2 {
		return ErrIO
	}
	if err := rr.root.validateEntryOwner(afterID); err != nil {
		return err
	}
	if err := rr.root.validateEntryOwner(entryID); err != nil {
		return err
	}
	if !afterID.MatchesExpected(rr.expected) || !entryID.MatchesExpected(rr.expected) {
		return ErrChanged
	}
	return nil
}

func (rr *ConfinedRangeReader) Close() error {
	if rr.closed {
		return nil
	}
	rr.closed = true
	if rr.f != nil {
		err := rr.f.Close()
		rr.f = nil
		return err
	}
	return nil
}

func (r *ConfinedRoot) ReadFirstRecord(
	ctx context.Context,
	rel string,
	expect FileIdentity,
	maxRecordBytes int,
	remainingBudget *int,
) ([]byte, error) {
	if maxRecordBytes < 0 || remainingBudget == nil {
		return nil, ErrInvalidPath
	}
	if *remainingBudget <= 0 {
		return nil, &LimitExceededError{Kind: LimitBundle, Identity: expect}
	}
	reader, err := r.OpenRangeReader(ctx, rel, expect)
	if err != nil {
		return nil, err
	}
	defer reader.Close()

	bound := maxRecordBytes + 1
	var out []byte
	for {
		recRem := bound - len(out)
		limit := min(4096, *remainingBudget, recRem)
		if limit <= 0 {
			kind := LimitBundle
			if recRem <= 0 {
				kind = LimitSingleFile
			}
			return nil, &LimitExceededError{Kind: kind, Identity: expect}
		}
		chunk, eof, err := reader.ReadRange(ctx, int64(len(out)), limit)
		if err != nil {
			return nil, err
		}
		*remainingBudget -= len(chunk)
		if nl := bytes.IndexByte(chunk, '\n'); nl >= 0 {
			out = append(out, chunk[:nl]...)
			if err := reader.Revalidate(ctx); err != nil {
				return nil, err
			}
			return out, nil
		}
		if len(out)+len(chunk) > maxRecordBytes {
			return nil, &LimitExceededError{Kind: LimitSingleFile, Identity: expect}
		}
		if eof {
			return nil, ErrUnsupportedType
		}
		out = append(out, chunk...)
	}
}

func (r *ConfinedRoot) ListDirectory(ctx context.Context, rel string, maxEntries int) ([]DirectoryEntry, error) {
	if maxEntries <= 0 {
		return nil, ErrInvalidPath
	}
	entries, _, err := r.listDirImpl(ctx, rel, "", maxEntries, nil, true)
	return entries, err
}

func (r *ConfinedRoot) ListDirectoryWindow(
	ctx context.Context,
	rel string,
	afterName string,
	maxWindow int,
	include func(string) bool,
) ([]DirectoryEntry, bool, error) {
	if maxWindow <= 0 {
		return nil, false, ErrInvalidPath
	}
	return r.listDirImpl(ctx, rel, afterName, maxWindow, include, false)
}

func (r *ConfinedRoot) listDirImpl(
	ctx context.Context,
	rel string,
	afterName string,
	maxItems int,
	include func(string) bool,
	strictAll bool,
) ([]DirectoryEntry, bool, error) {
	if err := checkContext(ctx); err != nil {
		return nil, false, err
	}
	r.mu.RLock()
	defer r.mu.RUnlock()
	if r.closed {
		return nil, false, ErrClosed
	}
	var components []string
	target := "."
	if rel != "" {
		var err error
		components, err = ValidateStrictRelativePath(rel)
		if err != nil {
			return nil, false, err
		}
		target = rel
	}
	parentIDs, exists, err := r.statParentsLocked(components)
	if err != nil {
		return nil, false, err
	}
	if !exists {
		return nil, false, ErrIO
	}
	dirFile, err := r.root.Open(target)
	if err != nil {
		return nil, false, mapOpenError(err)
	}
	defer dirFile.Close()

	beforeInfo, err := dirFile.Stat()
	if err != nil {
		return nil, false, ErrIO
	}
	beforeID, ok := fileIdentityFromInfo(beforeInfo)
	if !ok || beforeID.Mode&unix.S_IFMT != unix.S_IFDIR {
		return nil, false, ErrUnsupportedType
	}

	var names []string
	for {
		if err := checkContext(ctx); err != nil {
			return nil, false, err
		}
		batch, readErr := dirFile.Readdirnames(256)
		for _, name := range batch {
			if name == "." || name == ".." {
				continue
			}
			if !strictAll && !utf8.ValidString(name) {
				continue
			}
			if !utf8.ValidString(name) || name == "" || strings.IndexByte(name, '/') >= 0 {
				return nil, false, ErrInvalidPath
			}
			if include != nil && !include(name) {
				continue
			}
			if afterName != "" && name <= afterName {
				continue
			}
			names = append(names, name)
			if strictAll && len(names) > maxItems {
				return nil, false, &LimitExceededError{Kind: LimitBundle, Identity: beforeID}
			}
		}
		if errors.Is(readErr, io.EOF) {
			break
		}
		if readErr != nil {
			return nil, false, ErrIO
		}
	}
	sort.Strings(names)
	hasMore := false
	if !strictAll && len(names) > maxItems {
		names = names[:maxItems]
		hasMore = true
	}

	entries := make([]DirectoryEntry, 0, len(names))
	for _, name := range names {
		if err := checkContext(ctx); err != nil {
			return nil, false, err
		}
		entryPath := name
		if rel != "" {
			entryPath = rel + "/" + name
		}
		info, err := r.root.Lstat(entryPath)
		if err != nil {
			return nil, false, ErrIO
		}
		id, ok := fileIdentityFromInfo(info)
		if !ok {
			return nil, false, ErrIO
		}
		et := EntryUnsupported
		if r.validateEntryOwner(id) == nil {
			switch id.Mode & unix.S_IFMT {
			case unix.S_IFREG:
				et = EntryFile
			case unix.S_IFDIR:
				et = EntryDirectory
			}
		} else if strictAll {
			return nil, false, ErrUnsupportedType
		}
		if strictAll && et == EntryUnsupported {
			return nil, false, ErrUnsupportedType
		}
		entries = append(entries, DirectoryEntry{Name: name, Type: et, Identity: id})
	}
	afterInfo, err := dirFile.Stat()
	if err != nil {
		return nil, false, ErrIO
	}
	afterID, ok := fileIdentityFromInfo(afterInfo)
	if !ok || !afterID.SameStamp(beforeID) {
		return nil, false, ErrChanged
	}
	if err := r.revalidateParentsLocked(components, parentIDs); err != nil {
		return nil, false, err
	}
	if err := r.revalidateRootLocked(true); err != nil {
		return nil, false, err
	}
	return entries, hasMore, nil
}

func (r *ConfinedRoot) PublishDirectoryNoReplace(source *ConfinedRoot, destination string) error {
	if source == nil || r.mode == ConfineExternalSource || source.mode == ConfineExternalSource {
		return ErrUnsupportedType
	}
	if filepath.Dir(source.locator) != r.locator {
		return ErrInvalidPath
	}
	dstComps, err := ValidateStrictRelativePath(destination)
	if err != nil || len(dstComps) != 1 {
		return ErrInvalidPath
	}
	srcName := filepath.Base(source.locator)
	if srcName == "" || srcName == "." || srcName == ".." {
		return ErrInvalidPath
	}
	r.mu.RLock()
	defer r.mu.RUnlock()
	source.mu.RLock()
	defer source.mu.RUnlock()
	if r.closed || source.closed {
		return ErrClosed
	}
	if err := r.revalidateRootLocked(false); err != nil {
		return err
	}
	if err := source.revalidateRootLocked(false); err != nil {
		return err
	}
	if _, err := r.root.Lstat(destination); err == nil {
		return ErrIO
	} else if !errors.Is(err, os.ErrNotExist) {
		return ErrIO
	}
	if err := r.root.Rename(srcName, destination); err != nil {
		return ErrIO
	}
	pubInfo, err := r.root.Lstat(destination)
	if err != nil {
		return ErrIO
	}
	pubID, ok := fileIdentityFromInfo(pubInfo)
	if !ok || !source.matchesRoot(pubID, false) {
		return ErrChanged
	}
	return nil
}

// OpenNoSymlinkDir walks absPath from "/" via O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC and returns raw errno on open/stat errors.
func OpenNoSymlinkDir(absPath string) (int, unix.Stat_t, error) {
	components, err := ValidateLexicalAbsolutePath(absPath)
	if err != nil {
		return -1, unix.Stat_t{}, err
	}
	curFD, err := OpenNoEINTR("/", unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return -1, unix.Stat_t{}, err
	}
	for _, comp := range components {
		nextFD, err := OpenatNoEINTR(curFD, comp, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
		_ = unix.Close(curFD)
		if err != nil {
			return -1, unix.Stat_t{}, err
		}
		curFD = nextFD
	}
	var st unix.Stat_t
	if err := FstatNoEINTR(curFD, &st); err != nil {
		_ = unix.Close(curFD)
		return -1, unix.Stat_t{}, err
	}
	if st.Mode&unix.S_IFMT != unix.S_IFDIR {
		_ = unix.Close(curFD)
		return -1, unix.Stat_t{}, unix.ENOTDIR
	}
	return curFD, st, nil
}

// ReadRegularNoFollowBounded reads <=maxBytes via O_NOFOLLOW|O_NONBLOCK,
// returning *os.PathError (raw errno), ErrUnsupportedType, or ErrLimitExceeded.
func ReadRegularNoFollowBounded(path string, maxBytes int64) ([]byte, error) {
	if maxBytes < 0 || maxBytes == math.MaxInt64 {
		return nil, ErrArithmetic
	}
	fd, err := OpenNoEINTR(path, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, &os.PathError{Op: "open", Path: path, Err: err}
	}
	f := os.NewFile(uintptr(fd), path)
	defer f.Close()

	info, err := f.Stat()
	if err != nil {
		return nil, err
	}
	id, ok := fileIdentityFromInfo(info)
	if !ok || id.Mode&unix.S_IFMT != unix.S_IFREG {
		return nil, ErrUnsupportedType
	}
	if id.Size < 0 || id.Size > maxBytes {
		return nil, &LimitExceededError{Kind: LimitSingleFile, Identity: id}
	}
	data, err := io.ReadAll(io.LimitReader(f, maxBytes+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > maxBytes {
		return nil, &LimitExceededError{Kind: LimitSingleFile, Identity: id}
	}
	return data, nil
}

func ValidateStrictRelativePath(rel string) ([]string, error) {
	if rel == "" || rel[0] == '/' || rel[len(rel)-1] == '/' || strings.Contains(rel, "//") || strings.IndexByte(rel, 0) >= 0 {
		return nil, ErrInvalidPath
	}
	parts := strings.Split(rel, "/")
	for _, p := range parts {
		if p == "" || p == "." || p == ".." {
			return nil, ErrInvalidPath
		}
	}
	return parts, nil
}

func ValidateLexicalAbsolutePath(p string) ([]string, error) {
	if p == "" || p[0] != '/' || strings.IndexByte(p, 0) >= 0 {
		return nil, ErrInvalidPath
	}
	if p == "/" {
		return nil, nil
	}
	if p[len(p)-1] == '/' || strings.Contains(p, "//") {
		return nil, ErrInvalidPath
	}
	parts := strings.Split(p[1:], "/")
	for _, part := range parts {
		if part == "" || part == "." || part == ".." {
			return nil, ErrInvalidPath
		}
	}
	return parts, nil
}

func checkContext(ctx context.Context) error {
	if ctx != nil && ctx.Err() != nil {
		return ErrDeadline
	}
	return nil
}

func minBudget(limits ReadLimits) int64 {
	return min(limits.SingleFileRemaining, limits.UntrackedTotalRemaining, limits.BundleRemaining)
}

func newLimitError(limits ReadLimits, id FileIdentity) error {
	m := minBudget(limits)
	kind := LimitBundle
	if limits.SingleFileRemaining == m {
		kind = LimitSingleFile
	} else if limits.UntrackedTotalRemaining == m {
		kind = LimitUntrackedTotal
	}
	return &LimitExceededError{Kind: kind, Identity: id}
}

func mapOpenError(err error) error {
	if errors.Is(err, unix.ELOOP) || errors.Is(err, unix.ENOTDIR) || errors.Is(err, unix.EXDEV) ||
		strings.Contains(err.Error(), "escapes from parent") {
		return ErrUnsupportedType
	}
	return ErrIO
}
