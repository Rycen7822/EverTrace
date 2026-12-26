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
	"unicode/utf8"

	"golang.org/x/sys/unix"
)

// ConfineMode controls root opening and ancestor-chain validation rules.
type ConfineMode uint8

const (
	// ConfineBasic canonicalizes the root, pins its directory fd,
	// and enforces strict relative no-follow traversal underneath.
	ConfineBasic ConfineMode = iota
	// ConfineOwnedPrivate requires a lexically canonical absolute path with no
	// symlink ancestors, owned by the current EUID, and mode&0o022 == 0.
	ConfineOwnedPrivate
	// ConfineExternalSource requires a lexically canonical absolute path with no
	// symlink ancestors, at least one private (0700 owned) ancestor, root/owner
	// sticky-protected directories above it, and owner-owned descendants below it.
	// Root and intermediate directory mtime/ctime changes are ignored on revalidation.
	ConfineExternalSource
)

// LimitKind identifies which closed byte budget was exceeded during a read.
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

// ReadLimits defines the three closed byte budgets enforced on confined reads.
type ReadLimits struct {
	SingleFileRemaining     int64
	UntrackedTotalRemaining int64
	BundleRemaining         int64
}

// FileIdentity captures full kernel stat identity for TOCTOU verification.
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

// FileIdentityFromStat builds a FileIdentity from a Linux Stat_t.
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

// MtimeNs returns the modification time in nanoseconds since the Unix epoch.
func (id FileIdentity) MtimeNs() int64 {
	return id.MtimeSec*1_000_000_000 + id.MtimeNsec
}

// CtimeNs returns the status-change time in nanoseconds since the Unix epoch.
func (id FileIdentity) CtimeNs() int64 {
	return id.CtimeSec*1_000_000_000 + id.CtimeNsec
}

// SameFile reports whether two identities refer to the same (dev, ino).
func (id FileIdentity) SameFile(other FileIdentity) bool {
	return id.Dev == other.Dev && id.Ino == other.Ino
}

// SameStamp reports whether (dev, ino, size, mtime, ctime) all match.
func (id FileIdentity) SameStamp(other FileIdentity) bool {
	return id.Dev == other.Dev &&
		id.Ino == other.Ino &&
		id.Size == other.Size &&
		id.MtimeSec == other.MtimeSec &&
		id.MtimeNsec == other.MtimeNsec &&
		id.CtimeSec == other.CtimeSec &&
		id.CtimeNsec == other.CtimeNsec
}

// MatchesExpected checks SameStamp and also UID/Mode when expect specifies Mode.
func (id FileIdentity) MatchesExpected(expect FileIdentity) bool {
	if !id.SameStamp(expect) {
		return false
	}
	if expect.Mode != 0 && (id.UID != expect.UID || id.Mode != expect.Mode) {
		return false
	}
	return true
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

// LimitExceededError wraps ErrLimitExceeded with the triggering budget kind and identity.
type LimitExceededError struct {
	Kind     LimitKind
	Identity FileIdentity
}

func (e *LimitExceededError) Error() string {
	return fmt.Sprintf("security: confined item exceeds %s budget (size=%d)", e.Kind, e.Identity.Size)
}

func (e *LimitExceededError) Unwrap() error {
	return ErrLimitExceeded
}

// EntryType classifies a directory entry returned by ConfinedRoot listings.
type EntryType uint8

const (
	EntryFile EntryType = iota
	EntryDirectory
	EntryUnsupported
)

// DirectoryEntry describes one entry inside a confined directory.
type DirectoryEntry struct {
	Name     string
	Type     EntryType
	Identity FileIdentity
}

type ancestorStamp struct {
	name     string
	identity FileIdentity
}

// ConfinedRoot pins an O_NOFOLLOW Unix directory fd with ancestor-chain
// validation, O_NONBLOCK FIFO safety, and pre/post TOCTOU checks.
type ConfinedRoot struct {
	mu        sync.RWMutex
	closed    bool
	fd        int
	locator   string
	mode      ConfineMode
	identity  FileIdentity
	owner     uint32
	rootMode  uint32
	ancestors []ancestorStamp
}

// OpenConfined opens a confined root directory using the specified security mode.
func OpenConfined(path string, mode ConfineMode) (*ConfinedRoot, error) {
	switch mode {
	case ConfineBasic:
		return openConfinedBasic(path)
	case ConfineOwnedPrivate:
		return openConfinedOwned(path, ConfineOwnedPrivate)
	case ConfineExternalSource:
		return openConfinedOwned(path, ConfineExternalSource)
	default:
		return nil, ErrInvalidPath
	}
}

// OpenConfinedBasic opens a canonicalized basic confined root.
func OpenConfinedBasic(path string) (*ConfinedRoot, error) {
	return OpenConfined(path, ConfineBasic)
}

// OpenOwnedPrivate opens an owned private directory (uid == euid, mode&0o022 == 0).
func OpenOwnedPrivate(path string) (*ConfinedRoot, error) {
	return OpenConfined(path, ConfineOwnedPrivate)
}

// OpenExternalSource opens an external read-only host source root under a private ancestor.
func OpenExternalSource(path string) (*ConfinedRoot, error) {
	return OpenConfined(path, ConfineExternalSource)
}

func openConfinedBasic(root string) (*ConfinedRoot, error) {
	if root == "" || strings.IndexByte(root, 0) >= 0 {
		return nil, ErrInvalidPath
	}
	abs, err := filepath.Abs(root)
	if err != nil {
		return nil, ErrIO
	}
	locator, err := filepath.EvalSymlinks(abs)
	if err != nil {
		return nil, ErrIO
	}
	fd, err := OpenNoEINTR(locator, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, mapOpenError(err)
	}
	var st unix.Stat_t
	if err := FstatNoEINTR(fd, &st); err != nil {
		_ = unix.Close(fd)
		return nil, ErrIO
	}
	if st.Mode&unix.S_IFMT != unix.S_IFDIR {
		_ = unix.Close(fd)
		return nil, ErrUnsupportedType
	}
	return &ConfinedRoot{
		fd:       fd,
		locator:  locator,
		mode:     ConfineBasic,
		identity: FileIdentityFromStat(&st),
		owner:    st.Uid,
		rootMode: st.Mode,
	}, nil
}

func openConfinedOwned(root string, mode ConfineMode) (*ConfinedRoot, error) {
	components, err := ValidateLexicalAbsolutePath(root)
	if err != nil || len(components) == 0 {
		return nil, ErrInvalidPath
	}
	euid := uint32(os.Geteuid())
	external := mode == ConfineExternalSource

	curFD, err := OpenNoEINTR("/", unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, ErrIO
	}
	private := false
	if external {
		var rootSt unix.Stat_t
		if err := FstatNoEINTR(curFD, &rootSt); err != nil {
			_ = unix.Close(curFD)
			return nil, ErrIO
		}
		if err := validateExternalAncestor(&rootSt, euid, &private); err != nil {
			_ = unix.Close(curFD)
			return nil, err
		}
	}

	ancestors := make([]ancestorStamp, 0, len(components))
	for _, comp := range components {
		nextFD, err := OpenatNoEINTR(curFD, comp, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
		_ = unix.Close(curFD)
		if err != nil {
			return nil, mapOpenError(err)
		}
		var st unix.Stat_t
		if err := FstatNoEINTR(nextFD, &st); err != nil {
			_ = unix.Close(nextFD)
			return nil, ErrIO
		}
		if st.Mode&unix.S_IFMT != unix.S_IFDIR {
			_ = unix.Close(nextFD)
			return nil, ErrUnsupportedType
		}
		if external {
			if err := validateExternalAncestor(&st, euid, &private); err != nil {
				_ = unix.Close(nextFD)
				return nil, err
			}
		}
		ancestors = append(ancestors, ancestorStamp{
			name:     comp,
			identity: FileIdentityFromStat(&st),
		})
		curFD = nextFD
	}

	var opened unix.Stat_t
	if err := FstatNoEINTR(curFD, &opened); err != nil {
		_ = unix.Close(curFD)
		return nil, ErrIO
	}
	if opened.Mode&unix.S_IFMT != unix.S_IFDIR ||
		opened.Uid != euid ||
		(!external && opened.Mode&0o022 != 0) ||
		(external && !private) {
		_ = unix.Close(curFD)
		return nil, ErrUnsupportedType
	}

	r := &ConfinedRoot{
		fd:        curFD,
		locator:   root,
		mode:      mode,
		identity:  FileIdentityFromStat(&opened),
		owner:     opened.Uid,
		rootMode:  opened.Mode,
		ancestors: ancestors,
	}
	if external {
		var curSt unix.Stat_t
		if err := LstatNoEINTR(r.locator, &curSt); err != nil {
			_ = r.Close()
			return nil, ErrIO
		}
		if !r.matchesRoot(&curSt) {
			_ = r.Close()
			return nil, ErrChanged
		}
	}
	return r, nil
}

// Path returns the root directory path.
func (r *ConfinedRoot) Path() string { return r.locator }

// Mode returns the confinement mode.
func (r *ConfinedRoot) Mode() ConfineMode { return r.mode }

// Identity returns the root directory identity captured when opened.
func (r *ConfinedRoot) Identity() FileIdentity { return r.identity }

// Owner returns the root directory UID.
func (r *ConfinedRoot) Owner() uint32 { return r.owner }

// Close releases the pinned directory fd.
func (r *ConfinedRoot) Close() error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.closed {
		return nil
	}
	r.closed = true
	if r.fd >= 0 {
		fd := r.fd
		r.fd = -1
		return unix.Close(fd)
	}
	return nil
}

// Revalidate verifies the ancestor chain, root path, and pinned root fd.
// For ConfineExternalSource, root directory mtime/ctime changes are ignored
// while inode, device, ownership, and ancestor permissions remain enforced.
func (r *ConfinedRoot) Revalidate() error {
	r.mu.RLock()
	defer r.mu.RUnlock()
	if r.closed {
		return ErrClosed
	}
	return r.revalidateRootLocked(true)
}

// RevalidateStable verifies the ancestor chain and root (dev, ino, uid, mode)
// while ignoring directory timestamp changes even for owned/basic roots.
func (r *ConfinedRoot) RevalidateStable() error {
	r.mu.RLock()
	defer r.mu.RUnlock()
	if r.closed {
		return ErrClosed
	}
	return r.revalidateRootLocked(false)
}

func (r *ConfinedRoot) revalidateRootLocked(strict bool) error {
	if err := r.revalidateAncestorsLocked(); err != nil {
		return err
	}
	var current, opened unix.Stat_t
	if err := LstatNoEINTR(r.locator, &current); err != nil {
		return ErrIO
	}
	if err := FstatNoEINTR(r.fd, &opened); err != nil {
		return ErrIO
	}
	match := r.matchesRoot
	if strict {
		match = r.matchesOriginalRoot
	}
	if !match(&current) || !match(&opened) {
		return ErrChanged
	}
	return nil
}

func (r *ConfinedRoot) revalidateAncestorsLocked() error {
	if len(r.ancestors) == 0 {
		return nil
	}
	external := r.mode == ConfineExternalSource
	curFD, err := OpenNoEINTR("/", unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return ErrIO
	}
	defer func() {
		if curFD >= 0 {
			_ = unix.Close(curFD)
		}
	}()
	private := false
	if external {
		var rootSt unix.Stat_t
		if err := FstatNoEINTR(curFD, &rootSt); err != nil {
			return ErrIO
		}
		if err := validateExternalAncestor(&rootSt, r.owner, &private); err != nil {
			return err
		}
	}
	for _, anc := range r.ancestors {
		nextFD, err := OpenatNoEINTR(curFD, anc.name, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
		_ = unix.Close(curFD)
		curFD = -1
		if err != nil {
			return mapOpenError(err)
		}
		curFD = nextFD
		var st unix.Stat_t
		if err := FstatNoEINTR(curFD, &st); err != nil {
			return ErrIO
		}
		if external {
			if err := validateExternalAncestor(&st, r.owner, &private); err != nil {
				return err
			}
		}
		if !FileIdentityFromStat(&st).SameFile(anc.identity) {
			return ErrChanged
		}
	}
	if external && !private {
		return ErrUnsupportedType
	}
	return nil
}

func (r *ConfinedRoot) matchesOriginalRoot(st *unix.Stat_t) bool {
	if !r.matchesRoot(st) {
		return false
	}
	if r.mode == ConfineExternalSource {
		return true
	}
	return FileIdentityFromStat(st).SameStamp(r.identity)
}

func (r *ConfinedRoot) matchesRoot(st *unix.Stat_t) bool {
	if st.Mode&unix.S_IFMT != unix.S_IFDIR {
		return false
	}
	if st.Dev != r.identity.Dev || st.Ino != r.identity.Ino || st.Uid != r.owner {
		return false
	}
	if r.mode != ConfineExternalSource && st.Mode != r.rootMode {
		return false
	}
	return true
}

func (r *ConfinedRoot) validateExternalEntry(st *unix.Stat_t) error {
	if r.mode == ConfineExternalSource && st.Uid != r.owner {
		return ErrUnsupportedType
	}
	return nil
}

func (r *ConfinedRoot) matchesDirectoryIdentity(got, expected FileIdentity) bool {
	if r.mode == ConfineExternalSource {
		return got.SameFile(expected)
	}
	return got.SameStamp(expected)
}

// ProbeRegularFile inspects a strict relative path under ctx deadline.
// It returns (nil, nil) ONLY when a missing path component (ENOENT) is confirmed
// beneath a revalidated parent chain and root. Symlinks, non-regular files,
// permission errors, and replaced ancestors all fail closed with a non-nil error.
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
	components, err := ValidateStrictRelativePath(rel)
	if err != nil {
		return nil, err
	}
	parents := components[:len(components)-1]
	leaf := components[len(components)-1]

	parentFD, parentIDs, exists, err := r.openDirectoryChainIfExistsLocked(ctx, parents)
	if err != nil {
		return nil, err
	}
	if !exists {
		return nil, nil
	}
	defer unix.Close(parentFD)

	fd, err := OpenatNoEINTR(parentFD, leaf, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
	if err != nil {
		if errors.Is(err, unix.ENOENT) {
			if err := r.confirmMissingLocked(ctx, parentFD, leaf, parents, parentIDs); err != nil {
				return nil, err
			}
			return nil, nil
		}
		return nil, mapOpenError(err)
	}
	defer unix.Close(fd)

	var opened unix.Stat_t
	if err := FstatNoEINTR(fd, &opened); err != nil {
		return nil, ErrIO
	}
	if err := r.validateExternalEntry(&opened); err != nil {
		return nil, err
	}
	if opened.Mode&unix.S_IFMT != unix.S_IFREG {
		return nil, ErrUnsupportedType
	}
	var entry unix.Stat_t
	if err := FstatatNoEINTR(parentFD, leaf, &entry, unix.AT_SYMLINK_NOFOLLOW); err != nil {
		return nil, ErrIO
	}
	if err := r.validateExternalEntry(&entry); err != nil {
		return nil, err
	}
	observed := FileIdentityFromStat(&opened)
	if !FileIdentityFromStat(&entry).SameStamp(observed) {
		return nil, ErrChanged
	}
	if err := r.validateDirectoryChainLocked(ctx, parents, parentIDs); err != nil {
		return nil, err
	}
	if err := r.revalidateRootLocked(true); err != nil {
		return nil, err
	}
	if err := checkContext(ctx); err != nil {
		return nil, err
	}
	return &observed, nil
}

// ReadFile reads a regular file enforcing all three byte budgets, ctx deadline,
// O_NONBLOCK FIFO protection, and pre/post TOCTOU identity revalidation.
func (r *ConfinedRoot) ReadFile(ctx context.Context, rel string, limits ReadLimits) ([]byte, FileIdentity, error) {
	return r.readFileImpl(ctx, rel, limits, true, nil)
}

// ReadFileBounded reads a regular file enforcing maxBytes on the specified LimitKind.
func (r *ConfinedRoot) ReadFileBounded(ctx context.Context, rel string, maxBytes int64, kind LimitKind) ([]byte, FileIdentity, error) {
	limits := ReadLimits{
		SingleFileRemaining:     math.MaxInt64,
		UntrackedTotalRemaining: math.MaxInt64,
		BundleRemaining:         math.MaxInt64,
	}
	switch kind {
	case LimitSingleFile:
		limits.SingleFileRemaining = maxBytes
	case LimitUntrackedTotal:
		limits.UntrackedTotalRemaining = maxBytes
	case LimitBundle:
		limits.BundleRemaining = maxBytes
	default:
		limits.SingleFileRemaining = maxBytes
	}
	return r.ReadFile(ctx, rel, limits)
}

// ReadFileAfterOwnedMutation reads through an owned/basic root when a supervised
// mutation may have updated root directory timestamps.
func (r *ConfinedRoot) ReadFileAfterOwnedMutation(ctx context.Context, rel string, limits ReadLimits) ([]byte, FileIdentity, error) {
	if r.mode == ConfineExternalSource {
		return nil, FileIdentity{}, ErrUnsupportedType
	}
	return r.readFileImpl(ctx, rel, limits, false, nil)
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
	components, err := ValidateStrictRelativePath(rel)
	if err != nil {
		return nil, FileIdentity{}, err
	}
	parents := components[:len(components)-1]
	leaf := components[len(components)-1]

	ownedParents := make([]int, 0, len(parents))
	parentIDs := make([]FileIdentity, 0, len(parents))
	defer func() {
		for _, pfd := range ownedParents {
			_ = unix.Close(pfd)
		}
	}()

	parentFD := r.fd
	for _, comp := range parents {
		if err := checkContext(ctx); err != nil {
			return nil, FileIdentity{}, err
		}
		pfd, err := OpenatNoEINTR(parentFD, comp, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
		if err != nil {
			return nil, FileIdentity{}, mapOpenError(err)
		}
		var st unix.Stat_t
		if err := FstatNoEINTR(pfd, &st); err != nil {
			_ = unix.Close(pfd)
			return nil, FileIdentity{}, ErrIO
		}
		if err := r.validateExternalEntry(&st); err != nil {
			_ = unix.Close(pfd)
			return nil, FileIdentity{}, err
		}
		if st.Mode&unix.S_IFMT != unix.S_IFDIR {
			_ = unix.Close(pfd)
			return nil, FileIdentity{}, ErrUnsupportedType
		}
		ownedParents = append(ownedParents, pfd)
		parentIDs = append(parentIDs, FileIdentityFromStat(&st))
		parentFD = pfd
	}

	fd, err := OpenatNoEINTR(parentFD, leaf, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, FileIdentity{}, mapOpenError(err)
	}
	defer unix.Close(fd)

	var before unix.Stat_t
	if err := FstatNoEINTR(fd, &before); err != nil {
		return nil, FileIdentity{}, ErrIO
	}
	if err := r.validateExternalEntry(&before); err != nil {
		return nil, FileIdentity{}, err
	}
	if before.Mode&unix.S_IFMT != unix.S_IFREG {
		return nil, FileIdentity{}, ErrUnsupportedType
	}
	beforeID := FileIdentityFromStat(&before)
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

	capHint := int(beforeID.Size)
	if capHint > 1<<20 {
		capHint = 1 << 20
	}
	data := make([]byte, 0, capHint)
	var chunk [8192]byte

	if beforeReadHook != nil {
		beforeReadHook()
	}

	for {
		if err := checkContext(ctx); err != nil {
			return nil, FileIdentity{}, err
		}
		remaining := detectionLimit - int64(len(data))
		if remaining <= 0 {
			return nil, FileIdentity{}, newLimitError(limits, beforeID)
		}
		wanted := len(chunk)
		if remaining < int64(wanted) {
			wanted = int(remaining)
		}
		n, err := ReadNoEINTR(fd, chunk[:wanted])
		if err != nil {
			return nil, FileIdentity{}, ErrIO
		}
		if n == 0 {
			break
		}
		data = append(data, chunk[:n]...)
		if int64(len(data)) > allowed {
			return nil, FileIdentity{}, newLimitError(limits, beforeID)
		}
	}

	if int64(len(data)) != beforeID.Size {
		return nil, FileIdentity{}, ErrChanged
	}
	if err := checkContext(ctx); err != nil {
		return nil, FileIdentity{}, err
	}

	var after, entry unix.Stat_t
	if err := FstatNoEINTR(fd, &after); err != nil {
		return nil, FileIdentity{}, ErrIO
	}
	if err := FstatatNoEINTR(parentFD, leaf, &entry, unix.AT_SYMLINK_NOFOLLOW); err != nil {
		return nil, FileIdentity{}, ErrIO
	}
	if err := r.validateExternalEntry(&after); err != nil {
		return nil, FileIdentity{}, err
	}
	if err := r.validateExternalEntry(&entry); err != nil {
		return nil, FileIdentity{}, err
	}
	if !FileIdentityFromStat(&after).SameStamp(beforeID) || !FileIdentityFromStat(&entry).SameStamp(beforeID) {
		return nil, FileIdentity{}, ErrChanged
	}

	for i, comp := range parents {
		containing := r.fd
		if i > 0 {
			containing = ownedParents[i-1]
		}
		var entSt, openSt unix.Stat_t
		if err := FstatatNoEINTR(containing, comp, &entSt, unix.AT_SYMLINK_NOFOLLOW); err != nil {
			return nil, FileIdentity{}, ErrIO
		}
		if err := FstatNoEINTR(ownedParents[i], &openSt); err != nil {
			return nil, FileIdentity{}, ErrIO
		}
		if err := r.validateExternalEntry(&entSt); err != nil {
			return nil, FileIdentity{}, err
		}
		if err := r.validateExternalEntry(&openSt); err != nil {
			return nil, FileIdentity{}, err
		}
		if entSt.Mode&unix.S_IFMT != unix.S_IFDIR || openSt.Mode&unix.S_IFMT != unix.S_IFDIR {
			return nil, FileIdentity{}, ErrUnsupportedType
		}
		if !r.matchesDirectoryIdentity(FileIdentityFromStat(&entSt), parentIDs[i]) ||
			!r.matchesDirectoryIdentity(FileIdentityFromStat(&openSt), parentIDs[i]) {
			return nil, FileIdentity{}, ErrChanged
		}
	}

	if err := r.revalidateRootLocked(strictRoot); err != nil {
		return nil, FileIdentity{}, err
	}
	return data, beforeID, nil
}

// OpenRegularFile opens a regular file below the root without following symlinks.
func (r *ConfinedRoot) OpenRegularFile(rel string) (*os.File, FileIdentity, error) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	if r.closed {
		return nil, FileIdentity{}, ErrClosed
	}
	components, err := ValidateStrictRelativePath(rel)
	if err != nil {
		return nil, FileIdentity{}, err
	}
	parents := components[:len(components)-1]
	leaf := components[len(components)-1]

	parentFD, parentIDs, exists, err := r.openDirectoryChainIfExistsLocked(context.Background(), parents)
	if err != nil {
		return nil, FileIdentity{}, err
	}
	if !exists {
		return nil, FileIdentity{}, ErrIO
	}
	defer unix.Close(parentFD)

	fd, err := OpenatNoEINTR(parentFD, leaf, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, FileIdentity{}, mapOpenError(err)
	}
	var opened unix.Stat_t
	if err := FstatNoEINTR(fd, &opened); err != nil {
		_ = unix.Close(fd)
		return nil, FileIdentity{}, ErrIO
	}
	if err := r.validateExternalEntry(&opened); err != nil {
		_ = unix.Close(fd)
		return nil, FileIdentity{}, err
	}
	if opened.Mode&unix.S_IFMT != unix.S_IFREG {
		_ = unix.Close(fd)
		return nil, FileIdentity{}, ErrUnsupportedType
	}
	id := FileIdentityFromStat(&opened)
	if r.mode == ConfineExternalSource {
		var entry unix.Stat_t
		if err := FstatatNoEINTR(parentFD, leaf, &entry, unix.AT_SYMLINK_NOFOLLOW); err != nil {
			_ = unix.Close(fd)
			return nil, FileIdentity{}, ErrIO
		}
		if err := r.validateExternalEntry(&entry); err != nil {
			_ = unix.Close(fd)
			return nil, FileIdentity{}, err
		}
		if !FileIdentityFromStat(&entry).SameStamp(id) {
			_ = unix.Close(fd)
			return nil, FileIdentity{}, ErrChanged
		}
	}
	if err := r.validateDirectoryChainLocked(context.Background(), parents, parentIDs); err != nil {
		_ = unix.Close(fd)
		return nil, FileIdentity{}, err
	}
	if err := r.revalidateRootLocked(false); err != nil {
		_ = unix.Close(fd)
		return nil, FileIdentity{}, err
	}
	return os.NewFile(uintptr(fd), filepath.Join(r.locator, rel)), id, nil
}

// ReadRangeAt reads up to maxBytes at offset using unix.Pread and verifies that the
// file identity, parent directory chain, and root all match expect before and after.
func (r *ConfinedRoot) ReadRangeAt(ctx context.Context, rel string, offset int64, maxBytes int, expect FileIdentity) ([]byte, error) {
	if maxBytes <= 0 || offset < 0 {
		return nil, ErrInvalidPath
	}
	reader, err := r.OpenRangeReader(ctx, rel, expect)
	if err != nil {
		return nil, err
	}
	defer reader.Close()
	chunk, _, err := reader.ReadRange(ctx, offset, maxBytes)
	if err != nil {
		return nil, err
	}
	if err := reader.Revalidate(ctx); err != nil {
		return nil, err
	}
	return chunk, nil
}

// ConfinedRangeReader holds a pinned file descriptor for repeated Pread range reads.
type ConfinedRangeReader struct {
	root      *ConfinedRoot
	parentFD  int
	leaf      string
	parents   []string
	parentIDs []FileIdentity
	fd        int
	expected  FileIdentity
	closed    bool
}

// OpenRangeReader opens a pinned reader for a file whose identity matches expect.
func (r *ConfinedRoot) OpenRangeReader(ctx context.Context, rel string, expect FileIdentity) (*ConfinedRangeReader, error) {
	if err := checkContext(ctx); err != nil {
		return nil, err
	}
	r.mu.RLock()
	defer r.mu.RUnlock()
	if r.closed {
		return nil, ErrClosed
	}
	components, err := ValidateStrictRelativePath(rel)
	if err != nil {
		return nil, err
	}
	parents := components[:len(components)-1]
	leaf := components[len(components)-1]

	parentFD, parentIDs, exists, err := r.openDirectoryChainIfExistsLocked(ctx, parents)
	if err != nil {
		return nil, err
	}
	if !exists {
		return nil, ErrIO
	}
	fd, err := OpenatNoEINTR(parentFD, leaf, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
	if err != nil {
		_ = unix.Close(parentFD)
		return nil, mapOpenError(err)
	}
	var before unix.Stat_t
	if err := FstatNoEINTR(fd, &before); err != nil {
		_ = unix.Close(fd)
		_ = unix.Close(parentFD)
		return nil, ErrIO
	}
	if err := r.validateExternalEntry(&before); err != nil {
		_ = unix.Close(fd)
		_ = unix.Close(parentFD)
		return nil, err
	}
	if before.Mode&unix.S_IFMT != unix.S_IFREG || !FileIdentityFromStat(&before).MatchesExpected(expect) {
		_ = unix.Close(fd)
		_ = unix.Close(parentFD)
		return nil, ErrChanged
	}
	return &ConfinedRangeReader{
		root:      r,
		parentFD:  parentFD,
		leaf:      leaf,
		parents:   parents,
		parentIDs: parentIDs,
		fd:        fd,
		expected:  expect,
	}, nil
}

// ReadRange reads up to maxBytes starting at offset using unix.Pread and returns (bytes, eof, err).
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
	want := int64(maxBytes)
	if remaining < want {
		want = remaining
	}
	buf := make([]byte, int(want))
	n, err := PreadNoEINTR(rr.fd, buf, offset)
	if err != nil {
		return nil, false, ErrIO
	}
	if n == 0 {
		return nil, false, ErrChanged
	}
	buf = buf[:n]
	if err := checkContext(ctx); err != nil {
		return nil, false, err
	}
	if err := rr.checkOpenFile(); err != nil {
		return nil, false, err
	}
	nextOffset := offset + int64(n)
	return buf, nextOffset == rr.expected.Size, nil
}

// Revalidate verifies the pinned file, its parent chain, and the root.
func (rr *ConfinedRangeReader) Revalidate(ctx context.Context) error {
	if rr.closed {
		return ErrClosed
	}
	if err := checkContext(ctx); err != nil {
		return err
	}
	if err := rr.checkOpenFile(); err != nil {
		return err
	}
	rr.root.mu.RLock()
	defer rr.root.mu.RUnlock()
	if rr.root.closed {
		return ErrClosed
	}
	if err := rr.root.validateDirectoryChainLocked(ctx, rr.parents, rr.parentIDs); err != nil {
		return err
	}
	return rr.root.revalidateRootLocked(true)
}

func (rr *ConfinedRangeReader) checkOpenFile() error {
	var after, entry unix.Stat_t
	if err := FstatNoEINTR(rr.fd, &after); err != nil {
		return ErrIO
	}
	if err := FstatatNoEINTR(rr.parentFD, rr.leaf, &entry, unix.AT_SYMLINK_NOFOLLOW); err != nil {
		return ErrIO
	}
	if err := rr.root.validateExternalEntry(&after); err != nil {
		return err
	}
	if err := rr.root.validateExternalEntry(&entry); err != nil {
		return err
	}
	if !FileIdentityFromStat(&after).MatchesExpected(rr.expected) || !FileIdentityFromStat(&entry).MatchesExpected(rr.expected) {
		return ErrChanged
	}
	return nil
}

// Close releases the pinned file and parent directory descriptors.
func (rr *ConfinedRangeReader) Close() error {
	if rr.closed {
		return nil
	}
	rr.closed = true
	var firstErr error
	if rr.fd >= 0 {
		if err := unix.Close(rr.fd); err != nil {
			firstErr = err
		}
		rr.fd = -1
	}
	if rr.parentFD >= 0 {
		if err := unix.Close(rr.parentFD); err != nil && firstErr == nil {
			firstErr = err
		}
		rr.parentFD = -1
	}
	return firstErr
}

// ReadFirstRecord reads a single newline-terminated record (excluding '\n') using
// a pinned ConfinedRangeReader, deducting read bytes from remainingBudget.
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
		limit := 4096
		if *remainingBudget < limit {
			limit = *remainingBudget
		}
		if recRem < limit {
			limit = recRem
		}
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

// ListDirectory lists a directory under the root (rel == "" for root itself),
// sorting entries lexicographically and rejecting non-regular/non-directory entries.
func (r *ConfinedRoot) ListDirectory(ctx context.Context, rel string, maxEntries int) ([]DirectoryEntry, error) {
	if maxEntries <= 0 {
		return nil, ErrInvalidPath
	}
	if err := checkContext(ctx); err != nil {
		return nil, err
	}
	r.mu.RLock()
	defer r.mu.RUnlock()
	if r.closed {
		return nil, ErrClosed
	}

	var components []string
	if rel != "" {
		var err error
		components, err = ValidateStrictRelativePath(rel)
		if err != nil {
			return nil, err
		}
	}
	dirFD, parentIDs, exists, err := r.openDirectoryChainIfExistsLocked(ctx, components)
	if err != nil {
		return nil, err
	}
	if !exists {
		return nil, ErrIO
	}
	defer unix.Close(dirFD)

	var beforeSt unix.Stat_t
	if err := FstatNoEINTR(dirFD, &beforeSt); err != nil {
		return nil, ErrIO
	}
	beforeID := FileIdentityFromStat(&beforeSt)

	names, err := readAllDirNames(ctx, dirFD, maxEntries+1)
	if err != nil {
		return nil, err
	}
	if len(names) > maxEntries {
		return nil, &LimitExceededError{Kind: LimitBundle, Identity: beforeID}
	}
	sort.Strings(names)

	entries := make([]DirectoryEntry, 0, len(names))
	for _, name := range names {
		if err := checkContext(ctx); err != nil {
			return nil, err
		}
		if !utf8.ValidString(name) || name == "" || strings.IndexByte(name, '/') >= 0 {
			return nil, ErrInvalidPath
		}
		var st unix.Stat_t
		if err := FstatatNoEINTR(dirFD, name, &st, unix.AT_SYMLINK_NOFOLLOW); err != nil {
			return nil, ErrIO
		}
		if err := r.validateExternalEntry(&st); err != nil {
			return nil, err
		}
		var et EntryType
		switch st.Mode & unix.S_IFMT {
		case unix.S_IFREG:
			et = EntryFile
		case unix.S_IFDIR:
			et = EntryDirectory
		default:
			return nil, ErrUnsupportedType
		}
		entries = append(entries, DirectoryEntry{
			Name:     name,
			Type:     et,
			Identity: FileIdentityFromStat(&st),
		})
	}
	if err := r.finishDirectoryListingLocked(ctx, dirFD, components, parentIDs, beforeID, entries); err != nil {
		return nil, err
	}
	return entries, nil
}

// ListDirectoryWindow streams a confined directory and returns up to maxWindow
// lexicographically smallest matching entries strictly greater than afterName.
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
	if err := checkContext(ctx); err != nil {
		return nil, false, err
	}
	r.mu.RLock()
	defer r.mu.RUnlock()
	if r.closed {
		return nil, false, ErrClosed
	}

	var components []string
	if rel != "" {
		var err error
		components, err = ValidateStrictRelativePath(rel)
		if err != nil {
			return nil, false, err
		}
	}
	dirFD, parentIDs, exists, err := r.openDirectoryChainIfExistsLocked(ctx, components)
	if err != nil {
		return nil, false, err
	}
	if !exists {
		return nil, false, ErrIO
	}
	defer unix.Close(dirFD)

	var beforeSt unix.Stat_t
	if err := FstatNoEINTR(dirFD, &beforeSt); err != nil {
		return nil, false, ErrIO
	}
	beforeID := FileIdentityFromStat(&beforeSt)

	window, hasMore, err := readWindowDirNames(ctx, dirFD, afterName, maxWindow, include)
	if err != nil {
		return nil, false, err
	}

	entries := make([]DirectoryEntry, 0, len(window))
	for _, name := range window {
		if err := checkContext(ctx); err != nil {
			return nil, false, err
		}
		var st unix.Stat_t
		if err := FstatatNoEINTR(dirFD, name, &st, unix.AT_SYMLINK_NOFOLLOW); err != nil {
			return nil, false, ErrIO
		}
		et := EntryUnsupported
		if r.validateExternalEntry(&st) == nil {
			switch st.Mode & unix.S_IFMT {
			case unix.S_IFREG:
				et = EntryFile
			case unix.S_IFDIR:
				et = EntryDirectory
			}
		}
		entries = append(entries, DirectoryEntry{
			Name:     name,
			Type:     et,
			Identity: FileIdentityFromStat(&st),
		})
	}
	if err := r.finishDirectoryListingLocked(ctx, dirFD, components, parentIDs, beforeID, entries); err != nil {
		return nil, false, err
	}
	return entries, hasMore, nil
}

func (r *ConfinedRoot) finishDirectoryListingLocked(
	ctx context.Context,
	dirFD int,
	components []string,
	parentIDs []FileIdentity,
	beforeID FileIdentity,
	entries []DirectoryEntry,
) error {
	if r.mode == ConfineExternalSource {
		for _, entry := range entries {
			if err := checkContext(ctx); err != nil {
				return err
			}
			var st unix.Stat_t
			if err := FstatatNoEINTR(dirFD, entry.Name, &st, unix.AT_SYMLINK_NOFOLLOW); err != nil {
				return ErrIO
			}
			if entry.Type != EntryUnsupported {
				if err := r.validateExternalEntry(&st); err != nil {
					return err
				}
			}
			if !FileIdentityFromStat(&st).SameStamp(entry.Identity) {
				return ErrChanged
			}
		}
	}
	var afterSt unix.Stat_t
	if err := FstatNoEINTR(dirFD, &afterSt); err != nil {
		return ErrIO
	}
	if !FileIdentityFromStat(&afterSt).SameStamp(beforeID) {
		return ErrChanged
	}
	if err := checkContext(ctx); err != nil {
		return err
	}
	if err := r.validateDirectoryChainLocked(ctx, components, parentIDs); err != nil {
		return err
	}
	return r.revalidateRootLocked(true)
}

// PublishDirectoryNoReplace atomically renames a sibling private directory under r
// to destination using Renameat2(RENAME_NOREPLACE) so existing targets are never clobbered.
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
	if err := Renameat2NoEINTR(r.fd, srcName, r.fd, destination, unix.RENAME_NOREPLACE); err != nil {
		return ErrIO
	}
	if err := r.revalidateRootLocked(false); err != nil {
		return err
	}
	var published unix.Stat_t
	if err := FstatatNoEINTR(r.fd, destination, &published, unix.AT_SYMLINK_NOFOLLOW); err != nil {
		return ErrIO
	}
	if !source.matchesRoot(&published) {
		return ErrChanged
	}
	return nil
}

func (r *ConfinedRoot) openDirectoryChainIfExistsLocked(
	ctx context.Context,
	components []string,
) (int, []FileIdentity, bool, error) {
	if r.mode == ConfineExternalSource {
		if err := r.revalidateRootLocked(false); err != nil {
			return -1, nil, false, err
		}
	}
	curFD, err := OpenatNoEINTR(r.fd, ".", unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return -1, nil, false, ErrIO
	}
	identities := make([]FileIdentity, 0, len(components))
	for i, comp := range components {
		if err := checkContext(ctx); err != nil {
			_ = unix.Close(curFD)
			return -1, nil, false, err
		}
		nextFD, err := OpenatNoEINTR(curFD, comp, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
		if err != nil {
			if errors.Is(err, unix.ENOENT) {
				confirmErr := r.confirmMissingLocked(ctx, curFD, comp, components[:i], identities)
				_ = unix.Close(curFD)
				if confirmErr != nil {
					return -1, nil, false, confirmErr
				}
				return -1, nil, false, nil
			}
			_ = unix.Close(curFD)
			return -1, nil, false, mapOpenError(err)
		}
		_ = unix.Close(curFD)
		var st unix.Stat_t
		if err := FstatNoEINTR(nextFD, &st); err != nil {
			_ = unix.Close(nextFD)
			return -1, nil, false, ErrIO
		}
		if err := r.validateExternalEntry(&st); err != nil {
			_ = unix.Close(nextFD)
			return -1, nil, false, err
		}
		identities = append(identities, FileIdentityFromStat(&st))
		curFD = nextFD
	}
	return curFD, identities, true, nil
}

func (r *ConfinedRoot) confirmMissingLocked(
	ctx context.Context,
	dirFD int,
	name string,
	parents []string,
	parentIDs []FileIdentity,
) error {
	var st unix.Stat_t
	err := FstatatNoEINTR(dirFD, name, &st, unix.AT_SYMLINK_NOFOLLOW)
	if !errors.Is(err, unix.ENOENT) {
		return ErrChanged
	}
	if err := r.validateDirectoryChainLocked(ctx, parents, parentIDs); err != nil {
		return err
	}
	if err := r.revalidateRootLocked(true); err != nil {
		return err
	}
	return checkContext(ctx)
}

func (r *ConfinedRoot) validateDirectoryChainLocked(
	ctx context.Context,
	components []string,
	identities []FileIdentity,
) error {
	curFD := r.fd
	var opened []int
	defer func() {
		for _, fd := range opened {
			_ = unix.Close(fd)
		}
	}()
	for i, comp := range components {
		if err := checkContext(ctx); err != nil {
			return err
		}
		nextFD, err := OpenatNoEINTR(curFD, comp, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
		if err != nil {
			return mapOpenError(err)
		}
		opened = append(opened, nextFD)
		var st unix.Stat_t
		if err := FstatNoEINTR(nextFD, &st); err != nil {
			return ErrIO
		}
		if err := r.validateExternalEntry(&st); err != nil {
			return err
		}
		if st.Mode&unix.S_IFMT != unix.S_IFDIR {
			return ErrUnsupportedType
		}
		if !r.matchesDirectoryIdentity(FileIdentityFromStat(&st), identities[i]) {
			return ErrChanged
		}
		curFD = nextFD
	}
	return nil
}

// OpenNoSymlinkDir walks absPath from "/" to the target directory using
// O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC with EINTR retry, returning the pinned
// directory fd and its stat metadata. Open/stat errors return raw errno so
// callers enforce their own ownership/mode policies and error sentinels.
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

// OpenRegularNoFollow opens one regular file without following a final symlink
// and without blocking on a FIFO.
func OpenRegularNoFollow(path string) (*os.File, FileIdentity, error) {
	if path == "" || strings.IndexByte(path, 0) >= 0 {
		return nil, FileIdentity{}, ErrInvalidPath
	}
	fd, err := OpenNoEINTR(path, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, FileIdentity{}, mapOpenError(err)
	}
	var st unix.Stat_t
	if err := FstatNoEINTR(fd, &st); err != nil {
		_ = unix.Close(fd)
		return nil, FileIdentity{}, ErrIO
	}
	if st.Mode&unix.S_IFMT != unix.S_IFREG {
		_ = unix.Close(fd)
		return nil, FileIdentity{}, ErrUnsupportedType
	}
	return os.NewFile(uintptr(fd), path), FileIdentityFromStat(&st), nil
}

// ReadRegularNoFollowBounded opens path with O_NOFOLLOW|O_NONBLOCK|O_CLOEXEC
// (EINTR-safe), verifies via fstat that the fd is a regular file within
// maxBytes, and reads at most maxBytes bytes. Open/stat/read errors preserve
// raw errno wrapped in *os.PathError (preserving os.ErrNotExist and ELOOP);
// non-regular files return ErrUnsupportedType and oversized files return
// ErrLimitExceeded.
func ReadRegularNoFollowBounded(path string, maxBytes int64) ([]byte, error) {
	if maxBytes < 0 || maxBytes == math.MaxInt64 {
		return nil, ErrArithmetic
	}
	fd, err := OpenNoEINTR(path, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, &os.PathError{Op: "open", Path: path, Err: err}
	}
	defer unix.Close(fd)

	var st unix.Stat_t
	if err := FstatNoEINTR(fd, &st); err != nil {
		return nil, &os.PathError{Op: "stat", Path: path, Err: err}
	}
	if st.Mode&unix.S_IFMT != unix.S_IFREG {
		return nil, ErrUnsupportedType
	}
	if st.Size < 0 || st.Size > maxBytes {
		return nil, &LimitExceededError{Kind: LimitSingleFile, Identity: FileIdentityFromStat(&st)}
	}

	capHint := int(st.Size)
	if capHint > 64*1024 {
		capHint = 64 * 1024
	}
	out := make([]byte, 0, capHint)
	var buf [4096]byte
	for {
		n, readErr := ReadNoEINTR(fd, buf[:])
		if readErr != nil {
			return nil, &os.PathError{Op: "read", Path: path, Err: readErr}
		}
		if n == 0 {
			return out, nil
		}
		if int64(len(out))+int64(n) > maxBytes {
			return nil, &LimitExceededError{Kind: LimitSingleFile, Identity: FileIdentityFromStat(&st)}
		}
		out = append(out, buf[:n]...)
	}
}

// ValidateStrictRelativePath checks that rel is a clean relative path with no empty
// segments, no leading/trailing '/', no '//', no '.', no '..', and no NUL bytes.
func ValidateStrictRelativePath(rel string) ([]string, error) {
	if rel == "" ||
		rel[0] == '/' ||
		rel[len(rel)-1] == '/' ||
		strings.Contains(rel, "//") ||
		strings.IndexByte(rel, 0) >= 0 {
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

// ValidateLexicalAbsolutePath checks that p is a lexically canonical absolute path
// (starts with '/', no trailing '/' unless "/", no '//', no '.', no '..', no NUL).
// Returns the path components (empty slice for "/").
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

func validateExternalAncestor(st *unix.Stat_t, owner uint32, private *bool) error {
	if st.Mode&unix.S_IFMT != unix.S_IFDIR {
		return ErrUnsupportedType
	}
	if *private {
		if st.Uid != owner {
			return ErrUnsupportedType
		}
	} else {
		if st.Uid != 0 && st.Uid != owner {
			return ErrUnsupportedType
		}
		if st.Mode&0o022 != 0 && st.Mode&0o1000 == 0 {
			return ErrUnsupportedType
		}
	}
	if st.Uid == owner && st.Mode&0o077 == 0 {
		*private = true
	}
	return nil
}

func checkContext(ctx context.Context) error {
	if ctx == nil {
		return nil
	}
	if ctx.Err() != nil {
		return ErrDeadline
	}
	return nil
}

func minBudget(limits ReadLimits) int64 {
	m := limits.SingleFileRemaining
	if limits.UntrackedTotalRemaining < m {
		m = limits.UntrackedTotalRemaining
	}
	if limits.BundleRemaining < m {
		m = limits.BundleRemaining
	}
	return m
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
	if errors.Is(err, unix.ELOOP) || errors.Is(err, unix.ENOTDIR) {
		return ErrUnsupportedType
	}
	return ErrIO
}

func readAllDirNames(ctx context.Context, dirFD int, capNames int) ([]string, error) {
	scanFD, err := OpenatNoEINTR(dirFD, ".", unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, ErrIO
	}
	f := os.NewFile(uintptr(scanFD), "")
	defer f.Close()

	var out []string
	for {
		if err := checkContext(ctx); err != nil {
			return nil, err
		}
		batch, err := f.Readdirnames(256)
		for _, name := range batch {
			if name == "." || name == ".." {
				continue
			}
			out = append(out, name)
			if capNames > 0 && len(out) >= capNames {
				return out, nil
			}
		}
		if errors.Is(err, io.EOF) {
			return out, nil
		}
		if err != nil {
			return nil, ErrIO
		}
	}
}

func readWindowDirNames(
	ctx context.Context,
	dirFD int,
	afterName string,
	maxWindow int,
	include func(string) bool,
) ([]string, bool, error) {
	scanFD, err := OpenatNoEINTR(dirFD, ".", unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, false, ErrIO
	}
	f := os.NewFile(uintptr(scanFD), "")
	defer f.Close()

	window := make([]string, 0, maxWindow)
	hasMore := false

	for {
		if err := checkContext(ctx); err != nil {
			return nil, false, err
		}
		batch, err := f.Readdirnames(256)
		for _, name := range batch {
			if name == "." || name == ".." {
				continue
			}
			if !utf8.ValidString(name) {
				continue
			}
			if name == "" || strings.IndexByte(name, '/') >= 0 {
				return nil, false, ErrInvalidPath
			}
			if include != nil && !include(name) {
				continue
			}
			if afterName != "" && name <= afterName {
				continue
			}
			if len(window) < maxWindow {
				idx := sort.SearchStrings(window, name)
				if idx < len(window) && window[idx] == name {
					continue
				}
				window = append(window, "")
				copy(window[idx+1:], window[idx:])
				window[idx] = name
			} else if name < window[len(window)-1] {
				idx := sort.SearchStrings(window, name)
				if idx < len(window) && window[idx] == name {
					continue
				}
				copy(window[idx+1:], window[idx:len(window)-1])
				window[idx] = name
				hasMore = true
			} else {
				hasMore = true
			}
		}
		if errors.Is(err, io.EOF) {
			return window, hasMore, nil
		}
		if err != nil {
			return nil, false, ErrIO
		}
	}
}

// EINTR-safe Unix syscall wrappers exported for confinement callers.

// OpenNoEINTR calls unix.Open retrying on EINTR.
func OpenNoEINTR(path string, flags int, mode uint32) (int, error) {
	for {
		fd, err := unix.Open(path, flags, mode)
		if !errors.Is(err, unix.EINTR) {
			return fd, err
		}
	}
}

// OpenatNoEINTR calls unix.Openat retrying on EINTR.
func OpenatNoEINTR(dirFD int, path string, flags int, mode uint32) (int, error) {
	for {
		fd, err := unix.Openat(dirFD, path, flags, mode)
		if !errors.Is(err, unix.EINTR) {
			return fd, err
		}
	}
}

// FstatNoEINTR calls unix.Fstat retrying on EINTR.
func FstatNoEINTR(fd int, st *unix.Stat_t) error {
	for {
		err := unix.Fstat(fd, st)
		if !errors.Is(err, unix.EINTR) {
			return err
		}
	}
}

// FstatatNoEINTR calls unix.Fstatat retrying on EINTR.
func FstatatNoEINTR(dirFD int, path string, st *unix.Stat_t, flags int) error {
	for {
		err := unix.Fstatat(dirFD, path, st, flags)
		if !errors.Is(err, unix.EINTR) {
			return err
		}
	}
}

// LstatNoEINTR calls FstatatNoEINTR with AT_FDCWD and AT_SYMLINK_NOFOLLOW.
func LstatNoEINTR(path string, st *unix.Stat_t) error {
	return FstatatNoEINTR(unix.AT_FDCWD, path, st, unix.AT_SYMLINK_NOFOLLOW)
}

// ReadNoEINTR calls unix.Read retrying on EINTR.
func ReadNoEINTR(fd int, buf []byte) (int, error) {
	for {
		n, err := unix.Read(fd, buf)
		if !errors.Is(err, unix.EINTR) {
			return n, err
		}
	}
}

// PreadNoEINTR calls unix.Pread retrying on EINTR.
func PreadNoEINTR(fd int, buf []byte, offset int64) (int, error) {
	for {
		n, err := unix.Pread(fd, buf, offset)
		if !errors.Is(err, unix.EINTR) {
			return n, err
		}
	}
}

// WriteAllFD writes the entire buffer to fd retrying on EINTR and short writes.
func WriteAllFD(fd int, buf []byte) error {
	for len(buf) > 0 {
		n, err := unix.Write(fd, buf)
		if errors.Is(err, unix.EINTR) {
			continue
		}
		if err != nil {
			return err
		}
		buf = buf[n:]
	}
	return nil
}

// FsyncFD calls unix.Fsync retrying on EINTR.
func FsyncFD(fd int) error {
	for {
		err := unix.Fsync(fd)
		if !errors.Is(err, unix.EINTR) {
			return err
		}
	}
}

// FsyncDir opens path without following symlinks and fsyncs its directory fd.
func FsyncDir(path string) error {
	fd, err := OpenNoEINTR(path, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return err
	}
	syncErr := FsyncFD(fd)
	closeErr := unix.Close(fd)
	if syncErr != nil {
		return syncErr
	}
	return closeErr
}

// FchmodNoEINTR calls unix.Fchmod retrying on EINTR.
func FchmodNoEINTR(fd int, mode uint32) error {
	for {
		err := unix.Fchmod(fd, mode)
		if !errors.Is(err, unix.EINTR) {
			return err
		}
	}
}

// RenameatNoEINTR calls unix.Renameat retrying on EINTR.
func RenameatNoEINTR(oldDirFD int, oldPath string, newDirFD int, newPath string) error {
	for {
		err := unix.Renameat(oldDirFD, oldPath, newDirFD, newPath)
		if !errors.Is(err, unix.EINTR) {
			return err
		}
	}
}

// Renameat2NoEINTR calls unix.Renameat2 retrying on EINTR.
func Renameat2NoEINTR(oldDirFD int, oldPath string, newDirFD int, newPath string, flags uint) error {
	for {
		err := unix.Renameat2(oldDirFD, oldPath, newDirFD, newPath, flags)
		if !errors.Is(err, unix.EINTR) {
			return err
		}
	}
}
