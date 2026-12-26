package adapter

import (
	"context"
	"errors"
	"path/filepath"
	"slices"
	"strings"
	"unicode"

	"golang.org/x/sys/unix"

	"evertrace/core/security"
	"evertrace/edge/wire"
)

var (
	ErrSafeNotFound     = errors.New("adapter: path not found")
	ErrSafeInvalidType  = errors.New("adapter: invalid path or file type")
	ErrSafeInvalidPerms = errors.New("adapter: unsafe owner or permissions")
	ErrSafeOversize     = errors.New("adapter: file exceeds size limit")
	ErrSafeChanged      = errors.New("adapter: file changed during read")
	ErrSafeIO           = errors.New("adapter: filesystem I/O error")
)

func ReadFDAllBounded(fd int, maxBytes int64, capHint int) ([]byte, error) {
	if maxBytes < 0 {
		return nil, ErrSafeOversize
	}
	if capHint < 0 {
		capHint = 0
	}
	if capHint > 1<<20 {
		capHint = 1 << 20
	}
	buf := make([]byte, 0, capHint)
	var chunk [8192]byte
	for {
		n, err := security.ReadNoEINTR(fd, chunk[:])
		if err != nil {
			return nil, ErrSafeIO
		}
		if n == 0 {
			return buf, nil
		}
		if int64(len(buf))+int64(n) > maxBytes {
			return nil, ErrSafeOversize
		}
		buf = append(buf, chunk[:n]...)
	}
}

func validateSafeStatMode(st *unix.Stat_t, wantType uint32, allowedUIDs []uint32) error {
	if st.Mode&unix.S_IFMT != wantType {
		return ErrSafeInvalidType
	}
	if len(allowedUIDs) > 0 && (!slices.Contains(allowedUIDs, st.Uid) || st.Mode&0o022 != 0) {
		return ErrSafeInvalidPerms
	}
	return nil
}

func ReadRegularNoFollowAt(
	dirFD int,
	name string,
	maxBytes int64,
	allowedUIDs []uint32,
	expected *security.FileIdentity,
	recheckEntry bool,
) ([]byte, security.FileIdentity, bool, error) {
	if maxBytes < 0 {
		return nil, security.FileIdentity{}, false, ErrSafeOversize
	}
	fd, err := security.OpenatNoEINTR(dirFD, name, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
	if err != nil {
		if errors.Is(err, unix.ENOENT) {
			return nil, security.FileIdentity{}, false, nil
		}
		if errors.Is(err, unix.ELOOP) || errors.Is(err, unix.ENOTDIR) {
			return nil, security.FileIdentity{}, false, ErrSafeInvalidType
		}
		return nil, security.FileIdentity{}, false, ErrSafeIO
	}
	defer unix.Close(fd)

	var beforeSt unix.Stat_t
	if err := security.FstatNoEINTR(fd, &beforeSt); err != nil {
		return nil, security.FileIdentity{}, false, ErrSafeIO
	}
	if err := validateSafeStatMode(&beforeSt, unix.S_IFREG, allowedUIDs); err != nil {
		if expected != nil && errors.Is(err, ErrSafeInvalidType) {
			return nil, security.FileIdentity{}, false, ErrSafeChanged
		}
		return nil, security.FileIdentity{}, false, err
	}
	beforeID := security.FileIdentityFromStat(&beforeSt)
	if beforeID.Size < 0 || beforeID.Size > maxBytes {
		return nil, security.FileIdentity{}, false, ErrSafeOversize
	}
	if expected != nil && !beforeID.SameStamp(*expected) {
		return nil, security.FileIdentity{}, false, ErrSafeChanged
	}

	limit := maxBytes
	if expected != nil {
		limit = expected.Size
	}
	buf, err := ReadFDAllBounded(fd, limit, int(beforeID.Size))
	if err != nil {
		if expected != nil && errors.Is(err, ErrSafeOversize) {
			return nil, security.FileIdentity{}, false, ErrSafeChanged
		}
		return nil, security.FileIdentity{}, false, err
	}
	if int64(len(buf)) != beforeID.Size {
		return nil, security.FileIdentity{}, false, ErrSafeChanged
	}

	var afterSt unix.Stat_t
	if err := security.FstatNoEINTR(fd, &afterSt); err != nil {
		return nil, security.FileIdentity{}, false, ErrSafeIO
	}
	if !security.FileIdentityFromStat(&afterSt).SameStamp(beforeID) {
		return nil, security.FileIdentity{}, false, ErrSafeChanged
	}
	if recheckEntry {
		var entrySt unix.Stat_t
		if err := security.FstatatNoEINTR(dirFD, name, &entrySt, unix.AT_SYMLINK_NOFOLLOW); err != nil {
			if errors.Is(err, unix.ENOENT) {
				return nil, security.FileIdentity{}, false, ErrSafeNotFound
			}
			return nil, security.FileIdentity{}, false, ErrSafeIO
		}
		if err := validateSafeStatMode(&entrySt, unix.S_IFREG, allowedUIDs); err != nil {
			if expected != nil && errors.Is(err, ErrSafeInvalidType) {
				return nil, security.FileIdentity{}, false, ErrSafeChanged
			}
			return nil, security.FileIdentity{}, false, err
		}
		if !security.FileIdentityFromStat(&entrySt).SameStamp(beforeID) {
			return nil, security.FileIdentity{}, false, ErrSafeChanged
		}
	}
	return buf, beforeID, true, nil
}

func AncestorsAreRealDirs(path string, allowMissing bool) (bool, error) {
	if path == "" || path[0] != '/' {
		return false, nil
	}
	cur := filepath.Clean(path)
	for {
		var st unix.Stat_t
		err := security.LstatNoEINTR(cur, &st)
		if err == nil {
			if st.Mode&unix.S_IFMT != unix.S_IFDIR {
				return false, nil
			}
		} else if errors.Is(err, unix.ENOENT) {
			if !allowMissing {
				return false, ErrSafeNotFound
			}
		} else {
			return false, ErrSafeIO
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

func LstatNoFollow(path string) (unix.Stat_t, error) {
	var st unix.Stat_t
	if err := security.LstatNoEINTR(path, &st); err != nil {
		if errors.Is(err, unix.ENOENT) {
			return unix.Stat_t{}, ErrSafeNotFound
		}
		return unix.Stat_t{}, ErrSafeIO
	}
	return st, nil
}

func ValidateSafeStat(st *unix.Stat_t, wantType uint32, allowedUIDs []uint32) error {
	return validateSafeStatMode(st, wantType, allowedUIDs)
}

func CheckDir(path string, allowedUIDs []uint32) (security.FileIdentity, error) {
	st, err := LstatNoFollow(path)
	if err != nil {
		return security.FileIdentity{}, err
	}
	if err := validateSafeStatMode(&st, unix.S_IFDIR, allowedUIDs); err != nil {
		return security.FileIdentity{}, err
	}
	return security.FileIdentityFromStat(&st), nil
}

func CheckFile(path string, allowedUIDs []uint32) (security.FileIdentity, error) {
	st, err := LstatNoFollow(path)
	if err != nil {
		return security.FileIdentity{}, err
	}
	if err := validateSafeStatMode(&st, unix.S_IFREG, allowedUIDs); err != nil {
		return security.FileIdentity{}, err
	}
	return security.FileIdentityFromStat(&st), nil
}

func CheckOptionalDir(dir string, allowedUIDs []uint32) (*security.FileIdentity, error) {
	norm, ok := wire.NormalizeLexicalAbsolute(dir)
	if !ok {
		return nil, ErrSafeInvalidType
	}
	realDirs, err := AncestorsAreRealDirs(norm, true)
	if err != nil {
		return nil, ErrSafeIO
	}
	if !realDirs {
		return nil, ErrSafeInvalidType
	}
	id, err := CheckDir(norm, allowedUIDs)
	if errors.Is(err, ErrSafeNotFound) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &id, nil
}

func ReadOptionalBoundedFile(path string, allowedUIDs []uint32, maxBytes int64) ([]byte, security.FileIdentity, bool, error) {
	return ReadRegularNoFollowAt(unix.AT_FDCWD, path, maxBytes, allowedUIDs, nil, true)
}

func IsPrefixedBasename(name, prefix string) bool {
	return name == prefix ||
		strings.HasPrefix(name, prefix+"-") ||
		strings.HasPrefix(name, prefix+"_") ||
		strings.HasPrefix(name, prefix+".")
}

func CompletedDirectory(dir, after string) bool {
	if after == "" {
		return false
	}
	for {
		dirSeg, dirRest, dirHas := strings.Cut(dir, "/")
		afterSeg, afterRest, afterHas := strings.Cut(after, "/")
		if afterSeg > dirSeg {
			return true
		}
		if afterSeg < dirSeg {
			return false
		}
		if !dirHas {
			return !afterHas || afterRest == ""
		}
		if !afterHas {
			return false
		}
		dir, after = dirRest, afterRest
	}
}

func HasControlChars(s string) bool {
	for _, r := range s {
		if unicode.IsControl(r) {
			return true
		}
	}
	return false
}

// WalkPager tracks shared context deadline and entry-count budgets across host WalkPage implementations.
type WalkPager struct {
	root       *security.ConfinedRoot
	ctx        context.Context
	cancel     context.CancelFunc
	maxEntries int
	seen       int
}

func NewWalkPager(root *security.ConfinedRoot, budget WalkBudget, defaultMax int) *WalkPager {
	ctx := context.Background()
	var cancel context.CancelFunc
	if !budget.Deadline.IsZero() {
		ctx, cancel = context.WithDeadline(ctx, budget.Deadline)
	}
	maxEntries := budget.MaxEntries
	if maxEntries <= 0 {
		maxEntries = defaultMax
	}
	return &WalkPager{root: root, ctx: ctx, cancel: cancel, maxEntries: maxEntries}
}

func (p *WalkPager) Close() {
	if p.cancel != nil {
		p.cancel()
	}
}

func (p *WalkPager) Context() context.Context { return p.ctx }
func (p *WalkPager) Remaining() int           { return p.maxEntries - p.seen }
func (p *WalkPager) Consume(n int)            { p.seen += n }

func (p *WalkPager) ListDir(rel string, budgetErr error) ([]security.DirectoryEntry, error) {
	rem := p.Remaining()
	if rem <= 0 {
		return nil, budgetErr
	}
	entries, err := p.root.ListDirectory(p.ctx, rel, rem)
	if err != nil {
		var limErr *security.LimitExceededError
		if errors.As(err, &limErr) {
			return nil, budgetErr
		}
		return nil, err
	}
	p.seen += len(entries)
	return entries, nil
}
