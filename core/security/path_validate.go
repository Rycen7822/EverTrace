package security

import (
	"context"
	"errors"
	"io"
	"math"
	"os"
	"sort"
	"strings"
	"unicode/utf8"

	"golang.org/x/sys/unix"
)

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
