package repo

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"unicode"
	"unicode/utf8"

	"golang.org/x/sys/unix"

	"evertrace/core/security"
)

const (
	maxAncestorDepth  = 64
	maxAdminFileBytes = 4096
)

type WorkspaceGitLocation struct {
	WorktreePath        string
	GitDir              string
	CommonDir           string
	CommonDirFilesystem FilesystemIdentity
}

// LocateWorkspaceGit walks upward from candidate without spawning git subprocesses,
// validating .git pointers, HEAD, commondir, and common objects/refs directories.
func LocateWorkspaceGit(ctx context.Context, candidate string) (*WorkspaceGitLocation, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if !filepath.IsAbs(candidate) {
		return nil, &ProbeUnavailableError{Reason: ReasonPathMissing}
	}
	cur := filepath.Clean(candidate)
	for depth := 0; ; depth++ {
		if depth >= maxAncestorDepth || ctx.Err() != nil {
			return nil, &ProbeUnavailableError{Reason: ReasonTimeout}
		}

		var st unix.Stat_t
		if err := security.LstatNoEINTR(cur, &st); err != nil {
			if errors.Is(err, unix.ENOENT) {
				parent := filepath.Dir(cur)
				if parent == cur {
					break
				}
				cur = parent
				continue
			}
			return nil, &ProbeUnavailableError{Reason: mapErrno(err)}
		}
		if st.Mode&unix.S_IFMT != unix.S_IFDIR {
			return nil, &ProbeUnavailableError{Reason: ReasonCorruptAdminMetadata}
		}

		var markerSt unix.Stat_t
		markerErr := security.LstatNoEINTR(filepath.Join(cur, ".git"), &markerSt)
		hasMarker := markerErr == nil
		if markerErr != nil && !errors.Is(markerErr, unix.ENOENT) {
			return nil, &ProbeUnavailableError{Reason: mapErrno(markerErr)}
		}
		if !hasMarker {
			if bare, berr := hasBareRepoMarkers(cur); berr != nil {
				return nil, berr
			} else if !bare {
				parent := filepath.Dir(cur)
				if parent == cur {
					break
				}
				cur = parent
				continue
			}
		}

		loc, err := inspectLocatedGitDir(ctx, cur, hasMarker, markerSt.Mode&unix.S_IFMT)
		if err != nil {
			return nil, err
		}
		return loc, nil
	}
	return nil, nil
}

func hasBareRepoMarkers(dir string) (bool, *ProbeUnavailableError) {
	for _, name := range []string{"HEAD", "objects", "refs"} {
		var tmp unix.Stat_t
		err := security.LstatNoEINTR(filepath.Join(dir, name), &tmp)
		if errors.Is(err, unix.ENOENT) {
			return false, nil
		}
		if err != nil {
			return false, &ProbeUnavailableError{Reason: mapErrno(err)}
		}
	}
	return true, nil
}

func inspectLocatedGitDir(ctx context.Context, cur string, hasMarker bool, markerType uint32) (*WorkspaceGitLocation, error) {
	root, err := security.OpenExternalSource(cur)
	if err != nil {
		return nil, mapAdminConfinedError(err)
	}
	defer root.Close()

	gitDir := cur
	if hasMarker {
		switch markerType {
		case unix.S_IFDIR:
			gitDir = filepath.Join(cur, ".git")
		case unix.S_IFREG:
			pointer, ok, perr := readAdminText(ctx, root, ".git")
			if perr != nil {
				return nil, perr
			}
			target, hasPrefix := strings.CutPrefix(pointer, "gitdir: ")
			if !ok || !hasPrefix {
				return nil, &ProbeUnavailableError{Reason: ReasonCorruptAdminMetadata}
			}
			resolved, perr := resolveAdminPointer(ctx, cur, target)
			if perr != nil {
				return nil, perr
			}
			gitDir = resolved
		default:
			return nil, &ProbeUnavailableError{Reason: ReasonCorruptAdminMetadata}
		}
	}

	admin, err := security.OpenExternalSource(gitDir)
	if err != nil {
		return nil, mapAdminConfinedError(err)
	}
	defer admin.Close()

	headText, hasHead, perr := readAdminText(ctx, admin, "HEAD")
	if perr != nil {
		return nil, perr
	}
	if !hasHead {
		return nil, &ProbeUnavailableError{Reason: ReasonCorruptAdminMetadata}
	}
	if !strings.HasPrefix(headText, "ref: refs/") {
		if _, oidErr := ParseGitOid(headText); oidErr != nil {
			return nil, &ProbeUnavailableError{Reason: ReasonCorruptAdminMetadata}
		}
	}

	commonDir := gitDir
	if commonText, hasCommon, perr := readAdminText(ctx, admin, "commondir"); perr != nil {
		return nil, perr
	} else if hasCommon {
		resolved, perr := resolveAdminPointer(ctx, gitDir, commonText)
		if perr != nil {
			return nil, perr
		}
		commonDir = resolved
	}

	common, err := security.OpenExternalSource(commonDir)
	if err != nil {
		return nil, mapAdminConfinedError(err)
	}
	defer common.Close()

	for _, sub := range []string{"objects", "refs"} {
		subRoot, err := security.OpenExternalSource(filepath.Join(commonDir, sub))
		if err != nil {
			return nil, mapAdminConfinedError(err)
		}
		revalErr := subRoot.Revalidate()
		_ = subRoot.Close()
		if revalErr != nil {
			return nil, mapAdminConfinedError(revalErr)
		}
	}

	commonID := common.Identity()
	for _, r := range []*security.ConfinedRoot{root, admin, common} {
		if rerr := r.Revalidate(); rerr != nil {
			return nil, mapAdminConfinedError(rerr)
		}
	}
	if ctx.Err() != nil {
		return nil, &ProbeUnavailableError{Reason: ReasonTimeout}
	}
	return &WorkspaceGitLocation{
		WorktreePath: cur,
		GitDir:       gitDir,
		CommonDir:    commonDir,
		CommonDirFilesystem: FilesystemIdentity{
			Device: commonID.Dev,
			Inode:  commonID.Ino,
		},
	}, nil
}

func WorkspaceHasGitSigns(ctx context.Context, candidate string) (bool, error) {
	loc, err := LocateWorkspaceGit(ctx, candidate)
	if err != nil {
		return false, err
	}
	return loc != nil, nil
}

func mapAdminConfinedError(err error) *ProbeUnavailableError {
	if errors.Is(err, security.ErrDeadline) {
		return &ProbeUnavailableError{Reason: ReasonTimeout}
	}
	return &ProbeUnavailableError{Reason: ReasonCorruptAdminMetadata}
}

func readAdminText(ctx context.Context, root *security.ConfinedRoot, name string) (string, bool, *ProbeUnavailableError) {
	id, err := root.ProbeRegularFile(ctx, name)
	if err != nil {
		return "", false, mapAdminConfinedError(err)
	}
	if id == nil {
		return "", false, nil
	}
	if id.Size > maxAdminFileBytes {
		return "", false, &ProbeUnavailableError{Reason: ReasonCorruptAdminMetadata}
	}
	data, _, err := root.ReadFileBounded(ctx, name, maxAdminFileBytes, security.LimitSingleFile)
	if err != nil {
		return "", false, mapAdminConfinedError(err)
	}
	if !utf8.Valid(data) {
		return "", false, &ProbeUnavailableError{Reason: ReasonCorruptAdminMetadata}
	}
	text := strings.TrimRight(string(data), "\r\n")
	if text == "" {
		return "", false, &ProbeUnavailableError{Reason: ReasonCorruptAdminMetadata}
	}
	for _, r := range text {
		if unicode.IsControl(r) {
			return "", false, &ProbeUnavailableError{Reason: ReasonCorruptAdminMetadata}
		}
	}
	return text, true, nil
}

func resolveAdminPointer(ctx context.Context, base, value string) (string, *ProbeUnavailableError) {
	var cur string
	var parts []string
	if strings.HasPrefix(value, "/") {
		cur = "/"
		parts = strings.Split(value[1:], "/")
	} else {
		cur = filepath.Clean(base)
		parts = strings.Split(value, "/")
	}
	for depth, part := range parts {
		if depth >= maxAncestorDepth || ctx.Err() != nil {
			return "", &ProbeUnavailableError{Reason: ReasonTimeout}
		}
		switch part {
		case "", ".":
			continue
		case "..":
			parent := filepath.Dir(cur)
			if parent == cur {
				return "", &ProbeUnavailableError{Reason: ReasonCorruptAdminMetadata}
			}
			cur = parent
		default:
			cur = filepath.Join(cur, part)
		}
		var st unix.Stat_t
		if err := security.LstatNoEINTR(cur, &st); err != nil {
			return "", &ProbeUnavailableError{Reason: mapErrno(err)}
		}
		if st.Mode&unix.S_IFMT != unix.S_IFDIR {
			return "", &ProbeUnavailableError{Reason: ReasonCorruptAdminMetadata}
		}
	}
	return cur, nil
}

func filesystemIdentity(path string) (FilesystemIdentity, *ProbeUnavailableError) {
	var st unix.Stat_t
	if err := security.FstatatNoEINTR(unix.AT_FDCWD, path, &st, 0); err != nil {
		return FilesystemIdentity{}, &ProbeUnavailableError{Reason: mapErrno(err)}
	}
	return FilesystemIdentity{Device: st.Dev, Inode: st.Ino}, nil
}

func mapErrno(err error) ProbeUnavailableReason {
	if errors.Is(err, unix.ENOENT) {
		return ReasonPathMissing
	}
	if errors.Is(err, unix.ELOOP) || errors.Is(err, unix.ENOTDIR) {
		return ReasonCorruptAdminMetadata
	}
	return ReasonPermissionDenied
}

func mapFSError(err error) ProbeUnavailableReason {
	if errors.Is(err, os.ErrNotExist) || errors.Is(err, unix.ENOENT) {
		return ReasonPathMissing
	}
	return ReasonPermissionDenied
}
