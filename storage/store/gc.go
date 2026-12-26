//go:build linux

package store

import (
	"context"
	"errors"
	"fmt"
	"os"
	"strings"
	"time"

	"evertrace/core/security"
	"golang.org/x/sys/unix"
)

const (
	DefaultGCMinAge = 5 * time.Minute
	gcMaxDirDepth   = 32
	gcMaxEntries    = 4096
)

var errGCSkipEntry = errors.New("store: gc skip entry")

type GCResult struct {
	RemovedFiles int
	RemovedDirs  int
	FreedBytes   int64
	Skipped      int
}

func (r GCResult) SummaryRef() string {
	return fmt.Sprintf("gc:files=%d,dirs=%d,bytes=%d,skipped=%d",
		r.RemovedFiles, r.RemovedDirs, r.FreedBytes, r.Skipped)
}

type gcScopeDir struct {
	name     string
	fd       int
	identity security.FileIdentity
	isRoot   bool
}

type gcCandidate struct {
	scopeIdx int
	name     string
	isDir    bool
	identity security.FileIdentity
}

func CollectOrphanTempFiles(ctx context.Context, dataDir string, minAge time.Duration) (*GCResult, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if minAge < 0 {
		return nil, fmt.Errorf("%w: negative gc minAge %v", ErrInvalidInput, minAge)
	}

	euid := uint32(os.Geteuid())
	rootFD, rootSt, err := openOwnedPrivateDir(dataDir)
	if err != nil {
		return nil, err
	}
	rootID := security.FileIdentityFromStat(&rootSt)

	scopes := make([]gcScopeDir, 0, 3)
	scopes = append(scopes, gcScopeDir{
		name:     "",
		fd:       rootFD,
		identity: rootID,
		isRoot:   true,
	})
	defer func() {
		for _, sc := range scopes {
			_ = unix.Close(sc.fd)
		}
	}()

	for _, sub := range []string{"backups", "runtime"} {
		subFD, subSt, ok, err := openOptionalOwnedSubdirAt(rootFD, sub, euid)
		if err != nil {
			return nil, err
		}
		if ok {
			scopes = append(scopes, gcScopeDir{
				name:     sub,
				fd:       subFD,
				identity: security.FileIdentityFromStat(&subSt),
			})
		}
	}

	cutoff := time.Now().Add(-minAge)
	res := &GCResult{}
	var candidates []gcCandidate

	for i, sc := range scopes {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		names, err := readDirNamesNoFollow(sc.fd)
		if err != nil {
			return nil, fmt.Errorf("store: gc readdir %q: %w", sc.name, err)
		}
		for _, name := range names {
			if err := ctx.Err(); err != nil {
				return nil, err
			}
			var st unix.Stat_t
			if err := security.FstatatNoEINTR(sc.fd, name, &st, unix.AT_SYMLINK_NOFOLLOW); err != nil {
				if errors.Is(err, unix.ENOENT) {
					continue
				}
				return nil, fmt.Errorf("%w: gc stat %q: %v", ErrUnsafePath, name, err)
			}
			ftype := st.Mode & unix.S_IFMT
			if ftype == unix.S_IFLNK {
				res.Skipped++
				continue
			}
			if isProtectedEntryName(name) {
				continue
			}
			switch ftype {
			case unix.S_IFREG:
				if !isOrphanTempFileName(name) {
					continue
				}
				if st.Uid != euid || statModTime(&st).After(cutoff) {
					res.Skipped++
					continue
				}
				candidates = append(candidates, gcCandidate{
					scopeIdx: i,
					name:     name,
					isDir:    false,
					identity: security.FileIdentityFromStat(&st),
				})
			case unix.S_IFDIR:
				if !isOrphanStagingDirName(name) {
					continue
				}
				if st.Uid != euid || statModTime(&st).After(cutoff) {
					res.Skipped++
					continue
				}
				candID := security.FileIdentityFromStat(&st)
				safe, err := validateOrphanStagingDirAt(ctx, sc.fd, name, candID, euid, rootID)
				if err != nil {
					return nil, err
				}
				if !safe {
					res.Skipped++
					continue
				}
				candidates = append(candidates, gcCandidate{
					scopeIdx: i,
					name:     name,
					isDir:    true,
					identity: candID,
				})
			default:
				if isOrphanTempFileName(name) || isOrphanStagingDirName(name) {
					res.Skipped++
				}
			}
		}
	}

	if err := revalidateGCScopes(dataDir, rootFD, scopes, euid); err != nil {
		return nil, err
	}

	dirtyScopes := make([]bool, len(scopes))
	for _, cand := range candidates {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		sc := scopes[cand.scopeIdx]
		if !cand.isDir {
			removed, freed, skipped, err := sweepOrphanFileAt(sc.fd, cand.name, cand.identity, euid, cutoff)
			if err != nil {
				return nil, err
			}
			if skipped {
				res.Skipped++
				continue
			}
			if removed {
				res.RemovedFiles++
				res.FreedBytes += freed
				dirtyScopes[cand.scopeIdx] = true
			}
			continue
		}

		files, dirs, freed, skipped, err := sweepOrphanStagingDirAt(ctx, sc.fd, cand.name, cand.identity, euid, rootID, cutoff)
		if err != nil {
			return nil, err
		}
		if skipped {
			res.Skipped++
			continue
		}
		if dirs > 0 || files > 0 {
			res.RemovedFiles += files
			res.RemovedDirs += dirs
			res.FreedBytes += freed
			dirtyScopes[cand.scopeIdx] = true
		}
	}

	for i, dirty := range dirtyScopes {
		if dirty {
			_ = security.FsyncFD(scopes[i].fd)
		}
	}
	return res, nil
}

func openOptionalOwnedSubdirAt(parentFD int, name string, euid uint32) (int, unix.Stat_t, bool, error) {
	var st unix.Stat_t
	if err := security.FstatatNoEINTR(parentFD, name, &st, unix.AT_SYMLINK_NOFOLLOW); err != nil {
		if errors.Is(err, unix.ENOENT) {
			return -1, unix.Stat_t{}, false, nil
		}
		return -1, unix.Stat_t{}, false, fmt.Errorf("%w: gc stat subdir %q: %v", ErrUnsafePath, name, err)
	}
	if err := validateOwnedPrivateDirStat(&st, euid, name); err != nil {
		return -1, unix.Stat_t{}, false, err
	}
	preID := security.FileIdentityFromStat(&st)
	fd, err := security.OpenatNoEINTR(
		parentFD, name, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0,
	)
	if err != nil {
		return -1, unix.Stat_t{}, false, fmt.Errorf("%w: gc open subdir %q: %v", ErrUnsafePath, name, err)
	}
	var openSt unix.Stat_t
	if err := security.FstatNoEINTR(fd, &openSt); err != nil {
		_ = unix.Close(fd)
		return -1, unix.Stat_t{}, false, fmt.Errorf("%w: gc fstat subdir %q: %v", ErrUnsafePath, name, err)
	}
	if err := validateOwnedPrivateDirStat(&openSt, euid, name); err != nil {
		_ = unix.Close(fd)
		return -1, unix.Stat_t{}, false, err
	}
	if !security.FileIdentityFromStat(&openSt).SameFile(preID) {
		_ = unix.Close(fd)
		return -1, unix.Stat_t{}, false, fmt.Errorf("%w: gc subdir %q changed during open", ErrUnsafePath, name)
	}
	return fd, openSt, true, nil
}

func revalidateGCScopes(dataDir string, rootFD int, scopes []gcScopeDir, euid uint32) error {
	if err := revalidateOwnedPrivateParent(rootFD, dataDir, scopes[0].identity, euid); err != nil {
		return err
	}
	for _, sc := range scopes[1:] {
		var heldSt, entSt unix.Stat_t
		if err := security.FstatNoEINTR(sc.fd, &heldSt); err != nil {
			return fmt.Errorf("%w: gc fstat scope %q: %v", ErrUnsafePath, sc.name, err)
		}
		if err := validateOwnedPrivateDirStat(&heldSt, euid, sc.name); err != nil {
			return err
		}
		if !security.FileIdentityFromStat(&heldSt).SameFile(sc.identity) {
			return fmt.Errorf("%w: gc scope %q identity mismatch", ErrUnsafePath, sc.name)
		}
		if err := security.FstatatNoEINTR(rootFD, sc.name, &entSt, unix.AT_SYMLINK_NOFOLLOW); err != nil {
			return fmt.Errorf("%w: gc re-stat scope %q: %v", ErrUnsafePath, sc.name, err)
		}
		if err := validateOwnedPrivateDirStat(&entSt, euid, sc.name); err != nil {
			return err
		}
		if !security.FileIdentityFromStat(&entSt).SameFile(sc.identity) {
			return fmt.Errorf("%w: gc scope %q replaced during scan", ErrUnsafePath, sc.name)
		}
	}
	return nil
}

func validateOrphanStagingDirAt(
	ctx context.Context,
	parentFD int,
	name string,
	expectedID security.FileIdentity,
	euid uint32,
	rootID security.FileIdentity,
) (bool, error) {
	if expectedID.SameFile(rootID) {
		return false, nil
	}
	childFD, err := security.OpenatNoEINTR(
		parentFD, name, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0,
	)
	if err != nil {
		if errors.Is(err, unix.ENOENT) || errors.Is(err, unix.ELOOP) || errors.Is(err, unix.ENOTDIR) {
			return false, nil
		}
		return false, fmt.Errorf("%w: gc open staging dir %q: %v", ErrUnsafePath, name, err)
	}
	defer unix.Close(childFD)

	var openSt unix.Stat_t
	if err := security.FstatNoEINTR(childFD, &openSt); err != nil {
		return false, fmt.Errorf("%w: gc fstat staging dir %q: %v", ErrUnsafePath, name, err)
	}
	if openSt.Mode&unix.S_IFMT != unix.S_IFDIR || openSt.Uid != euid ||
		!security.FileIdentityFromStat(&openSt).SameFile(expectedID) {
		return false, nil
	}

	var manifestSt unix.Stat_t
	if err := security.FstatatNoEINTR(childFD, BackupManifestFileName, &manifestSt, unix.AT_SYMLINK_NOFOLLOW); !errors.Is(err, unix.ENOENT) {
		return false, nil
	}

	seen := 0
	return inspectStagingSubtreeSafe(ctx, childFD, euid, rootID, 0, &seen)
}

func inspectStagingSubtreeSafe(
	ctx context.Context,
	dirFD int,
	euid uint32,
	rootID security.FileIdentity,
	depth int,
	seen *int,
) (bool, error) {
	if depth > gcMaxDirDepth {
		return false, nil
	}
	if err := ctx.Err(); err != nil {
		return false, err
	}
	names, err := readDirNamesNoFollow(dirFD)
	if err != nil {
		return false, nil
	}
	for _, name := range names {
		if err := ctx.Err(); err != nil {
			return false, err
		}
		*seen++
		if *seen > gcMaxEntries {
			return false, nil
		}
		var st unix.Stat_t
		if err := security.FstatatNoEINTR(dirFD, name, &st, unix.AT_SYMLINK_NOFOLLOW); err != nil {
			if errors.Is(err, unix.ENOENT) {
				continue
			}
			return false, nil
		}
		if st.Uid != euid {
			return false, nil
		}
		switch st.Mode & unix.S_IFMT {
		case unix.S_IFREG:
			continue
		case unix.S_IFDIR:
			childID := security.FileIdentityFromStat(&st)
			if childID.SameFile(rootID) {
				return false, nil
			}
			subFD, err := security.OpenatNoEINTR(
				dirFD, name, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0,
			)
			if err != nil {
				return false, nil
			}
			var subSt unix.Stat_t
			if err := security.FstatNoEINTR(subFD, &subSt); err != nil ||
				subSt.Mode&unix.S_IFMT != unix.S_IFDIR ||
				subSt.Uid != euid ||
				!security.FileIdentityFromStat(&subSt).SameFile(childID) {
				_ = unix.Close(subFD)
				return false, nil
			}
			ok, err := inspectStagingSubtreeSafe(ctx, subFD, euid, rootID, depth+1, seen)
			_ = unix.Close(subFD)
			if err != nil || !ok {
				return false, err
			}
		default:
			return false, nil
		}
	}
	return true, nil
}

func sweepOrphanFileAt(
	dirFD int,
	name string,
	expectedID security.FileIdentity,
	euid uint32,
	cutoff time.Time,
) (removed bool, freed int64, skipped bool, err error) {
	var curSt unix.Stat_t
	if err := security.FstatatNoEINTR(dirFD, name, &curSt, unix.AT_SYMLINK_NOFOLLOW); err != nil {
		if errors.Is(err, unix.ENOENT) {
			return false, 0, false, nil
		}
		return false, 0, false, fmt.Errorf("%w: gc re-stat %q: %v", ErrUnsafePath, name, err)
	}
	if curSt.Mode&unix.S_IFMT != unix.S_IFREG || curSt.Uid != euid {
		return false, 0, true, nil
	}
	if !security.FileIdentityFromStat(&curSt).SameStamp(expectedID) || statModTime(&curSt).After(cutoff) {
		return false, 0, true, nil
	}
	if err := unlinkatNoEINTR(dirFD, name, 0); err != nil {
		if errors.Is(err, unix.ENOENT) {
			return false, 0, false, nil
		}
		return false, 0, false, fmt.Errorf("store: gc unlink %q: %w", name, err)
	}
	return true, max(curSt.Size, int64(0)), false, nil
}

func sweepOrphanStagingDirAt(
	ctx context.Context,
	parentFD int,
	name string,
	expectedID security.FileIdentity,
	euid uint32,
	rootID security.FileIdentity,
	cutoff time.Time,
) (removedFiles, removedDirs int, freedBytes int64, skipped bool, err error) {
	var curSt unix.Stat_t
	if err := security.FstatatNoEINTR(parentFD, name, &curSt, unix.AT_SYMLINK_NOFOLLOW); err != nil {
		if errors.Is(err, unix.ENOENT) {
			return 0, 0, 0, false, nil
		}
		return 0, 0, 0, false, fmt.Errorf("%w: gc re-stat staging dir %q: %v", ErrUnsafePath, name, err)
	}
	if curSt.Mode&unix.S_IFMT != unix.S_IFDIR || curSt.Uid != euid ||
		!security.FileIdentityFromStat(&curSt).SameFile(expectedID) ||
		statModTime(&curSt).After(cutoff) {
		return 0, 0, 0, true, nil
	}

	childFD, err := security.OpenatNoEINTR(
		parentFD, name, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0,
	)
	if err != nil {
		if errors.Is(err, unix.ENOENT) {
			return 0, 0, 0, false, nil
		}
		if errors.Is(err, unix.ELOOP) || errors.Is(err, unix.ENOTDIR) {
			return 0, 0, 0, true, nil
		}
		return 0, 0, 0, false, fmt.Errorf("%w: gc open staging dir %q: %v", ErrUnsafePath, name, err)
	}

	var openSt unix.Stat_t
	if err := security.FstatNoEINTR(childFD, &openSt); err != nil {
		_ = unix.Close(childFD)
		return 0, 0, 0, false, fmt.Errorf("%w: gc fstat staging dir %q: %v", ErrUnsafePath, name, err)
	}
	if openSt.Mode&unix.S_IFMT != unix.S_IFDIR || openSt.Uid != euid ||
		!security.FileIdentityFromStat(&openSt).SameFile(expectedID) {
		_ = unix.Close(childFD)
		return 0, 0, 0, true, nil
	}

	var manifestSt unix.Stat_t
	if err := security.FstatatNoEINTR(childFD, BackupManifestFileName, &manifestSt, unix.AT_SYMLINK_NOFOLLOW); !errors.Is(err, unix.ENOENT) {
		_ = unix.Close(childFD)
		return 0, 0, 0, true, nil
	}

	files, dirs, freed, rmErr := removeConfinedDirContents(ctx, childFD, euid, rootID, 0)
	_ = unix.Close(childFD)
	if rmErr != nil {
		if errors.Is(rmErr, errGCSkipEntry) {
			return files, dirs, freed, true, nil
		}
		return files, dirs, freed, false, rmErr
	}
	if err := unlinkatNoEINTR(parentFD, name, unix.AT_REMOVEDIR); err != nil {
		if errors.Is(err, unix.ENOENT) {
			return files, dirs, freed, false, nil
		}
		return files, dirs, freed, false, fmt.Errorf("store: gc rmdir %q: %w", name, err)
	}
	return files, dirs + 1, freed, false, nil
}

func removeConfinedDirContents(
	ctx context.Context,
	dirFD int,
	euid uint32,
	rootID security.FileIdentity,
	depth int,
) (removedFiles, removedDirs int, freedBytes int64, err error) {
	if depth > gcMaxDirDepth {
		return 0, 0, 0, errGCSkipEntry
	}
	if err := ctx.Err(); err != nil {
		return 0, 0, 0, err
	}
	names, err := readDirNamesNoFollow(dirFD)
	if err != nil {
		return 0, 0, 0, err
	}
	for _, name := range names {
		if err := ctx.Err(); err != nil {
			return removedFiles, removedDirs, freedBytes, err
		}
		var st unix.Stat_t
		if err := security.FstatatNoEINTR(dirFD, name, &st, unix.AT_SYMLINK_NOFOLLOW); err != nil {
			if errors.Is(err, unix.ENOENT) {
				continue
			}
			return removedFiles, removedDirs, freedBytes, err
		}
		if st.Uid != euid {
			return removedFiles, removedDirs, freedBytes, errGCSkipEntry
		}
		switch st.Mode & unix.S_IFMT {
		case unix.S_IFREG:
			if err := unlinkatNoEINTR(dirFD, name, 0); err != nil && !errors.Is(err, unix.ENOENT) {
				return removedFiles, removedDirs, freedBytes, err
			}
			removedFiles++
			freedBytes += max(st.Size, int64(0))
		case unix.S_IFDIR:
			childID := security.FileIdentityFromStat(&st)
			if childID.SameFile(rootID) {
				return removedFiles, removedDirs, freedBytes, errGCSkipEntry
			}
			subFD, err := security.OpenatNoEINTR(
				dirFD, name, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0,
			)
			if err != nil {
				if errors.Is(err, unix.ENOENT) {
					continue
				}
				if errors.Is(err, unix.ELOOP) || errors.Is(err, unix.ENOTDIR) {
					return removedFiles, removedDirs, freedBytes, errGCSkipEntry
				}
				return removedFiles, removedDirs, freedBytes, err
			}
			var subSt unix.Stat_t
			if err := security.FstatNoEINTR(subFD, &subSt); err != nil ||
				subSt.Mode&unix.S_IFMT != unix.S_IFDIR ||
				subSt.Uid != euid ||
				!security.FileIdentityFromStat(&subSt).SameFile(childID) {
				_ = unix.Close(subFD)
				return removedFiles, removedDirs, freedBytes, errGCSkipEntry
			}
			subFiles, subDirs, subFreed, subErr := removeConfinedDirContents(ctx, subFD, euid, rootID, depth+1)
			_ = unix.Close(subFD)
			removedFiles += subFiles
			removedDirs += subDirs
			freedBytes += subFreed
			if subErr != nil {
				return removedFiles, removedDirs, freedBytes, subErr
			}
			if err := unlinkatNoEINTR(dirFD, name, unix.AT_REMOVEDIR); err != nil && !errors.Is(err, unix.ENOENT) {
				return removedFiles, removedDirs, freedBytes, err
			}
			removedDirs++
		default:
			return removedFiles, removedDirs, freedBytes, errGCSkipEntry
		}
	}
	return removedFiles, removedDirs, freedBytes, nil
}

func unlinkatNoEINTR(dirFD int, name string, flags int) error {
	for {
		err := unix.Unlinkat(dirFD, name, flags)
		if !errors.Is(err, unix.EINTR) {
			return err
		}
	}
}

func statModTime(st *unix.Stat_t) time.Time {
	return time.Unix(int64(st.Mtim.Sec), int64(st.Mtim.Nsec))
}

func isProtectedEntryName(name string) bool {
	if name == "" || name == "." || name == ".." {
		return true
	}
	switch name {
	case storeSubdirName, "keys", "backups", "runtime",
		dbFileName, dbFileName + "-wal", dbFileName + "-shm",
		"config.toml", "hook-runtime-v1.json", BackupManifestFileName:
		return true
	}
	if strings.HasPrefix(name, dbFileName) {
		return true
	}
	if strings.HasSuffix(name, "-wal") ||
		strings.HasSuffix(name, "-shm") ||
		strings.HasSuffix(name, "-journal") ||
		strings.HasSuffix(name, ".sqlite") ||
		strings.HasSuffix(name, ".writer.lock") ||
		strings.HasSuffix(name, ".sock") ||
		strings.HasSuffix(name, ".key") {
		return true
	}
	return false
}

func isOrphanTempFileName(name string) bool {
	if isProtectedEntryName(name) {
		return false
	}
	if strings.HasSuffix(name, ".tmp") {
		return true
	}
	if idx := strings.Index(name, ".tmp."); idx >= 0 && idx+len(".tmp.") < len(name) {
		return true
	}
	return false
}

func isOrphanStagingDirName(name string) bool {
	if isProtectedEntryName(name) {
		return false
	}
	if strings.HasPrefix(name, ".staging-") ||
		strings.HasPrefix(name, ".backup-stage-") ||
		strings.HasPrefix(name, ".restore-") {
		return true
	}
	return isOrphanTempFileName(name)
}
