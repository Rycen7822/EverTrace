//go:build linux

package store

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"evertrace/core/security"
	"golang.org/x/sys/unix"
)

func wrapPrivateErr(backup bool, msg string, cause error) error {
	if backup {
		if cause != nil {
			return fmt.Errorf("%w (%w): %s: %w", ErrBackupCorrupt, ErrUnsafePath, msg, cause)
		}
		return fmt.Errorf("%w (%w): %s", ErrBackupCorrupt, ErrUnsafePath, msg)
	}
	if cause != nil {
		return fmt.Errorf("%w: %s: %w", ErrUnsafePath, msg, cause)
	}
	return fmt.Errorf("%w: %s", ErrUnsafePath, msg)
}

func validatePrivateStat(
	st *unix.Stat_t, euid uint32, displayPath string,
	wantType, modeMask, wantMode uint32, label string, backup bool,
) error {
	if st.Mode&unix.S_IFMT != wantType {
		return wrapPrivateErr(backup, fmt.Sprintf("%s %q wrong file type", label, displayPath), nil)
	}
	if st.Uid != euid || st.Mode&modeMask != wantMode {
		return wrapPrivateErr(backup, fmt.Sprintf(
			"%s %q unsafe owner=%d mode=%#o", label, displayPath, st.Uid, st.Mode&0o7777,
		), nil)
	}
	return nil
}

func validatePrivateBackupDirStat(st *unix.Stat_t, euid uint32, displayPath string) error {
	return validatePrivateStat(st, euid, displayPath, unix.S_IFDIR, 0o7777, 0o700, "backup dir", true)
}

func validatePrivateBackupFileStat(st *unix.Stat_t, euid uint32, displayPath string) error {
	return validatePrivateStat(st, euid, displayPath, unix.S_IFREG, 0o7777, 0o600, "backup file", true)
}

func validateOwnedPrivateDirStat(st *unix.Stat_t, euid uint32, displayPath string) error {
	return validatePrivateStat(st, euid, displayPath, unix.S_IFDIR, 0o022, 0, "dir", false)
}

func validatePrivateConfigStat(st *unix.Stat_t, euid uint32, displayPath string) error {
	return validatePrivateStat(st, euid, displayPath, unix.S_IFREG, 0o7777, 0o600, "config", false)
}

func validatePrivateDirForMode(st *unix.Stat_t, euid uint32, dir string, backup bool) error {
	if backup {
		return validatePrivateBackupDirStat(st, euid, dir)
	}
	return validateOwnedPrivateDirStat(st, euid, dir)
}

func openNoSymlinkPrivateDir(dir string, backup bool) (int, unix.Stat_t, error) {
	if dir == "/" {
		return -1, unix.Stat_t{}, wrapPrivateErr(backup, fmt.Sprintf("invalid dir %q", dir), nil)
	}
	curFD, st, err := security.OpenNoSymlinkDir(dir)
	if err != nil {
		return -1, unix.Stat_t{}, wrapPrivateErr(backup, fmt.Sprintf("open dir %q", dir), err)
	}
	if err := validatePrivateDirForMode(&st, uint32(os.Geteuid()), dir, backup); err != nil {
		_ = unix.Close(curFD)
		return -1, unix.Stat_t{}, err
	}
	return curFD, st, nil
}

func revalidatePrivateDir(
	dir string, dirFD int, expected security.FileIdentity, euid uint32, backup bool,
) error {
	var heldSt unix.Stat_t
	if err := security.FstatNoEINTR(dirFD, &heldSt); err != nil {
		return wrapPrivateErr(backup, "fstat pinned dir", err)
	}
	if err := validatePrivateDirForMode(&heldSt, euid, dir, backup); err != nil {
		return err
	}
	if !security.FileIdentityFromStat(&heldSt).SameFile(expected) {
		return wrapPrivateErr(backup, "pinned dir identity mismatch", nil)
	}
	checkFD, checkSt, err := openNoSymlinkPrivateDir(dir, backup)
	if err != nil {
		return err
	}
	_ = unix.Close(checkFD)
	if !security.FileIdentityFromStat(&checkSt).SameFile(expected) {
		return wrapPrivateErr(backup, "dir replaced during operation", nil)
	}
	return nil
}

func openPrivateBackupRoot(dir string) (int, unix.Stat_t, error) {
	return openNoSymlinkPrivateDir(dir, true)
}

func revalidatePrivateBackupRoot(dir string, rootFD int, expected security.FileIdentity, euid uint32) error {
	return revalidatePrivateDir(dir, rootFD, expected, euid, true)
}

func openOwnedPrivateDir(dir string) (int, unix.Stat_t, error) {
	return openNoSymlinkPrivateDir(dir, false)
}

func revalidateOwnedPrivateParent(dirFD int, parentPath string, expected security.FileIdentity, euid uint32) error {
	return revalidatePrivateDir(parentPath, dirFD, expected, euid, false)
}

func walkOwnedPrivateDir(dir string, create bool) (int, unix.Stat_t, bool, error) {
	parts, err := security.ValidateLexicalAbsolutePath(dir)
	if err != nil || len(parts) == 0 {
		return -1, unix.Stat_t{}, false, fmt.Errorf("%w: invalid dir %q", ErrUnsafePath, dir)
	}
	euid := uint32(os.Geteuid())
	curFD, err := security.OpenNoEINTR(
		"/", unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0,
	)
	if err != nil {
		return -1, unix.Stat_t{}, false, fmt.Errorf("%w: open root: %v", ErrUnsafePath, err)
	}
	creating := false
	for i, comp := range parts {
		if !creating {
			nextFD, err := security.OpenatNoEINTR(
				curFD, comp, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0,
			)
			if err == nil {
				_ = unix.Close(curFD)
				var st unix.Stat_t
				if fErr := security.FstatNoEINTR(nextFD, &st); fErr != nil {
					_ = unix.Close(nextFD)
					return -1, unix.Stat_t{}, false, fmt.Errorf("%w: fstat ancestor %q: %v", ErrUnsafePath, comp, fErr)
				}
				if st.Mode&unix.S_IFMT != unix.S_IFDIR {
					_ = unix.Close(nextFD)
					return -1, unix.Stat_t{}, false, fmt.Errorf("%w: ancestor %q is not a directory", ErrUnsafePath, comp)
				}
				curFD = nextFD
				continue
			}
			if !errors.Is(err, unix.ENOENT) {
				_ = unix.Close(curFD)
				return -1, unix.Stat_t{}, false, fmt.Errorf("%w: open ancestor %q: %v", ErrUnsafePath, comp, err)
			}
			var missSt unix.Stat_t
			if stErr := security.FstatatNoEINTR(curFD, comp, &missSt, unix.AT_SYMLINK_NOFOLLOW); !errors.Is(stErr, unix.ENOENT) {
				_ = unix.Close(curFD)
				return -1, unix.Stat_t{}, false, fmt.Errorf("%w: unsafe ancestor %q", ErrUnsafePath, comp)
			}
			if i == 0 {
				_ = unix.Close(curFD)
				return -1, unix.Stat_t{}, false, fmt.Errorf("%w: root ancestor is not owned private", ErrUnsafePath)
			}
			var ancSt unix.Stat_t
			if fErr := security.FstatNoEINTR(curFD, &ancSt); fErr != nil {
				_ = unix.Close(curFD)
				return -1, unix.Stat_t{}, false, fmt.Errorf("%w: fstat ancestor: %v", ErrUnsafePath, fErr)
			}
			if vErr := validateOwnedPrivateDirStat(&ancSt, euid, dir); vErr != nil {
				_ = unix.Close(curFD)
				return -1, unix.Stat_t{}, false, vErr
			}
			if !create {
				_ = unix.Close(curFD)
				return -1, unix.Stat_t{}, false, nil
			}
			creating = true
		}

		if err := unix.Mkdirat(curFD, comp, 0o700); err != nil {
			_ = unix.Close(curFD)
			return -1, unix.Stat_t{}, false, fmt.Errorf("store: mkdir config parent %q: %w", comp, err)
		}
		nextFD, err := security.OpenatNoEINTR(
			curFD, comp, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0,
		)
		if err != nil {
			_ = unix.Close(curFD)
			return -1, unix.Stat_t{}, false, fmt.Errorf("%w: open created dir %q: %v", ErrUnsafePath, comp, err)
		}
		if err := security.FchmodNoEINTR(nextFD, 0o700); err != nil {
			_ = unix.Close(nextFD)
			_ = unix.Close(curFD)
			return -1, unix.Stat_t{}, false, err
		}
		if err := security.FsyncFD(nextFD); err != nil {
			_ = unix.Close(nextFD)
			_ = unix.Close(curFD)
			return -1, unix.Stat_t{}, false, err
		}
		if err := security.FsyncFD(curFD); err != nil {
			_ = unix.Close(nextFD)
			_ = unix.Close(curFD)
			return -1, unix.Stat_t{}, false, err
		}
		_ = unix.Close(curFD)
		curFD = nextFD
	}

	var st unix.Stat_t
	if err := security.FstatNoEINTR(curFD, &st); err != nil {
		_ = unix.Close(curFD)
		return -1, unix.Stat_t{}, false, fmt.Errorf("%w: fstat dir %q: %v", ErrUnsafePath, dir, err)
	}
	if err := validateOwnedPrivateDirStat(&st, euid, dir); err != nil {
		_ = unix.Close(curFD)
		return -1, unix.Stat_t{}, false, err
	}
	return curFD, st, true, nil
}

func inspectOwnedPrivateParent(dir string) (int, unix.Stat_t, bool, error) {
	return walkOwnedPrivateDir(dir, false)
}

func openOrCreateOwnedPrivateDir(dir string) (int, unix.Stat_t, error) {
	fd, st, _, err := walkOwnedPrivateDir(dir, true)
	return fd, st, err
}

func validateExistingConfigAt(dirFD int, name string, euid uint32, displayPath string) error {
	var st unix.Stat_t
	err := security.FstatatNoEINTR(dirFD, name, &st, unix.AT_SYMLINK_NOFOLLOW)
	if err != nil {
		if errors.Is(err, unix.ENOENT) {
			return nil
		}
		return fmt.Errorf("%w: stat config %q: %v", ErrUnsafePath, displayPath, err)
	}
	return validatePrivateConfigStat(&st, euid, displayPath)
}

func readPrivateFileAt(
	dirFD int, name, displayPath string, maxBytes int64, euid uint32, backup bool,
) ([]byte, security.FileIdentity, error) {
	statCheck := validatePrivateConfigStat
	if backup {
		statCheck = validatePrivateBackupFileStat
	}
	wrapOp := func(action string, err error) error {
		if backup {
			return fmt.Errorf("%w: %s %s: %v", ErrBackupCorrupt, action, displayPath, err)
		}
		if action == "stat" || action == "re-stat" {
			return fmt.Errorf("%w: %s config %q: %v", ErrUnsafePath, action, displayPath, err)
		}
		return err
	}
	wrapSize := func(size int64) error {
		if backup {
			return fmt.Errorf("%w: invalid %s size %d", ErrBackupCorrupt, displayPath, size)
		}
		return fmt.Errorf("%w: config %q exceeds %d bytes", ErrInvalidInput, displayPath, maxBytes)
	}

	var preSt unix.Stat_t
	if err := security.FstatatNoEINTR(dirFD, name, &preSt, unix.AT_SYMLINK_NOFOLLOW); err != nil {
		if !backup && errors.Is(err, unix.ENOENT) {
			return nil, security.FileIdentity{}, err
		}
		action := "stat"
		if backup {
			action = "missing"
		}
		return nil, security.FileIdentity{}, wrapOp(action, err)
	}
	if err := statCheck(&preSt, euid, displayPath); err != nil {
		return nil, security.FileIdentity{}, err
	}
	if backup && (preSt.Size < 0 || preSt.Size > maxBytes) {
		return nil, security.FileIdentity{}, wrapSize(preSt.Size)
	}
	preID := security.FileIdentityFromStat(&preSt)

	fd, err := security.OpenatNoEINTR(
		dirFD, name, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC, 0,
	)
	if err != nil {
		if !backup && errors.Is(err, unix.ENOENT) {
			return nil, security.FileIdentity{}, err
		}
		return nil, security.FileIdentity{}, wrapPrivateErr(backup, fmt.Sprintf("open %q", displayPath), err)
	}
	f := os.NewFile(uintptr(fd), displayPath)
	defer f.Close()

	var openSt unix.Stat_t
	if err := security.FstatNoEINTR(fd, &openSt); err != nil {
		return nil, security.FileIdentity{}, wrapOp("fstat", err)
	}
	if err := statCheck(&openSt, euid, displayPath); err != nil {
		return nil, security.FileIdentity{}, err
	}
	openID := security.FileIdentityFromStat(&openSt)
	if backup {
		if !openID.SameStamp(preID) {
			return nil, security.FileIdentity{}, wrapPrivateErr(true, displayPath+" changed on open", nil)
		}
	} else if !openID.SameFile(preID) {
		return nil, security.FileIdentity{}, wrapPrivateErr(false, fmt.Sprintf("config %q changed during open", displayPath), nil)
	}
	if openSt.Size > maxBytes {
		return nil, security.FileIdentity{}, wrapSize(openSt.Size)
	}

	raw, err := io.ReadAll(io.LimitReader(f, maxBytes+1))
	if err != nil {
		return nil, security.FileIdentity{}, wrapOp("read", err)
	}
	if int64(len(raw)) > maxBytes || (backup && int64(len(raw)) != preSt.Size) {
		return nil, security.FileIdentity{}, wrapSize(int64(len(raw)))
	}

	var afterSt, entSt unix.Stat_t
	if err := security.FstatNoEINTR(fd, &afterSt); err != nil {
		return nil, security.FileIdentity{}, wrapOp("fstat", err)
	}
	if err := security.FstatatNoEINTR(dirFD, name, &entSt, unix.AT_SYMLINK_NOFOLLOW); err != nil {
		return nil, security.FileIdentity{}, wrapOp("re-stat", err)
	}
	checkID := openID
	if backup {
		checkID = preID
		if statCheck(&afterSt, euid, displayPath) != nil || statCheck(&entSt, euid, displayPath) != nil {
			return nil, security.FileIdentity{}, wrapPrivateErr(true, displayPath+" changed during read", nil)
		}
	}
	if !security.FileIdentityFromStat(&afterSt).SameStamp(checkID) ||
		!security.FileIdentityFromStat(&entSt).SameStamp(checkID) {
		return nil, security.FileIdentity{}, wrapPrivateErr(backup, fmt.Sprintf("%q changed during read", displayPath), nil)
	}
	return raw, checkID, nil
}

func readPrivateBackupManifestAt(rootFD int, euid uint32) ([]byte, security.FileIdentity, error) {
	return readPrivateFileAt(rootFD, BackupManifestFileName, BackupManifestFileName, BackupMaxManifestBytes, euid, true)
}

func readPrivateRegularFileAt(dirFD int, name, displayPath string, maxBytes int64) ([]byte, security.FileIdentity, error) {
	return readPrivateFileAt(dirFD, name, displayPath, maxBytes, uint32(os.Geteuid()), false)
}

func readDirNamesNoFollow(dirFD int) ([]string, error) {
	scanFD, err := security.OpenatNoEINTR(
		dirFD, ".", unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0,
	)
	if err != nil {
		return nil, err
	}
	f := os.NewFile(uintptr(scanFD), "")
	defer f.Close()
	names, err := f.Readdirnames(-1)
	if err != nil {
		return nil, err
	}
	sort.Strings(names)
	return names, nil
}

func EnsurePrivateDir(dir string) error {
	if err := os.MkdirAll(filepath.Dir(dir), 0o700); err != nil {
		return err
	}
	return ensurePrivateDirPath(dir)
}

func ensurePrivateDirPath(dir string) error {
	euid := uint32(os.Geteuid())
	var st unix.Stat_t
	if err := security.LstatNoEINTR(dir, &st); err != nil {
		if !errors.Is(err, unix.ENOENT) {
			return err
		}
		if err := os.Mkdir(dir, 0o700); err != nil {
			return err
		}
		if err := os.Chmod(dir, 0o700); err != nil {
			return err
		}
		return security.FsyncDir(filepath.Dir(dir))
	}
	if st.Mode&unix.S_IFMT != unix.S_IFDIR || st.Uid != euid || st.Mode&0o777 != 0o700 {
		return fmt.Errorf("%w: directory %q must be owned 0700", ErrUnsafePath, dir)
	}
	return nil
}

func ensurePrivateParentDirs(root, targetDir string) error {
	rel, err := filepath.Rel(root, targetDir)
	if err != nil || rel == "." {
		return err
	}
	cur := root
	for _, seg := range strings.Split(rel, string(filepath.Separator)) {
		if seg == "" || seg == "." {
			continue
		}
		cur = filepath.Join(cur, seg)
		if err := ensurePrivateDirPath(cur); err != nil {
			return err
		}
	}
	return nil
}

func writePrivateFileSynced(path string, data []byte) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	if err := f.Chmod(0o600); err != nil {
		_ = f.Close()
		return err
	}
	if _, err := f.Write(data); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		return err
	}
	return f.Close()
}

func isPathInsideDir(p, dir string) bool {
	rel, err := filepath.Rel(dir, p)
	if err != nil {
		return false
	}
	return rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator))
}
