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

func validatePrivateBackupDirStat(st *unix.Stat_t, euid uint32, displayPath string) error {
	if st.Mode&unix.S_IFMT != unix.S_IFDIR {
		return fmt.Errorf("%w (%w): backup dir %q is not a directory", ErrBackupCorrupt, ErrUnsafePath, displayPath)
	}
	if st.Uid != euid || st.Mode&0o7777 != 0o700 {
		return fmt.Errorf(
			"%w (%w): backup dir %q must be owned 0700 (owner=%d mode=%#o)",
			ErrBackupCorrupt, ErrUnsafePath, displayPath, st.Uid, st.Mode&0o7777,
		)
	}
	return nil
}

func validatePrivateBackupFileStat(st *unix.Stat_t, euid uint32, displayPath string) error {
	if st.Mode&unix.S_IFMT != unix.S_IFREG {
		return fmt.Errorf("%w (%w): backup file %q is not a regular file", ErrBackupCorrupt, ErrUnsafePath, displayPath)
	}
	if st.Uid != euid || st.Mode&0o7777 != 0o600 {
		return fmt.Errorf(
			"%w (%w): backup file %q must be owned 0600 (owner=%d mode=%#o)",
			ErrBackupCorrupt, ErrUnsafePath, displayPath, st.Uid, st.Mode&0o7777,
		)
	}
	return nil
}

func wrapBackupRootErr(msg string, cause error) error {
	if cause != nil {
		return fmt.Errorf("%w (%w): %s: %w", ErrBackupCorrupt, ErrUnsafePath, msg, cause)
	}
	return fmt.Errorf("%w (%w): %s", ErrBackupCorrupt, ErrUnsafePath, msg)
}

func validateOwnedPrivateDirStat(st *unix.Stat_t, euid uint32, displayPath string) error {
	if st.Mode&unix.S_IFMT != unix.S_IFDIR {
		return fmt.Errorf("%w: %q is not a directory", ErrUnsafePath, displayPath)
	}
	if st.Uid != euid || st.Mode&0o022 != 0 {
		return fmt.Errorf(
			"%w: dir %q unsafe owner=%d mode=%#o",
			ErrUnsafePath, displayPath, st.Uid, st.Mode&0o7777,
		)
	}
	return nil
}

func validatePrivateConfigStat(st *unix.Stat_t, euid uint32, displayPath string) error {
	if st.Mode&unix.S_IFMT != unix.S_IFREG {
		return fmt.Errorf("%w: config %q is not a regular file", ErrUnsafePath, displayPath)
	}
	if st.Uid != euid {
		return fmt.Errorf("%w: config %q wrong owner %d", ErrUnsafePath, displayPath, st.Uid)
	}
	if st.Mode&0o7777 != 0o600 {
		return fmt.Errorf(
			"%w: config %q mode %#o must be 0600",
			ErrUnsafePath, displayPath, st.Mode&0o7777,
		)
	}
	return nil
}

func wrapUnsafePathErr(msg string, cause error) error {
	if cause != nil {
		return fmt.Errorf("%w: %s: %w", ErrUnsafePath, msg, cause)
	}
	return fmt.Errorf("%w: %s", ErrUnsafePath, msg)
}

func openNoSymlinkPrivateDir(
	dir string,
	statCheck func(*unix.Stat_t, uint32, string) error,
	wrapErr func(string, error) error,
) (int, unix.Stat_t, error) {
	if dir == "/" {
		return -1, unix.Stat_t{}, wrapErr(fmt.Sprintf("invalid dir %q", dir), nil)
	}
	curFD, st, err := security.OpenNoSymlinkDir(dir)
	if err != nil {
		return -1, unix.Stat_t{}, wrapErr(fmt.Sprintf("open dir %q", dir), err)
	}
	if err := statCheck(&st, uint32(os.Geteuid()), dir); err != nil {
		_ = unix.Close(curFD)
		return -1, unix.Stat_t{}, err
	}
	return curFD, st, nil
}

func revalidatePrivateDir(
	dir string,
	dirFD int,
	expected security.FileIdentity,
	euid uint32,
	statCheck func(*unix.Stat_t, uint32, string) error,
	openFn func(string) (int, unix.Stat_t, error),
	wrapErr func(string, error) error,
) error {
	var heldSt unix.Stat_t
	if err := security.FstatNoEINTR(dirFD, &heldSt); err != nil {
		return wrapErr("fstat pinned dir", err)
	}
	if err := statCheck(&heldSt, euid, dir); err != nil {
		return err
	}
	if !security.FileIdentityFromStat(&heldSt).SameFile(expected) {
		return wrapErr("pinned dir identity mismatch", nil)
	}
	checkFD, checkSt, err := openFn(dir)
	if err != nil {
		return err
	}
	_ = unix.Close(checkFD)
	if !security.FileIdentityFromStat(&checkSt).SameFile(expected) {
		return wrapErr("dir replaced during operation", nil)
	}
	return nil
}

func openPrivateBackupRoot(dir string) (int, unix.Stat_t, error) {
	return openNoSymlinkPrivateDir(dir, validatePrivateBackupDirStat, wrapBackupRootErr)
}

func revalidatePrivateBackupRoot(
	dir string,
	rootFD int,
	expected security.FileIdentity,
	euid uint32,
) error {
	return revalidatePrivateDir(
		dir, rootFD, expected, euid,
		validatePrivateBackupDirStat, openPrivateBackupRoot, wrapBackupRootErr,
	)
}

func openOwnedPrivateDir(dir string) (int, unix.Stat_t, error) {
	return openNoSymlinkPrivateDir(dir, validateOwnedPrivateDirStat, wrapUnsafePathErr)
}

func revalidateOwnedPrivateParent(
	dirFD int,
	parentPath string,
	expected security.FileIdentity,
	euid uint32,
) error {
	return revalidatePrivateDir(
		parentPath, dirFD, expected, euid,
		validateOwnedPrivateDirStat, openOwnedPrivateDir, wrapUnsafePathErr,
	)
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

type privateFileReadPolicy struct {
	statCheck          func(*unix.Stat_t, uint32, string) error
	passThroughENOENT  bool
	strictPreSizeMatch bool
	requireSameStamp   bool
	wrapPreStat        func(display string, err error) error
	wrapOpen           func(display string, err error) error
	wrapFstat          func(display string, err error) error
	wrapSize           func(display string, size, maxBytes int64) error
	wrapRead           func(display string, err error) error
	wrapReStat         func(display string, err error) error
	wrapChanged        func(display, phase string) error
}

func readPrivateFileAt(
	dirFD int,
	name string,
	displayPath string,
	maxBytes int64,
	euid uint32,
	pol privateFileReadPolicy,
) ([]byte, security.FileIdentity, error) {
	var preSt unix.Stat_t
	if err := security.FstatatNoEINTR(dirFD, name, &preSt, unix.AT_SYMLINK_NOFOLLOW); err != nil {
		if pol.passThroughENOENT && errors.Is(err, unix.ENOENT) {
			return nil, security.FileIdentity{}, err
		}
		return nil, security.FileIdentity{}, pol.wrapPreStat(displayPath, err)
	}
	if err := pol.statCheck(&preSt, euid, displayPath); err != nil {
		return nil, security.FileIdentity{}, err
	}
	if pol.strictPreSizeMatch && (preSt.Size < 0 || preSt.Size > maxBytes) {
		return nil, security.FileIdentity{}, pol.wrapSize(displayPath, preSt.Size, maxBytes)
	}
	preID := security.FileIdentityFromStat(&preSt)

	fd, err := security.OpenatNoEINTR(
		dirFD, name, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC, 0,
	)
	if err != nil {
		if pol.passThroughENOENT && errors.Is(err, unix.ENOENT) {
			return nil, security.FileIdentity{}, err
		}
		return nil, security.FileIdentity{}, pol.wrapOpen(displayPath, err)
	}
	f := os.NewFile(uintptr(fd), displayPath)
	defer f.Close()

	var openSt unix.Stat_t
	if err := security.FstatNoEINTR(fd, &openSt); err != nil {
		return nil, security.FileIdentity{}, pol.wrapFstat(displayPath, err)
	}
	if err := pol.statCheck(&openSt, euid, displayPath); err != nil {
		return nil, security.FileIdentity{}, err
	}
	openID := security.FileIdentityFromStat(&openSt)
	if pol.requireSameStamp {
		if !openID.SameStamp(preID) {
			return nil, security.FileIdentity{}, pol.wrapChanged(displayPath, "on open")
		}
	} else if !openID.SameFile(preID) {
		return nil, security.FileIdentity{}, pol.wrapChanged(displayPath, "during open")
	}
	if openSt.Size > maxBytes {
		return nil, security.FileIdentity{}, pol.wrapSize(displayPath, openSt.Size, maxBytes)
	}

	raw, err := io.ReadAll(io.LimitReader(f, maxBytes+1))
	if err != nil {
		return nil, security.FileIdentity{}, pol.wrapRead(displayPath, err)
	}
	if int64(len(raw)) > maxBytes || (pol.strictPreSizeMatch && int64(len(raw)) != preSt.Size) {
		return nil, security.FileIdentity{}, pol.wrapSize(displayPath, int64(len(raw)), maxBytes)
	}

	var afterSt, entSt unix.Stat_t
	if err := security.FstatNoEINTR(fd, &afterSt); err != nil {
		return nil, security.FileIdentity{}, pol.wrapFstat(displayPath, err)
	}
	if err := security.FstatatNoEINTR(dirFD, name, &entSt, unix.AT_SYMLINK_NOFOLLOW); err != nil {
		return nil, security.FileIdentity{}, pol.wrapReStat(displayPath, err)
	}
	checkID := openID
	if pol.requireSameStamp {
		checkID = preID
		if pol.statCheck(&afterSt, euid, displayPath) != nil || pol.statCheck(&entSt, euid, displayPath) != nil {
			return nil, security.FileIdentity{}, pol.wrapChanged(displayPath, "during read")
		}
	}
	if !security.FileIdentityFromStat(&afterSt).SameStamp(checkID) ||
		!security.FileIdentityFromStat(&entSt).SameStamp(checkID) {
		return nil, security.FileIdentity{}, pol.wrapChanged(displayPath, "during read")
	}
	return raw, checkID, nil
}

func readPrivateBackupManifestAt(rootFD int, euid uint32) ([]byte, security.FileIdentity, error) {
	return readPrivateFileAt(rootFD, BackupManifestFileName, BackupManifestFileName, BackupMaxManifestBytes, euid, privateFileReadPolicy{
		statCheck:          validatePrivateBackupFileStat,
		strictPreSizeMatch: true,
		requireSameStamp:   true,
		wrapPreStat: func(d string, err error) error {
			return fmt.Errorf("%w: missing %s: %v", ErrBackupCorrupt, d, err)
		},
		wrapOpen: func(d string, err error) error {
			return fmt.Errorf("%w (%w): open %s: %v", ErrBackupCorrupt, ErrUnsafePath, d, err)
		},
		wrapFstat: func(d string, err error) error {
			return fmt.Errorf("%w: fstat %s: %v", ErrBackupCorrupt, d, err)
		},
		wrapSize: func(d string, size, _ int64) error {
			return fmt.Errorf("%w: invalid %s size %d", ErrBackupCorrupt, d, size)
		},
		wrapRead: func(d string, err error) error {
			return fmt.Errorf("%w: read %s: %v", ErrBackupCorrupt, d, err)
		},
		wrapReStat: func(d string, err error) error {
			return fmt.Errorf("%w: re-stat %s: %v", ErrBackupCorrupt, d, err)
		},
		wrapChanged: func(d, phase string) error {
			return fmt.Errorf("%w (%w): %s changed %s", ErrBackupCorrupt, ErrUnsafePath, d, phase)
		},
	})
}

func readPrivateRegularFileAt(
	dirFD int,
	name string,
	displayPath string,
	maxBytes int64,
) ([]byte, security.FileIdentity, error) {
	return readPrivateFileAt(dirFD, name, displayPath, maxBytes, uint32(os.Geteuid()), privateFileReadPolicy{
		statCheck:         validatePrivateConfigStat,
		passThroughENOENT: true,
		wrapPreStat: func(d string, err error) error {
			return fmt.Errorf("%w: stat config %q: %v", ErrUnsafePath, d, err)
		},
		wrapOpen: func(d string, err error) error {
			return fmt.Errorf("%w: open config %q: %v", ErrUnsafePath, d, err)
		},
		wrapFstat: func(_ string, err error) error { return err },
		wrapSize: func(d string, _, limit int64) error {
			return fmt.Errorf("%w: config %q exceeds %d bytes", ErrInvalidInput, d, limit)
		},
		wrapRead: func(_ string, err error) error { return err },
		wrapReStat: func(d string, err error) error {
			return fmt.Errorf("%w: re-stat config %q: %v", ErrUnsafePath, d, err)
		},
		wrapChanged: func(d, phase string) error {
			return fmt.Errorf("%w: config %q changed %s", ErrUnsafePath, d, phase)
		},
	})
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
