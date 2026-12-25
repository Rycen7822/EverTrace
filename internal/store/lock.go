package store

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"

	"evertrace/internal/security"
	"golang.org/x/sys/unix"
)

// SiblingWriterLock enforces single-writer mutual exclusion using an exclusive
// non-blocking flock(2) on `<parent>/<data_dir>.writer.lock` (mode 0600).
// Keeping the lock file outside data_dir allows the lock to remain continuously
// held across atomic data_dir swaps during offline restore.
type SiblingWriterLock struct {
	mu        sync.Mutex
	closed    bool
	dataDir   string
	lockPath  string
	fd        int
	parentFD  int
	ownerPID  int
	parentDev uint64
	parentIno uint64
	lockDev   uint64
	lockIno   uint64
	dataDev   uint64
	dataIno   uint64
}

// SiblingLockPath returns `<parent>/<base(dataDir)>.writer.lock`.
func SiblingLockPath(dataDir string) (string, error) {
	clean, err := validateLexicalDataDir(dataDir)
	if err != nil {
		return "", err
	}
	parent := filepath.Dir(clean)
	base := filepath.Base(clean)
	if base == "" || base == "." || base == "/" {
		return "", ErrUnsafePath
	}
	return filepath.Join(parent, base+".writer.lock"), nil
}

// AcquireSiblingWriterLock validates the ancestor chain (no symlinks), creates
// or opens `<parent>/<data_dir>.writer.lock` (0600), acquires LOCK_EX|LOCK_NB,
// ensures dataDir exists as a private 0700 directory, and pins its identity.
func AcquireSiblingWriterLock(dataDir string) (*SiblingWriterLock, error) {
	clean, err := validateLexicalDataDir(dataDir)
	if err != nil {
		return nil, err
	}
	parent := filepath.Dir(clean)
	base := filepath.Base(clean)
	lockName := base + ".writer.lock"
	lockPath := filepath.Join(parent, lockName)

	parentFD, parentSt, err := openSafeParentDir(parent)
	if err != nil {
		return nil, err
	}

	euid := uint32(os.Geteuid())
	var preSt unix.Stat_t
	existed := true
	if err := unix.Fstatat(parentFD, lockName, &preSt, unix.AT_SYMLINK_NOFOLLOW); err != nil {
		if errors.Is(err, unix.ENOENT) {
			existed = false
		} else {
			_ = unix.Close(parentFD)
			return nil, fmt.Errorf("%w: stat lock file: %v", ErrUnsafePath, err)
		}
	} else if err := validateLockStat(&preSt, euid); err != nil {
		_ = unix.Close(parentFD)
		return nil, err
	}

	fd, err := unix.Openat(parentFD, lockName, unix.O_RDWR|unix.O_CREAT|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0o600)
	if err != nil {
		_ = unix.Close(parentFD)
		if errors.Is(err, unix.ELOOP) {
			return nil, fmt.Errorf("%w: lock file is symlink", ErrUnsafePath)
		}
		return nil, fmt.Errorf("store: open writer lock: %w", err)
	}
	if !existed {
		// Guard against process umask widening or altering mode.
		if err := unix.Fchmod(fd, 0o600); err != nil {
			_ = unix.Close(fd)
			_ = unix.Close(parentFD)
			return nil, fmt.Errorf("store: chmod writer lock: %w", err)
		}
	}

	lockSt, err := validateLockIdentity(parentFD, lockName, fd, euid)
	if err != nil {
		_ = unix.Close(fd)
		_ = unix.Close(parentFD)
		return nil, err
	}
	if !existed {
		if err := unix.Fsync(fd); err != nil {
			_ = unix.Close(fd)
			_ = unix.Close(parentFD)
			return nil, fmt.Errorf("store: fsync writer lock: %w", err)
		}
		if err := unix.Fsync(parentFD); err != nil {
			_ = unix.Close(fd)
			_ = unix.Close(parentFD)
			return nil, fmt.Errorf("store: fsync lock parent dir: %w", err)
		}
	}

	if err := unix.Flock(fd, unix.LOCK_EX|unix.LOCK_NB); err != nil {
		_ = unix.Close(fd)
		_ = unix.Close(parentFD)
		if errors.Is(err, unix.EWOULDBLOCK) || errors.Is(err, unix.EAGAIN) {
			return nil, ErrWriterAlreadyRunning
		}
		return nil, fmt.Errorf("store: flock writer lock: %w", err)
	}

	lockSt, err = validateLockIdentity(parentFD, lockName, fd, euid)
	if err != nil {
		_ = unix.Flock(fd, unix.LOCK_UN)
		_ = unix.Close(fd)
		_ = unix.Close(parentFD)
		return nil, err
	}

	dataSt, err := ensurePrivateDirAt(parentFD, base, euid)
	if err != nil {
		_ = unix.Flock(fd, unix.LOCK_UN)
		_ = unix.Close(fd)
		_ = unix.Close(parentFD)
		return nil, err
	}

	return &SiblingWriterLock{
		dataDir:   clean,
		lockPath:  lockPath,
		fd:        fd,
		parentFD:  parentFD,
		ownerPID:  os.Getpid(),
		parentDev: parentSt.Dev,
		parentIno: parentSt.Ino,
		lockDev:   lockSt.Dev,
		lockIno:   lockSt.Ino,
		dataDev:   dataSt.Dev,
		dataIno:   dataSt.Ino,
	}, nil
}

// DataDir returns the canonical data directory path protected by this lock.
func (l *SiblingWriterLock) DataDir() string { return l.dataDir }

// LockPath returns the sibling `.writer.lock` path.
func (l *SiblingWriterLock) LockPath() string { return l.lockPath }

// OwnerPID returns the PID that acquired the lock.
func (l *SiblingWriterLock) OwnerPID() int {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.ownerPID
}

// ValidateHeld verifies that the lock is still held by the acquiring PID and
// that parent directory, lock file, and data_dir identities have not changed.
func (l *SiblingWriterLock) ValidateHeld() error {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.validateHeldLocked()
}

func (l *SiblingWriterLock) validateParentAndLockLocked() error {
	if l.closed || l.fd < 0 {
		return ErrStoreClosed
	}
	if os.Getpid() != l.ownerPID {
		return ErrWriterAlreadyRunning
	}
	euid := uint32(os.Geteuid())
	parent := filepath.Dir(l.dataDir)
	lockName := filepath.Base(l.lockPath)

	var parentPathSt, parentHeldSt unix.Stat_t
	if err := unix.Lstat(parent, &parentPathSt); err != nil {
		return fmt.Errorf("%w: lstat lock parent: %v", ErrStoreCorrupt, err)
	}
	if err := unix.Fstat(l.parentFD, &parentHeldSt); err != nil {
		return fmt.Errorf("%w: fstat lock parent: %v", ErrStoreCorrupt, err)
	}
	if parentPathSt.Mode&unix.S_IFMT != unix.S_IFDIR ||
		parentPathSt.Dev != l.parentDev || parentPathSt.Ino != l.parentIno ||
		parentHeldSt.Dev != l.parentDev || parentHeldSt.Ino != l.parentIno {
		return fmt.Errorf("%w: parent directory identity changed", ErrStoreCorrupt)
	}
	lockSt, err := validateLockIdentity(l.parentFD, lockName, l.fd, euid)
	if err != nil {
		return err
	}
	if lockSt.Dev != l.lockDev || lockSt.Ino != l.lockIno {
		return fmt.Errorf("%w: lock file identity changed", ErrStoreCorrupt)
	}
	return nil
}

func (l *SiblingWriterLock) validateHeldLocked() error {
	if err := l.validateParentAndLockLocked(); err != nil {
		return err
	}
	euid := uint32(os.Geteuid())
	var st unix.Stat_t
	if err := unix.Fstatat(l.parentFD, filepath.Base(l.dataDir), &st, unix.AT_SYMLINK_NOFOLLOW); err != nil {
		return fmt.Errorf("%w: stat data dir: %v", ErrStoreCorrupt, err)
	}
	if st.Mode&unix.S_IFMT != unix.S_IFDIR || st.Uid != euid || st.Mode&0o777 != 0o700 {
		return fmt.Errorf("%w: data dir type or permissions changed", ErrStoreCorrupt)
	}
	if st.Dev != l.dataDev || st.Ino != l.dataIno {
		return fmt.Errorf("%w: data dir identity changed", ErrStoreCorrupt)
	}
	return nil
}

// RebindRestoredRoot rebinds the lock's pinned data_dir inode after an atomic
// offline restore swap while continuously holding the sibling flock.
func (l *SiblingWriterLock) RebindRestoredRoot(expectedDev, expectedIno uint64) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	if err := l.validateParentAndLockLocked(); err != nil {
		return err
	}
	euid := uint32(os.Geteuid())
	var st unix.Stat_t
	if err := unix.Fstatat(l.parentFD, filepath.Base(l.dataDir), &st, unix.AT_SYMLINK_NOFOLLOW); err != nil {
		return fmt.Errorf("%w: stat restored data dir: %v", ErrStoreCorrupt, err)
	}
	if st.Mode&unix.S_IFMT != unix.S_IFDIR || st.Uid != euid || st.Mode&0o777 != 0o700 {
		return fmt.Errorf("%w: restored data dir invalid", ErrStoreCorrupt)
	}
	if st.Dev != expectedDev || st.Ino != expectedIno {
		return fmt.Errorf("%w: restored data dir identity mismatch", ErrStoreCorrupt)
	}
	l.dataDev = st.Dev
	l.dataIno = st.Ino
	return nil
}

// Close releases the flock ONLY if the current PID matches ownerPID (protecting
// the parent process lock against accidental unlock by a forked child), then
// closes the file descriptors.
func (l *SiblingWriterLock) Close() error {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.closed {
		return nil
	}
	l.closed = true

	var firstErr error
	if l.fd >= 0 {
		if os.Getpid() == l.ownerPID {
			if err := unix.Flock(l.fd, unix.LOCK_UN); err != nil && firstErr == nil {
				firstErr = err
			}
		}
		if err := unix.Close(l.fd); err != nil && firstErr == nil {
			firstErr = err
		}
		l.fd = -1
	}
	if l.parentFD >= 0 {
		if err := unix.Close(l.parentFD); err != nil && firstErr == nil {
			firstErr = err
		}
		l.parentFD = -1
	}
	return firstErr
}

func validateLexicalDataDir(dataDir string) (string, error) {
	if dataDir == "" {
		return "", ErrUnsafePath
	}
	clean := filepath.Clean(dataDir)
	parts, err := security.ValidateLexicalAbsolutePath(clean)
	if err != nil || len(parts) == 0 {
		return "", fmt.Errorf("%w: invalid data_dir %q", ErrUnsafePath, dataDir)
	}
	return clean, nil
}

// openSafeParentDir walks from "/" to parent using O_DIRECTORY|O_NOFOLLOW to
// guarantee zero symlink ancestors, and validates parent ownership/permissions.
func openSafeParentDir(parent string) (int, unix.Stat_t, error) {
	parts, err := security.ValidateLexicalAbsolutePath(parent)
	if err != nil {
		return -1, unix.Stat_t{}, fmt.Errorf("%w: invalid parent dir", ErrUnsafePath)
	}
	curFD, err := unix.Open("/", unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return -1, unix.Stat_t{}, fmt.Errorf("%w: open root: %v", ErrUnsafePath, err)
	}
	for _, comp := range parts {
		nextFD, err := unix.Openat(curFD, comp, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
		_ = unix.Close(curFD)
		if err != nil {
			return -1, unix.Stat_t{}, fmt.Errorf("%w: open ancestor %q: %v", ErrUnsafePath, comp, err)
		}
		curFD = nextFD
	}

	var st unix.Stat_t
	if err := unix.Fstat(curFD, &st); err != nil {
		_ = unix.Close(curFD)
		return -1, unix.Stat_t{}, fmt.Errorf("%w: fstat parent: %v", ErrUnsafePath, err)
	}
	if st.Mode&unix.S_IFMT != unix.S_IFDIR {
		_ = unix.Close(curFD)
		return -1, unix.Stat_t{}, fmt.Errorf("%w: parent not a directory", ErrUnsafePath)
	}
	euid := uint32(os.Geteuid())
	ownedSafe := st.Uid == euid && st.Mode&0o022 == 0
	rootSafe := st.Uid == 0 && (st.Mode&unix.S_ISVTX != 0 || st.Mode&0o022 == 0)
	if !ownedSafe && !rootSafe {
		_ = unix.Close(curFD)
		return -1, unix.Stat_t{}, fmt.Errorf("%w: parent dir unsafe owner=%d mode=%#o", ErrUnsafePath, st.Uid, st.Mode&0o7777)
	}
	return curFD, st, nil
}

func validateLockStat(st *unix.Stat_t, euid uint32) error {
	if st.Mode&unix.S_IFMT != unix.S_IFREG {
		return fmt.Errorf("%w: lock path is not a regular file", ErrUnsafePath)
	}
	if st.Uid != euid {
		return fmt.Errorf("%w: lock file wrong owner %d", ErrUnsafePath, st.Uid)
	}
	if st.Mode&0o777 != 0o600 {
		return fmt.Errorf("%w: lock file mode %#o must be 0600", ErrUnsafePath, st.Mode&0o777)
	}
	return nil
}

func validateLockIdentity(parentFD int, name string, fd int, euid uint32) (unix.Stat_t, error) {
	var pathSt, fdSt unix.Stat_t
	if err := unix.Fstatat(parentFD, name, &pathSt, unix.AT_SYMLINK_NOFOLLOW); err != nil {
		return unix.Stat_t{}, fmt.Errorf("%w: fstatat lock: %v", ErrStoreCorrupt, err)
	}
	if err := unix.Fstat(fd, &fdSt); err != nil {
		return unix.Stat_t{}, fmt.Errorf("%w: fstat lock: %v", ErrStoreCorrupt, err)
	}
	if err := validateLockStat(&pathSt, euid); err != nil {
		return unix.Stat_t{}, err
	}
	if err := validateLockStat(&fdSt, euid); err != nil {
		return unix.Stat_t{}, err
	}
	if pathSt.Dev != fdSt.Dev || pathSt.Ino != fdSt.Ino {
		return unix.Stat_t{}, fmt.Errorf("%w: lock file replaced on disk", ErrStoreCorrupt)
	}
	return fdSt, nil
}

func ensurePrivateDirAt(parentFD int, name string, euid uint32) (unix.Stat_t, error) {
	var st unix.Stat_t
	err := unix.Fstatat(parentFD, name, &st, unix.AT_SYMLINK_NOFOLLOW)
	if err != nil {
		if !errors.Is(err, unix.ENOENT) {
			return unix.Stat_t{}, fmt.Errorf("%w: stat dir %q: %v", ErrUnsafePath, name, err)
		}
		if err := unix.Mkdirat(parentFD, name, 0o700); err != nil {
			return unix.Stat_t{}, fmt.Errorf("store: mkdir %q: %w", name, err)
		}
		dirFD, err := unix.Openat(parentFD, name, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
		if err != nil {
			return unix.Stat_t{}, fmt.Errorf("%w: open created dir %q: %v", ErrUnsafePath, name, err)
		}
		chmodErr := unix.Fchmod(dirFD, 0o700)
		statErr := unix.Fstat(dirFD, &st)
		syncErr := unix.Fsync(dirFD)
		_ = unix.Close(dirFD)
		if chmodErr != nil {
			return unix.Stat_t{}, fmt.Errorf("store: chmod dir %q: %w", name, chmodErr)
		}
		if statErr != nil {
			return unix.Stat_t{}, fmt.Errorf("store: fstat dir %q: %w", name, statErr)
		}
		if syncErr != nil {
			return unix.Stat_t{}, fmt.Errorf("store: fsync dir %q: %w", name, syncErr)
		}
		_ = unix.Fsync(parentFD)
	}
	if st.Mode&unix.S_IFMT != unix.S_IFDIR {
		return unix.Stat_t{}, fmt.Errorf("%w: %q is not a directory", ErrUnsafePath, name)
	}
	if st.Uid != euid {
		return unix.Stat_t{}, fmt.Errorf("%w: dir %q wrong owner %d", ErrUnsafePath, name, st.Uid)
	}
	if st.Mode&0o777 != 0o700 {
		return unix.Stat_t{}, fmt.Errorf("%w: dir %q mode %#o must be 0700", ErrUnsafePath, name, st.Mode&0o777)
	}
	return st, nil
}
