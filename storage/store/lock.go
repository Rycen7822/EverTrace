package store

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"

	"golang.org/x/sys/unix"
)

type SiblingWriterLock struct {
	mu       sync.Mutex
	closed   bool
	dataDir  string
	lockPath string
	fd       int
	ownerPID int
}

func AcquireSiblingWriterLock(dataDir string) (*SiblingWriterLock, error) {
	if dataDir == "" || !filepath.IsAbs(dataDir) {
		return nil, fmt.Errorf("%w: invalid data_dir %q", ErrUnsafePath, dataDir)
	}
	clean := filepath.Clean(dataDir)
	parent := filepath.Dir(clean)
	base := filepath.Base(clean)
	if base == "" || base == "." || base == "/" {
		return nil, fmt.Errorf("%w: invalid data_dir %q", ErrUnsafePath, dataDir)
	}
	if fi, err := os.Lstat(clean); err == nil && !fi.IsDir() {
		return nil, fmt.Errorf("%w: data_dir %q is not a directory", ErrUnsafePath, clean)
	}
	if err := os.MkdirAll(parent, 0o700); err != nil {
		return nil, fmt.Errorf("store: mkdir parent %q: %w", parent, err)
	}

	lockPath := filepath.Join(parent, base+".writer.lock")
	fd, err := unix.Open(lockPath, unix.O_RDWR|unix.O_CREAT|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0o600)
	if err != nil {
		if errors.Is(err, unix.ELOOP) {
			return nil, fmt.Errorf("%w: lock file is symlink", ErrUnsafePath)
		}
		return nil, fmt.Errorf("store: open writer lock: %w", err)
	}
	if err := unix.Flock(fd, unix.LOCK_EX|unix.LOCK_NB); err != nil {
		_ = unix.Close(fd)
		if errors.Is(err, unix.EWOULDBLOCK) || errors.Is(err, unix.EAGAIN) {
			return nil, ErrWriterAlreadyRunning
		}
		return nil, fmt.Errorf("store: flock writer lock: %w", err)
	}
	if err := os.MkdirAll(clean, 0o700); err != nil {
		_ = unix.Flock(fd, unix.LOCK_UN)
		_ = unix.Close(fd)
		return nil, fmt.Errorf("store: mkdir data_dir %q: %w", clean, err)
	}
	_ = os.Chmod(clean, 0o700)

	return &SiblingWriterLock{
		dataDir:  clean,
		lockPath: lockPath,
		fd:       fd,
		ownerPID: os.Getpid(),
	}, nil
}

func EnsurePrivateDir(dir string) error {
	if dir == "" || !filepath.IsAbs(dir) {
		return fmt.Errorf("%w: invalid dir %q", ErrUnsafePath, dir)
	}
	if fi, err := os.Lstat(dir); err == nil {
		if !fi.IsDir() {
			return fmt.Errorf("%w: %q is not a directory", ErrUnsafePath, dir)
		}
		return os.Chmod(dir, 0o700)
	} else if !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("%w: stat %q: %v", ErrUnsafePath, dir, err)
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("store: mkdir %q: %w", dir, err)
	}
	return os.Chmod(dir, 0o700)
}

func (l *SiblingWriterLock) DataDir() string { return l.dataDir }

func (l *SiblingWriterLock) LockPath() string { return l.lockPath }

// Close skips flock(LOCK_UN) when PID != ownerPID because Linux flock(2) is per open file description.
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
	return firstErr
}
