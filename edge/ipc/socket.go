//go:build linux

package ipc

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"syscall"
	"time"

	"evertrace/core/codec"
	"golang.org/x/sys/unix"
)

const staleProbeTimeout = 500 * time.Millisecond

type socketIdentity struct {
	Dev uint64
	Ino uint64
	UID uint32
}

func effectiveUID() uint32 {
	return uint32(os.Geteuid())
}

func prepareDataDir(raw string) (string, error) {
	if raw == "" || !filepath.IsAbs(raw) || codec.HasControlRune(raw) {
		return "", ErrUnresolvedDataDir
	}
	var st unix.Stat_t
	err := unix.Lstat(raw, &st)
	if errors.Is(err, unix.ENOENT) {
		if mkErr := os.MkdirAll(raw, 0o700); mkErr != nil {
			return "", fmt.Errorf("ipc: create data dir: %w", mkErr)
		}
		if err := os.Chmod(raw, 0o700); err != nil {
			return "", fmt.Errorf("ipc: chmod data dir: %w", err)
		}
	} else if err != nil {
		return "", fmt.Errorf("ipc: inspect data dir: %w", err)
	}

	if err := checkPrivateDir(raw); err != nil {
		return "", err
	}
	canonical, err := filepath.EvalSymlinks(raw)
	if err != nil {
		return "", fmt.Errorf("ipc: canonicalize data dir: %w", err)
	}
	if err := checkPrivateDir(canonical); err != nil {
		return "", err
	}
	return canonical, nil
}

func ensureRuntimeDir(dir string) error {
	var st unix.Stat_t
	err := unix.Lstat(dir, &st)
	if errors.Is(err, unix.ENOENT) {
		if mkErr := os.Mkdir(dir, 0o700); mkErr != nil {
			return fmt.Errorf("ipc: create runtime dir: %w", mkErr)
		}
		if err := os.Chmod(dir, 0o700); err != nil {
			return fmt.Errorf("ipc: chmod runtime dir: %w", err)
		}
		return checkPrivateDir(dir)
	}
	if err != nil {
		return fmt.Errorf("ipc: inspect runtime dir: %w", err)
	}
	return checkPrivateDirStat(&st)
}

func checkPrivateDir(path string) error {
	var st unix.Stat_t
	if err := unix.Lstat(path, &st); err != nil {
		return fmt.Errorf("%w: %v", ErrInvalidRuntimeDirectory, err)
	}
	return checkPrivateDirStat(&st)
}

func checkPrivateDirStat(st *unix.Stat_t) error {
	if st.Mode&unix.S_IFMT != unix.S_IFDIR || st.Uid != effectiveUID() || st.Mode&0o777 != 0o700 {
		return ErrInvalidRuntimeDirectory
	}
	return nil
}

func checkPrivateSocket(path string) (socketIdentity, error) {
	var st unix.Stat_t
	if err := unix.Lstat(path, &st); err != nil {
		return socketIdentity{}, fmt.Errorf("%w: %v", ErrInvalidSocket, err)
	}
	return checkPrivateSocketStat(&st)
}

func checkPrivateSocketStat(st *unix.Stat_t) (socketIdentity, error) {
	if st.Mode&unix.S_IFMT != unix.S_IFSOCK || st.Uid != effectiveUID() || st.Mode&0o777 != 0o600 {
		return socketIdentity{}, ErrInvalidSocket
	}
	return socketIdentity{
		Dev: st.Dev,
		Ino: st.Ino,
		UID: st.Uid,
	}, nil
}

func prepareSocketPath(sockPath string) error {
	var st unix.Stat_t
	err := unix.Lstat(sockPath, &st)
	if errors.Is(err, unix.ENOENT) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("ipc: inspect socket: %w", err)
	}
	id, err := checkPrivateSocketStat(&st)
	if err != nil {
		return err
	}

	conn, dialErr := net.DialTimeout("unix", sockPath, staleProbeTimeout)
	if dialErr == nil {
		_ = conn.Close()
		return ErrAlreadyRunning
	}
	if !errors.Is(dialErr, syscall.ECONNREFUSED) {
		return fmt.Errorf("ipc: probe existing socket: %w", dialErr)
	}

	curID, err := checkPrivateSocket(sockPath)
	if err != nil {
		return err
	}
	if curID != id {
		return ErrSocketReplaced
	}
	if err := os.Remove(sockPath); err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("ipc: remove stale socket: %w", err)
	}
	return nil
}

func listenUnixPrivate(sockPath string) (*net.UnixListener, socketIdentity, error) {
	var lc net.ListenConfig
	lc.Control = func(_, _ string, rawConn syscall.RawConn) error {
		var chmodErr error
		if err := rawConn.Control(func(fd uintptr) {
			chmodErr = unix.Fchmod(int(fd), 0o600)
		}); err != nil {
			return err
		}
		return chmodErr
	}
	rawLn, err := lc.Listen(context.Background(), "unix", sockPath)
	if err != nil {
		return nil, socketIdentity{}, fmt.Errorf("ipc: bind unix socket: %w", err)
	}
	ln, ok := rawLn.(*net.UnixListener)
	if !ok {
		_ = rawLn.Close()
		return nil, socketIdentity{}, fmt.Errorf("ipc: bind unix socket: unexpected listener %T", rawLn)
	}
	// Disable Go's unconditional unlink-on-close so we never delete a socket
	// replaced by another process with a different (dev, ino, uid).
	ln.SetUnlinkOnClose(false)

	if err := os.Chmod(sockPath, 0o600); err != nil {
		_ = ln.Close()
		return nil, socketIdentity{}, fmt.Errorf("ipc: chmod socket: %w", err)
	}
	id, err := checkPrivateSocket(sockPath)
	if err != nil {
		_ = ln.Close()
		return nil, socketIdentity{}, err
	}
	return ln, id, nil
}

func unlinkSocketIfOwned(sockPath string, expected socketIdentity) error {
	var st unix.Stat_t
	err := unix.Lstat(sockPath, &st)
	if errors.Is(err, unix.ENOENT) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("ipc: inspect socket for cleanup: %w", err)
	}
	if st.Mode&unix.S_IFMT != unix.S_IFSOCK {
		return nil
	}
	cur := socketIdentity{Dev: st.Dev, Ino: st.Ino, UID: st.Uid}
	if cur != expected {
		return nil
	}
	if err := os.Remove(sockPath); err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("ipc: remove socket: %w", err)
	}
	return nil
}
