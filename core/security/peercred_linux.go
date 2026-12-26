//go:build linux

package security

import (
	"errors"
	"fmt"
	"net"

	"golang.org/x/sys/unix"
)

var (
	ErrPeerCredFailed   = errors.New("security: failed to read UDS SO_PEERCRED")
	ErrPeerUnauthorized = errors.New("security: UDS peer failed UID check")
)

type PeerCred struct {
	PID int32
	UID uint32
	GID uint32
}

func ReadPeerCred(conn *net.UnixConn) (PeerCred, error) {
	if conn == nil {
		return PeerCred{}, ErrPeerCredFailed
	}
	rawConn, err := conn.SyscallConn()
	if err != nil {
		return PeerCred{}, fmt.Errorf("%w: %v", ErrPeerCredFailed, err)
	}
	var (
		ucred *unix.Ucred
		soErr error
	)
	if err := rawConn.Control(func(fd uintptr) {
		ucred, soErr = unix.GetsockoptUcred(int(fd), unix.SOL_SOCKET, unix.SO_PEERCRED)
	}); err != nil {
		return PeerCred{}, fmt.Errorf("%w: %v", ErrPeerCredFailed, err)
	}
	if soErr != nil || ucred == nil {
		return PeerCred{}, fmt.Errorf("%w: %v", ErrPeerCredFailed, soErr)
	}
	return PeerCred{PID: ucred.Pid, UID: ucred.Uid, GID: ucred.Gid}, nil
}
