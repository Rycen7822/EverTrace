//go:build linux

package security

import (
	"bytes"
	"errors"
	"fmt"
	"net"
	"strconv"
	"strings"
	"unicode/utf8"

	"golang.org/x/sys/unix"
)

const maxProcReadBytes = 128 * 1024

var (
	ErrPeerCredFailed   = errors.New("security: failed to read UDS SO_PEERCRED")
	ErrPeerUnauthorized = errors.New("security: UDS peer failed UID, namespace, or identity check")
	ErrProcInspect      = errors.New("security: failed to inspect /proc process state")
	ErrProcChanged      = errors.New("security: /proc process identity changed or PID reused")
)

type PeerCred struct {
	PID int32
	UID uint32
	GID uint32
}

type ProcessInfo struct {
	dirFD      int
	dirDev     uint64
	dirIno     uint64
	pid        int32
	uid        uint32
	gid        uint32
	ppid       int32
	startTime  uint64
	exe        FileIdentity
	exePath    string
	namespaces [3]string
	closed     bool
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
	return PeerCred{
		PID: ucred.Pid,
		UID: ucred.Uid,
		GID: ucred.Gid,
	}, nil
}

func InspectProcess(pid int32) (*ProcessInfo, error) {
	if pid <= 0 {
		return nil, ErrProcInspect
	}
	dirPath := fmt.Sprintf("/proc/%d", pid)
	dirFD, err := OpenNoEINTR(dirPath, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, ErrProcInspect
	}
	var dirSt unix.Stat_t
	if err := FstatNoEINTR(dirFD, &dirSt); err != nil {
		_ = unix.Close(dirFD)
		return nil, ErrProcInspect
	}

	statRaw, err := readProcFileAt(dirFD, "stat", maxProcReadBytes)
	if err != nil {
		_ = unix.Close(dirFD)
		return nil, ErrProcInspect
	}
	ppid, startTime, err := ParseProcStat(statRaw)
	if err != nil {
		_ = unix.Close(dirFD)
		return nil, ErrProcInspect
	}

	exeFD, err := OpenatNoEINTR(dirFD, "exe", unix.O_RDONLY|unix.O_CLOEXEC, 0)
	if err != nil {
		_ = unix.Close(dirFD)
		return nil, ErrProcInspect
	}
	var exeSt unix.Stat_t
	exeErr := FstatNoEINTR(exeFD, &exeSt)
	_ = unix.Close(exeFD)
	if exeErr != nil {
		_ = unix.Close(dirFD)
		return nil, ErrProcInspect
	}
	exePath, err := readlinkAtString(dirFD, "exe")
	if err != nil {
		_ = unix.Close(dirFD)
		return nil, ErrProcInspect
	}

	nsFD, err := OpenatNoEINTR(dirFD, "ns", unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		_ = unix.Close(dirFD)
		return nil, ErrProcInspect
	}
	var namespaces [3]string
	for i, kind := range [3]string{"pid", "user", "mnt"} {
		val, err := readlinkAtString(nsFD, kind)
		if err != nil {
			_ = unix.Close(nsFD)
			_ = unix.Close(dirFD)
			return nil, ErrProcInspect
		}
		namespaces[i] = val
	}
	_ = unix.Close(nsFD)

	return &ProcessInfo{
		dirFD:      dirFD,
		dirDev:     dirSt.Dev,
		dirIno:     dirSt.Ino,
		pid:        pid,
		uid:        dirSt.Uid,
		gid:        dirSt.Gid,
		ppid:       ppid,
		startTime:  startTime,
		exe:        FileIdentityFromStat(&exeSt),
		exePath:    exePath,
		namespaces: namespaces,
	}, nil
}

func (p *ProcessInfo) UID() uint32           { return p.uid }
func (p *ProcessInfo) Namespaces() [3]string { return p.namespaces }

func (p *ProcessInfo) ReadCwd() (string, error) {
	if p.closed {
		return "", ErrClosed
	}
	cwd, err := readlinkAtString(p.dirFD, "cwd")
	if err != nil {
		return "", ErrProcInspect
	}
	if strings.HasSuffix(cwd, " (deleted)") {
		return "", ErrProcChanged
	}
	if _, err := ValidateLexicalAbsolutePath(cwd); err != nil {
		return "", ErrInvalidPath
	}
	return cwd, nil
}

func (p *ProcessInfo) Revalidate() error {
	if p.closed {
		return ErrClosed
	}
	cur, err := InspectProcess(p.pid)
	if err != nil {
		return ErrProcChanged
	}
	defer cur.Close()

	var pinnedSt unix.Stat_t
	if err := FstatNoEINTR(p.dirFD, &pinnedSt); err != nil {
		return ErrProcChanged
	}
	if pinnedSt.Dev != cur.dirDev ||
		pinnedSt.Ino != cur.dirIno ||
		cur.uid != p.uid ||
		cur.gid != p.gid ||
		cur.ppid != p.ppid ||
		cur.startTime != p.startTime ||
		!cur.exe.SameStamp(p.exe) ||
		cur.namespaces != p.namespaces {
		return ErrProcChanged
	}
	pinnedStat, err := readProcFileAt(p.dirFD, "stat", maxProcReadBytes)
	if err != nil {
		return ErrProcChanged
	}
	ppid, startTime, err := ParseProcStat(pinnedStat)
	if err != nil || ppid != p.ppid || startTime != p.startTime {
		return ErrProcChanged
	}
	return nil
}

func (p *ProcessInfo) Close() error {
	if p.closed {
		return nil
	}
	p.closed = true
	if p.dirFD >= 0 {
		err := unix.Close(p.dirFD)
		p.dirFD = -1
		return err
	}
	return nil
}

// ParseProcStat extracts (ppid, startTime) from Linux /proc/<pid>/stat contents,
// safely handling process names containing spaces or parentheses.
func ParseProcStat(raw []byte) (int32, uint64, error) {
	if !utf8.Valid(raw) {
		return 0, 0, ErrProcInspect
	}
	closeIdx := bytes.LastIndexByte(raw, ')')
	if closeIdx < 0 || closeIdx+2 >= len(raw) || raw[closeIdx+1] != ' ' {
		return 0, 0, ErrProcInspect
	}
	fields := strings.Fields(string(raw[closeIdx+2:]))
	if len(fields) <= 19 {
		return 0, 0, ErrProcInspect
	}
	ppid64, err := strconv.ParseInt(fields[1], 10, 32)
	if err != nil || ppid64 < 0 {
		return 0, 0, ErrProcInspect
	}
	startTime, err := strconv.ParseUint(fields[19], 10, 64)
	if err != nil {
		return 0, 0, ErrProcInspect
	}
	return int32(ppid64), startTime, nil
}

func readProcFileAt(dirFD int, name string, maxBytes int) ([]byte, error) {
	fd, err := OpenatNoEINTR(dirFD, name, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	defer unix.Close(fd)

	var out []byte
	var buf [4096]byte
	for {
		n, err := ReadNoEINTR(fd, buf[:])
		if err != nil {
			return nil, err
		}
		if n == 0 {
			return out, nil
		}
		if len(out)+n > maxBytes {
			return nil, ErrProcInspect
		}
		out = append(out, buf[:n]...)
	}
}

func readlinkAtString(dirFD int, name string) (string, error) {
	size := 256
	for size <= 65536 {
		buf := make([]byte, size)
		var (
			n   int
			err error
		)
		for {
			n, err = unix.Readlinkat(dirFD, name, buf)
			if !errors.Is(err, unix.EINTR) {
				break
			}
		}
		if err != nil {
			return "", err
		}
		if n < len(buf) {
			return string(buf[:n]), nil
		}
		size *= 2
	}
	return "", ErrProcInspect
}
