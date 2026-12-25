//go:build linux

package security

import (
	"bytes"
	"errors"
	"fmt"
	"net"
	"os"
	"strconv"
	"strings"
	"unicode/utf8"

	"golang.org/x/sys/unix"
)

const (
	maxProcReadBytes = 128 * 1024
	maxProcArguments = 128
)

var (
	ErrPeerCredFailed   = errors.New("security: failed to read UDS SO_PEERCRED")
	ErrPeerUnauthorized = errors.New("security: UDS peer failed UID, namespace, or identity check")
	ErrProcInspect      = errors.New("security: failed to inspect /proc process state")
	ErrProcChanged      = errors.New("security: /proc process identity changed or PID reused")
)

// PeerCred holds raw kernel SO_PEERCRED credentials from a Unix domain socket.
type PeerCred struct {
	PID int32
	UID uint32
	GID uint32
}

// PeerIdentity holds verified SO_PEERCRED and /proc identity for a UDS peer.
type PeerIdentity struct {
	Cred       PeerCred
	PPID       int32
	StartTime  uint64
	Exe        FileIdentity
	ExePath    string
	Namespaces [3]string // pid, user, mnt
	Cmdline    []string
}

// ProcessInfo holds a pinned /proc/<pid> directory handle and snapshot metadata
// to safely read cmdline/environ/cwd and revalidate against PID reuse.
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

// ReadPeerCred retrieves the kernel SO_PEERCRED credentials for a connected UnixConn.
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

// VerifyPeerCred validates a UnixConn peer via SO_PEERCRED, verifies expectedUID,
// enforces identical (pid, user, mnt) namespaces with the current process, captures
// executable identity and cmdline, and revalidates against PID reuse.
func VerifyPeerCred(conn *net.UnixConn, expectedUID uint32) (PeerIdentity, error) {
	cred, err := ReadPeerCred(conn)
	if err != nil {
		return PeerIdentity{}, err
	}
	if cred.PID <= 0 || cred.UID != expectedUID {
		return PeerIdentity{}, ErrPeerUnauthorized
	}

	selfProc, err := InspectProcess(int32(os.Getpid()))
	if err != nil {
		return PeerIdentity{}, err
	}
	defer selfProc.Close()

	peerProc, err := InspectProcess(cred.PID)
	if err != nil {
		return PeerIdentity{}, err
	}
	defer peerProc.Close()

	if peerProc.uid != cred.UID || peerProc.gid != cred.GID || peerProc.namespaces != selfProc.namespaces {
		return PeerIdentity{}, ErrPeerUnauthorized
	}
	cmdline, err := peerProc.ReadCmdline()
	if err != nil {
		return PeerIdentity{}, err
	}
	if err := peerProc.Revalidate(); err != nil {
		return PeerIdentity{}, err
	}
	return PeerIdentity{
		Cred:       cred,
		PPID:       peerProc.ppid,
		StartTime:  peerProc.startTime,
		Exe:        peerProc.exe,
		ExePath:    peerProc.exePath,
		Namespaces: peerProc.namespaces,
		Cmdline:    cmdline,
	}, nil
}

// InspectPeerAndParent verifies a UnixConn peer and also inspects and revalidates
// its direct parent process (same UID/GID and namespaces).
func InspectPeerAndParent(conn *net.UnixConn, expectedUID uint32) (PeerIdentity, PeerIdentity, error) {
	cred, err := ReadPeerCred(conn)
	if err != nil {
		return PeerIdentity{}, PeerIdentity{}, err
	}
	if cred.PID <= 0 || cred.UID != expectedUID {
		return PeerIdentity{}, PeerIdentity{}, ErrPeerUnauthorized
	}

	selfProc, err := InspectProcess(int32(os.Getpid()))
	if err != nil {
		return PeerIdentity{}, PeerIdentity{}, err
	}
	defer selfProc.Close()

	childProc, err := InspectProcess(cred.PID)
	if err != nil {
		return PeerIdentity{}, PeerIdentity{}, err
	}
	defer childProc.Close()

	if childProc.uid != cred.UID || childProc.gid != cred.GID || childProc.namespaces != selfProc.namespaces {
		return PeerIdentity{}, PeerIdentity{}, ErrPeerUnauthorized
	}
	parentProc, err := childProc.InspectParent()
	if err != nil {
		return PeerIdentity{}, PeerIdentity{}, err
	}
	defer parentProc.Close()

	if parentProc.uid != childProc.uid || parentProc.gid != childProc.gid || parentProc.namespaces != selfProc.namespaces {
		return PeerIdentity{}, PeerIdentity{}, ErrPeerUnauthorized
	}

	childCmdline, err := childProc.ReadCmdline()
	if err != nil {
		return PeerIdentity{}, PeerIdentity{}, err
	}
	parentCmdline, err := parentProc.ReadCmdline()
	if err != nil {
		return PeerIdentity{}, PeerIdentity{}, err
	}
	if err := childProc.Revalidate(); err != nil {
		return PeerIdentity{}, PeerIdentity{}, err
	}
	if err := parentProc.Revalidate(); err != nil {
		return PeerIdentity{}, PeerIdentity{}, err
	}

	child := PeerIdentity{
		Cred:       cred,
		PPID:       childProc.ppid,
		StartTime:  childProc.startTime,
		Exe:        childProc.exe,
		ExePath:    childProc.exePath,
		Namespaces: childProc.namespaces,
		Cmdline:    childCmdline,
	}
	parent := PeerIdentity{
		Cred:       PeerCred{PID: parentProc.pid, UID: parentProc.uid, GID: parentProc.gid},
		PPID:       parentProc.ppid,
		StartTime:  parentProc.startTime,
		Exe:        parentProc.exe,
		ExePath:    parentProc.exePath,
		Namespaces: parentProc.namespaces,
		Cmdline:    parentCmdline,
	}
	return child, parent, nil
}

// InspectProcess pins /proc/<pid> and captures its UID/GID, PPID, start_time,
// executable identity, and (pid, user, mnt) namespace identifiers.
func InspectProcess(pid int32) (*ProcessInfo, error) {
	if pid <= 0 {
		return nil, ErrProcInspect
	}
	dirPath := fmt.Sprintf("/proc/%d", pid)
	dirFD, err := openNoEINTR(dirPath, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, ErrProcInspect
	}
	var dirSt unix.Stat_t
	if err := fstatNoEINTR(dirFD, &dirSt); err != nil {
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

	exeFD, err := openatNoEINTR(dirFD, "exe", unix.O_RDONLY|unix.O_CLOEXEC, 0)
	if err != nil {
		_ = unix.Close(dirFD)
		return nil, ErrProcInspect
	}
	var exeSt unix.Stat_t
	exeErr := fstatNoEINTR(exeFD, &exeSt)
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

	nsFD, err := openatNoEINTR(dirFD, "ns", unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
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

func (p *ProcessInfo) PID() int32            { return p.pid }
func (p *ProcessInfo) PPID() int32           { return p.ppid }
func (p *ProcessInfo) UID() uint32           { return p.uid }
func (p *ProcessInfo) GID() uint32           { return p.gid }
func (p *ProcessInfo) StartTime() uint64     { return p.startTime }
func (p *ProcessInfo) Exe() FileIdentity     { return p.exe }
func (p *ProcessInfo) ExePath() string       { return p.exePath }
func (p *ProcessInfo) Namespaces() [3]string { return p.namespaces }

// InspectParent inspects the process's direct parent PID (PPID).
func (p *ProcessInfo) InspectParent() (*ProcessInfo, error) {
	if p.closed || p.ppid <= 0 {
		return nil, ErrProcInspect
	}
	return InspectProcess(p.ppid)
}

// ReadCmdline reads and parses /proc/<pid>/cmdline through the pinned dir fd.
func (p *ProcessInfo) ReadCmdline() ([]string, error) {
	if p.closed {
		return nil, ErrClosed
	}
	raw, err := readProcFileAt(p.dirFD, "cmdline", maxProcReadBytes)
	if err != nil {
		return nil, ErrProcInspect
	}
	return ParseProcCmdline(raw)
}

// ReadEnviron reads /proc/<pid>/environ through the pinned dir fd (bounded to 128 KiB).
func (p *ProcessInfo) ReadEnviron() ([]byte, error) {
	if p.closed {
		return nil, ErrClosed
	}
	raw, err := readProcFileAt(p.dirFD, "environ", maxProcReadBytes)
	if err != nil {
		return nil, ErrProcInspect
	}
	return raw, nil
}

// ReadCwd resolves /proc/<pid>/cwd through the pinned dir fd and rejects deleted paths.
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

// Revalidate re-checks both the pinned /proc/<pid> fd and the live numeric /proc/<pid>
// locator to detect process exit, exec, reparenting, or PID reuse.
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
	if err := fstatNoEINTR(p.dirFD, &pinnedSt); err != nil {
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

// Close releases the pinned /proc/<pid> directory fd.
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

// ParseProcCmdline parses NUL-terminated /proc/<pid>/cmdline bytes into argv.
func ParseProcCmdline(raw []byte) ([]string, error) {
	if len(raw) == 0 || raw[len(raw)-1] != 0 {
		return nil, ErrProcInspect
	}
	parts := bytes.Split(raw[:len(raw)-1], []byte{0})
	if len(parts) > maxProcArguments {
		return nil, ErrProcInspect
	}
	args := make([]string, len(parts))
	for i, part := range parts {
		if !utf8.Valid(part) {
			return nil, ErrProcInspect
		}
		args[i] = string(part)
	}
	return args, nil
}

// LookupEnvValue extracts a unique UTF-8 value for key (without '=') from NUL-separated
// /proc/<pid>/environ bytes. Duplicate entries or invalid UTF-8 fail closed with an error.
func LookupEnvValue(environ []byte, key string) (string, bool, error) {
	if key == "" || strings.IndexByte(key, '=') >= 0 || strings.IndexByte(key, 0) >= 0 {
		return "", false, ErrProcInspect
	}
	prefix := []byte(key + "=")
	var (
		found bool
		val   string
	)
	for _, entry := range bytes.Split(environ, []byte{0}) {
		if !bytes.HasPrefix(entry, prefix) {
			continue
		}
		if found {
			return "", false, ErrProcInspect
		}
		rawVal := entry[len(prefix):]
		if !utf8.Valid(rawVal) {
			return "", false, ErrProcInspect
		}
		found = true
		val = string(rawVal)
	}
	return val, found, nil
}

func readProcFileAt(dirFD int, name string, maxBytes int) ([]byte, error) {
	fd, err := openatNoEINTR(dirFD, name, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	defer unix.Close(fd)

	var out []byte
	var buf [4096]byte
	for {
		n, err := readNoEINTR(fd, buf[:])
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
