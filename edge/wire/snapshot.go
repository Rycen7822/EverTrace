package wire

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math"
	"os"
	"path/filepath"
	"unicode/utf8"

	"golang.org/x/sys/unix"
)

const (
	RuntimeSnapshotVersion uint16 = 4

	SnapshotMagic = "ETRUN001"

	SnapshotRelPath = "runtime/hook-runtime-v1.json"

	SocketRelPath = "runtime/evertraced-v1.sock"

	maxPreflightTimeoutMs uint32 = 120_000
	maxManifestIDBytes           = 256
	maxEmergencySlots     uint16 = 64
)

var (
	ErrSnapshotInvalid     = errors.New("hostwire: runtime snapshot is invalid")
	ErrSnapshotInvalidType = errors.New("hostwire: runtime snapshot path has an invalid type")
	ErrSnapshotInvalidPerm = errors.New("hostwire: runtime snapshot permissions are invalid")
	ErrSnapshotIO          = errors.New("hostwire: runtime snapshot operation failed")
)

// RecoveryGateMode encodes ETRUN001 v4 recovery state (Active is byte 2 per evertrace_pi_extension.ts).
type RecoveryGateMode uint8

const (
	RecoveryGateDisabled RecoveryGateMode = 0
	RecoveryGateActive   RecoveryGateMode = 2
)

func (m RecoveryGateMode) String() string {
	switch m {
	case RecoveryGateDisabled:
		return "disabled"
	case RecoveryGateActive:
		return "active"
	default:
		return fmt.Sprintf("unknown(%d)", uint8(m))
	}
}

// SpoolLimits retains the 22-byte fixed wire fields required for ETRUN001 v4
// byte-offset compatibility with evertrace_pi_extension.ts.
type SpoolLimits struct {
	HighWatermarkBytes uint64
	LowWatermarkBytes  uint64
	MaxMainFiles       uint32
	EmergencySlots     uint16
}

func DefaultSpoolLimits() SpoolLimits {
	return SpoolLimits{
		HighWatermarkBytes: 64 << 20,
		LowWatermarkBytes:  48 << 20,
		MaxMainFiles:       16_384,
		EmergencySlots:     8,
	}
}

func (l SpoolLimits) Validate() error {
	if l.LowWatermarkBytes == 0 ||
		l.HighWatermarkBytes < l.LowWatermarkBytes ||
		l.MaxMainFiles == 0 ||
		l.EmergencySlots == 0 ||
		l.EmergencySlots > maxEmergencySlots {
		return ErrSnapshotInvalid
	}
	return nil
}

type RecoverySnapshotSettings struct {
	Gate                   RecoveryGateMode
	PreflightTimeoutMs     uint32
	EffectiveConfigHash    [32]byte
	AdapterManifestID      string
	ClassifierRevision     uint32
	MaxBundleBytes         uint64
	MaxUntrackedFileBytes  uint64
	MaxUntrackedTotalBytes uint64
}

type RuntimeSnapshot struct {
	SnapshotVersion                uint16
	Generation                     uint64
	DeviceKeyDir                   string
	CasDir                         string
	SpoolDir                       string
	MainHighWatermarkBytes         uint64
	MainLowWatermarkBytes          uint64
	MaxMainFiles                   uint32
	EmergencySlots                 uint16
	EffectiveConfigHash            [32]byte
	RecoveryGate                   RecoveryGateMode
	RecoveryAdapterManifestID      string
	RecoveryClassifierRevision     uint32
	RecoverySocketPath             string
	RecoveryPreflightTimeoutMs     uint32
	RecoveryMaxBundleBytes         uint64
	RecoveryMaxUntrackedFileBytes  uint64
	RecoveryMaxUntrackedTotalBytes uint64
}

func SnapshotPath(dataDir string) string {
	return filepath.Join(dataDir, "runtime", "hook-runtime-v1.json")
}

func ForDataDir(
	dataDir string,
	generation uint64,
	limits SpoolLimits,
	recovery RecoverySnapshotSettings,
) (*RuntimeSnapshot, error) {
	if !ValidLexicalAbsolutePath(dataDir) {
		return nil, ErrSnapshotInvalid
	}
	cleanDataDir := filepath.Clean(dataDir)
	snap := &RuntimeSnapshot{
		SnapshotVersion:                RuntimeSnapshotVersion,
		Generation:                     generation,
		DeviceKeyDir:                   filepath.Join(cleanDataDir, "keys"),
		CasDir:                         filepath.Join(cleanDataDir, "cas"),
		SpoolDir:                       filepath.Join(cleanDataDir, "spool"),
		MainHighWatermarkBytes:         limits.HighWatermarkBytes,
		MainLowWatermarkBytes:          limits.LowWatermarkBytes,
		MaxMainFiles:                   limits.MaxMainFiles,
		EmergencySlots:                 limits.EmergencySlots,
		EffectiveConfigHash:            recovery.EffectiveConfigHash,
		RecoveryGate:                   recovery.Gate,
		RecoveryAdapterManifestID:      recovery.AdapterManifestID,
		RecoveryClassifierRevision:     recovery.ClassifierRevision,
		RecoverySocketPath:             filepath.Join(cleanDataDir, "runtime", "evertraced-v1.sock"),
		RecoveryPreflightTimeoutMs:     recovery.PreflightTimeoutMs,
		RecoveryMaxBundleBytes:         recovery.MaxBundleBytes,
		RecoveryMaxUntrackedFileBytes:  recovery.MaxUntrackedFileBytes,
		RecoveryMaxUntrackedTotalBytes: recovery.MaxUntrackedTotalBytes,
	}
	if err := snap.Validate(); err != nil {
		return nil, err
	}
	return snap, nil
}

func (s *RuntimeSnapshot) DataDir() (string, error) {
	if s == nil ||
		!ValidLexicalAbsolutePath(s.DeviceKeyDir) ||
		!ValidLexicalAbsolutePath(s.CasDir) ||
		!ValidLexicalAbsolutePath(s.SpoolDir) ||
		!ValidLexicalAbsolutePath(s.RecoverySocketPath) {
		return "", ErrSnapshotInvalid
	}
	cleanSpool := filepath.Clean(s.SpoolDir)
	dataDir := filepath.Dir(cleanSpool)
	if !ValidLexicalAbsolutePath(dataDir) ||
		filepath.Clean(s.DeviceKeyDir) != filepath.Join(dataDir, "keys") ||
		filepath.Clean(s.CasDir) != filepath.Join(dataDir, "cas") ||
		cleanSpool != filepath.Join(dataDir, "spool") ||
		filepath.Clean(s.RecoverySocketPath) != filepath.Join(dataDir, "runtime", "evertraced-v1.sock") {
		return "", ErrSnapshotInvalid
	}
	return dataDir, nil
}

func (s *RuntimeSnapshot) SpoolLimits() (SpoolLimits, error) {
	l := SpoolLimits{
		HighWatermarkBytes: s.MainHighWatermarkBytes,
		LowWatermarkBytes:  s.MainLowWatermarkBytes,
		MaxMainFiles:       s.MaxMainFiles,
		EmergencySlots:     s.EmergencySlots,
	}
	if err := l.Validate(); err != nil {
		return SpoolLimits{}, err
	}
	return l, nil
}

func (s *RuntimeSnapshot) SanitizedForBackup() (*RuntimeSnapshot, error) {
	if err := s.Validate(); err != nil {
		return nil, err
	}
	cp := *s
	return &cp, nil
}

func SanitizeSnapshotBytes(raw []byte) ([]byte, error) {
	snap, err := DecodeSnapshot(raw)
	if err != nil {
		return nil, err
	}
	sanitized, err := snap.SanitizedForBackup()
	if err != nil {
		return nil, err
	}
	return sanitized.Encode()
}

func ValidateSnapshotBytes(raw []byte) error {
	_, err := DecodeSnapshot(raw)
	return err
}

func (s *RuntimeSnapshot) Validate() error {
	if s == nil {
		return ErrSnapshotInvalid
	}
	var zeroHash [32]byte
	if s.SnapshotVersion != RuntimeSnapshotVersion ||
		s.Generation == 0 ||
		!filepath.IsAbs(s.DeviceKeyDir) ||
		!filepath.IsAbs(s.CasDir) ||
		!filepath.IsAbs(s.SpoolDir) ||
		!filepath.IsAbs(s.RecoverySocketPath) ||
		s.RecoveryPreflightTimeoutMs == 0 ||
		s.RecoveryPreflightTimeoutMs > maxPreflightTimeoutMs ||
		s.RecoveryClassifierRevision == 0 ||
		s.EffectiveConfigHash == zeroHash ||
		s.RecoveryMaxBundleBytes == 0 ||
		s.RecoveryMaxUntrackedFileBytes == 0 ||
		s.RecoveryMaxUntrackedTotalBytes == 0 ||
		s.RecoveryMaxUntrackedFileBytes > s.RecoveryMaxUntrackedTotalBytes ||
		s.RecoveryMaxUntrackedTotalBytes > s.RecoveryMaxBundleBytes {
		return ErrSnapshotInvalid
	}
	if s.RecoveryGate != RecoveryGateDisabled && s.RecoveryGate != RecoveryGateActive {
		return ErrSnapshotInvalid
	}
	if (s.RecoveryGate == RecoveryGateActive) != (s.RecoveryAdapterManifestID != "") {
		return ErrSnapshotInvalid
	}
	if s.RecoveryAdapterManifestID != "" && !ValidBoundedText(s.RecoveryAdapterManifestID, maxManifestIDBytes) {
		return ErrSnapshotInvalid
	}
	if _, err := s.SpoolLimits(); err != nil {
		return ErrSnapshotInvalid
	}
	if _, err := s.DataDir(); err != nil {
		return ErrSnapshotInvalid
	}
	return nil
}

func (s *RuntimeSnapshot) Encode() ([]byte, error) {
	if err := s.Validate(); err != nil {
		return nil, err
	}
	var buf bytes.Buffer
	buf.Grow(256)
	buf.WriteString(SnapshotMagic)
	writeU16BE(&buf, s.SnapshotVersion)
	writeU64BE(&buf, s.Generation)
	for _, p := range []string{s.DeviceKeyDir, s.CasDir, s.SpoolDir} {
		if err := writeLenPrefixedStr(&buf, p); err != nil {
			return nil, err
		}
	}
	writeU64BE(&buf, s.MainHighWatermarkBytes)
	writeU64BE(&buf, s.MainLowWatermarkBytes)
	writeU32BE(&buf, s.MaxMainFiles)
	writeU16BE(&buf, s.EmergencySlots)
	buf.Write(s.EffectiveConfigHash[:])
	buf.WriteByte(byte(s.RecoveryGate))
	if err := writeLenPrefixedStr(&buf, s.RecoveryAdapterManifestID); err != nil {
		return nil, err
	}
	writeU32BE(&buf, s.RecoveryClassifierRevision)
	if err := writeLenPrefixedStr(&buf, s.RecoverySocketPath); err != nil {
		return nil, err
	}
	writeU32BE(&buf, s.RecoveryPreflightTimeoutMs)
	writeU64BE(&buf, s.RecoveryMaxBundleBytes)
	writeU64BE(&buf, s.RecoveryMaxUntrackedFileBytes)
	writeU64BE(&buf, s.RecoveryMaxUntrackedTotalBytes)
	var zeroTrailer [5]byte
	buf.Write(zeroTrailer[:])
	return buf.Bytes(), nil
}

func DecodeSnapshot(data []byte) (*RuntimeSnapshot, error) {
	if len(data) < 8 || string(data[:8]) != SnapshotMagic {
		return nil, ErrSnapshotInvalid
	}
	cur := snapCursor{rem: data[8:]}
	var err error
	s := &RuntimeSnapshot{}
	if s.SnapshotVersion, err = cur.u16(); err != nil {
		return nil, err
	}
	if s.Generation, err = cur.u64(); err != nil {
		return nil, err
	}
	if s.DeviceKeyDir, err = cur.str(); err != nil {
		return nil, err
	}
	if s.CasDir, err = cur.str(); err != nil {
		return nil, err
	}
	if s.SpoolDir, err = cur.str(); err != nil {
		return nil, err
	}
	if s.MainHighWatermarkBytes, err = cur.u64(); err != nil {
		return nil, err
	}
	if s.MainLowWatermarkBytes, err = cur.u64(); err != nil {
		return nil, err
	}
	if s.MaxMainFiles, err = cur.u32(); err != nil {
		return nil, err
	}
	if s.EmergencySlots, err = cur.u16(); err != nil {
		return nil, err
	}
	hashBytes, err := cur.take(32)
	if err != nil {
		return nil, err
	}
	copy(s.EffectiveConfigHash[:], hashBytes)

	gateByte, err := cur.take(1)
	if err != nil {
		return nil, err
	}
	switch gateByte[0] {
	case byte(RecoveryGateDisabled):
		s.RecoveryGate = RecoveryGateDisabled
	case byte(RecoveryGateActive):
		s.RecoveryGate = RecoveryGateActive
	default:
		return nil, ErrSnapshotInvalid
	}
	if s.RecoveryAdapterManifestID, err = cur.str(); err != nil {
		return nil, err
	}
	if s.RecoveryClassifierRevision, err = cur.u32(); err != nil {
		return nil, err
	}
	if s.RecoverySocketPath, err = cur.str(); err != nil {
		return nil, err
	}
	if s.RecoveryPreflightTimeoutMs, err = cur.u32(); err != nil {
		return nil, err
	}
	if s.RecoveryMaxBundleBytes, err = cur.u64(); err != nil {
		return nil, err
	}
	if s.RecoveryMaxUntrackedFileBytes, err = cur.u64(); err != nil {
		return nil, err
	}
	if s.RecoveryMaxUntrackedTotalBytes, err = cur.u64(); err != nil {
		return nil, err
	}
	trailer, err := cur.take(5)
	if err != nil {
		return nil, err
	}
	for _, b := range trailer {
		if b != 0 {
			return nil, ErrSnapshotInvalid
		}
	}
	if len(cur.rem) != 0 {
		return nil, ErrSnapshotInvalid
	}
	if err := s.Validate(); err != nil {
		return nil, err
	}
	return s, nil
}

func LoadRuntimeSnapshot(path string) (*RuntimeSnapshot, error) {
	var lst unix.Stat_t
	if err := unix.Lstat(path, &lst); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrSnapshotIO, err)
	}
	if lst.Mode&unix.S_IFMT != unix.S_IFREG {
		return nil, ErrSnapshotInvalidType
	}
	euid := uint32(os.Geteuid())
	if lst.Uid != euid || lst.Mode&0o777 != 0o600 {
		return nil, ErrSnapshotInvalidPerm
	}
	fd, err := unix.Open(path, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		if errors.Is(err, unix.ELOOP) {
			return nil, ErrSnapshotInvalidType
		}
		return nil, fmt.Errorf("%w: %v", ErrSnapshotIO, err)
	}
	f := os.NewFile(uintptr(fd), path)
	defer f.Close()

	var fst unix.Stat_t
	if err := unix.Fstat(fd, &fst); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrSnapshotIO, err)
	}
	if fst.Mode&unix.S_IFMT != unix.S_IFREG {
		return nil, ErrSnapshotInvalidType
	}
	if fst.Uid != euid || fst.Mode&0o777 != 0o600 {
		return nil, ErrSnapshotInvalidPerm
	}
	const maxSnapshotFileBytes = 4 * 1024 * 1024
	data, err := io.ReadAll(io.LimitReader(f, maxSnapshotFileBytes+1))
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrSnapshotIO, err)
	}
	if len(data) > maxSnapshotFileBytes {
		return nil, ErrSnapshotInvalid
	}
	return DecodeSnapshot(data)
}

func (s *RuntimeSnapshot) Publish(path string) error {
	if err := s.Validate(); err != nil {
		return err
	}
	parent := filepath.Dir(path)
	if parent == "" || parent == "." || parent == path {
		return ErrSnapshotInvalid
	}
	if err := ensurePrivateDir(parent); err != nil {
		return err
	}
	euid := uint32(os.Geteuid())
	var st unix.Stat_t
	if err := unix.Lstat(path, &st); err == nil {
		if st.Mode&unix.S_IFMT != unix.S_IFREG || st.Uid != euid {
			return ErrSnapshotInvalidType
		}
	} else if !errors.Is(err, unix.ENOENT) {
		return fmt.Errorf("%w: %v", ErrSnapshotIO, err)
	}

	encoded, err := s.Encode()
	if err != nil {
		return err
	}
	staging, err := createStagingFile(parent, encoded)
	if err != nil {
		return err
	}
	if err := os.Rename(staging, path); err != nil {
		_ = os.Remove(staging)
		return fmt.Errorf("%w: %v", ErrSnapshotIO, err)
	}
	if err := os.Chmod(path, 0o600); err != nil {
		return fmt.Errorf("%w: %v", ErrSnapshotIO, err)
	}
	dirFile, err := os.Open(parent)
	if err != nil {
		return fmt.Errorf("%w: %v", ErrSnapshotIO, err)
	}
	syncErr := dirFile.Sync()
	closeErr := dirFile.Close()
	if syncErr != nil {
		return fmt.Errorf("%w: %v", ErrSnapshotIO, syncErr)
	}
	if closeErr != nil {
		return fmt.Errorf("%w: %v", ErrSnapshotIO, closeErr)
	}
	return nil
}

func ensurePrivateDir(dir string) error {
	euid := uint32(os.Geteuid())
	var st unix.Stat_t
	err := unix.Lstat(dir, &st)
	if err == nil {
		if st.Mode&unix.S_IFMT != unix.S_IFDIR || st.Uid != euid || st.Mode&0o777 != 0o700 {
			return ErrSnapshotInvalidPerm
		}
		return nil
	}
	if !errors.Is(err, unix.ENOENT) {
		return fmt.Errorf("%w: %v", ErrSnapshotIO, err)
	}
	if err := os.Mkdir(dir, 0o700); err != nil {
		return fmt.Errorf("%w: %v", ErrSnapshotIO, err)
	}
	if err := os.Chmod(dir, 0o700); err != nil {
		return fmt.Errorf("%w: %v", ErrSnapshotIO, err)
	}
	return nil
}

func createStagingFile(parent string, data []byte) (string, error) {
	pid := os.Getpid()
	for attempt := 0; attempt < 32; attempt++ {
		staging := filepath.Join(parent, fmt.Sprintf(".runtime-snapshot-%d-%d.tmp", pid, attempt))
		f, err := os.OpenFile(staging, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
		if err != nil {
			if errors.Is(err, os.ErrExist) {
				continue
			}
			return "", fmt.Errorf("%w: %v", ErrSnapshotIO, err)
		}
		if err := f.Chmod(0o600); err != nil {
			_ = f.Close()
			_ = os.Remove(staging)
			return "", fmt.Errorf("%w: %v", ErrSnapshotIO, err)
		}
		if _, err := f.Write(data); err != nil {
			_ = f.Close()
			_ = os.Remove(staging)
			return "", fmt.Errorf("%w: %v", ErrSnapshotIO, err)
		}
		if err := f.Sync(); err != nil {
			_ = f.Close()
			_ = os.Remove(staging)
			return "", fmt.Errorf("%w: %v", ErrSnapshotIO, err)
		}
		if err := f.Close(); err != nil {
			_ = os.Remove(staging)
			return "", fmt.Errorf("%w: %v", ErrSnapshotIO, err)
		}
		return staging, nil
	}
	return "", ErrSnapshotIO
}

type snapCursor struct {
	rem []byte
}

func (c *snapCursor) take(n int) ([]byte, error) {
	if n < 0 || len(c.rem) < n {
		return nil, ErrSnapshotInvalid
	}
	out := c.rem[:n]
	c.rem = c.rem[n:]
	return out, nil
}

func (c *snapCursor) u16() (uint16, error) {
	b, err := c.take(2)
	if err != nil {
		return 0, err
	}
	return binary.BigEndian.Uint16(b), nil
}

func (c *snapCursor) u32() (uint32, error) {
	b, err := c.take(4)
	if err != nil {
		return 0, err
	}
	return binary.BigEndian.Uint32(b), nil
}

func (c *snapCursor) u64() (uint64, error) {
	b, err := c.take(8)
	if err != nil {
		return 0, err
	}
	return binary.BigEndian.Uint64(b), nil
}

func (c *snapCursor) str() (string, error) {
	n, err := c.u16()
	if err != nil {
		return "", err
	}
	b, err := c.take(int(n))
	if err != nil {
		return "", err
	}
	if !utf8.Valid(b) {
		return "", ErrSnapshotInvalid
	}
	return string(b), nil
}

func writeU16BE(buf *bytes.Buffer, v uint16) {
	var b [2]byte
	binary.BigEndian.PutUint16(b[:], v)
	buf.Write(b[:])
}

func writeU32BE(buf *bytes.Buffer, v uint32) {
	var b [4]byte
	binary.BigEndian.PutUint32(b[:], v)
	buf.Write(b[:])
}

func writeU64BE(buf *bytes.Buffer, v uint64) {
	var b [8]byte
	binary.BigEndian.PutUint64(b[:], v)
	buf.Write(b[:])
}

func writeLenPrefixedStr(buf *bytes.Buffer, s string) error {
	if !utf8.ValidString(s) || len(s) > math.MaxUint16 {
		return ErrSnapshotInvalid
	}
	writeU16BE(buf, uint16(len(s)))
	buf.WriteString(s)
	return nil
}
