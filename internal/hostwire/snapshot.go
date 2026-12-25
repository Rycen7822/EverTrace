// Package hostwire provides zero-SQLite, zero-net/http host wire protocols,
// binary snapshot codecs, and deterministic classifiers shared by evertrace-hook,
// evertrace-mcp, and host adapters.
package hostwire

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"os"
	"path/filepath"
	"strings"
	"unicode"
	"unicode/utf8"

	"golang.org/x/sys/unix"
)

const (
	// RuntimeSnapshotVersion is the binary format version required by
	// evertrace_pi_extension.ts:39-55 and runtime_snapshot.rs:350-495.
	RuntimeSnapshotVersion uint16 = 4

	// SnapshotMagic is the 8-byte ASCII magic header of hook-runtime-v1.json.
	SnapshotMagic = "ETRUN001"

	// SnapshotRelPath is the authoritative relative path under data_dir.
	SnapshotRelPath = "runtime/hook-runtime-v1.json"

	// SocketRelPath is the authoritative daemon UDS relative path under data_dir.
	SocketRelPath = "runtime/evertraced-v1.sock"

	maxPreflightTimeoutMs uint32 = 120_000
	maxManifestIDBytes           = 256
	maxRecallCues                = 32
	maxRecallTextBytes           = 512
	maxEmergencySlots     uint16 = 64
	etc1Magic                    = "ETC1"
)

var (
	ErrSnapshotInvalid     = errors.New("hostwire: runtime snapshot is invalid")
	ErrSnapshotInvalidType = errors.New("hostwire: runtime snapshot path has an invalid type")
	ErrSnapshotInvalidPerm = errors.New("hostwire: runtime snapshot permissions are invalid")
	ErrSnapshotIO          = errors.New("hostwire: runtime snapshot operation failed")
)

// RecoveryGateMode encodes recovery barrier activation on the wire.
// NOTE: Active is byte 2 (NOT 1!) to match evertrace_pi_extension.ts:47,53
// and runtime_snapshot.rs:367-370.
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

// RecallCueGateMode encodes recall cue gate activation on the wire.
type RecallCueGateMode uint8

const (
	RecallCueGateDisabled RecallCueGateMode = 0
	RecallCueGateActive   RecallCueGateMode = 1
)

func (m RecallCueGateMode) String() string {
	switch m {
	case RecallCueGateDisabled:
		return "disabled"
	case RecallCueGateActive:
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

// Validate checks SpoolLimits invariants matching spool.rs:33-42.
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

// RecoverySnapshotSettings bundles the recovery and recall cue settings used
// to construct a RuntimeSnapshot via ForDataDir.
type RecoverySnapshotSettings struct {
	Gate                       RecoveryGateMode
	PreflightTimeoutMs         uint32
	EffectiveConfigHash        [32]byte
	AdapterManifestID          string
	ClassifierRevision         uint32
	MaxBundleBytes             uint64
	MaxUntrackedFileBytes      uint64
	MaxUntrackedTotalBytes     uint64
	RecallCueGate              RecallCueGateMode
	RecallCueAdapterManifestID string
}

// Digest32 is a 32-byte digest that marshals/unmarshals in JSON strictly as a
// 32-element unsigned byte array (matching Rust serde_json `[u8; 32]`).
type Digest32 [32]byte

// MarshalJSON encodes Digest32 as a JSON array of 32 integers 0..255.
func (d Digest32) MarshalJSON() ([]byte, error) {
	var b bytes.Buffer
	b.Grow(128)
	b.WriteByte('[')
	for i, v := range d {
		if i > 0 {
			b.WriteByte(',')
		}
		fmt.Fprintf(&b, "%d", v)
	}
	b.WriteByte(']')
	return b.Bytes(), nil
}

// UnmarshalJSON decodes a strict 32-element JSON array of integers 0..255.
func (d *Digest32) UnmarshalJSON(data []byte) error {
	var elems []int
	dec := json.NewDecoder(bytes.NewReader(data))
	if err := dec.Decode(&elems); err != nil {
		return err
	}
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		return ErrSnapshotInvalid
	}
	if len(elems) != 32 {
		return ErrSnapshotInvalid
	}
	for i, v := range elems {
		if v < 0 || v > 255 {
			return ErrSnapshotInvalid
		}
		d[i] = byte(v)
	}
	return nil
}

// RecallCueSnapshot matches evertrace_domain::recall::RecallCueSnapshot JSON
// wire representation inside ETRUN001 v4.
type RecallCueSnapshot struct {
	SessionID             string   `json:"session_id"`
	ExecutionLaneID       string   `json:"execution_lane_id"`
	HostLaneKey           string   `json:"host_lane_key"`
	AdapterManifestID     string   `json:"adapter_manifest_id"`
	RuntimeGeneration     uint64   `json:"runtime_generation"`
	RecallNeedHash        Digest32 `json:"recall_need_hash"`
	PresentationAttemptID string   `json:"presentation_attempt_id"`
	ExpiresAtUs           int64    `json:"expires_at_us"`
	Checksum              Digest32 `json:"checksum"`
}

// Seal computes and assigns the ETC1 `recall_cue_snapshot_v2` SHA-256 checksum.
func (c *RecallCueSnapshot) Seal() {
	c.Checksum = c.ComputeChecksum()
}

// ComputeChecksum computes the exact ETC1 v2 SHA-256 checksum matching
// evertrace-domain/src/recall.rs:104-121.
func (c RecallCueSnapshot) ComputeChecksum() Digest32 {
	var buf bytes.Buffer
	buf.Grow(256)
	const tag = "recall_cue_snapshot_v2"
	buf.WriteString(etc1Magic)
	writeETC1Len(&buf, len(tag))
	buf.WriteString(tag)
	var v [4]byte
	binary.BigEndian.PutUint32(v[:], 2)
	buf.Write(v[:])

	buf.WriteByte('Q')
	writeETC1Len(&buf, 8)
	writeETC1String(&buf, c.SessionID)
	writeETC1String(&buf, c.ExecutionLaneID)
	writeETC1String(&buf, c.HostLaneKey)
	writeETC1String(&buf, c.AdapterManifestID)
	writeETC1Uint64(&buf, c.RuntimeGeneration)
	writeETC1Bytes(&buf, c.RecallNeedHash[:])
	writeETC1String(&buf, c.PresentationAttemptID)
	writeETC1Int64(&buf, c.ExpiresAtUs)

	return Digest32(sha256.Sum256(buf.Bytes()))
}

// Validate verifies all field constraints and the ETC1 checksum of a cue.
func (c RecallCueSnapshot) Validate() bool {
	if !validBoundedNoControl(c.SessionID, maxRecallTextBytes) ||
		!validPrefixedUUIDv7(c.ExecutionLaneID, "lane") ||
		!validBoundedNoControl(c.HostLaneKey, maxRecallTextBytes) ||
		!validBoundedNoControl(c.AdapterManifestID, maxRecallTextBytes) ||
		c.RuntimeGeneration == 0 ||
		!validPrefixedUUIDv7(c.PresentationAttemptID, "present") ||
		c.ExpiresAtUs <= 0 {
		return false
	}
	return c.ComputeChecksum() == c.Checksum
}

func decodeRecallCueStrict(raw []byte) (RecallCueSnapshot, error) {
	if !utf8.Valid(raw) {
		return RecallCueSnapshot{}, ErrSnapshotInvalid
	}
	fields, err := decodeExactJSONObject(raw)
	if err != nil {
		return RecallCueSnapshot{}, ErrSnapshotInvalid
	}
	const expectedFields = 9
	if len(fields) != expectedFields {
		return RecallCueSnapshot{}, ErrSnapshotInvalid
	}
	var cue RecallCueSnapshot
	if err := unmarshalStrictJSON(fields["session_id"], &cue.SessionID); err != nil {
		return RecallCueSnapshot{}, ErrSnapshotInvalid
	}
	if err := unmarshalStrictJSON(fields["execution_lane_id"], &cue.ExecutionLaneID); err != nil {
		return RecallCueSnapshot{}, ErrSnapshotInvalid
	}
	if err := unmarshalStrictJSON(fields["host_lane_key"], &cue.HostLaneKey); err != nil {
		return RecallCueSnapshot{}, ErrSnapshotInvalid
	}
	if err := unmarshalStrictJSON(fields["adapter_manifest_id"], &cue.AdapterManifestID); err != nil {
		return RecallCueSnapshot{}, ErrSnapshotInvalid
	}
	if err := unmarshalStrictJSON(fields["runtime_generation"], &cue.RuntimeGeneration); err != nil {
		return RecallCueSnapshot{}, ErrSnapshotInvalid
	}
	if err := unmarshalStrictJSON(fields["recall_need_hash"], &cue.RecallNeedHash); err != nil {
		return RecallCueSnapshot{}, ErrSnapshotInvalid
	}
	if err := unmarshalStrictJSON(fields["presentation_attempt_id"], &cue.PresentationAttemptID); err != nil {
		return RecallCueSnapshot{}, ErrSnapshotInvalid
	}
	if err := unmarshalStrictJSON(fields["expires_at_us"], &cue.ExpiresAtUs); err != nil {
		return RecallCueSnapshot{}, ErrSnapshotInvalid
	}
	if err := unmarshalStrictJSON(fields["checksum"], &cue.Checksum); err != nil {
		return RecallCueSnapshot{}, ErrSnapshotInvalid
	}
	return cue, nil
}

// RuntimeSnapshot represents the ETRUN001 v4 binary snapshot published at
// <data_dir>/runtime/hook-runtime-v1.json (0600).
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
	RecallCueGate                  RecallCueGateMode
	RecallCueAdapterManifestID     string
	RecallCues                     []RecallCueSnapshot
}

// SnapshotPath returns <data_dir>/runtime/hook-runtime-v1.json.
func SnapshotPath(dataDir string) string {
	return filepath.Join(dataDir, "runtime", "hook-runtime-v1.json")
}

// ForDataDir constructs and validates a RuntimeSnapshot rooted at dataDir.
func ForDataDir(
	dataDir string,
	generation uint64,
	limits SpoolLimits,
	recovery RecoverySnapshotSettings,
) (*RuntimeSnapshot, error) {
	if !isNormalAbsolute(dataDir) {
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
		RecallCueGate:                  recovery.RecallCueGate,
		RecallCueAdapterManifestID:     recovery.RecallCueAdapterManifestID,
		RecallCues:                     nil,
	}
	if err := snap.Validate(); err != nil {
		return nil, err
	}
	return snap, nil
}

// DataDir validates the snapshot's internal path layout and returns its data_dir.
func (s *RuntimeSnapshot) DataDir() (string, error) {
	if s == nil ||
		!isNormalAbsolute(s.DeviceKeyDir) ||
		!isNormalAbsolute(s.CasDir) ||
		!isNormalAbsolute(s.SpoolDir) ||
		!isNormalAbsolute(s.RecoverySocketPath) {
		return "", ErrSnapshotInvalid
	}
	cleanSpool := filepath.Clean(s.SpoolDir)
	dataDir := filepath.Dir(cleanSpool)
	if !isNormalAbsolute(dataDir) ||
		filepath.Clean(s.DeviceKeyDir) != filepath.Join(dataDir, "keys") ||
		filepath.Clean(s.CasDir) != filepath.Join(dataDir, "cas") ||
		cleanSpool != filepath.Join(dataDir, "spool") ||
		filepath.Clean(s.RecoverySocketPath) != filepath.Join(dataDir, "runtime", "evertraced-v1.sock") {
		return "", ErrSnapshotInvalid
	}
	return dataDir, nil
}

// SpoolLimits validates and returns the embedded SpoolLimits fields.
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

// SanitizedForBackup returns a validated copy with recall_cues cleared.
func (s *RuntimeSnapshot) SanitizedForBackup() (*RuntimeSnapshot, error) {
	if err := s.Validate(); err != nil {
		return nil, err
	}
	cp := *s
	cp.RecallCues = nil
	if err := cp.Validate(); err != nil {
		return nil, err
	}
	return &cp, nil
}

// Validate enforces all ETRUN001 v4 invariants matching runtime_snapshot.rs:159-216.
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
	if s.RecoveryAdapterManifestID != "" && !validBoundedNoControl(s.RecoveryAdapterManifestID, maxManifestIDBytes) {
		return ErrSnapshotInvalid
	}
	if s.RecallCueGate != RecallCueGateDisabled && s.RecallCueGate != RecallCueGateActive {
		return ErrSnapshotInvalid
	}
	if (s.RecallCueGate == RecallCueGateActive) != (s.RecallCueAdapterManifestID != "") {
		return ErrSnapshotInvalid
	}
	if s.RecallCueAdapterManifestID != "" && !validBoundedNoControl(s.RecallCueAdapterManifestID, maxManifestIDBytes) {
		return ErrSnapshotInvalid
	}
	if len(s.RecallCues) > maxRecallCues {
		return ErrSnapshotInvalid
	}
	for i, cue := range s.RecallCues {
		if !cue.Validate() ||
			cue.RuntimeGeneration != s.Generation ||
			cue.AdapterManifestID != s.RecallCueAdapterManifestID {
			return ErrSnapshotInvalid
		}
		if i > 0 && compareRecallCueOrder(s.RecallCues[i-1], cue) >= 0 {
			return ErrSnapshotInvalid
		}
	}
	if _, err := s.SpoolLimits(); err != nil {
		return ErrSnapshotInvalid
	}
	if _, err := s.DataDir(); err != nil {
		return ErrSnapshotInvalid
	}
	return nil
}

func compareRecallCueOrder(a, b RecallCueSnapshot) int {
	if c := strings.Compare(a.SessionID, b.SessionID); c != 0 {
		return c
	}
	if c := strings.Compare(a.ExecutionLaneID, b.ExecutionLaneID); c != 0 {
		return c
	}
	return strings.Compare(a.PresentationAttemptID, b.PresentationAttemptID)
}

// Encode serializes the RuntimeSnapshot into the exact ETRUN001 v4 big-endian
// binary layout consumed by evertrace_pi_extension.ts and evertrace-hook.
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
	buf.WriteByte(byte(s.RecallCueGate))
	if err := writeLenPrefixedStr(&buf, s.RecallCueAdapterManifestID); err != nil {
		return nil, err
	}
	if len(s.RecallCues) > math.MaxUint16 {
		return nil, ErrSnapshotInvalid
	}
	writeU16BE(&buf, uint16(len(s.RecallCues)))
	for _, cue := range s.RecallCues {
		encoded, err := marshalNoEscapeHTML(cue)
		if err != nil || len(encoded) > math.MaxUint32 {
			return nil, ErrSnapshotInvalid
		}
		writeU32BE(&buf, uint32(len(encoded)))
		buf.Write(encoded)
	}
	return buf.Bytes(), nil
}

// DecodeSnapshot parses and validates an ETRUN001 v4 binary payload.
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
	cueGateByte, err := cur.take(1)
	if err != nil {
		return nil, err
	}
	switch cueGateByte[0] {
	case byte(RecallCueGateDisabled):
		s.RecallCueGate = RecallCueGateDisabled
	case byte(RecallCueGateActive):
		s.RecallCueGate = RecallCueGateActive
	default:
		return nil, ErrSnapshotInvalid
	}
	if s.RecallCueAdapterManifestID, err = cur.str(); err != nil {
		return nil, err
	}
	cueCount, err := cur.u16()
	if err != nil {
		return nil, err
	}
	if int(cueCount) > maxRecallCues {
		return nil, ErrSnapshotInvalid
	}
	if cueCount > 0 {
		s.RecallCues = make([]RecallCueSnapshot, 0, cueCount)
		for i := 0; i < int(cueCount); i++ {
			cueLen, err := cur.u32()
			if err != nil {
				return nil, err
			}
			rawCue, err := cur.take(int(cueLen))
			if err != nil {
				return nil, err
			}
			cue, err := decodeRecallCueStrict(rawCue)
			if err != nil {
				return nil, err
			}
			s.RecallCues = append(s.RecallCues, cue)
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

// LoadRuntimeSnapshot safely loads a 0600 non-symlink ETRUN001 v4 snapshot
// owned by the current effective UID.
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
	// Cap read at 4 MiB to protect hook process memory against malformed files.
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

// Publish atomically writes the ETRUN001 v4 binary snapshot to path (0600)
// inside a 0700 private parent directory, fsyncing both file and directory.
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

func writeETC1Len(buf *bytes.Buffer, n int) {
	writeU64BE(buf, uint64(n))
}

func writeETC1String(buf *bytes.Buffer, s string) {
	buf.WriteByte('S')
	writeETC1Len(buf, len(s))
	buf.WriteString(s)
}

func writeETC1Bytes(buf *bytes.Buffer, b []byte) {
	buf.WriteByte('Y')
	writeETC1Len(buf, len(b))
	buf.Write(b)
}

func writeETC1Uint64(buf *bytes.Buffer, v uint64) {
	buf.WriteByte('I')
	var b [16]byte
	binary.BigEndian.PutUint64(b[8:], v)
	buf.Write(b[:])
}

func writeETC1Int64(buf *bytes.Buffer, v int64) {
	buf.WriteByte('I')
	var b [16]byte
	if v < 0 {
		for i := 0; i < 8; i++ {
			b[i] = 0xFF
		}
	}
	binary.BigEndian.PutUint64(b[8:], uint64(v))
	buf.Write(b[:])
}

func isNormalAbsolute(p string) bool {
	if p == "" || p[0] != '/' {
		return false
	}
	for i := 0; i < len(p); i++ {
		if p[i] == 0 {
			return false
		}
	}
	for _, seg := range strings.Split(p, "/") {
		if seg == "." || seg == ".." {
			return false
		}
	}
	return true
}

func validBoundedNoControl(s string, maxBytes int) bool {
	if s == "" || len(s) > maxBytes {
		return false
	}
	for _, r := range s {
		if unicode.IsControl(r) {
			return false
		}
	}
	return true
}

func validPrefixedUUIDv7(value, prefix string) bool {
	head, rest, ok := strings.Cut(value, ":")
	if !ok || head != prefix || len(rest) != 36 {
		return false
	}
	for i := 0; i < 36; i++ {
		b := rest[i]
		switch i {
		case 8, 13, 18, 23:
			if b != '-' {
				return false
			}
		case 14:
			if b != '7' {
				return false
			}
		case 19:
			if b != '8' && b != '9' && b != 'a' && b != 'b' {
				return false
			}
		default:
			if !((b >= '0' && b <= '9') || (b >= 'a' && b <= 'f')) {
				return false
			}
		}
	}
	return true
}

func marshalNoEscapeHTML(v any) ([]byte, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		return nil, err
	}
	out := buf.Bytes()
	if len(out) > 0 && out[len(out)-1] == '\n' {
		out = out[:len(out)-1]
	}
	return out, nil
}

func decodeExactJSONObject(data []byte) (map[string]json.RawMessage, error) {
	dec := json.NewDecoder(bytes.NewReader(data))
	tok, err := dec.Token()
	if err != nil {
		return nil, err
	}
	delim, ok := tok.(json.Delim)
	if !ok || delim != '{' {
		return nil, ErrSnapshotInvalid
	}
	fields := make(map[string]json.RawMessage)
	for dec.More() {
		keyTok, err := dec.Token()
		if err != nil {
			return nil, err
		}
		key, ok := keyTok.(string)
		if !ok {
			return nil, ErrSnapshotInvalid
		}
		if _, dup := fields[key]; dup {
			return nil, ErrSnapshotInvalid
		}
		var raw json.RawMessage
		if err := dec.Decode(&raw); err != nil {
			return nil, err
		}
		fields[key] = raw
	}
	endTok, err := dec.Token()
	if err != nil {
		return nil, err
	}
	if d, ok := endTok.(json.Delim); !ok || d != '}' {
		return nil, ErrSnapshotInvalid
	}
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		return nil, ErrSnapshotInvalid
	}
	return fields, nil
}

func unmarshalStrictJSON(raw json.RawMessage, dst any) error {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		return ErrSnapshotInvalid
	}
	dec := json.NewDecoder(bytes.NewReader(trimmed))
	if err := dec.Decode(dst); err != nil {
		return err
	}
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		return ErrSnapshotInvalid
	}
	return nil
}
