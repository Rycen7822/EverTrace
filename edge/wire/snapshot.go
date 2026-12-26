package wire

import (
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"

	"golang.org/x/sys/unix"
)

const (
	RuntimeSnapshotVersion uint16 = 5

	SnapshotRelPath = "runtime/hook-runtime-v1.json"

	SocketRelPath = "runtime/evertraced-v1.sock"
)

var (
	ErrSnapshotInvalid     = errors.New("hostwire: runtime snapshot is invalid")
	ErrSnapshotInvalidType = errors.New("hostwire: runtime snapshot path has an invalid type")
	ErrSnapshotInvalidPerm = errors.New("hostwire: runtime snapshot permissions are invalid")
	ErrSnapshotIO          = errors.New("hostwire: runtime snapshot operation failed")
)

type RuntimeSnapshot struct {
	SnapshotVersion     uint16
	Generation          uint64
	SocketPath          string
	EffectiveConfigHash [32]byte
}

type runtimeSnapshotJSON struct {
	SnapshotVersion     uint16 `json:"snapshot_version"`
	Generation          uint64 `json:"generation"`
	SocketPath          string `json:"socket_path"`
	EffectiveConfigHash string `json:"effective_config_hash"`
}

func SnapshotPath(dataDir string) string {
	return filepath.Join(dataDir, "runtime", "hook-runtime-v1.json")
}

func ForDataDir(dataDir string, generation uint64, effectiveConfigHash [32]byte) (*RuntimeSnapshot, error) {
	if !ValidLexicalAbsolutePath(dataDir) {
		return nil, ErrSnapshotInvalid
	}
	cleanDataDir := filepath.Clean(dataDir)
	snap := &RuntimeSnapshot{
		SnapshotVersion:     RuntimeSnapshotVersion,
		Generation:          generation,
		SocketPath:          filepath.Join(cleanDataDir, "runtime", "evertraced-v1.sock"),
		EffectiveConfigHash: effectiveConfigHash,
	}
	if err := snap.Validate(); err != nil {
		return nil, err
	}
	return snap, nil
}

func (s *RuntimeSnapshot) DataDir() (string, error) {
	if s == nil || !ValidLexicalAbsolutePath(s.SocketPath) {
		return "", ErrSnapshotInvalid
	}
	cleanSock := filepath.Clean(s.SocketPath)
	runtimeDir := filepath.Dir(cleanSock)
	if filepath.Base(cleanSock) != "evertraced-v1.sock" || filepath.Base(runtimeDir) != "runtime" {
		return "", ErrSnapshotInvalid
	}
	dataDir := filepath.Dir(runtimeDir)
	if !ValidLexicalAbsolutePath(dataDir) || filepath.Join(dataDir, "runtime", "evertraced-v1.sock") != cleanSock {
		return "", ErrSnapshotInvalid
	}
	return dataDir, nil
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
		!filepath.IsAbs(s.SocketPath) ||
		s.EffectiveConfigHash == zeroHash {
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
	wireObj := runtimeSnapshotJSON{
		SnapshotVersion:     s.SnapshotVersion,
		Generation:          s.Generation,
		SocketPath:          s.SocketPath,
		EffectiveConfigHash: hex.EncodeToString(s.EffectiveConfigHash[:]),
	}
	data, err := json.Marshal(wireObj)
	if err != nil {
		return nil, ErrSnapshotInvalid
	}
	return data, nil
}

func DecodeSnapshot(data []byte) (*RuntimeSnapshot, error) {
	dec := json.NewDecoder(newBytesReader(data))
	dec.DisallowUnknownFields()
	var wireObj runtimeSnapshotJSON
	if err := dec.Decode(&wireObj); err != nil {
		return nil, ErrSnapshotInvalid
	}
	var trailing any
	if err := dec.Decode(&trailing); !errors.Is(err, io.EOF) {
		return nil, ErrSnapshotInvalid
	}
	if len(wireObj.EffectiveConfigHash) != 64 {
		return nil, ErrSnapshotInvalid
	}
	hashBytes, err := hex.DecodeString(wireObj.EffectiveConfigHash)
	if err != nil || len(hashBytes) != 32 {
		return nil, ErrSnapshotInvalid
	}
	s := &RuntimeSnapshot{
		SnapshotVersion: wireObj.SnapshotVersion,
		Generation:      wireObj.Generation,
		SocketPath:      wireObj.SocketPath,
	}
	copy(s.EffectiveConfigHash[:], hashBytes)
	if err := s.Validate(); err != nil {
		return nil, err
	}
	return s, nil
}

type byteSliceReader struct {
	b []byte
	i int
}

func newBytesReader(b []byte) *byteSliceReader {
	return &byteSliceReader{b: b}
}

func (r *byteSliceReader) Read(p []byte) (int, error) {
	if r.i >= len(r.b) {
		return 0, io.EOF
	}
	n := copy(p, r.b[r.i:])
	r.i += n
	return n, nil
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
