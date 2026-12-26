package security

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/subtle"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"

	"evertrace/core/canonical"
	"golang.org/x/sys/unix"
)

const (
	DeviceKeyMagic      = "ETKEYV1\x00"
	DeviceKeyLength     = 32
	DeviceKeyFileLength = len(DeviceKeyMagic) + 8 + DeviceKeyLength
	ActiveKeyFilename   = "active.key"

	DomainProtectedSecret  = "evertrace.protected_secret"
	DomainMCPCanonicalCall = "evertrace.mcp_canonical_call"
)

var (
	ErrKeyMissing           = errors.New("security: device key is missing")
	ErrKeyInvalidType       = errors.New("security: device key path has an invalid type")
	ErrKeyWrongOwner        = errors.New("security: device key path has the wrong owner")
	ErrKeyWrongPermissions  = errors.New("security: device key path has unsafe permissions")
	ErrKeyCorrupt           = errors.New("security: device key is corrupt")
	ErrKeyRandomUnavailable = errors.New("security: secure randomness is unavailable")
	ErrKeyIO                = errors.New("security: device key operation failed")
)

type DeviceKey struct {
	generation uint64
	bytes      [DeviceKeyLength]byte
}

func DeviceKeyFromBytes(generation uint64, raw [DeviceKeyLength]byte) (*DeviceKey, error) {
	if generation == 0 {
		return nil, ErrKeyCorrupt
	}
	return &DeviceKey{generation: generation, bytes: raw}, nil
}

func (k *DeviceKey) Generation() uint64 {
	if k == nil {
		return 0
	}
	return k.generation
}

func (k *DeviceKey) String() string {
	if k == nil {
		return "DeviceKey{nil}"
	}
	return fmt.Sprintf("DeviceKey{generation:%d, key_material:[REDACTED]}", k.generation)
}

func (k *DeviceKey) GoString() string { return k.String() }

func (k *DeviceKey) LogValue() slog.Value {
	if k == nil {
		return slog.StringValue("DeviceKey{nil}")
	}
	return slog.GroupValue(
		slog.Uint64("generation", k.generation),
		slog.String("key_material", "[REDACTED]"),
	)
}

func (k *DeviceKey) Equal(other *DeviceKey) bool {
	if k == nil || other == nil {
		return k == other
	}
	return k.generation == other.generation && subtle.ConstantTimeCompare(k.bytes[:], other.bytes[:]) == 1
}

func (k *DeviceKey) HMAC(domain string, msg []byte) [32]byte {
	return k.hmacValue(domain, 1, canonical.Bytes(msg))
}

func (k *DeviceKey) Verify(domain string, msg, mac []byte) bool {
	if k == nil || len(mac) != 32 {
		return false
	}
	expected := k.HMAC(domain, msg)
	return hmac.Equal(expected[:], mac)
}

func (k *DeviceKey) hmacValue(domain string, version uint32, val canonical.Value) [32]byte {
	mac, err := canonical.HMACSHA256(k.bytes[:], domain, version, val)
	if err != nil {
		panic(err)
	}
	return mac
}

func MCPCallAuthTag(input []byte, key *DeviceKey) [32]byte {
	return key.HMAC(DomainMCPCanonicalCall, input)
}

func VerifyMCPCallAuthTag(input []byte, key *DeviceKey, provided [32]byte) bool {
	return key.Verify(DomainMCPCanonicalCall, input, provided[:])
}

type DeviceKeyStore struct {
	directory string
}

func NewDeviceKeyStore(directory string) *DeviceKeyStore {
	return &DeviceKeyStore{directory: directory}
}

func (s *DeviceKeyStore) LoadOrCreate() (*DeviceKey, error) {
	if err := os.Mkdir(s.directory, 0o700); err != nil && !errors.Is(err, os.ErrExist) {
		return nil, ErrKeyIO
	}
	if key, err := s.Load(); err == nil {
		return key, nil
	} else if !errors.Is(err, ErrKeyMissing) {
		return nil, err
	}

	var raw [DeviceKeyLength]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return nil, ErrKeyRandomUnavailable
	}
	var encoded [DeviceKeyFileLength]byte
	copy(encoded[:len(DeviceKeyMagic)], DeviceKeyMagic)
	binary.BigEndian.PutUint64(encoded[len(DeviceKeyMagic):len(DeviceKeyMagic)+8], 1)
	copy(encoded[len(DeviceKeyMagic)+8:], raw[:])

	tmp, err := os.CreateTemp(s.directory, ".active.key.tmp-*")
	if err != nil {
		return nil, ErrKeyIO
	}
	tmpPath := tmp.Name()
	defer os.Remove(tmpPath)

	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		return nil, ErrKeyIO
	}
	if _, err := tmp.Write(encoded[:]); err != nil {
		_ = tmp.Close()
		return nil, ErrKeyIO
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return nil, ErrKeyIO
	}
	if err := tmp.Close(); err != nil {
		return nil, ErrKeyIO
	}

	activePath := filepath.Join(s.directory, ActiveKeyFilename)
	if err := os.Link(tmpPath, activePath); err != nil && !errors.Is(err, os.ErrExist) {
		return nil, ErrKeyIO
	}
	_ = FsyncDir(s.directory)
	return s.Load()
}

func (s *DeviceKeyStore) Load() (*DeviceKey, error) {
	if err := validatePrivateMode(s.directory, unix.S_IFDIR, 0o700); err != nil {
		return nil, err
	}
	activePath := filepath.Join(s.directory, ActiveKeyFilename)
	f, err := os.OpenFile(activePath, os.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK, 0)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, ErrKeyMissing
		}
		if errors.Is(err, unix.ELOOP) {
			return nil, ErrKeyInvalidType
		}
		return nil, ErrKeyIO
	}
	defer f.Close()

	info, err := f.Stat()
	if err != nil {
		return nil, ErrKeyIO
	}
	if err := checkPrivateInfo(info, unix.S_IFREG, 0o600); err != nil {
		return nil, err
	}
	data, err := io.ReadAll(io.LimitReader(f, int64(DeviceKeyFileLength+1)))
	if err != nil {
		return nil, ErrKeyIO
	}
	if len(data) != DeviceKeyFileLength || string(data[:len(DeviceKeyMagic)]) != DeviceKeyMagic {
		return nil, ErrKeyCorrupt
	}
	gen := binary.BigEndian.Uint64(data[len(DeviceKeyMagic) : len(DeviceKeyMagic)+8])
	var raw [DeviceKeyLength]byte
	copy(raw[:], data[len(DeviceKeyMagic)+8:DeviceKeyFileLength])
	return DeviceKeyFromBytes(gen, raw)
}

func (s *DeviceKeyStore) TryLoad() (*DeviceKey, error) { return s.Load() }

func validatePrivateMode(path string, wantType, wantPerm uint32) error {
	info, err := os.Lstat(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return ErrKeyMissing
		}
		return ErrKeyIO
	}
	return checkPrivateInfo(info, wantType, wantPerm)
}

func checkPrivateInfo(info os.FileInfo, wantType, wantPerm uint32) error {
	id, ok := fileIdentityFromInfo(info)
	if !ok {
		return ErrKeyIO
	}
	if id.Mode&unix.S_IFMT != wantType {
		return ErrKeyInvalidType
	}
	if id.UID != uint32(os.Geteuid()) {
		return ErrKeyWrongOwner
	}
	if id.Mode&0o7777 != wantPerm {
		return ErrKeyWrongPermissions
	}
	return nil
}
