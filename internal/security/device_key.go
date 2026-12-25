package security

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/subtle"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"math"
	"os"
	"path/filepath"
	"strings"

	"golang.org/x/sys/unix"
)

const (
	// DeviceKeyMagic is the 8-byte file header for active.key.
	DeviceKeyMagic = "ETKEYV1\x00"
	// DeviceKeyLength is the length in bytes of the device-local HMAC secret.
	DeviceKeyLength = 32
	// DeviceKeyFileLength is the exact serialized size of active.key (8 + 8 + 32).
	DeviceKeyFileLength = len(DeviceKeyMagic) + 8 + DeviceKeyLength
	// ActiveKeyFilename is the basename of the active device key file.
	ActiveKeyFilename = "active.key"

	keyCreateAttempts = 16

	// Domain tags for device-keyed HMAC-SHA256 tokens.
	DomainProtectedSecret      = "evertrace.protected_secret"
	DomainRecoveryPathToken    = "evertrace.recovery_path_token"
	DomainRecoveryContentToken = "evertrace.recovery_content_token"
	DomainMCPCanonicalCall     = "evertrace.mcp_canonical_call"
)

var (
	ErrKeyMissing            = errors.New("security: device key is missing")
	ErrKeyInvalidType        = errors.New("security: device key path has an invalid type")
	ErrKeyWrongOwner         = errors.New("security: device key path has the wrong owner")
	ErrKeyWrongPermissions   = errors.New("security: device key path has unsafe permissions")
	ErrKeyIdentityChanged    = errors.New("security: device key identity changed during access")
	ErrKeyCorrupt            = errors.New("security: device key is corrupt")
	ErrKeyGenerationOverflow = errors.New("security: device key generation overflowed")
	ErrKeyAlreadyExists      = errors.New("security: device key already exists")
	ErrKeyCreateCollision    = errors.New("security: device key staging names were exhausted")
	ErrKeyRandomUnavailable  = errors.New("security: secure randomness is unavailable")
	ErrKeyIO                 = errors.New("security: device key operation failed")
)

// DeviceKey holds a 32-byte device-local HMAC-SHA256 secret and its non-zero generation.
// It is used exclusively for domain-separated HMAC-SHA256 authentication and never
// performs encryption at rest.
type DeviceKey struct {
	generation uint64
	bytes      [DeviceKeyLength]byte
}

// DeviceKeyFromBytes constructs a DeviceKey from raw material (rejecting generation 0).
func DeviceKeyFromBytes(generation uint64, raw [DeviceKeyLength]byte) (*DeviceKey, error) {
	if generation == 0 {
		return nil, ErrKeyCorrupt
	}
	return &DeviceKey{
		generation: generation,
		bytes:      raw,
	}, nil
}

// Generation returns the key's strictly positive generation number.
func (k *DeviceKey) Generation() uint64 {
	if k == nil {
		return 0
	}
	return k.generation
}

// String never exposes key material.
func (k *DeviceKey) String() string {
	if k == nil {
		return "DeviceKey{nil}"
	}
	return fmt.Sprintf("DeviceKey{generation:%d, key_material:[REDACTED]}", k.generation)
}

// GoString never exposes key material.
func (k *DeviceKey) GoString() string {
	return k.String()
}

// LogValue ensures slog never logs raw key material.
func (k *DeviceKey) LogValue() slog.Value {
	if k == nil {
		return slog.StringValue("DeviceKey{nil}")
	}
	return slog.GroupValue(
		slog.Uint64("generation", k.generation),
		slog.String("key_material", "[REDACTED]"),
	)
}

// Equal performs a constant-time equality comparison of generation and key bytes.
func (k *DeviceKey) Equal(other *DeviceKey) bool {
	if k == nil || other == nil {
		return k == other
	}
	return k.generation == other.generation && subtle.ConstantTimeCompare(k.bytes[:], other.bytes[:]) == 1
}

// HMAC computes an ETC1 v1 domain-separated HMAC-SHA256 over msg.
func (k *DeviceKey) HMAC(domain string, msg []byte) [32]byte {
	return k.HMACVersioned(domain, 1, msg)
}

// HMACVersioned computes an ETC1 domain-separated HMAC-SHA256 with an explicit schema version.
func (k *DeviceKey) HMACVersioned(domain string, version uint32, msg []byte) [32]byte {
	encoded := etc1EncodeBytes(domain, version, msg)
	return hmacSHA256Raw(k.bytes[:], encoded)
}

// Verify checks a domain-separated HMAC-SHA256 in constant time.
func (k *DeviceKey) Verify(domain string, msg, mac []byte) bool {
	if k == nil || len(mac) != 32 {
		return false
	}
	expected := k.HMAC(domain, msg)
	return hmac.Equal(expected[:], mac)
}

func (k *DeviceKey) hmacEncoded(encoded []byte) [32]byte {
	return hmacSHA256Raw(k.bytes[:], encoded)
}

// RecoveryPathToken returns a secret-safe HMAC-SHA256 token for relative recovery paths.
func RecoveryPathToken(input []byte, key *DeviceKey) [32]byte {
	return key.HMAC(DomainRecoveryPathToken, input)
}

// RecoveryContentToken returns a transient HMAC-SHA256 content fingerprint for recovery fences.
func RecoveryContentToken(input []byte, key *DeviceKey) [32]byte {
	return key.HMAC(DomainRecoveryContentToken, input)
}

// MCPCallAuthTag authenticates a canonical MCP call payload.
func MCPCallAuthTag(input []byte, key *DeviceKey) [32]byte {
	return key.HMAC(DomainMCPCanonicalCall, input)
}

// VerifyMCPCallAuthTag verifies an MCP call authentication tag in constant time.
func VerifyMCPCallAuthTag(input []byte, key *DeviceKey, provided [32]byte) bool {
	return key.Verify(DomainMCPCanonicalCall, input, provided[:])
}

// DeviceKeyStore manages the 0700 keys directory and 0600 active.key file.
type DeviceKeyStore struct {
	directory string
}

// NewDeviceKeyStore creates a DeviceKeyStore rooted at directory.
func NewDeviceKeyStore(directory string) *DeviceKeyStore {
	return &DeviceKeyStore{directory: directory}
}

// LoadOrCreateDeviceKey loads active.key from keysDir, creating a 0700 directory
// and 0600 active.key atomically if missing.
func LoadOrCreateDeviceKey(keysDir string) (*DeviceKey, error) {
	return NewDeviceKeyStore(keysDir).LoadOrCreate()
}

// ActivePath returns the full path to active.key.
func (s *DeviceKeyStore) ActivePath() string {
	return filepath.Join(s.directory, ActiveKeyFilename)
}

// OrdinaryBackupIncludes returns false for any path under the key store directory.
func (s *DeviceKeyStore) OrdinaryBackupIncludes(path string) bool {
	cleanDir := filepath.Clean(s.directory)
	cleanPath := filepath.Clean(path)
	if cleanPath == cleanDir {
		return false
	}
	prefix := cleanDir
	if !strings.HasSuffix(prefix, string(os.PathSeparator)) {
		prefix += string(os.PathSeparator)
	}
	return !strings.HasPrefix(cleanPath, prefix)
}

// LoadOrCreate returns the active DeviceKey, atomically creating generation 1 if missing.
func (s *DeviceKeyStore) LoadOrCreate() (*DeviceKey, error) {
	if err := s.ensureDirectory(); err != nil {
		return nil, err
	}
	dirFD, err := s.lockDirectory(unix.LOCK_EX)
	if err != nil {
		return nil, err
	}
	defer unlockAndCloseFD(dirFD)

	key, err := s.loadUnlocked(dirFD)
	if err == nil {
		return key, nil
	}
	if !errors.Is(err, ErrKeyMissing) {
		return nil, err
	}
	var raw [DeviceKeyLength]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return nil, ErrKeyRandomUnavailable
	}
	created := &DeviceKey{
		generation: 1,
		bytes:      raw,
	}
	if err := s.publish(dirFD, created, false); err != nil {
		return nil, err
	}
	if err := fsyncFD(dirFD); err != nil {
		return nil, ErrKeyIO
	}
	return s.loadUnlocked(dirFD)
}

// Load reads the existing active DeviceKey under an exclusive directory flock.
func (s *DeviceKeyStore) Load() (*DeviceKey, error) {
	if err := s.validateDirectory(); err != nil {
		return nil, err
	}
	dirFD, err := s.lockDirectory(unix.LOCK_EX)
	if err != nil {
		return nil, err
	}
	defer unlockAndCloseFD(dirFD)
	return s.loadUnlocked(dirFD)
}

// TryLoad reads the existing active DeviceKey using a non-blocking shared flock.
func (s *DeviceKeyStore) TryLoad() (*DeviceKey, error) {
	if err := s.validateDirectory(); err != nil {
		return nil, err
	}
	dirFD, err := s.lockDirectory(unix.LOCK_SH | unix.LOCK_NB)
	if err != nil {
		return nil, err
	}
	defer unlockAndCloseFD(dirFD)
	return s.loadUnlocked(dirFD)
}

// Rotate atomically replaces active.key with a fresh 32-byte key at generation+1.
func (s *DeviceKeyStore) Rotate() (*DeviceKey, error) {
	if err := s.validateDirectory(); err != nil {
		return nil, err
	}
	dirFD, err := s.lockDirectory(unix.LOCK_EX)
	if err != nil {
		return nil, err
	}
	defer unlockAndCloseFD(dirFD)

	current, err := s.loadUnlocked(dirFD)
	if err != nil {
		return nil, err
	}
	if current.generation == math.MaxUint64 {
		return nil, ErrKeyGenerationOverflow
	}
	var raw [DeviceKeyLength]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return nil, ErrKeyRandomUnavailable
	}
	next := &DeviceKey{
		generation: current.generation + 1,
		bytes:      raw,
	}
	if err := s.publish(dirFD, next, true); err != nil {
		return nil, err
	}
	if err := fsyncFD(dirFD); err != nil {
		return nil, ErrKeyIO
	}
	return s.loadUnlocked(dirFD)
}

func (s *DeviceKeyStore) ensureDirectory() error {
	var st unix.Stat_t
	err := lstatNoEINTR(s.directory, &st)
	if err == nil {
		return s.validateDirectoryStat(&st)
	}
	if !errors.Is(err, unix.ENOENT) {
		return ErrKeyIO
	}
	if err := unix.Mkdir(s.directory, 0o700); err != nil && !errors.Is(err, unix.EEXIST) {
		return ErrKeyIO
	}
	return s.validateDirectory()
}

func (s *DeviceKeyStore) validateDirectory() error {
	var st unix.Stat_t
	if err := lstatNoEINTR(s.directory, &st); err != nil {
		if errors.Is(err, unix.ENOENT) {
			return ErrKeyMissing
		}
		return ErrKeyIO
	}
	return s.validateDirectoryStat(&st)
}

func (s *DeviceKeyStore) validateDirectoryStat(st *unix.Stat_t) error {
	if st.Mode&unix.S_IFMT != unix.S_IFDIR {
		return ErrKeyInvalidType
	}
	if st.Uid != uint32(os.Geteuid()) {
		return ErrKeyWrongOwner
	}
	if st.Mode&0o7777 != 0o700 {
		return ErrKeyWrongPermissions
	}
	return nil
}

func (s *DeviceKeyStore) lockDirectory(how int) (int, error) {
	fd, err := openNoEINTR(s.directory, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		if errors.Is(err, unix.ENOENT) {
			return -1, ErrKeyMissing
		}
		if errors.Is(err, unix.ELOOP) || errors.Is(err, unix.ENOTDIR) {
			return -1, ErrKeyInvalidType
		}
		return -1, ErrKeyIO
	}
	var st unix.Stat_t
	if err := fstatNoEINTR(fd, &st); err != nil {
		_ = unix.Close(fd)
		return -1, ErrKeyIO
	}
	if err := s.validateDirectoryStat(&st); err != nil {
		_ = unix.Close(fd)
		return -1, err
	}
	for {
		err = unix.Flock(fd, how)
		if !errors.Is(err, unix.EINTR) {
			break
		}
	}
	if err != nil {
		_ = unix.Close(fd)
		return -1, ErrKeyIO
	}
	return fd, nil
}

func (s *DeviceKeyStore) loadUnlocked(dirFD int) (*DeviceKey, error) {
	var before unix.Stat_t
	if err := fstatatNoEINTR(dirFD, ActiveKeyFilename, &before, unix.AT_SYMLINK_NOFOLLOW); err != nil {
		if errors.Is(err, unix.ENOENT) {
			return nil, ErrKeyMissing
		}
		return nil, ErrKeyIO
	}
	if before.Mode&unix.S_IFMT != unix.S_IFREG {
		return nil, ErrKeyInvalidType
	}
	if before.Uid != uint32(os.Geteuid()) {
		return nil, ErrKeyWrongOwner
	}
	if before.Mode&0o7777 != 0o600 {
		return nil, ErrKeyWrongPermissions
	}

	fd, err := openatNoEINTR(dirFD, ActiveKeyFilename, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
	if err != nil {
		if errors.Is(err, unix.ELOOP) {
			return nil, ErrKeyInvalidType
		}
		return nil, ErrKeyIO
	}
	defer unix.Close(fd)

	var opened unix.Stat_t
	if err := fstatNoEINTR(fd, &opened); err != nil {
		return nil, ErrKeyIO
	}
	if opened.Mode&unix.S_IFMT != unix.S_IFREG || before.Dev != opened.Dev || before.Ino != opened.Ino {
		return nil, ErrKeyIdentityChanged
	}
	if opened.Uid != uint32(os.Geteuid()) {
		return nil, ErrKeyWrongOwner
	}
	if opened.Mode&0o7777 != 0o600 {
		return nil, ErrKeyWrongPermissions
	}

	var buf [DeviceKeyFileLength + 1]byte
	total := 0
	for total < len(buf) {
		n, err := readNoEINTR(fd, buf[total:])
		if err != nil {
			return nil, ErrKeyIO
		}
		if n == 0 {
			break
		}
		total += n
	}
	if total != DeviceKeyFileLength || string(buf[:len(DeviceKeyMagic)]) != DeviceKeyMagic {
		return nil, ErrKeyCorrupt
	}
	gen := binary.BigEndian.Uint64(buf[len(DeviceKeyMagic) : len(DeviceKeyMagic)+8])
	if gen == 0 {
		return nil, ErrKeyCorrupt
	}
	var raw [DeviceKeyLength]byte
	copy(raw[:], buf[len(DeviceKeyMagic)+8:DeviceKeyFileLength])
	return &DeviceKey{
		generation: gen,
		bytes:      raw,
	}, nil
}

func (s *DeviceKeyStore) publish(dirFD int, key *DeviceKey, replace bool) error {
	if !replace {
		var st unix.Stat_t
		if err := fstatatNoEINTR(dirFD, ActiveKeyFilename, &st, unix.AT_SYMLINK_NOFOLLOW); err == nil {
			return ErrKeyAlreadyExists
		} else if !errors.Is(err, unix.ENOENT) {
			return ErrKeyIO
		}
	}

	var encoded [DeviceKeyFileLength]byte
	copy(encoded[:len(DeviceKeyMagic)], DeviceKeyMagic)
	binary.BigEndian.PutUint64(encoded[len(DeviceKeyMagic):len(DeviceKeyMagic)+8], key.generation)
	copy(encoded[len(DeviceKeyMagic)+8:], key.bytes[:])

	var suffix [8]byte
	for attempt := range keyCreateAttempts {
		if _, err := rand.Read(suffix[:]); err != nil {
			return ErrKeyRandomUnavailable
		}
		name := fmt.Sprintf(".active.key.tmp-%d-%s", attempt, hex.EncodeToString(suffix[:]))
		fd, err := openatNoEINTR(dirFD, name, unix.O_WRONLY|unix.O_CREAT|unix.O_EXCL|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0o600)
		if err != nil {
			if errors.Is(err, unix.EEXIST) {
				continue
			}
			return ErrKeyIO
		}

		pubErr := func() error {
			// Enforce exact 0600 regardless of process umask.
			if err := fchmodNoEINTR(fd, 0o600); err != nil {
				_ = unix.Close(fd)
				return ErrKeyIO
			}
			if err := writeAllFD(fd, encoded[:]); err != nil {
				_ = unix.Close(fd)
				return ErrKeyIO
			}
			if err := fsyncFD(fd); err != nil {
				_ = unix.Close(fd)
				return ErrKeyIO
			}
			if err := unix.Close(fd); err != nil {
				return ErrKeyIO
			}
			if !replace {
				if err := renameat2NoEINTR(dirFD, name, dirFD, ActiveKeyFilename, unix.RENAME_NOREPLACE); err != nil {
					if errors.Is(err, unix.EEXIST) {
						return ErrKeyAlreadyExists
					}
					return ErrKeyIO
				}
			} else {
				if err := renameatNoEINTR(dirFD, name, dirFD, ActiveKeyFilename); err != nil {
					return ErrKeyIO
				}
			}
			return nil
		}()
		if pubErr != nil {
			_ = unix.Unlinkat(dirFD, name, 0)
			return pubErr
		}
		return nil
	}
	return ErrKeyCreateCollision
}

func unlockAndCloseFD(fd int) {
	if fd < 0 {
		return
	}
	for {
		err := unix.Flock(fd, unix.LOCK_UN)
		if !errors.Is(err, unix.EINTR) {
			break
		}
	}
	_ = unix.Close(fd)
}
