package store

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strings"

	"evertrace/internal/codec"
	"evertrace/internal/security"
	"github.com/google/uuid"
	"github.com/ncruces/go-sqlite3"
	"github.com/ncruces/go-sqlite3/ext/fts5"
	"golang.org/x/sys/unix"
)

const (
	BackupManifestVersion   = 4
	BackupSpaceReserveBytes = 65 * 1024 * 1024 // 65 MiB safety reserve
	BackupMaxManifestBytes  = 64 * 1024 * 1024 // 64 MiB
	BackupMaxFiles          = 100_000
	BackupMaxDirDepth       = 256
	RuntimeSnapshotRelPath  = "runtime/hook-runtime-v1.json"
	BackupManifestFileName  = "manifest.json"
)

// BackupFileEntry describes one verified regular file in manifest.json.
type BackupFileEntry struct {
	RelPath string `json:"rel_path"`
	Size    int64  `json:"size"`
	SHA256  string `json:"sha256"`
}

// BackupManifest is the v4 backup manifest serialized at `<backup>/manifest.json`.
type BackupManifest struct {
	ManifestVersion          int               `json:"manifest_version"`
	JobID                    string            `json:"job_id"`
	CreatedAtUS              int64             `json:"created_at_us"`
	StoreUUID                string            `json:"store_uuid"`
	SeqCounter               int64             `json:"seq_counter"`
	ObjectDeletionGeneration int64             `json:"object_deletion_generation"`
	ScopePurgeGeneration     int64             `json:"scope_purge_generation"`
	Files                    []BackupFileEntry `json:"files"`
}

// BackupOptions configures QuiesceForBackup / CreateBackup.
type BackupOptions struct {
	JobID string
	// SanitizeRuntimeSnapshot optionally sanitizes runtime/hook-runtime-v1.json
	// bytes in the backup copy (e.g., clearing recall_cues) without touching the
	// live file or importing internal/hostwire.
	SanitizeRuntimeSnapshot func([]byte) ([]byte, error)
	// ValidateRuntimeSnapshot optionally validates the staged runtime snapshot during VerifyBackup.
	ValidateRuntimeSnapshot func([]byte) error
	// NowUS overrides the manifest timestamp (defaults to store clock).
	NowUS int64
	// SpaceReserveBytes overrides the 65 MiB free-space reserve.
	SpaceReserveBytes int64
	// AvailableSpaceOverride allows tests to simulate low disk space cleanly.
	AvailableSpaceOverride *uint64
	// BeforeCopyFileHook is an optional test hook invoked after pre-copy stat and before reading.
	BeforeCopyFileHook func(relPath string)
}

// BackupResult summarizes a published immutable backup directory.
type BackupResult struct {
	JobID     string
	BackupDir string
	Manifest  BackupManifest
}

// CreateBackup is an alias for QuiesceForBackup.
func (s *Store) CreateBackup(ctx context.Context, opts BackupOptions) (*BackupResult, error) {
	return s.QuiesceForBackup(ctx, opts)
}

// QuiesceForBackup performs the full backup quiesce barrier:
//  1. Acquires fence.Lock() (waits for all active RO queries and pinned leases)
//     and writerMu.Lock().
//  2. Closes ALL pooled RO connections (zero hidden RO WAL snapshots!).
//  3. Runs PRAGMA wal_checkpoint(TRUNCATE). If busy != 0, returns non-fatal
//     ErrBackupWALBusy while keeping writer healthy and leaving zero staging dirs.
//  4. Closes writer connection, verifies zero -wal/-shm sidecars, checks free
//     space >= totalBytes + 65 MiB, stages files into backups/.staging-<job_id>/
//     (excluding backups/, keys/, .staging-*, .*.tmp, *.sock, -wal/-shm;
//     sanitizing runtime snapshot; enforcing pre/post TOCTOU FileIdentity checks).
//  5. Verifies the staged backup via VerifyBackup (`?immutable=1` + zero sidecars
//     + FTS parity + SHA-256 tree), then atomically renames to backups/backup-<job_id>/
//     and fsyncs backups/.
//  6. Reopens writer connection and releases fence.
func (s *Store) QuiesceForBackup(ctx context.Context, opts BackupOptions) (res *BackupResult, retErr error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if s.closed.Load() {
		return nil, ErrStoreClosed
	}
	if s.poisoned.Load() {
		return nil, ErrStoreCorrupt
	}

	jobID := opts.JobID
	if jobID == "" {
		u, err := uuid.NewV7()
		if err != nil {
			return nil, err
		}
		jobID = u.String()
	}
	if !isSafeJobID(jobID) {
		return nil, fmt.Errorf("%w: invalid backup job_id %q", ErrInvalidInput, jobID)
	}
	reserve := opts.SpaceReserveBytes
	if reserve <= 0 {
		reserve = BackupSpaceReserveBytes
	}

	// Step 1: Acquire exclusive maintenance barrier.
	s.fence.Lock()
	defer s.fence.Unlock()
	s.writerMu.Lock()
	defer s.writerMu.Unlock()

	if s.closed.Load() {
		return nil, ErrStoreClosed
	}
	if s.poisoned.Load() || s.writer == nil {
		return nil, ErrStoreCorrupt
	}
	if err := s.lock.ValidateHeld(); err != nil {
		return nil, s.poisonWriterLocked(err)
	}
	if err := s.checkDataVersionLocked(); err != nil {
		return nil, err
	}

	s.quiesced.Store(true)
	defer s.quiesced.Store(false)

	// Step 2: Drain and close ALL pooled RO connections so no internal RO
	// snapshot can hold WAL pages open.
	if err := s.closeAllIdleReaders(); err != nil {
		return nil, err
	}

	// Step 3: Attempt TRUNCATE checkpoint. If busy != 0, abort backup cleanly
	// without closing writer so the daemon stays 100% healthy!
	busy, err := checkpointWALTruncate(s.writer)
	if err != nil {
		return nil, fmt.Errorf("store: backup wal_checkpoint: %w", err)
	}
	if busy != 0 {
		return nil, ErrBackupWALBusy
	}

	// Capture authoritative store_meta before closing writer.
	meta, err := (&ReadTx{ctx: ctx, conn: s.writer, store: s}).GetStoreMeta()
	if err != nil {
		return nil, err
	}

	// Step 4: Close writer cleanly and ensure we ALWAYS reopen before returning.
	if err := s.writer.Close(); err != nil {
		s.writer = nil
		return nil, s.poisonWriterLocked(fmt.Errorf("close writer for backup: %v", err))
	}
	s.writer = nil

	defer func() {
		if !s.closed.Load() && s.writer == nil {
			if err := s.openWriterConnLocked(); err != nil {
				pErr := s.poisonWriterLocked(fmt.Errorf("reopen writer after backup: %v", err))
				res = nil
				if retErr != nil {
					retErr = fmt.Errorf("%w (during backup error: %v)", pErr, retErr)
				} else {
					retErr = pErr
				}
			}
		}
	}()

	// Verify -wal and -shm are absent or zero-length after clean quiesced close.
	for _, suffix := range []string{"-wal", "-shm"} {
		p := s.dbPath + suffix
		var st unix.Stat_t
		if err := unix.Lstat(p, &st); err == nil {
			if st.Size > 0 {
				return nil, ErrBackupWALBusy
			}
		} else if !errors.Is(err, unix.ENOENT) {
			return nil, fmt.Errorf("%w: stat sidecar %s: %v", ErrUnsafePath, suffix, err)
		}
	}

	// Scan data_dir for files to include, rejecting symlinks and capturing TOCTOU identities.
	sourceFiles, totalBytes, err := scanBackupSources(s.dataDir)
	if err != nil {
		return nil, err
	}

	// Check available disk space >= totalBytes + reserve (65 MiB).
	avail, err := availableDiskBytes(s.dataDir, opts.AvailableSpaceOverride)
	if err != nil {
		return nil, err
	}
	need := uint64(totalBytes) + uint64(reserve)
	if avail < need {
		return nil, fmt.Errorf("%w: available=%d required=%d", ErrInsufficientSpace, avail, need)
	}

	// Prepare backups/ (0700) and .staging-<job_id>/ (0700).
	backupsDir := filepath.Join(s.dataDir, "backups")
	if err := ensurePrivateDirPath(backupsDir); err != nil {
		return nil, err
	}
	stagingDir := filepath.Join(backupsDir, ".staging-"+jobID)
	finalDir := filepath.Join(backupsDir, "backup-"+jobID)
	if _, err := os.Lstat(finalDir); err == nil {
		return nil, fmt.Errorf("%w: backup %q already exists", ErrConflict, finalDir)
	}
	if err := os.Mkdir(stagingDir, 0o700); err != nil {
		return nil, fmt.Errorf("store: mkdir staging: %w", err)
	}
	if err := os.Chmod(stagingDir, 0o700); err != nil {
		_ = os.RemoveAll(stagingDir)
		return nil, err
	}
	published := false
	defer func() {
		if !published {
			_ = os.RemoveAll(stagingDir)
		}
	}()

	manifestFiles := make([]BackupFileEntry, 0, len(sourceFiles))
	for _, sf := range sourceFiles {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		if opts.BeforeCopyFileHook != nil {
			opts.BeforeCopyFileHook(sf.relPath)
		}
		entry, err := copyAndHashBackupFile(s.dataDir, stagingDir, sf, opts.SanitizeRuntimeSnapshot)
		if err != nil {
			return nil, err
		}
		manifestFiles = append(manifestFiles, entry)
	}
	sort.Slice(manifestFiles, func(i, j int) bool {
		return manifestFiles[i].RelPath < manifestFiles[j].RelPath
	})

	createdAt := opts.NowUS
	if createdAt == 0 {
		createdAt = s.nowUS()
	}
	manifest := BackupManifest{
		ManifestVersion:          BackupManifestVersion,
		JobID:                    jobID,
		CreatedAtUS:              createdAt,
		StoreUUID:                meta.StoreUUID,
		SeqCounter:               meta.SeqCounter,
		ObjectDeletionGeneration: meta.ObjectDeletionGeneration,
		ScopePurgeGeneration:     meta.ScopePurgeGeneration,
		Files:                    manifestFiles,
	}
	manifestBytes, err := codec.MarshalCanonical(manifest)
	if err != nil {
		return nil, err
	}
	if len(manifestBytes) > BackupMaxManifestBytes {
		return nil, fmt.Errorf("%w: manifest exceeds 64 MiB limit", ErrBackupCorrupt)
	}
	if err := writePrivateFileSynced(filepath.Join(stagingDir, BackupManifestFileName), manifestBytes); err != nil {
		return nil, err
	}

	// Step 5: Verify staged backup end-to-end (incl. ?immutable=1 zero sidecars).
	if _, err := VerifyBackup(stagingDir, VerifyBackupOptions{
		ValidateRuntimeSnapshot: opts.ValidateRuntimeSnapshot,
	}); err != nil {
		return nil, err
	}

	// Atomic publish: rename .staging-<job_id> -> backup-<job_id> + fsync backups/.
	if err := os.Rename(stagingDir, finalDir); err != nil {
		return nil, fmt.Errorf("store: publish backup: %w", err)
	}
	published = true
	if err := fsyncDirPath(backupsDir); err != nil {
		return nil, err
	}

	// Reopen writer explicitly before returning so any reopen failure is surfaced immediately.
	if err := s.openWriterConnLocked(); err != nil {
		return nil, s.poisonWriterLocked(fmt.Errorf("reopen writer after backup: %v", err))
	}

	return &BackupResult{
		JobID:     jobID,
		BackupDir: finalDir,
		Manifest:  manifest,
	}, nil
}

// VerifyBackupOptions configures VerifyBackup.
type VerifyBackupOptions struct {
	ValidateRuntimeSnapshot func([]byte) error
}

// VerifyBackup performs full immutable verification of a backup directory:
//   - Rejects symlinks, `..`, duplicate paths, excluded paths (keys/, backups/,
//     .staging-*, .*.tmp, *.sock, -wal/-shm), missing files, and extra files/dirs
//     not in manifest.json.
//   - Re-hashes every regular file SHA-256 and verifies size matches manifest.json.
//   - Opens store/evertrace.sqlite via `file:<url>?immutable=1`
//     (OPEN_READONLY|OPEN_URI|OPEN_NOFOLLOW) and asserts ZERO -wal/-shm sidecars
//     were created, schema is valid, store_meta matches manifest, search_docs ==
//     search_fts_docsize, and PRAGMA quick_check == "ok".
func VerifyBackup(backupDir string, opts VerifyBackupOptions) (*BackupManifest, error) {
	ensureFTS5Registered()

	cleanDir := filepath.Clean(backupDir)
	var dirSt unix.Stat_t
	if err := unix.Lstat(cleanDir, &dirSt); err != nil {
		return nil, fmt.Errorf("%w: lstat backup dir: %v", ErrBackupCorrupt, err)
	}
	if dirSt.Mode&unix.S_IFMT != unix.S_IFDIR {
		return nil, fmt.Errorf("%w: backup path is not a directory", ErrBackupCorrupt)
	}

	manifestPath := filepath.Join(cleanDir, BackupManifestFileName)
	var mSt unix.Stat_t
	if err := unix.Lstat(manifestPath, &mSt); err != nil {
		return nil, fmt.Errorf("%w: missing manifest.json: %v", ErrBackupCorrupt, err)
	}
	if mSt.Mode&unix.S_IFMT != unix.S_IFREG || mSt.Size > BackupMaxManifestBytes {
		return nil, fmt.Errorf("%w: invalid manifest.json type or size", ErrBackupCorrupt)
	}
	rawManifest, err := os.ReadFile(manifestPath)
	if err != nil {
		return nil, fmt.Errorf("%w: read manifest.json: %v", ErrBackupCorrupt, err)
	}
	var manifest BackupManifest
	if err := codec.UnmarshalStrict(rawManifest, &manifest); err != nil {
		return nil, fmt.Errorf("%w: parse manifest.json: %v", ErrBackupCorrupt, err)
	}
	if manifest.ManifestVersion != BackupManifestVersion || len(manifest.Files) > BackupMaxFiles {
		return nil, fmt.Errorf("%w: unsupported manifest version=%d or file count=%d",
			ErrBackupCorrupt, manifest.ManifestVersion, len(manifest.Files))
	}

	// Validate manifest entries and build expected sets.
	expectedFiles := make(map[string]BackupFileEntry, len(manifest.Files))
	expectedDirs := make(map[string]struct{})
	for _, entry := range manifest.Files {
		if err := validateBackupRelPath(entry.RelPath); err != nil {
			return nil, fmt.Errorf("%w: %v", ErrBackupCorrupt, err)
		}
		if isExcludedBackupPath(entry.RelPath) {
			return nil, fmt.Errorf("%w: manifest includes forbidden path %q", ErrBackupCorrupt, entry.RelPath)
		}
		if _, dup := expectedFiles[entry.RelPath]; dup {
			return nil, fmt.Errorf("%w: duplicate manifest path %q", ErrBackupCorrupt, entry.RelPath)
		}
		expectedFiles[entry.RelPath] = entry
		for dir := path.Dir(entry.RelPath); dir != "." && dir != "/"; dir = path.Dir(dir) {
			expectedDirs[dir] = struct{}{}
		}
	}
	dbRel := path.Join(storeSubdirName, dbFileName)
	if _, ok := expectedFiles[dbRel]; !ok {
		return nil, fmt.Errorf("%w: manifest missing %s", ErrBackupCorrupt, dbRel)
	}

	// Walk actual directory tree (max depth 256, zero symlinks, zero extra files/dirs).
	actualFiles := make(map[string]struct{}, len(manifest.Files))
	var walk func(rel string, depth int) error
	walk = func(rel string, depth int) error {
		if depth > BackupMaxDirDepth {
			return fmt.Errorf("%w: backup directory depth exceeds %d", ErrBackupCorrupt, BackupMaxDirDepth)
		}
		abs := cleanDir
		if rel != "" {
			abs = filepath.Join(cleanDir, filepath.FromSlash(rel))
		}
		entries, err := os.ReadDir(abs)
		if err != nil {
			return fmt.Errorf("%w: readdir %q: %v", ErrBackupCorrupt, rel, err)
		}
		for _, de := range entries {
			name := de.Name()
			childRel := name
			if rel != "" {
				childRel = rel + "/" + name
			}
			childAbs := filepath.Join(abs, name)
			var st unix.Stat_t
			if err := unix.Lstat(childAbs, &st); err != nil {
				return fmt.Errorf("%w: lstat %q: %v", ErrBackupCorrupt, childRel, err)
			}
			switch st.Mode & unix.S_IFMT {
			case unix.S_IFDIR:
				if _, ok := expectedDirs[childRel]; !ok {
					return fmt.Errorf("%w: unexpected directory %q in backup", ErrBackupCorrupt, childRel)
				}
				if err := walk(childRel, depth+1); err != nil {
					return err
				}
			case unix.S_IFREG:
				if childRel == BackupManifestFileName {
					continue
				}
				if isExcludedBackupPath(childRel) {
					return fmt.Errorf("%w: forbidden file %q in backup", ErrBackupCorrupt, childRel)
				}
				expected, ok := expectedFiles[childRel]
				if !ok {
					return fmt.Errorf("%w: unexpected extra file %q in backup", ErrBackupCorrupt, childRel)
				}
				if st.Size != expected.Size {
					return fmt.Errorf("%w: size mismatch for %q: got=%d want=%d",
						ErrBackupCorrupt, childRel, st.Size, expected.Size)
				}
				sumHex, raw, err := hashFileNoFollow(childAbs, childRel == RuntimeSnapshotRelPath && opts.ValidateRuntimeSnapshot != nil)
				if err != nil {
					return fmt.Errorf("%w: hash %q: %v", ErrBackupCorrupt, childRel, err)
				}
				if sumHex != expected.SHA256 {
					return fmt.Errorf("%w: sha256 mismatch for %q", ErrBackupCorrupt, childRel)
				}
				if childRel == RuntimeSnapshotRelPath && opts.ValidateRuntimeSnapshot != nil {
					if err := opts.ValidateRuntimeSnapshot(raw); err != nil {
						return fmt.Errorf("%w: invalid runtime snapshot: %v", ErrBackupCorrupt, err)
					}
				}
				actualFiles[childRel] = struct{}{}
			default:
				return fmt.Errorf("%w: unsupported file type (e.g. symlink/fifo) at %q", ErrBackupCorrupt, childRel)
			}
		}
		return nil
	}
	if err := walk("", 0); err != nil {
		return nil, err
	}
	if len(actualFiles) != len(expectedFiles) {
		return nil, fmt.Errorf("%w: backup missing files (found %d, manifest lists %d)",
			ErrBackupCorrupt, len(actualFiles), len(expectedFiles))
	}

	// Open backup SQLite with ?immutable=1 and assert zero -wal/-shm sidecars.
	dbAbs := filepath.Join(cleanDir, storeSubdirName, dbFileName)
	for _, suffix := range []string{"-wal", "-shm"} {
		if _, err := os.Lstat(dbAbs + suffix); !errors.Is(err, os.ErrNotExist) {
			return nil, fmt.Errorf("%w: backup contains sidecar %s%s", ErrBackupCorrupt, dbFileName, suffix)
		}
	}

	uri := (&url.URL{Scheme: "file", Path: dbAbs, RawQuery: "immutable=1"}).String()
	conn, err := sqlite3.OpenFlags(uri, sqlite3.OPEN_READONLY|sqlite3.OPEN_URI|sqlite3.OPEN_NOFOLLOW)
	if err != nil {
		return nil, fmt.Errorf("%w: open immutable backup sqlite: %v", ErrBackupCorrupt, err)
	}
	verifyErr := verifyImmutableBackupDB(conn, &manifest)
	closeErr := conn.Close()
	if verifyErr != nil {
		return nil, verifyErr
	}
	if closeErr != nil {
		return nil, fmt.Errorf("%w: close immutable backup sqlite: %v", ErrBackupCorrupt, closeErr)
	}

	// Confirm opening with ?immutable=1 created ZERO -wal or -shm files!
	for _, suffix := range []string{"-wal", "-shm"} {
		if _, err := os.Lstat(dbAbs + suffix); !errors.Is(err, os.ErrNotExist) {
			return nil, fmt.Errorf("%w: immutable verify created sidecar %s%s", ErrBackupCorrupt, dbFileName, suffix)
		}
	}
	return &manifest, nil
}

func verifyImmutableBackupDB(conn *sqlite3.Conn, manifest *BackupManifest) error {
	if err := fts5.Register(conn); err != nil {
		return fmt.Errorf("%w: register fts5 on immutable backup: %v", ErrBackupCorrupt, err)
	}
	appID, err := queryPragmaInt64(conn, `PRAGMA application_id`)
	if err != nil || appID != ApplicationID {
		return fmt.Errorf("%w: backup application_id mismatch (got=0x%x err=%v)", ErrBackupCorrupt, appID, err)
	}
	userVer, err := queryPragmaInt64(conn, `PRAGMA user_version`)
	if err != nil || userVer != UserVersion {
		return fmt.Errorf("%w: backup user_version mismatch (got=%d err=%v)", ErrBackupCorrupt, userVer, err)
	}
	if err := validatePhysicalSchema(conn); err != nil {
		return fmt.Errorf("%w: %v", ErrBackupCorrupt, err)
	}

	meta, err := (&ReadTx{conn: conn}).GetStoreMeta()
	if err != nil {
		return fmt.Errorf("%w: read backup store_meta: %v", ErrBackupCorrupt, err)
	}
	if meta.StoreUUID != manifest.StoreUUID ||
		meta.SeqCounter != manifest.SeqCounter ||
		meta.ObjectDeletionGeneration != manifest.ObjectDeletionGeneration ||
		meta.ScopePurgeGeneration != manifest.ScopePurgeGeneration {
		return fmt.Errorf("%w: backup store_meta mismatches manifest", ErrBackupCorrupt)
	}

	docsCnt, ftsCnt, ok, err := checkFTSParityConn(conn)
	if err != nil || !ok {
		return fmt.Errorf("%w: backup FTS parity mismatch docs=%d fts=%d err=%v", ErrBackupCorrupt, docsCnt, ftsCnt, err)
	}

	qc, err := queryPragmaText(conn, `PRAGMA quick_check`)
	if err != nil || strings.ToLower(qc) != "ok" {
		return fmt.Errorf("%w: backup quick_check=%q err=%v", ErrBackupCorrupt, qc, err)
	}
	return nil
}

type backupSourceFile struct {
	relPath  string
	absPath  string
	identity security.FileIdentity
}

func scanBackupSources(dataDir string) ([]backupSourceFile, int64, error) {
	var files []backupSourceFile
	var totalBytes int64

	var walk func(rel string, depth int) error
	walk = func(rel string, depth int) error {
		if depth > BackupMaxDirDepth {
			return fmt.Errorf("%w: source depth exceeds %d", ErrUnsafePath, BackupMaxDirDepth)
		}
		abs := dataDir
		if rel != "" {
			abs = filepath.Join(dataDir, filepath.FromSlash(rel))
		}
		entries, err := os.ReadDir(abs)
		if err != nil {
			if rel != "" && (errors.Is(err, os.ErrNotExist) || errors.Is(err, unix.ENOENT)) {
				return nil
			}
			return err
		}
		for _, de := range entries {
			name := de.Name()
			childRel := name
			if rel != "" {
				childRel = rel + "/" + name
			}
			if isExcludedBackupPath(childRel) {
				continue
			}
			childAbs := filepath.Join(abs, name)
			var st unix.Stat_t
			if err := unix.Lstat(childAbs, &st); err != nil {
				if errors.Is(err, os.ErrNotExist) || errors.Is(err, unix.ENOENT) {
					continue
				}
				return err
			}
			switch st.Mode & unix.S_IFMT {
			case unix.S_IFDIR:
				if err := walk(childRel, depth+1); err != nil {
					return err
				}
			case unix.S_IFREG:
				if len(files) >= BackupMaxFiles {
					return fmt.Errorf("%w: backup file count exceeds %d", ErrBackupCorrupt, BackupMaxFiles)
				}
				files = append(files, backupSourceFile{
					relPath:  childRel,
					absPath:  childAbs,
					identity: security.FileIdentityFromStat(&st),
				})
				totalBytes += st.Size
			case unix.S_IFSOCK:
				// Sockets are explicitly excluded from backups.
				continue
			default:
				return fmt.Errorf("%w: refusing to back up symlink or special file %q", ErrUnsafePath, childRel)
			}
		}
		return nil
	}
	if err := walk("", 0); err != nil {
		return nil, 0, err
	}
	return files, totalBytes, nil
}

func copyAndHashBackupFile(
	dataDir, stagingDir string,
	sf backupSourceFile,
	sanitizeSnapshot func([]byte) ([]byte, error),
) (BackupFileEntry, error) {
	fd, err := unix.Open(sf.absPath, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return BackupFileEntry{}, fmt.Errorf("%w: open source %q: %v", ErrUnsafePath, sf.relPath, err)
	}
	f := os.NewFile(uintptr(fd), sf.absPath)
	defer f.Close()

	var beforeSt unix.Stat_t
	if err := unix.Fstat(fd, &beforeSt); err != nil {
		return BackupFileEntry{}, err
	}
	if !security.FileIdentityFromStat(&beforeSt).SameStamp(sf.identity) {
		return BackupFileEntry{}, fmt.Errorf("%w: source file %q mutated before backup read", ErrConflict, sf.relPath)
	}

	dstPath := filepath.Join(stagingDir, filepath.FromSlash(sf.relPath))
	if err := ensurePrivateParentDirs(stagingDir, filepath.Dir(dstPath)); err != nil {
		return BackupFileEntry{}, err
	}

	var size int64
	var sum [32]byte

	if sf.relPath == RuntimeSnapshotRelPath && sanitizeSnapshot != nil {
		raw, err := io.ReadAll(f)
		if err != nil {
			return BackupFileEntry{}, err
		}
		sanitized, err := sanitizeSnapshot(raw)
		if err != nil {
			return BackupFileEntry{}, fmt.Errorf("store: sanitize runtime snapshot for backup: %w", err)
		}
		if err := writePrivateFileSynced(dstPath, sanitized); err != nil {
			return BackupFileEntry{}, err
		}
		size = int64(len(sanitized))
		sum = sha256.Sum256(sanitized)
	} else {
		dstFile, err := os.OpenFile(dstPath, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
		if err != nil {
			return BackupFileEntry{}, err
		}
		if err := dstFile.Chmod(0o600); err != nil {
			_ = dstFile.Close()
			return BackupFileEntry{}, err
		}
		h := sha256.New()
		n, copyErr := io.Copy(io.MultiWriter(dstFile, h), f)
		syncErr := dstFile.Sync()
		closeErr := dstFile.Close()
		if copyErr != nil {
			return BackupFileEntry{}, copyErr
		}
		if syncErr != nil {
			return BackupFileEntry{}, syncErr
		}
		if closeErr != nil {
			return BackupFileEntry{}, closeErr
		}
		size = n
		copy(sum[:], h.Sum(nil))
	}

	// Post-read TOCTOU identity verification on source file.
	var afterSt unix.Stat_t
	if err := unix.Lstat(sf.absPath, &afterSt); err != nil {
		return BackupFileEntry{}, err
	}
	if !security.FileIdentityFromStat(&afterSt).SameStamp(sf.identity) {
		return BackupFileEntry{}, fmt.Errorf("%w: source file %q mutated during backup copy", ErrConflict, sf.relPath)
	}
	_ = dataDir

	return BackupFileEntry{
		RelPath: sf.relPath,
		Size:    size,
		SHA256:  hex.EncodeToString(sum[:]),
	}, nil
}

func isExcludedBackupPath(rel string) bool {
	if rel == "backups" || strings.HasPrefix(rel, "backups/") {
		return true
	}
	if rel == "keys" || strings.HasPrefix(rel, "keys/") {
		return true
	}
	for _, seg := range strings.Split(rel, "/") {
		if strings.HasPrefix(seg, ".staging-") ||
			(strings.HasPrefix(seg, ".") && strings.HasSuffix(seg, ".tmp")) {
			return true
		}
	}
	base := path.Base(rel)
	if strings.HasSuffix(base, ".sock") ||
		strings.HasSuffix(base, "-wal") ||
		strings.HasSuffix(base, "-shm") {
		return true
	}
	return false
}

func validateBackupRelPath(rel string) error {
	if rel == "" || strings.HasPrefix(rel, "/") || strings.Contains(rel, "\x00") || strings.Contains(rel, `\`) {
		return fmt.Errorf("invalid backup relative path %q", rel)
	}
	parts := strings.Split(rel, "/")
	for _, p := range parts {
		if p == "" || p == "." || p == ".." {
			return fmt.Errorf("unsafe path segment in %q", rel)
		}
	}
	return nil
}

func isSafeJobID(id string) bool {
	if id == "" || len(id) > 128 {
		return false
	}
	for i := 0; i < len(id); i++ {
		c := id[i]
		ok := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '-' || c == '_'
		if !ok {
			return false
		}
	}
	return true
}

func availableDiskBytes(dir string, override *uint64) (uint64, error) {
	if override != nil {
		return *override, nil
	}
	var st unix.Statfs_t
	if err := unix.Statfs(dir, &st); err != nil {
		return 0, fmt.Errorf("store: statfs %q: %w", dir, err)
	}
	return uint64(st.Bavail) * uint64(st.Bsize), nil
}

func hashFileNoFollow(absPath string, keepBytes bool) (string, []byte, error) {
	fd, err := unix.Open(absPath, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return "", nil, err
	}
	f := os.NewFile(uintptr(fd), absPath)
	defer f.Close()

	if keepBytes {
		raw, err := io.ReadAll(f)
		if err != nil {
			return "", nil, err
		}
		sum := sha256.Sum256(raw)
		return hex.EncodeToString(sum[:]), raw, nil
	}
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", nil, err
	}
	return hex.EncodeToString(h.Sum(nil)), nil, nil
}

func ensurePrivateDirPath(dir string) error {
	euid := uint32(os.Geteuid())
	var st unix.Stat_t
	if err := unix.Lstat(dir, &st); err != nil {
		if !errors.Is(err, unix.ENOENT) {
			return err
		}
		if err := os.Mkdir(dir, 0o700); err != nil {
			return err
		}
		if err := os.Chmod(dir, 0o700); err != nil {
			return err
		}
		return fsyncDirPath(filepath.Dir(dir))
	}
	if st.Mode&unix.S_IFMT != unix.S_IFDIR || st.Uid != euid || st.Mode&0o777 != 0o700 {
		return fmt.Errorf("%w: directory %q must be owned 0700", ErrUnsafePath, dir)
	}
	return nil
}

func ensurePrivateParentDirs(root, targetDir string) error {
	rel, err := filepath.Rel(root, targetDir)
	if err != nil || rel == "." {
		return err
	}
	cur := root
	for _, seg := range strings.Split(rel, string(filepath.Separator)) {
		if seg == "" || seg == "." {
			continue
		}
		cur = filepath.Join(cur, seg)
		if err := ensurePrivateDirPath(cur); err != nil {
			return err
		}
	}
	return nil
}

func writePrivateFileSynced(path string, data []byte) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	if err := f.Chmod(0o600); err != nil {
		_ = f.Close()
		return err
	}
	if _, err := f.Write(data); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		return err
	}
	return f.Close()
}

func fsyncDirPath(dir string) error {
	fd, err := unix.Open(dir, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return err
	}
	syncErr := unix.Fsync(fd)
	closeErr := unix.Close(fd)
	if syncErr != nil {
		return syncErr
	}
	return closeErr
}
