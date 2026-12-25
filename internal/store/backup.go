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
//   - Rejects symlinked ancestors, non-0700 or non-euid backup root/subdirs,
//     non-0600 or non-euid manifest/files, symlinks, `..`, duplicate paths,
//     excluded paths (keys/, backups/, .staging-*, .*.tmp, *.sock, -wal/-shm),
//     missing files, and extra files/dirs not in manifest.json.
//   - Opens manifest.json and every regular file via O_NOFOLLOW with pre/post
//     identity checks, re-hashes SHA-256, and verifies sizes match manifest.json.
//   - Opens store/evertrace.sqlite via `file:<url>?immutable=1`
//     (OPEN_READONLY|OPEN_URI|OPEN_NOFOLLOW) and asserts ZERO -wal/-shm sidecars
//     were created, schema is valid, store_meta matches manifest, search_docs ==
//     search_fts_docsize, and PRAGMA quick_check == "ok".
func VerifyBackup(backupDir string, opts VerifyBackupOptions) (*BackupManifest, error) {
	ensureFTS5Registered()

	euid := uint32(os.Geteuid())
	rootFD, rootSt, err := openPrivateBackupRoot(backupDir)
	if err != nil {
		return nil, err
	}
	defer unix.Close(rootFD)
	rootID := security.FileIdentityFromStat(&rootSt)

	rawManifest, manifestID, err := readPrivateBackupManifestAt(rootFD, euid)
	if err != nil {
		return nil, err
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

	// Walk actual directory tree via pinned fds (max depth 256, zero symlinks,
	// owned 0700 dirs, owned 0600 regular files, zero extra files/dirs).
	actualFiles := make(map[string]struct{}, len(manifest.Files))
	var dbFileID security.FileIdentity
	var hasDBFileID bool
	var walk func(dirFD int, rel string, depth int) error
	walk = func(dirFD int, rel string, depth int) error {
		if depth > BackupMaxDirDepth {
			return fmt.Errorf("%w: backup directory depth exceeds %d", ErrBackupCorrupt, BackupMaxDirDepth)
		}
		names, err := readDirNamesNoFollow(dirFD)
		if err != nil {
			return fmt.Errorf("%w: readdir %q: %v", ErrBackupCorrupt, rel, err)
		}
		for _, name := range names {
			childRel := name
			if rel != "" {
				childRel = rel + "/" + name
			}
			var st unix.Stat_t
			if err := restoreFstatatNoEINTR(dirFD, name, &st, unix.AT_SYMLINK_NOFOLLOW); err != nil {
				return fmt.Errorf("%w: lstat %q: %v", ErrBackupCorrupt, childRel, err)
			}
			switch st.Mode & unix.S_IFMT {
			case unix.S_IFDIR:
				if _, ok := expectedDirs[childRel]; !ok {
					return fmt.Errorf("%w: unexpected directory %q in backup", ErrBackupCorrupt, childRel)
				}
				if err := validatePrivateBackupDirStat(&st, euid, childRel); err != nil {
					return err
				}
				childID := security.FileIdentityFromStat(&st)
				childFD, err := restoreOpenatNoEINTR(
					dirFD, name, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0,
				)
				if err != nil {
					return fmt.Errorf("%w (%w): open dir %q: %v", ErrBackupCorrupt, ErrUnsafePath, childRel, err)
				}
				var openSt unix.Stat_t
				if err := restoreFstatNoEINTR(childFD, &openSt); err != nil {
					_ = unix.Close(childFD)
					return fmt.Errorf("%w: fstat dir %q: %v", ErrBackupCorrupt, childRel, err)
				}
				if err := validatePrivateBackupDirStat(&openSt, euid, childRel); err != nil {
					_ = unix.Close(childFD)
					return err
				}
				if !security.FileIdentityFromStat(&openSt).SameFile(childID) {
					_ = unix.Close(childFD)
					return fmt.Errorf("%w (%w): dir %q changed during open", ErrBackupCorrupt, ErrUnsafePath, childRel)
				}
				walkErr := walk(childFD, childRel, depth+1)
				var afterSt, entSt unix.Stat_t
				afterErr := restoreFstatNoEINTR(childFD, &afterSt)
				entErr := restoreFstatatNoEINTR(dirFD, name, &entSt, unix.AT_SYMLINK_NOFOLLOW)
				_ = unix.Close(childFD)
				if walkErr != nil {
					return walkErr
				}
				if afterErr != nil || entErr != nil ||
					validatePrivateBackupDirStat(&afterSt, euid, childRel) != nil ||
					validatePrivateBackupDirStat(&entSt, euid, childRel) != nil ||
					!security.FileIdentityFromStat(&afterSt).SameFile(childID) ||
					!security.FileIdentityFromStat(&entSt).SameFile(childID) {
					return fmt.Errorf("%w (%w): dir %q changed during verify", ErrBackupCorrupt, ErrUnsafePath, childRel)
				}
			case unix.S_IFREG:
				if err := validatePrivateBackupFileStat(&st, euid, childRel); err != nil {
					return err
				}
				fileID := security.FileIdentityFromStat(&st)
				if childRel == BackupManifestFileName {
					if !fileID.SameStamp(manifestID) {
						return fmt.Errorf("%w (%w): manifest.json changed during verify", ErrBackupCorrupt, ErrUnsafePath)
					}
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
				keepBytes := childRel == RuntimeSnapshotRelPath && opts.ValidateRuntimeSnapshot != nil
				sumHex, raw, err := hashFileNoFollowAt(dirFD, name, childRel, fileID, euid, keepBytes)
				if err != nil {
					return err
				}
				if sumHex != expected.SHA256 {
					return fmt.Errorf("%w: sha256 mismatch for %q", ErrBackupCorrupt, childRel)
				}
				if keepBytes {
					if err := opts.ValidateRuntimeSnapshot(raw); err != nil {
						return fmt.Errorf("%w: invalid runtime snapshot: %v", ErrBackupCorrupt, err)
					}
				}
				if childRel == dbRel {
					dbFileID = fileID
					hasDBFileID = true
				}
				actualFiles[childRel] = struct{}{}
			default:
				return fmt.Errorf(
					"%w (%w): unsupported file type (e.g. symlink/fifo) at %q",
					ErrBackupCorrupt, ErrUnsafePath, childRel,
				)
			}
		}
		return nil
	}
	if err := walk(rootFD, "", 0); err != nil {
		return nil, err
	}
	if len(actualFiles) != len(expectedFiles) {
		return nil, fmt.Errorf("%w: backup missing files (found %d, manifest lists %d)",
			ErrBackupCorrupt, len(actualFiles), len(expectedFiles))
	}

	// Pin store/ dir via rootFD and assert zero -wal/-shm sidecars before and after ?immutable=1.
	storeFD, err := restoreOpenatNoEINTR(
		rootFD, storeSubdirName, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0,
	)
	if err != nil {
		return nil, fmt.Errorf("%w (%w): open backup store dir: %v", ErrBackupCorrupt, ErrUnsafePath, err)
	}
	defer unix.Close(storeFD)
	var storeSt unix.Stat_t
	if err := restoreFstatNoEINTR(storeFD, &storeSt); err != nil {
		return nil, fmt.Errorf("%w: fstat backup store dir: %v", ErrBackupCorrupt, err)
	}
	if err := validatePrivateBackupDirStat(&storeSt, euid, storeSubdirName); err != nil {
		return nil, err
	}
	for _, suffix := range []string{"-wal", "-shm"} {
		var sideSt unix.Stat_t
		if err := restoreFstatatNoEINTR(storeFD, dbFileName+suffix, &sideSt, unix.AT_SYMLINK_NOFOLLOW); !errors.Is(err, unix.ENOENT) {
			return nil, fmt.Errorf("%w: backup contains sidecar %s%s", ErrBackupCorrupt, dbFileName, suffix)
		}
	}

	dbAbs := filepath.Join(backupDir, storeSubdirName, dbFileName)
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

	// Confirm opening with ?immutable=1 created ZERO -wal or -shm files and identities stayed intact.
	for _, suffix := range []string{"-wal", "-shm"} {
		var sideSt unix.Stat_t
		if err := restoreFstatatNoEINTR(storeFD, dbFileName+suffix, &sideSt, unix.AT_SYMLINK_NOFOLLOW); !errors.Is(err, unix.ENOENT) {
			return nil, fmt.Errorf("%w: immutable verify created sidecar %s%s", ErrBackupCorrupt, dbFileName, suffix)
		}
	}
	if err := revalidatePrivateBackupRoot(backupDir, rootFD, rootID, euid); err != nil {
		return nil, err
	}
	var mAfterSt unix.Stat_t
	if err := restoreFstatatNoEINTR(rootFD, BackupManifestFileName, &mAfterSt, unix.AT_SYMLINK_NOFOLLOW); err != nil ||
		validatePrivateBackupFileStat(&mAfterSt, euid, BackupManifestFileName) != nil ||
		!security.FileIdentityFromStat(&mAfterSt).SameStamp(manifestID) {
		return nil, fmt.Errorf("%w (%w): manifest.json changed during verify", ErrBackupCorrupt, ErrUnsafePath)
	}
	if hasDBFileID {
		var dbAfterSt unix.Stat_t
		if err := restoreFstatatNoEINTR(storeFD, dbFileName, &dbAfterSt, unix.AT_SYMLINK_NOFOLLOW); err != nil ||
			validatePrivateBackupFileStat(&dbAfterSt, euid, dbRel) != nil ||
			!security.FileIdentityFromStat(&dbAfterSt).SameStamp(dbFileID) {
			return nil, fmt.Errorf("%w (%w): backup db changed during verify", ErrBackupCorrupt, ErrUnsafePath)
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

func validatePrivateBackupDirStat(st *unix.Stat_t, euid uint32, displayPath string) error {
	if st.Mode&unix.S_IFMT != unix.S_IFDIR {
		return fmt.Errorf("%w (%w): backup dir %q is not a directory", ErrBackupCorrupt, ErrUnsafePath, displayPath)
	}
	if st.Uid != euid || st.Mode&0o7777 != 0o700 {
		return fmt.Errorf(
			"%w (%w): backup dir %q must be owned 0700 (owner=%d mode=%#o)",
			ErrBackupCorrupt, ErrUnsafePath, displayPath, st.Uid, st.Mode&0o7777,
		)
	}
	return nil
}

func validatePrivateBackupFileStat(st *unix.Stat_t, euid uint32, displayPath string) error {
	if st.Mode&unix.S_IFMT != unix.S_IFREG {
		return fmt.Errorf("%w (%w): backup file %q is not a regular file", ErrBackupCorrupt, ErrUnsafePath, displayPath)
	}
	if st.Uid != euid || st.Mode&0o7777 != 0o600 {
		return fmt.Errorf(
			"%w (%w): backup file %q must be owned 0600 (owner=%d mode=%#o)",
			ErrBackupCorrupt, ErrUnsafePath, displayPath, st.Uid, st.Mode&0o7777,
		)
	}
	return nil
}

func openPrivateBackupRoot(dir string) (int, unix.Stat_t, error) {
	parts, err := security.ValidateLexicalAbsolutePath(dir)
	if err != nil || len(parts) == 0 {
		return -1, unix.Stat_t{}, fmt.Errorf("%w (%w): invalid backup dir %q", ErrBackupCorrupt, ErrUnsafePath, dir)
	}
	curFD, err := restoreOpenatNoEINTR(
		unix.AT_FDCWD, "/", unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0,
	)
	if err != nil {
		return -1, unix.Stat_t{}, fmt.Errorf("%w (%w): open root: %v", ErrBackupCorrupt, ErrUnsafePath, err)
	}
	for _, comp := range parts {
		nextFD, err := restoreOpenatNoEINTR(
			curFD, comp, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0,
		)
		_ = unix.Close(curFD)
		if err != nil {
			return -1, unix.Stat_t{}, fmt.Errorf(
				"%w (%w): open backup ancestor %q: %w", ErrBackupCorrupt, ErrUnsafePath, comp, err,
			)
		}
		var st unix.Stat_t
		if err := restoreFstatNoEINTR(nextFD, &st); err != nil {
			_ = unix.Close(nextFD)
			return -1, unix.Stat_t{}, fmt.Errorf("%w: fstat backup ancestor %q: %v", ErrBackupCorrupt, comp, err)
		}
		if st.Mode&unix.S_IFMT != unix.S_IFDIR {
			_ = unix.Close(nextFD)
			return -1, unix.Stat_t{}, fmt.Errorf(
				"%w (%w): backup ancestor %q is not a directory", ErrBackupCorrupt, ErrUnsafePath, comp,
			)
		}
		curFD = nextFD
	}
	var st unix.Stat_t
	if err := restoreFstatNoEINTR(curFD, &st); err != nil {
		_ = unix.Close(curFD)
		return -1, unix.Stat_t{}, fmt.Errorf("%w: fstat backup dir %q: %v", ErrBackupCorrupt, dir, err)
	}
	if err := validatePrivateBackupDirStat(&st, uint32(os.Geteuid()), dir); err != nil {
		_ = unix.Close(curFD)
		return -1, unix.Stat_t{}, err
	}
	return curFD, st, nil
}

func revalidatePrivateBackupRoot(
	dir string,
	rootFD int,
	expected security.FileIdentity,
	euid uint32,
) error {
	var heldSt unix.Stat_t
	if err := restoreFstatNoEINTR(rootFD, &heldSt); err != nil {
		return fmt.Errorf("%w: fstat pinned backup root: %v", ErrBackupCorrupt, err)
	}
	if err := validatePrivateBackupDirStat(&heldSt, euid, dir); err != nil {
		return err
	}
	if !security.FileIdentityFromStat(&heldSt).SameFile(expected) {
		return fmt.Errorf("%w (%w): pinned backup root identity changed", ErrBackupCorrupt, ErrUnsafePath)
	}
	checkFD, checkSt, err := openPrivateBackupRoot(dir)
	if err != nil {
		return err
	}
	_ = unix.Close(checkFD)
	if !security.FileIdentityFromStat(&checkSt).SameFile(expected) {
		return fmt.Errorf("%w (%w): backup root replaced during verify", ErrBackupCorrupt, ErrUnsafePath)
	}
	return nil
}

func readPrivateBackupManifestAt(rootFD int, euid uint32) ([]byte, security.FileIdentity, error) {
	var preSt unix.Stat_t
	if err := restoreFstatatNoEINTR(rootFD, BackupManifestFileName, &preSt, unix.AT_SYMLINK_NOFOLLOW); err != nil {
		return nil, security.FileIdentity{}, fmt.Errorf("%w: missing manifest.json: %v", ErrBackupCorrupt, err)
	}
	if err := validatePrivateBackupFileStat(&preSt, euid, BackupManifestFileName); err != nil {
		return nil, security.FileIdentity{}, err
	}
	if preSt.Size < 0 || preSt.Size > BackupMaxManifestBytes {
		return nil, security.FileIdentity{}, fmt.Errorf("%w: invalid manifest.json size %d", ErrBackupCorrupt, preSt.Size)
	}
	preID := security.FileIdentityFromStat(&preSt)

	fd, err := restoreOpenatNoEINTR(
		rootFD, BackupManifestFileName, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC, 0,
	)
	if err != nil {
		return nil, security.FileIdentity{}, fmt.Errorf("%w (%w): open manifest.json: %v", ErrBackupCorrupt, ErrUnsafePath, err)
	}
	f := os.NewFile(uintptr(fd), BackupManifestFileName)
	defer f.Close()

	var openSt unix.Stat_t
	if err := restoreFstatNoEINTR(fd, &openSt); err != nil {
		return nil, security.FileIdentity{}, fmt.Errorf("%w: fstat manifest.json: %v", ErrBackupCorrupt, err)
	}
	if err := validatePrivateBackupFileStat(&openSt, euid, BackupManifestFileName); err != nil {
		return nil, security.FileIdentity{}, err
	}
	if !security.FileIdentityFromStat(&openSt).SameStamp(preID) {
		return nil, security.FileIdentity{}, fmt.Errorf("%w (%w): manifest.json changed on open", ErrBackupCorrupt, ErrUnsafePath)
	}
	raw, err := io.ReadAll(io.LimitReader(f, BackupMaxManifestBytes+1))
	if err != nil {
		return nil, security.FileIdentity{}, fmt.Errorf("%w: read manifest.json: %v", ErrBackupCorrupt, err)
	}
	if int64(len(raw)) > BackupMaxManifestBytes || int64(len(raw)) != preSt.Size {
		return nil, security.FileIdentity{}, fmt.Errorf("%w: manifest.json size mismatch", ErrBackupCorrupt)
	}
	var afterSt, entSt unix.Stat_t
	if err := restoreFstatNoEINTR(fd, &afterSt); err != nil {
		return nil, security.FileIdentity{}, fmt.Errorf("%w: re-fstat manifest.json: %v", ErrBackupCorrupt, err)
	}
	if err := restoreFstatatNoEINTR(rootFD, BackupManifestFileName, &entSt, unix.AT_SYMLINK_NOFOLLOW); err != nil {
		return nil, security.FileIdentity{}, fmt.Errorf("%w: re-stat manifest.json: %v", ErrBackupCorrupt, err)
	}
	if validatePrivateBackupFileStat(&afterSt, euid, BackupManifestFileName) != nil ||
		validatePrivateBackupFileStat(&entSt, euid, BackupManifestFileName) != nil ||
		!security.FileIdentityFromStat(&afterSt).SameStamp(preID) ||
		!security.FileIdentityFromStat(&entSt).SameStamp(preID) {
		return nil, security.FileIdentity{}, fmt.Errorf("%w (%w): manifest.json changed during read", ErrBackupCorrupt, ErrUnsafePath)
	}
	return raw, preID, nil
}

func readDirNamesNoFollow(dirFD int) ([]string, error) {
	scanFD, err := restoreOpenatNoEINTR(
		dirFD, ".", unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0,
	)
	if err != nil {
		return nil, err
	}
	f := os.NewFile(uintptr(scanFD), "")
	defer f.Close()
	names, err := f.Readdirnames(-1)
	if err != nil {
		return nil, err
	}
	sort.Strings(names)
	return names, nil
}

func hashFileNoFollowAt(
	dirFD int,
	name string,
	relPath string,
	expectedID security.FileIdentity,
	euid uint32,
	keepBytes bool,
) (string, []byte, error) {
	fd, err := restoreOpenatNoEINTR(
		dirFD, name, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC, 0,
	)
	if err != nil {
		return "", nil, fmt.Errorf("%w (%w): open %q: %v", ErrBackupCorrupt, ErrUnsafePath, relPath, err)
	}
	f := os.NewFile(uintptr(fd), relPath)
	defer f.Close()

	var openSt unix.Stat_t
	if err := restoreFstatNoEINTR(fd, &openSt); err != nil {
		return "", nil, fmt.Errorf("%w: fstat %q: %v", ErrBackupCorrupt, relPath, err)
	}
	if err := validatePrivateBackupFileStat(&openSt, euid, relPath); err != nil {
		return "", nil, err
	}
	if !security.FileIdentityFromStat(&openSt).SameStamp(expectedID) {
		return "", nil, fmt.Errorf("%w (%w): %q changed on open", ErrBackupCorrupt, ErrUnsafePath, relPath)
	}

	var sumHex string
	var raw []byte
	if keepBytes {
		data, err := io.ReadAll(io.LimitReader(f, expectedID.Size+1))
		if err != nil {
			return "", nil, fmt.Errorf("%w: read %q: %v", ErrBackupCorrupt, relPath, err)
		}
		if int64(len(data)) != expectedID.Size {
			return "", nil, fmt.Errorf("%w: size changed while reading %q", ErrBackupCorrupt, relPath)
		}
		sum := sha256.Sum256(data)
		sumHex = hex.EncodeToString(sum[:])
		raw = data
	} else {
		h := sha256.New()
		n, err := io.Copy(h, io.LimitReader(f, expectedID.Size+1))
		if err != nil {
			return "", nil, fmt.Errorf("%w: hash %q: %v", ErrBackupCorrupt, relPath, err)
		}
		if n != expectedID.Size {
			return "", nil, fmt.Errorf("%w: size changed while hashing %q", ErrBackupCorrupt, relPath)
		}
		sumHex = hex.EncodeToString(h.Sum(nil))
	}

	var afterSt, entSt unix.Stat_t
	if err := restoreFstatNoEINTR(fd, &afterSt); err != nil {
		return "", nil, fmt.Errorf("%w: re-fstat %q: %v", ErrBackupCorrupt, relPath, err)
	}
	if err := restoreFstatatNoEINTR(dirFD, name, &entSt, unix.AT_SYMLINK_NOFOLLOW); err != nil {
		return "", nil, fmt.Errorf("%w: re-stat %q: %v", ErrBackupCorrupt, relPath, err)
	}
	if validatePrivateBackupFileStat(&afterSt, euid, relPath) != nil ||
		validatePrivateBackupFileStat(&entSt, euid, relPath) != nil ||
		!security.FileIdentityFromStat(&afterSt).SameStamp(expectedID) ||
		!security.FileIdentityFromStat(&entSt).SameStamp(expectedID) {
		return "", nil, fmt.Errorf("%w (%w): %q changed during hash", ErrBackupCorrupt, ErrUnsafePath, relPath)
	}
	return sumHex, raw, nil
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
