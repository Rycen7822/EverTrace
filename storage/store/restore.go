package store

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	"evertrace/core/model"
	"evertrace/core/security"
	"github.com/google/uuid"
	"github.com/ncruces/go-sqlite3"
	"github.com/ncruces/go-sqlite3/ext/fts5"
	"golang.org/x/sys/unix"
)

const maxRestoreConfigBytes = 1 << 20

type CurrentLedger struct {
	ObjectDeletionGeneration int64
	ScopePurgeGeneration     int64
	ObjectDeletions          []ObjectDeletion
	SuppressionHashes        []SuppressionHash
	ScopePurges              []ScopePurge
}

type RestoreOfflineOptions struct {
	DataDir                 string
	BackupDir               string
	JobID                   string
	ConfigPath              string
	BackupConfigPath        string
	SanitizeRuntimeSnapshot func([]byte) ([]byte, error)
	ValidateRuntimeSnapshot func([]byte) error
	BeforeConfigSwapHook    func() error
}

type RestoreResult struct {
	JobID                   string
	DataDir                 string
	RollbackDir             string
	ImportedObjectDeletions int
	ImportedScopePurges     int
	ResetLeasedJobs         int
}

// RestoreOffline requires an exclusive SiblingWriterLock (rejecting a live daemon), replays live deletion/purge tombstones,
// and permanently preserves <parent>/<data_dir>.rollback-<job_id> on success.
func RestoreOffline(ctx context.Context, opts RestoreOfflineOptions) (*RestoreResult, error) {
	ensureFTS5Registered()
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if opts.DataDir == "" || opts.BackupDir == "" {
		return nil, fmt.Errorf("%w: restore requires data_dir and backup_dir", ErrInvalidInput)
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
		return nil, fmt.Errorf("%w: invalid restore job_id %q", ErrInvalidInput, jobID)
	}

	lock, err := AcquireSiblingWriterLock(opts.DataDir)
	if err != nil {
		return nil, err
	}
	defer lock.Close()

	activeDir := lock.DataDir()
	parentDir := filepath.Dir(activeDir)
	baseName := filepath.Base(activeDir)

	manifest, err := VerifyBackup(opts.BackupDir, VerifyBackupOptions{
		ValidateRuntimeSnapshot: opts.ValidateRuntimeSnapshot,
	})
	if err != nil {
		return nil, err
	}

	ledger, err := readLiveCurrentLedger(activeDir)
	if err != nil {
		return nil, fmt.Errorf("store: read live tombstone ledger before restore: %w", err)
	}

	var origActiveSt unix.Stat_t
	if err := security.LstatNoEINTR(activeDir, &origActiveSt); err != nil {
		return nil, fmt.Errorf("store: stat active data_dir: %w", err)
	}

	var configPlan *restoreConfigPlan
	if opts.ConfigPath != "" && opts.BackupConfigPath != "" {
		configPlan, err = prepareRestoreConfigPlan(activeDir, opts.ConfigPath, opts.BackupConfigPath)
		if err != nil {
			return nil, err
		}
		defer configPlan.Close()
	}

	candidateDir := filepath.Join(parentDir, baseName+".restore-"+jobID)
	rollbackDir := filepath.Join(parentDir, baseName+".rollback-"+jobID)
	if _, err := os.Lstat(candidateDir); err == nil {
		return nil, fmt.Errorf("%w: restore staging dir %q already exists", ErrConflict, candidateDir)
	}
	if _, err := os.Lstat(rollbackDir); err == nil {
		return nil, fmt.Errorf("%w: rollback dir %q already exists", ErrConflict, rollbackDir)
	}
	if err := os.Mkdir(candidateDir, 0o700); err != nil {
		return nil, fmt.Errorf("store: mkdir restore candidate: %w", err)
	}
	if err := os.Chmod(candidateDir, 0o700); err != nil {
		_ = os.RemoveAll(candidateDir)
		return nil, err
	}

	swapped := false
	defer func() {
		if !swapped {
			_ = os.RemoveAll(candidateDir)
		}
	}()

	backupRootFD, err := security.OpenNoEINTR(
		filepath.Clean(opts.BackupDir),
		unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC,
		0,
	)
	if err != nil {
		return nil, fmt.Errorf("%w: open backup dir: %v", ErrUnsafePath, err)
	}
	defer unix.Close(backupRootFD)

	for _, entry := range manifest.Files {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		dst := filepath.Join(candidateDir, filepath.FromSlash(entry.RelPath))
		if err := ensurePrivateParentDirs(candidateDir, filepath.Dir(dst)); err != nil {
			return nil, err
		}
		if entry.RelPath == RuntimeSnapshotRelPath && opts.SanitizeRuntimeSnapshot != nil {
			raw, err := readBackupFileNoFollow(backupRootFD, entry.RelPath)
			if err != nil {
				return nil, err
			}
			sanitized, err := opts.SanitizeRuntimeSnapshot(raw)
			if err != nil {
				return nil, fmt.Errorf("store: sanitize restored runtime snapshot: %w", err)
			}
			if err := writePrivateFileSynced(dst, sanitized); err != nil {
				return nil, err
			}
		} else {
			if err := copyBackupFilePrivateSynced(backupRootFD, entry.RelPath, dst); err != nil {
				return nil, err
			}
		}
	}

	if err := copyOptionalPrivateSubtree(filepath.Join(activeDir, "keys"), filepath.Join(candidateDir, "keys")); err != nil {
		return nil, fmt.Errorf("store: preserve live keys during restore: %w", err)
	}

	candDBPath := filepath.Join(candidateDir, storeSubdirName, dbFileName)
	importedObjDels, importedPurges, resetJobs, err := prepareCandidateDB(candDBPath, ledger, manifest)
	if err != nil {
		return nil, fmt.Errorf("%w: prepare candidate DB: %v", ErrRestoreFailed, err)
	}

	var candSt unix.Stat_t
	if err := security.LstatNoEINTR(candidateDir, &candSt); err != nil {
		return nil, err
	}

	if err := lock.ValidateHeld(); err != nil {
		return nil, err
	}
	if err := os.Rename(activeDir, rollbackDir); err != nil {
		return nil, fmt.Errorf("%w: rename active to rollback: %v", ErrRestoreFailed, err)
	}
	if err := os.Rename(candidateDir, activeDir); err != nil {
		rbErr := os.Rename(rollbackDir, activeDir)
		_ = security.FsyncDir(parentDir)
		return nil, &RestoreError{
			Cause:             fmt.Errorf("rename candidate to active: %w", err),
			RollbackDir:       rollbackDir,
			ResidualCandidate: candidateDir,
			RollbackFailed:    rbErr != nil,
		}
	}
	swapped = true
	if err := security.FsyncDir(parentDir); err != nil {
		return nil, &RestoreError{Cause: err, RollbackDir: rollbackDir}
	}
	if err := lock.RebindRestoredRoot(candSt.Dev, candSt.Ino); err != nil {
		return nil, rollbackSwappedRoot(lock, activeDir, rollbackDir, candidateDir, parentDir, origActiveSt.Dev, origActiveSt.Ino, err)
	}

	if err := verifyActiveRestoredDB(filepath.Join(activeDir, storeSubdirName, dbFileName)); err != nil {
		return nil, rollbackSwappedRoot(lock, activeDir, rollbackDir, candidateDir, parentDir, origActiveSt.Dev, origActiveSt.Ino, err)
	}

	if configPlan != nil {
		if opts.BeforeConfigSwapHook != nil {
			if hookErr := opts.BeforeConfigSwapHook(); hookErr != nil {
				return nil, rollbackSwappedRoot(
					lock, activeDir, rollbackDir, candidateDir, parentDir,
					origActiveSt.Dev, origActiveSt.Ino, hookErr,
				)
			}
		}
		if err := applyRestoreConfigSwap(configPlan); err != nil {
			return nil, rollbackSwappedRoot(
				lock, activeDir, rollbackDir, candidateDir, parentDir,
				origActiveSt.Dev, origActiveSt.Ino, err,
			)
		}
	}

	return &RestoreResult{
		JobID:                   jobID,
		DataDir:                 activeDir,
		RollbackDir:             rollbackDir,
		ImportedObjectDeletions: importedObjDels,
		ImportedScopePurges:     importedPurges,
		ResetLeasedJobs:         resetJobs,
	}, nil
}

func rollbackSwappedRoot(
	lock *SiblingWriterLock,
	activeDir, rollbackDir, candidateDir, parentDir string,
	origDev, origIno uint64,
	cause error,
) error {
	failedMove := os.Rename(activeDir, candidateDir)
	if failedMove != nil {
		return &RestoreError{
			Cause:             cause,
			RollbackDir:       rollbackDir,
			ResidualCandidate: activeDir,
			RollbackFailed:    true,
		}
	}
	rbMove := os.Rename(rollbackDir, activeDir)
	_ = security.FsyncDir(parentDir)
	if rbMove != nil {
		return &RestoreError{
			Cause:             cause,
			RollbackDir:       rollbackDir,
			ResidualCandidate: candidateDir,
			RollbackFailed:    true,
		}
	}
	rebindErr := lock.RebindRestoredRoot(origDev, origIno)
	return &RestoreError{
		Cause:             cause,
		RollbackDir:       "",
		ResidualCandidate: candidateDir,
		RollbackFailed:    rebindErr != nil,
	}
}

func readLiveCurrentLedger(activeDir string) (*CurrentLedger, error) {
	dbPath := filepath.Join(activeDir, storeSubdirName, dbFileName)
	if _, err := os.Lstat(dbPath); errors.Is(err, os.ErrNotExist) {
		return &CurrentLedger{}, nil
	}
	conn, err := sqlite3.OpenFlags(dbPath, sqlite3.OPEN_READONLY|sqlite3.OPEN_NOFOLLOW)
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	if err := applyReaderPragmas(conn); err != nil {
		return nil, err
	}

	meta, err := (&ReadTx{conn: conn}).GetStoreMeta()
	if err != nil {
		return nil, err
	}
	objDels, err := listObjectDeletionsConn(conn)
	if err != nil {
		return nil, err
	}
	suppHashes, err := listSuppressionHashesConn(conn)
	if err != nil {
		return nil, err
	}
	scopePurges, err := listScopePurgesConn(conn)
	if err != nil {
		return nil, err
	}

	return &CurrentLedger{
		ObjectDeletionGeneration: meta.ObjectDeletionGeneration,
		ScopePurgeGeneration:     meta.ScopePurgeGeneration,
		ObjectDeletions:          objDels,
		SuppressionHashes:        suppHashes,
		ScopePurges:              scopePurges,
	}, nil
}

func prepareCandidateDB(
	candDBPath string,
	ledger *CurrentLedger,
	manifest *BackupManifest,
) (importedDels, importedPurges, resetJobs int, err error) {
	conn, err := sqlite3.OpenFlags(candDBPath, sqlite3.OPEN_READWRITE|sqlite3.OPEN_NOFOLLOW)
	if err != nil {
		return 0, 0, 0, err
	}
	defer func() {
		_ = conn.Close()
	}()

	if err := applyWriterPragmas(conn); err != nil {
		return 0, 0, 0, err
	}
	if err := validatePhysicalSchema(conn); err != nil {
		return 0, 0, 0, err
	}

	if err := conn.Exec(`BEGIN IMMEDIATE`); err != nil {
		return 0, 0, 0, err
	}
	committed := false
	defer func() {
		if !committed && !conn.GetAutocommit() {
			_ = conn.Exec(`ROLLBACK`)
		}
	}()

	seq, err := bumpSeqCounter(conn)
	if err != nil {
		return 0, 0, 0, err
	}

	var liveObjDelGen, liveScopePurgeGen int64
	if ledger != nil {
		liveObjDelGen = ledger.ObjectDeletionGeneration
		for _, od := range ledger.ObjectDeletions {
			if od.DeletionGeneration > liveObjDelGen {
				liveObjDelGen = od.DeletionGeneration
			}
		}
		liveScopePurgeGen = ledger.ScopePurgeGeneration
		for _, sp := range ledger.ScopePurges {
			if sp.DeletionGeneration > liveScopePurgeGen {
				liveScopePurgeGen = sp.DeletionGeneration
			}
		}
	}
	if err := execSQL(conn, `
		UPDATE store_meta
		SET object_deletion_generation = MAX(
		        object_deletion_generation,
		        ?,
		        COALESCE((SELECT MAX(deletion_generation) FROM object_deletions), 0)
		    ),
		    scope_purge_generation = MAX(
		        scope_purge_generation,
		        ?,
		        COALESCE((SELECT MAX(deletion_generation) FROM scope_purges), 0)
		    )
		WHERE id = 1
	`, liveObjDelGen, liveScopePurgeGen); err != nil {
		return 0, 0, 0, err
	}

	if ledger != nil {
		for _, od := range ledger.ObjectDeletions {
			var exactRevs []string
			_ = json.Unmarshal([]byte(od.ExactRevisionIDsJSON), &exactRevs)
			var candHashes []string
			for _, sh := range ledger.SuppressionHashes {
				if sh.TargetKind == od.TargetKind && sh.TargetID == od.TargetID {
					candHashes = append(candHashes, sh.RefHash)
				}
			}
			delGen := od.DeletionGeneration
			conflictCnt, err := querySingleInt64(conn, `
				SELECT COUNT(*) FROM object_deletions
				WHERE deletion_generation = ? AND NOT (target_kind = ? AND target_id = ?)
			`, delGen, od.TargetKind, od.TargetID)
			if err != nil {
				return 0, 0, 0, err
			}
			if conflictCnt > 0 {
				delGen, err = bumpRestoreObjectDeletionGeneration(conn)
				if err != nil {
					return 0, 0, 0, err
				}
			}
			_, err = applyObjectForgetInConn(
				conn, seq, delGen, od.PurgeJobID,
				od.RecordedAtUS, od.PayloadJSON, ForgetObjectRequest{
					TargetKind: od.TargetKind,
					TargetID:   od.TargetID,
					PurgeJobID: od.PurgeJobID,
					Guards: model.ObjectDeletionGuards{
						SemanticKindHash:          od.SemanticKindHash,
						CanonicalPayloadHash:      od.CanonicalPayloadHash,
						ScopeIdentityHash:         od.ScopeIdentityHash,
						SourceDerivationGuardHash: od.SourceDerivationGuardHash,
					},
					ExactRevisionIDs:              exactRevs,
					CandidateSuppressionRefHashes: candHashes,
					RecordedAtUS:                  od.RecordedAtUS,
					PayloadJSON:                   od.PayloadJSON,
				},
			)
			if err != nil {
				return 0, 0, 0, err
			}
			if err := execSQL(conn, `
				UPDATE store_meta
				SET object_deletion_generation = MAX(object_deletion_generation, ?)
				WHERE id = 1
			`, delGen); err != nil {
				return 0, 0, 0, err
			}
			importedDels++
		}

		for _, sh := range ledger.SuppressionHashes {
			if err := execSQL(conn, `
				INSERT INTO suppression_hashes (ref_hash, target_kind, target_id)
				VALUES (?, ?, ?) ON CONFLICT(ref_hash) DO NOTHING
			`, sh.RefHash, sh.TargetKind, sh.TargetID); err != nil {
				return 0, 0, 0, err
			}
		}

		for _, sp := range ledger.ScopePurges {
			purgeGen := sp.DeletionGeneration
			conflictCnt, err := querySingleInt64(conn, `
				SELECT COUNT(*) FROM scope_purges
				WHERE deletion_generation = ? AND repository_id <> ?
			`, purgeGen, sp.RepositoryID)
			if err != nil {
				return 0, 0, 0, err
			}
			if conflictCnt > 0 {
				purgeGen, err = bumpRestoreScopePurgeGeneration(conn)
				if err != nil {
					return 0, 0, 0, err
				}
			}
			_, err = applyRepositoryPurgeInConn(
				conn, seq, purgeGen, sp.RepositoryRevision,
				sp.PurgeJobID, sp.RecordedAtUS, sp.PayloadJSON, sp.RepositoryID,
			)
			if err != nil {
				return 0, 0, 0, err
			}
			if err := execSQL(conn, `
				UPDATE store_meta
				SET scope_purge_generation = MAX(scope_purge_generation, ?)
				WHERE id = 1
			`, purgeGen); err != nil {
				return 0, 0, 0, err
			}
			importedPurges++
		}
	}

	pendingODs, err := listObjectDeletionsConn(conn)
	if err != nil {
		return 0, 0, 0, err
	}
	for _, od := range pendingODs {
		if od.Phase == "pending" {
			var exactRevs []string
			_ = json.Unmarshal([]byte(od.ExactRevisionIDsJSON), &exactRevs)
			if _, err := applyObjectForgetInConn(
				conn, seq, od.DeletionGeneration, od.PurgeJobID,
				od.RecordedAtUS, od.PayloadJSON, ForgetObjectRequest{
					TargetKind: od.TargetKind,
					TargetID:   od.TargetID,
					PurgeJobID: od.PurgeJobID,
					Guards: model.ObjectDeletionGuards{
						SemanticKindHash:          od.SemanticKindHash,
						CanonicalPayloadHash:      od.CanonicalPayloadHash,
						ScopeIdentityHash:         od.ScopeIdentityHash,
						SourceDerivationGuardHash: od.SourceDerivationGuardHash,
					},
					ExactRevisionIDs: exactRevs,
					RecordedAtUS:     od.RecordedAtUS,
					PayloadJSON:      od.PayloadJSON,
				},
			); err != nil {
				return 0, 0, 0, err
			}
			if err := execSQL(conn, `
				UPDATE store_meta
				SET object_deletion_generation = MAX(object_deletion_generation, ?)
				WHERE id = 1
			`, od.DeletionGeneration); err != nil {
				return 0, 0, 0, err
			}
		}
	}

	pendingSPs, err := listScopePurgesConn(conn)
	if err != nil {
		return 0, 0, 0, err
	}
	for _, sp := range pendingSPs {
		if sp.Stage != "purged" {
			if _, err := applyRepositoryPurgeInConn(
				conn, seq, sp.DeletionGeneration, sp.RepositoryRevision,
				sp.PurgeJobID, sp.RecordedAtUS, sp.PayloadJSON, sp.RepositoryID,
			); err != nil {
				return 0, 0, 0, err
			}
			if err := execSQL(conn, `
				UPDATE store_meta
				SET scope_purge_generation = MAX(scope_purge_generation, ?)
				WHERE id = 1
			`, sp.DeletionGeneration); err != nil {
				return 0, 0, 0, err
			}
		}
	}

	nowUS := time.Now().UnixMicro()

	if err := finalizeSelfBackupJob(conn, seq, nowUS, manifest); err != nil {
		return 0, 0, 0, err
	}

	if err := execSQL(conn, `
		UPDATE jobs
		SET state = 'queued', lease_until_us = NULL, updated_seq = ?
		WHERE state = 'leased'
	`, seq); err != nil {
		return 0, 0, 0, err
	}
	resetJobs = int(conn.Changes())

	if err := conn.Exec(`COMMIT`); err != nil {
		return 0, 0, 0, err
	}
	committed = true
	if _, err := checkpointWALTruncate(conn); err != nil {
		return 0, 0, 0, err
	}
	if storeFD, fdErr := security.OpenNoEINTR(
		filepath.Dir(candDBPath), unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0,
	); fdErr == nil {
		_ = validateAndTightenSidecarsAt(storeFD)
		_ = unix.Close(storeFD)
	}
	return importedDels, importedPurges, resetJobs, nil
}

func bumpRestoreObjectDeletionGeneration(conn *sqlite3.Conn) (int64, error) {
	if err := execSQL(conn, `
		UPDATE store_meta
		SET object_deletion_generation = MAX(
			object_deletion_generation,
			COALESCE((SELECT MAX(deletion_generation) FROM object_deletions), 0)
		)
		WHERE id = 1
	`); err != nil {
		return 0, err
	}
	return bumpObjectDeletionGeneration(conn)
}

func bumpRestoreScopePurgeGeneration(conn *sqlite3.Conn) (int64, error) {
	if err := execSQL(conn, `
		UPDATE store_meta
		SET scope_purge_generation = MAX(
			scope_purge_generation,
			COALESCE((SELECT MAX(deletion_generation) FROM scope_purges), 0)
		)
		WHERE id = 1
	`); err != nil {
		return 0, err
	}
	return bumpScopePurgeGeneration(conn)
}

const quiescedBackupCreateJobKind = "quiesced_backup_create_v1"

func finalizeSelfBackupJob(conn *sqlite3.Conn, seq, nowUS int64, manifest *BackupManifest) error {
	if manifest == nil || manifest.JobID == "" {
		return nil
	}
	backupJobID := manifest.JobID
	termJSON := EncodeTerminalAudit("succeeded", "completed", &backupJobID)
	completedAtUS := nowUS
	if manifest.CreatedAtUS > 0 {
		completedAtUS = manifest.CreatedAtUS
	}
	return execSQL(conn, `
		UPDATE jobs
		SET state = 'succeeded',
		    lease_until_us = NULL,
		    backoff_until_us = NULL,
		    terminal_json = ?,
		    occurred_at_us = MAX(occurred_at_us, ?),
		    updated_seq = ?
		WHERE kind = ?
		  AND state = 'leased'
		  AND (job_id = ? OR target_revision = ?)
	`, termJSON, completedAtUS, seq, quiescedBackupCreateJobKind, backupJobID, backupJobID)
}

func verifyActiveRestoredDB(dbPath string) error {
	uri := (&url.URL{Scheme: "file", Path: dbPath, RawQuery: "immutable=1"}).String()
	conn, err := sqlite3.OpenFlags(uri, sqlite3.OPEN_READONLY|sqlite3.OPEN_URI|sqlite3.OPEN_NOFOLLOW)
	if err != nil {
		return err
	}
	defer conn.Close()
	if err := fts5.Register(conn); err != nil {
		return err
	}
	if err := validatePhysicalSchema(conn); err != nil {
		return err
	}
	docsCnt, ftsCnt, ok, err := checkFTSParityConn(conn)
	if err != nil || !ok {
		return fmt.Errorf("%w: restored FTS parity docs=%d fts=%d err=%v", ErrStoreCorrupt, docsCnt, ftsCnt, err)
	}
	qc, err := queryPragmaText(conn, `PRAGMA quick_check`)
	if err != nil || strings.ToLower(qc) != "ok" {
		return fmt.Errorf("%w: restored quick_check=%q err=%v", ErrStoreCorrupt, qc, err)
	}
	return nil
}

func copyPrivateFileSynced(src, dst string) error {
	fd, err := security.OpenNoEINTR(
		src, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC, 0,
	)
	if err != nil {
		if errors.Is(err, unix.ELOOP) || errors.Is(err, unix.ENOTDIR) {
			return fmt.Errorf("%w: open source %q: %v", ErrUnsafePath, src, err)
		}
		return err
	}
	var st unix.Stat_t
	if err := security.FstatNoEINTR(fd, &st); err != nil {
		_ = unix.Close(fd)
		return err
	}
	if st.Mode&unix.S_IFMT != unix.S_IFREG {
		_ = unix.Close(fd)
		return fmt.Errorf("%w: source %q is not a regular file", ErrUnsafePath, src)
	}
	in := os.NewFile(uintptr(fd), src)
	defer in.Close()
	return copyOpenFilePrivateSynced(in, dst)
}

func copyBackupFilePrivateSynced(backupRootFD int, relPath, dst string) error {
	in, err := openRelRegularFileNoFollow(backupRootFD, relPath)
	if err != nil {
		return err
	}
	defer in.Close()
	return copyOpenFilePrivateSynced(in, dst)
}

func readBackupFileNoFollow(backupRootFD int, relPath string) ([]byte, error) {
	in, err := openRelRegularFileNoFollow(backupRootFD, relPath)
	if err != nil {
		return nil, err
	}
	defer in.Close()
	return io.ReadAll(in)
}

func openRelRegularFileNoFollow(rootFD int, relPath string) (*os.File, error) {
	parts, err := security.ValidateStrictRelativePath(relPath)
	if err != nil {
		return nil, fmt.Errorf("%w: invalid backup relative path %q", ErrUnsafePath, relPath)
	}
	curFD := rootFD
	var opened []int
	defer func() {
		for _, fd := range opened {
			_ = unix.Close(fd)
		}
	}()
	for _, comp := range parts[:len(parts)-1] {
		nextFD, err := security.OpenatNoEINTR(
			curFD, comp, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0,
		)
		if err != nil {
			if errors.Is(err, unix.ELOOP) || errors.Is(err, unix.ENOTDIR) {
				return nil, fmt.Errorf("%w: backup ancestor %q: %v", ErrUnsafePath, comp, err)
			}
			return nil, err
		}
		var st unix.Stat_t
		if err := security.FstatNoEINTR(nextFD, &st); err != nil {
			_ = unix.Close(nextFD)
			return nil, err
		}
		if st.Mode&unix.S_IFMT != unix.S_IFDIR {
			_ = unix.Close(nextFD)
			return nil, fmt.Errorf("%w: backup ancestor %q is not a directory", ErrUnsafePath, comp)
		}
		opened = append(opened, nextFD)
		curFD = nextFD
	}
	leaf := parts[len(parts)-1]
	fd, err := security.OpenatNoEINTR(
		curFD, leaf, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC, 0,
	)
	if err != nil {
		if errors.Is(err, unix.ELOOP) || errors.Is(err, unix.ENOTDIR) || errors.Is(err, unix.EISDIR) {
			return nil, fmt.Errorf("%w: open backup file %q: %v", ErrUnsafePath, relPath, err)
		}
		return nil, err
	}
	var st unix.Stat_t
	if err := security.FstatNoEINTR(fd, &st); err != nil {
		_ = unix.Close(fd)
		return nil, err
	}
	if st.Mode&unix.S_IFMT != unix.S_IFREG {
		_ = unix.Close(fd)
		return nil, fmt.Errorf("%w: backup file %q is not a regular file", ErrUnsafePath, relPath)
	}
	return os.NewFile(uintptr(fd), relPath), nil
}

func copyOpenFilePrivateSynced(in *os.File, dst string) error {
	out, err := os.OpenFile(dst, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	if err := out.Chmod(0o600); err != nil {
		_ = out.Close()
		return err
	}
	if _, err := io.Copy(out, in); err != nil {
		_ = out.Close()
		return err
	}
	if err := out.Sync(); err != nil {
		_ = out.Close()
		return err
	}
	return out.Close()
}

func copyOptionalPrivateSubtree(srcDir, dstDir string) error {
	var st unix.Stat_t
	if err := security.LstatNoEINTR(srcDir, &st); err != nil {
		if errors.Is(err, unix.ENOENT) {
			return nil
		}
		return err
	}
	if st.Mode&unix.S_IFMT != unix.S_IFDIR {
		return fmt.Errorf("%w: %q is not a directory", ErrUnsafePath, srcDir)
	}
	if err := ensurePrivateDirPath(dstDir); err != nil {
		return err
	}
	entries, err := os.ReadDir(srcDir)
	if err != nil {
		return err
	}
	for _, de := range entries {
		sPath := filepath.Join(srcDir, de.Name())
		dPath := filepath.Join(dstDir, de.Name())
		var est unix.Stat_t
		if err := security.LstatNoEINTR(sPath, &est); err != nil {
			return err
		}
		switch est.Mode & unix.S_IFMT {
		case unix.S_IFDIR:
			if err := copyOptionalPrivateSubtree(sPath, dPath); err != nil {
				return err
			}
		case unix.S_IFREG:
			if err := copyPrivateFileSynced(sPath, dPath); err != nil {
				return err
			}
		default:
			return fmt.Errorf("%w: unsupported file type in %q", ErrUnsafePath, sPath)
		}
	}
	return security.FsyncDir(dstDir)
}

type restoreConfigPlan struct {
	cfgPath        string
	cfgParent      string
	cfgBase        string
	configNested   bool
	newConfigRaw   []byte
	oldConfigRaw   []byte
	hadOldConfig   bool
	pinnedParentFD int
	pinnedParentID security.FileIdentity
}

func (p *restoreConfigPlan) Close() {
	if p != nil && p.pinnedParentFD >= 0 {
		_ = unix.Close(p.pinnedParentFD)
		p.pinnedParentFD = -1
	}
}

func prepareRestoreConfigPlan(activeDir, cfgPath, backupCfgPath string) (*restoreConfigPlan, error) {
	backupParts, err := security.ValidateLexicalAbsolutePath(backupCfgPath)
	if err != nil || len(backupParts) < 2 {
		return nil, fmt.Errorf("%w: invalid backup config path %q", ErrUnsafePath, backupCfgPath)
	}
	cfgParts, err := security.ValidateLexicalAbsolutePath(cfgPath)
	if err != nil || len(cfgParts) < 2 {
		return nil, fmt.Errorf("%w: invalid config path %q", ErrUnsafePath, cfgPath)
	}

	backupParent := filepath.Dir(backupCfgPath)
	backupBase := filepath.Base(backupCfgPath)
	backupParentFD, _, err := openOwnedPrivateDir(backupParent)
	if err != nil {
		return nil, fmt.Errorf("store: validate backup config parent: %w", err)
	}
	newConfigRaw, _, readErr := readPrivateRegularFileAt(
		backupParentFD, backupBase, backupCfgPath, maxRestoreConfigBytes,
	)
	_ = unix.Close(backupParentFD)
	if readErr != nil {
		return nil, fmt.Errorf("store: read backup config: %w", readErr)
	}

	cfgParent := filepath.Dir(cfgPath)
	cfgBase := filepath.Base(cfgPath)
	configNested := isPathInsideDir(cfgPath, activeDir)
	cfgParentFD, parentSt, parentExists, err := inspectOwnedPrivateParent(cfgParent)
	if err != nil {
		return nil, fmt.Errorf("store: validate config parent: %w", err)
	}

	plan := &restoreConfigPlan{
		cfgPath:        cfgPath,
		cfgParent:      cfgParent,
		cfgBase:        cfgBase,
		configNested:   configNested,
		newConfigRaw:   newConfigRaw,
		pinnedParentFD: -1,
	}
	if parentExists {
		orig, _, err := readPrivateRegularFileAt(cfgParentFD, cfgBase, cfgPath, maxRestoreConfigBytes)
		if err == nil {
			plan.oldConfigRaw = orig
			plan.hadOldConfig = true
		} else if !errors.Is(err, unix.ENOENT) {
			_ = unix.Close(cfgParentFD)
			return nil, fmt.Errorf("store: read active config: %w", err)
		}
		if configNested {
			// An open dirfd follows the old inode across rename(activeDir, rollbackDir),
			// so nested configs must re-open under the swapped activeDir.
			_ = unix.Close(cfgParentFD)
		} else {
			plan.pinnedParentFD = cfgParentFD
			plan.pinnedParentID = security.FileIdentityFromStat(&parentSt)
		}
	}
	return plan, nil
}

func applyRestoreConfigSwap(plan *restoreConfigPlan) error {
	euid := uint32(os.Geteuid())
	if !plan.configNested && plan.pinnedParentFD >= 0 {
		if err := revalidateOwnedPrivateParent(
			plan.pinnedParentFD, plan.cfgParent, plan.pinnedParentID, euid,
		); err != nil {
			return err
		}
		replaced, err := atomicReplaceConfigFileAt(
			plan.pinnedParentFD, plan.cfgParent, plan.pinnedParentID, plan.cfgBase, plan.newConfigRaw,
		)
		if err != nil {
			if replaced && plan.hadOldConfig {
				_, _ = atomicReplaceConfigFileAt(
					plan.pinnedParentFD, plan.cfgParent, plan.pinnedParentID, plan.cfgBase, plan.oldConfigRaw,
				)
			}
			return err
		}
		return nil
	}

	dirFD, dirSt, err := openOrCreateOwnedPrivateDir(plan.cfgParent)
	if err != nil {
		return err
	}
	defer unix.Close(dirFD)
	dirID := security.FileIdentityFromStat(&dirSt)
	replaced, err := atomicReplaceConfigFileAt(dirFD, plan.cfgParent, dirID, plan.cfgBase, plan.newConfigRaw)
	if err != nil {
		if !plan.configNested && replaced && plan.hadOldConfig {
			_, _ = atomicReplaceConfigFileAt(dirFD, plan.cfgParent, dirID, plan.cfgBase, plan.oldConfigRaw)
		}
		return err
	}
	return nil
}

func atomicReplaceConfigFileAt(
	dirFD int,
	parentPath string,
	expectedParent security.FileIdentity,
	baseName string,
	data []byte,
) (bool, error) {
	euid := uint32(os.Geteuid())
	displayPath := filepath.Join(parentPath, baseName)
	if err := validateExistingConfigAt(dirFD, baseName, euid, displayPath); err != nil {
		return false, err
	}
	u, err := uuid.NewV7()
	if err != nil {
		return false, err
	}
	tmpName := ".config-restore-" + u.String() + ".tmp"
	tmpFD, err := security.OpenatNoEINTR(
		dirFD,
		tmpName,
		unix.O_WRONLY|unix.O_CREAT|unix.O_EXCL|unix.O_NOFOLLOW|unix.O_CLOEXEC,
		0o600,
	)
	if err != nil {
		if errors.Is(err, unix.ELOOP) || errors.Is(err, unix.ENOTDIR) {
			return false, fmt.Errorf("%w: create config temp file: %v", ErrUnsafePath, err)
		}
		return false, err
	}
	renamed := false
	defer func() {
		if tmpFD >= 0 {
			_ = unix.Close(tmpFD)
		}
		if !renamed {
			_ = unix.Unlinkat(dirFD, tmpName, 0)
		}
	}()

	if err := security.FchmodNoEINTR(tmpFD, 0o600); err != nil {
		return false, err
	}
	if err := security.WriteAllFD(tmpFD, data); err != nil {
		return false, err
	}
	if err := security.FsyncFD(tmpFD); err != nil {
		return false, err
	}
	if err := unix.Close(tmpFD); err != nil {
		tmpFD = -1
		return false, err
	}
	tmpFD = -1

	if err := revalidateOwnedPrivateParent(dirFD, parentPath, expectedParent, euid); err != nil {
		return false, err
	}
	if err := validateExistingConfigAt(dirFD, baseName, euid, displayPath); err != nil {
		return false, err
	}
	if err := security.RenameatNoEINTR(dirFD, tmpName, dirFD, baseName); err != nil {
		return false, err
	}
	renamed = true
	if err := security.FsyncFD(dirFD); err != nil {
		return true, err
	}
	return true, nil
}
