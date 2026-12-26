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

	"evertrace/internal/model"
	"evertrace/internal/security"
	"github.com/google/uuid"
	"github.com/ncruces/go-sqlite3"
	"github.com/ncruces/go-sqlite3/ext/fts5"
	"golang.org/x/sys/unix"
)

const maxRestoreConfigBytes = 1 << 20

// CurrentLedger captures the irreversible deletion & scope-purge tombstones
// read from the live active store before swapping in a restored backup.
type CurrentLedger struct {
	ObjectDeletionGeneration int64
	ScopePurgeGeneration     int64
	ObjectDeletions          []ObjectDeletion
	SuppressionHashes        []SuppressionHash
	ScopePurges              []ScopePurge
}

// RestoreOfflineOptions configures RestoreOffline.
type RestoreOfflineOptions struct {
	DataDir   string
	BackupDir string
	JobID     string
	// ConfigPath is the optional active config.toml path (may be external OR nested inside DataDir).
	ConfigPath string
	// BackupConfigPath is the optional replacement config.toml to swap in atomically.
	BackupConfigPath string
	// SanitizeRuntimeSnapshot optionally clears recall_cues in restored runtime/hook-runtime-v1.json.
	SanitizeRuntimeSnapshot func([]byte) ([]byte, error)
	// ValidateRuntimeSnapshot optionally validates runtime/hook-runtime-v1.json during VerifyBackup.
	ValidateRuntimeSnapshot func([]byte) error
	// BeforeConfigSwapHook is an optional test hook (e.g. to inject config swap failure and verify rollback).
	BeforeConfigSwapHook func() error
}

// RestoreResult summarizes a completed offline restore.
type RestoreResult struct {
	JobID                      string
	DataDir                    string
	RollbackDir                string
	ImportedObjectDeletions    int
	ImportedScopePurges        int
	ResetLeasedJobs            int
	DowngradedRecallBoundaries int
}

// RestoreOffline restores a verified immutable backup into opts.DataDir while
// continuously holding SiblingWriterLock:
//  1. Acquires & holds SiblingWriterLock (rejecting any live daemon).
//  2. Verifies opts.BackupDir via VerifyBackup (?immutable=1, SHA-256, FTS parity).
//  3. Reads live CurrentLedger (object_deletions + suppression_hashes + scope_purges)
//     from the active store BEFORE swapping.
//  4. Stages candidate into `<parent>/<data_dir>.restore-<job_id>` (preserving
//     live `keys/`), sanitizes runtime snapshot (clearing recall_cues), and merges
//     CurrentLedger into the candidate DB — re-executing every hard object forget
//     and repository scope purge so forgotten/purged data and vectors NEVER resurrect!
//  5. Finalizes the backup's own leased `quiesced_backup_create_v1` job to
//     `'succeeded'` (with terminal audit and cleared lease/backoff), resets all
//     remaining `state='leased'` jobs to `'queued'` (preserving `attempt` and
//     `backoff_until_us`), and transitions `delivery_state='claimed_for_boundary'`
//     recall needs to `'presentation_unknown'` (preserving `'emitted'` evidence).
//  6. Atomically swaps `rename(active, rollback-<job_id>)` -> `rename(candidate, active)`,
//     rebinds lock inode, fsyncs parent, verifies restored DB, and atomically swaps
//     config.toml (including configs nested inside data_dir). Permanently preserves
//     `rollback-<job_id>` on success; attempts full rollback on failure.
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

	// Step 1: Continuously hold SiblingWriterLock across the entire restore & swap.
	lock, err := AcquireSiblingWriterLock(opts.DataDir)
	if err != nil {
		return nil, err
	}
	defer lock.Close()

	activeDir := lock.DataDir()
	parentDir := filepath.Dir(activeDir)
	baseName := filepath.Base(activeDir)

	// Step 2: Verify backup directory with ?immutable=1 BEFORE touching anything.
	manifest, err := VerifyBackup(opts.BackupDir, VerifyBackupOptions{
		ValidateRuntimeSnapshot: opts.ValidateRuntimeSnapshot,
	})
	if err != nil {
		return nil, err
	}

	// Step 3: Read live CurrentLedger from active DB (if present).
	ledger, err := readLiveCurrentLedger(activeDir)
	if err != nil {
		return nil, fmt.Errorf("store: read live tombstone ledger before restore: %w", err)
	}

	// Snapshot active data_dir identity and optional existing config bytes for rollback safety.
	var origActiveSt unix.Stat_t
	if err := unix.Lstat(activeDir, &origActiveSt); err != nil {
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

	// Step 4: Stage candidate directory `<parent>/<base>.restore-<job_id>`.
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

	backupRootFD, err := restoreOpenatNoEINTR(
		unix.AT_FDCWD,
		filepath.Clean(opts.BackupDir),
		unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC,
		0,
	)
	if err != nil {
		return nil, fmt.Errorf("%w: open backup dir: %v", ErrUnsafePath, err)
	}
	defer unix.Close(backupRootFD)

	// Copy verified backup files into candidate (0600/0700).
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

	// Preserve live `keys/` directory (backups deliberately exclude keys/).
	if err := copyOptionalPrivateSubtree(filepath.Join(activeDir, "keys"), filepath.Join(candidateDir, "keys")); err != nil {
		return nil, fmt.Errorf("store: preserve live keys during restore: %w", err)
	}

	// Step 5: Open candidate DB, merge CurrentLedger (anti-resurrection!), finalize
	// the backup's own quiesced_backup_create_v1 job, reset remaining leased jobs
	// -> queued, transition claimed_for_boundary -> presentation_unknown.
	candDBPath := filepath.Join(candidateDir, storeSubdirName, dbFileName)
	importedObjDels, importedPurges, resetJobs, downgradedRecall, err := prepareCandidateDB(candDBPath, ledger, manifest)
	if err != nil {
		return nil, fmt.Errorf("%w: prepare candidate DB: %v", ErrRestoreFailed, err)
	}

	var candSt unix.Stat_t
	if err := unix.Lstat(candidateDir, &candSt); err != nil {
		return nil, err
	}

	// Step 6: Atomic swap `active -> rollback-<job_id>`, `candidate -> active`.
	if err := lock.ValidateHeld(); err != nil {
		return nil, err
	}
	if err := os.Rename(activeDir, rollbackDir); err != nil {
		return nil, fmt.Errorf("%w: rename active to rollback: %v", ErrRestoreFailed, err)
	}
	if err := os.Rename(candidateDir, activeDir); err != nil {
		// Attempt immediate recovery of activeDir.
		rbErr := os.Rename(rollbackDir, activeDir)
		_ = fsyncDirPath(parentDir)
		return nil, &RestoreError{
			Cause:             fmt.Errorf("rename candidate to active: %w", err),
			RollbackDir:       rollbackDir,
			ResidualCandidate: candidateDir,
			RollbackFailed:    rbErr != nil,
		}
	}
	swapped = true
	if err := fsyncDirPath(parentDir); err != nil {
		return nil, &RestoreError{Cause: err, RollbackDir: rollbackDir}
	}
	if err := lock.RebindRestoredRoot(candSt.Dev, candSt.Ino); err != nil {
		return nil, rollbackSwappedRoot(lock, activeDir, rollbackDir, candidateDir, parentDir, origActiveSt.Dev, origActiveSt.Ino, err)
	}

	// Verify active restored DB opens cleanly and passes FTS parity + quick_check.
	if err := verifyActiveRestoredDB(filepath.Join(activeDir, storeSubdirName, dbFileName)); err != nil {
		return nil, rollbackSwappedRoot(lock, activeDir, rollbackDir, candidateDir, parentDir, origActiveSt.Dev, origActiveSt.Ino, err)
	}

	// Step 7: Atomic config swap (handles both external config.toml and config nested inside data_dir).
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
		JobID:                      jobID,
		DataDir:                    activeDir,
		RollbackDir:                rollbackDir,
		ImportedObjectDeletions:    importedObjDels,
		ImportedScopePurges:        importedPurges,
		ResetLeasedJobs:            resetJobs,
		DowngradedRecallBoundaries: downgradedRecall,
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
	_ = fsyncDirPath(parentDir)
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
) (importedDels, importedPurges, resetJobs, downgradedRecall int, err error) {
	conn, err := sqlite3.OpenFlags(candDBPath, sqlite3.OPEN_READWRITE|sqlite3.OPEN_NOFOLLOW)
	if err != nil {
		return 0, 0, 0, 0, err
	}
	defer func() {
		_ = conn.Close()
	}()

	if err := applyWriterPragmas(conn); err != nil {
		return 0, 0, 0, 0, err
	}
	if err := validatePhysicalSchema(conn); err != nil {
		return 0, 0, 0, 0, err
	}

	if err := conn.Exec(`BEGIN IMMEDIATE`); err != nil {
		return 0, 0, 0, 0, err
	}
	committed := false
	defer func() {
		if !committed && !conn.GetAutocommit() {
			_ = conn.Exec(`ROLLBACK`)
		}
	}()

	seq, err := bumpSeqCounter(conn)
	if err != nil {
		return 0, 0, 0, 0, err
	}

	// Ensure candidate deletion/purge generations are >= live ledger and existing
	// candidate tombstones unconditionally (even when ledger == nil) before any
	// ledger merge or pending tombstone replay can bump generations.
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
		return 0, 0, 0, 0, err
	}

	if ledger != nil {
		// Merge live object_deletions + re-execute physical erasure so forgotten
		// atoms/procedures/core_memberships & vectors NEVER resurrect!
		for _, od := range ledger.ObjectDeletions {
			var exactRevs []string
			_ = json.Unmarshal([]byte(od.ExactRevisionIDsJSON), &exactRevs)
			// Find suppression hashes belonging to this deletion in live ledger.
			var candHashes []string
			for _, sh := range ledger.SuppressionHashes {
				if sh.TargetKind == od.TargetKind && sh.TargetID == od.TargetID {
					candHashes = append(candHashes, sh.RefHash)
				}
			}
			// Preserve monotonic unique deletion_generation cleanly (bump if candidate
			// already used it for another target).
			delGen := od.DeletionGeneration
			conflictCnt, err := querySingleInt64(conn, `
				SELECT COUNT(*) FROM object_deletions
				WHERE deletion_generation = ? AND NOT (target_kind = ? AND target_id = ?)
			`, delGen, od.TargetKind, od.TargetID)
			if err != nil {
				return 0, 0, 0, 0, err
			}
			if conflictCnt > 0 {
				delGen, err = bumpRestoreObjectDeletionGeneration(conn)
				if err != nil {
					return 0, 0, 0, 0, err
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
				return 0, 0, 0, 0, err
			}
			if err := execSQL(conn, `
				UPDATE store_meta
				SET object_deletion_generation = MAX(object_deletion_generation, ?)
				WHERE id = 1
			`, delGen); err != nil {
				return 0, 0, 0, 0, err
			}
			importedDels++
		}

		// Ensure all live suppression hashes are present in candidate.
		for _, sh := range ledger.SuppressionHashes {
			if err := execSQL(conn, `
				INSERT INTO suppression_hashes (ref_hash, target_kind, target_id)
				VALUES (?, ?, ?) ON CONFLICT(ref_hash) DO NOTHING
			`, sh.RefHash, sh.TargetKind, sh.TargetID); err != nil {
				return 0, 0, 0, 0, err
			}
		}

		// Merge live scope_purges + physically erase full repository closures so
		// purged repositories NEVER resurrect!
		for _, sp := range ledger.ScopePurges {
			purgeGen := sp.DeletionGeneration
			conflictCnt, err := querySingleInt64(conn, `
				SELECT COUNT(*) FROM scope_purges
				WHERE deletion_generation = ? AND repository_id <> ?
			`, purgeGen, sp.RepositoryID)
			if err != nil {
				return 0, 0, 0, 0, err
			}
			if conflictCnt > 0 {
				purgeGen, err = bumpRestoreScopePurgeGeneration(conn)
				if err != nil {
					return 0, 0, 0, 0, err
				}
			}
			_, err = applyRepositoryPurgeInConn(
				conn, seq, purgeGen, sp.RepositoryRevision,
				sp.PurgeJobID, sp.RecordedAtUS, sp.PayloadJSON, sp.RepositoryID,
			)
			if err != nil {
				return 0, 0, 0, 0, err
			}
			if err := execSQL(conn, `
				UPDATE store_meta
				SET scope_purge_generation = MAX(scope_purge_generation, ?)
				WHERE id = 1
			`, purgeGen); err != nil {
				return 0, 0, 0, 0, err
			}
			importedPurges++
		}
	}

	// Advance any pre-existing pending object_deletions or incomplete scope_purges inside backup itself.
	pendingODs, err := listObjectDeletionsConn(conn)
	if err != nil {
		return 0, 0, 0, 0, err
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
				return 0, 0, 0, 0, err
			}
			if err := execSQL(conn, `
				UPDATE store_meta
				SET object_deletion_generation = MAX(object_deletion_generation, ?)
				WHERE id = 1
			`, od.DeletionGeneration); err != nil {
				return 0, 0, 0, 0, err
			}
		}
	}

	pendingSPs, err := listScopePurgesConn(conn)
	if err != nil {
		return 0, 0, 0, 0, err
	}
	for _, sp := range pendingSPs {
		if sp.Stage != "purged" {
			if _, err := applyRepositoryPurgeInConn(
				conn, seq, sp.DeletionGeneration, sp.RepositoryRevision,
				sp.PurgeJobID, sp.RecordedAtUS, sp.PayloadJSON, sp.RepositoryID,
			); err != nil {
				return 0, 0, 0, 0, err
			}
			if err := execSQL(conn, `
				UPDATE store_meta
				SET scope_purge_generation = MAX(scope_purge_generation, ?)
				WHERE id = 1
			`, sp.DeletionGeneration); err != nil {
				return 0, 0, 0, 0, err
			}
		}
	}

	nowUS := time.Now().UnixMicro()

	// Finalize the backup's own leased quiesced_backup_create_v1 job BEFORE
	// resetting remaining leased jobs to queued so post-restore boots do not
	// spuriously re-execute the already-completed backup.
	if err := finalizeSelfBackupJob(conn, seq, nowUS, manifest); err != nil {
		return 0, 0, 0, 0, err
	}

	// Reset all remaining Leased jobs -> Queued (preserving attempt & backoff_until_us!).
	if err := execSQL(conn, `
		UPDATE jobs
		SET state = 'queued', lease_until_us = NULL, updated_seq = ?
		WHERE state = 'leased'
	`, seq); err != nil {
		return 0, 0, 0, 0, err
	}
	resetJobs = int(conn.Changes())

	// Transition ClaimedForBoundary recall needs -> PresentationUnknown and
	// RetrievalClaimed -> RetrievalUnknown across BOTH SQL columns AND payload_json
	// (preserving active attempt/request IDs and already 'emitted'/'host_presented'
	// evidence!), and append matching recall_ledger_events.
	downgradedRecall, err = downgradeClaimedRecallNeeds(conn, seq, nowUS)
	if err != nil {
		return 0, 0, 0, 0, err
	}

	// Commit transaction cleanly, then checkpoint WAL and tighten any sidecar permissions.
	if err := conn.Exec(`COMMIT`); err != nil {
		return 0, 0, 0, 0, err
	}
	committed = true
	if _, err := checkpointWALTruncate(conn); err != nil {
		return 0, 0, 0, 0, err
	}
	if storeFD, fdErr := unix.Open(filepath.Dir(candDBPath), unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0); fdErr == nil {
		_, _ = tightenSidecars0600At(storeFD, uint32(os.Geteuid()))
		_ = unix.Close(storeFD)
	}
	return importedDels, importedPurges, resetJobs, downgradedRecall, nil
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

// finalizeSelfBackupJob transitions the backup's own leased
// quiesced_backup_create_v1 job to terminal succeeded before other leased jobs
// are reset to queued. QuiesceForBackup snapshots store/evertrace.sqlite while
// the backup job is still leased, so leaving it leased would cause RestoreOffline
// to requeue it and re-run the backup on the next daemon boot.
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

type restorePresentationAttemptEvent struct {
	PresentationAttemptID string   `json:"presentation_attempt_id"`
	RecallNeedID          string   `json:"recall_need_id"`
	RecallNeedHash        [32]byte `json:"recall_need_hash"`
	BoundaryEventRef      string   `json:"boundary_event_ref"`
	State                 string   `json:"state"`
	OccurredAtUS          int64    `json:"occurred_at_us"`
}

type restoreRetrievalOutcomeEvent struct {
	RequestID      string   `json:"request_id"`
	RecallNeedID   string   `json:"recall_need_id"`
	RecallNeedHash [32]byte `json:"recall_need_hash"`
	AgentResponse  string   `json:"agent_response"`
	State          string   `json:"state"`
	OccurredAtUS   int64    `json:"occurred_at_us"`
}

// downgradeClaimedRecallNeeds downgrades in-flight recall presentation claims
// (`claimed_for_boundary` -> `presentation_unknown`) and retrieval claims
// (`retrieval_claimed` -> `retrieval_unknown`) in BOTH SQL columns and
// `recall_needs.payload_json`, preserving `active_presentation_attempt_id` and
// `active_retrieval_request_id` (required by model.RecallNeed.Validate()) and
// appending matching events to `recall_ledger_events`.
func downgradeClaimedRecallNeeds(conn *sqlite3.Conn, seq, nowUS int64) (int, error) {
	type claimedRow struct {
		recallNeedID                string
		deliveryState               string
		agentResponse               string
		activePresentationAttemptID *string
		activeRetrievalRequestID    *string
		payloadJSON                 string
	}
	stmt, _, err := conn.Prepare(`
		SELECT recall_need_id, delivery_state, agent_response,
		       active_presentation_attempt_id, active_retrieval_request_id, payload_json
		FROM recall_needs
		WHERE delivery_state = 'claimed_for_boundary'
		   OR agent_response = 'retrieval_claimed'
		ORDER BY recall_need_id ASC
	`)
	if err != nil {
		return 0, err
	}
	var rows []claimedRow
	for stmt.Step() {
		rows = append(rows, claimedRow{
			recallNeedID:                stmt.ColumnText(0),
			deliveryState:               stmt.ColumnText(1),
			agentResponse:               stmt.ColumnText(2),
			activePresentationAttemptID: scanNullText(stmt, 3),
			activeRetrievalRequestID:    scanNullText(stmt, 4),
			payloadJSON:                 stmt.ColumnText(5),
		})
	}
	stepErr := stmt.Err()
	_ = stmt.Close()
	if stepErr != nil {
		return 0, stepErr
	}

	downgradedRecall := 0
	for _, r := range rows {
		var payloadObj map[string]json.RawMessage
		if err := json.Unmarshal([]byte(r.payloadJSON), &payloadObj); err != nil || payloadObj == nil {
			return 0, fmt.Errorf("%w: invalid recall_needs.payload_json for %q: %v", ErrStoreCorrupt, r.recallNeedID, err)
		}
		var meta struct {
			RecallNeedHash              [32]byte `json:"recall_need_hash"`
			BoundaryEventRef            string   `json:"boundary_event_ref"`
			ActivePresentationAttemptID *string  `json:"active_presentation_attempt_id"`
			ActiveRetrievalRequestID    *string  `json:"active_retrieval_request_id"`
		}
		if err := json.Unmarshal([]byte(r.payloadJSON), &meta); err != nil {
			return 0, fmt.Errorf("%w: decode recall_needs metadata for %q: %v", ErrStoreCorrupt, r.recallNeedID, err)
		}

		downgradeDelivery := r.deliveryState == string(model.RecallDeliveryClaimedForBoundary)
		downgradeResponse := r.agentResponse == string(model.RecallResponseRetrievalClaimed)

		nextDelivery := r.deliveryState
		nextResponse := r.agentResponse
		nextAttID := r.activePresentationAttemptID
		nextReqID := r.activeRetrievalRequestID

		attID := ""
		if r.activePresentationAttemptID != nil && *r.activePresentationAttemptID != "" {
			attID = *r.activePresentationAttemptID
		} else if meta.ActivePresentationAttemptID != nil && *meta.ActivePresentationAttemptID != "" {
			attID = *meta.ActivePresentationAttemptID
		}
		reqID := ""
		if r.activeRetrievalRequestID != nil && *r.activeRetrievalRequestID != "" {
			reqID = *r.activeRetrievalRequestID
		} else if meta.ActiveRetrievalRequestID != nil && *meta.ActiveRetrievalRequestID != "" {
			reqID = *meta.ActiveRetrievalRequestID
		}

		if downgradeDelivery {
			nextDelivery = string(model.RecallDeliveryPresentationUnknown)
			payloadObj["delivery_state"] = json.RawMessage(`"presentation_unknown"`)
			if attID != "" {
				attCopy := attID
				nextAttID = &attCopy
				rawAtt, err := json.Marshal(attID)
				if err != nil {
					return 0, err
				}
				payloadObj["active_presentation_attempt_id"] = rawAtt
			}
			downgradedRecall++
		}
		if downgradeResponse {
			nextResponse = string(model.RecallResponseRetrievalUnknown)
			payloadObj["agent_response"] = json.RawMessage(`"retrieval_unknown"`)
			if reqID != "" {
				reqCopy := reqID
				nextReqID = &reqCopy
				rawReq, err := json.Marshal(reqID)
				if err != nil {
					return 0, err
				}
				payloadObj["active_retrieval_request_id"] = rawReq
			}
		}

		updatedPayload, err := json.Marshal(payloadObj)
		if err != nil {
			return 0, err
		}
		if err := execSQL(conn, `
			UPDATE recall_needs
			SET delivery_state = ?,
			    agent_response = ?,
			    active_presentation_attempt_id = ?,
			    active_retrieval_request_id = ?,
			    updated_seq = ?,
			    payload_json = ?
			WHERE recall_need_id = ?
		`, nextDelivery, nextResponse, nextAttID, nextReqID, seq, string(updatedPayload), r.recallNeedID); err != nil {
			return 0, err
		}

		if downgradeDelivery && attID != "" {
			evJSON, err := json.Marshal(restorePresentationAttemptEvent{
				PresentationAttemptID: attID,
				RecallNeedID:          r.recallNeedID,
				RecallNeedHash:        meta.RecallNeedHash,
				BoundaryEventRef:      meta.BoundaryEventRef,
				State:                 string(model.RecallDeliveryPresentationUnknown),
				OccurredAtUS:          nowUS,
			})
			if err != nil {
				return 0, err
			}
			if err := execSQL(conn, `
				INSERT INTO recall_ledger_events (
					recall_need_id, event_kind, retirement_reason, occurred_at_us, source_seq, payload_json
				) VALUES (?, 'presentation_attempt', NULL, ?, ?, ?)
			`, r.recallNeedID, nowUS, seq, string(evJSON)); err != nil {
				return 0, err
			}
		}

		if downgradeResponse && reqID != "" {
			evJSON, err := json.Marshal(restoreRetrievalOutcomeEvent{
				RequestID:      reqID,
				RecallNeedID:   r.recallNeedID,
				RecallNeedHash: meta.RecallNeedHash,
				AgentResponse:  string(model.RecallResponseRetrievalUnknown),
				State:          "unknown",
				OccurredAtUS:   nowUS,
			})
			if err != nil {
				return 0, err
			}
			if err := execSQL(conn, `
				INSERT INTO recall_ledger_events (
					recall_need_id, event_kind, retirement_reason, occurred_at_us, source_seq, payload_json
				) VALUES (?, 'retrieval_outcome', NULL, ?, ?, ?)
			`, r.recallNeedID, nowUS, seq, string(evJSON)); err != nil {
				return 0, err
			}
		}
	}
	return downgradedRecall, nil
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
	fd, err := restoreOpenatNoEINTR(
		unix.AT_FDCWD, src, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC, 0,
	)
	if err != nil {
		if errors.Is(err, unix.ELOOP) || errors.Is(err, unix.ENOTDIR) {
			return fmt.Errorf("%w: open source %q: %v", ErrUnsafePath, src, err)
		}
		return err
	}
	var st unix.Stat_t
	if err := restoreFstatNoEINTR(fd, &st); err != nil {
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
		nextFD, err := restoreOpenatNoEINTR(
			curFD, comp, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0,
		)
		if err != nil {
			if errors.Is(err, unix.ELOOP) || errors.Is(err, unix.ENOTDIR) {
				return nil, fmt.Errorf("%w: backup ancestor %q: %v", ErrUnsafePath, comp, err)
			}
			return nil, err
		}
		var st unix.Stat_t
		if err := restoreFstatNoEINTR(nextFD, &st); err != nil {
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
	fd, err := restoreOpenatNoEINTR(
		curFD, leaf, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC, 0,
	)
	if err != nil {
		if errors.Is(err, unix.ELOOP) || errors.Is(err, unix.ENOTDIR) || errors.Is(err, unix.EISDIR) {
			return nil, fmt.Errorf("%w: open backup file %q: %v", ErrUnsafePath, relPath, err)
		}
		return nil, err
	}
	var st unix.Stat_t
	if err := restoreFstatNoEINTR(fd, &st); err != nil {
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
	if err := unix.Lstat(srcDir, &st); err != nil {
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
		if err := unix.Lstat(sPath, &est); err != nil {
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
	return fsyncDirPath(dstDir)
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
			// Active directory inode changes during root swap; Step 7 re-opens under the new activeDir.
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

func validateOwnedPrivateDirStat(st *unix.Stat_t, euid uint32, displayPath string) error {
	if st.Mode&unix.S_IFMT != unix.S_IFDIR {
		return fmt.Errorf("%w: %q is not a directory", ErrUnsafePath, displayPath)
	}
	if st.Uid != euid || st.Mode&0o022 != 0 {
		return fmt.Errorf(
			"%w: dir %q unsafe owner=%d mode=%#o",
			ErrUnsafePath, displayPath, st.Uid, st.Mode&0o7777,
		)
	}
	return nil
}

func validatePrivateConfigStat(st *unix.Stat_t, euid uint32, displayPath string) error {
	if st.Mode&unix.S_IFMT != unix.S_IFREG {
		return fmt.Errorf("%w: config %q is not a regular file", ErrUnsafePath, displayPath)
	}
	if st.Uid != euid {
		return fmt.Errorf("%w: config %q wrong owner %d", ErrUnsafePath, displayPath, st.Uid)
	}
	if st.Mode&0o7777 != 0o600 {
		return fmt.Errorf(
			"%w: config %q mode %#o must be 0600",
			ErrUnsafePath, displayPath, st.Mode&0o7777,
		)
	}
	return nil
}

func wrapUnsafePathErr(msg string, cause error) error {
	if cause != nil {
		return fmt.Errorf("%w: %s: %w", ErrUnsafePath, msg, cause)
	}
	return fmt.Errorf("%w: %s", ErrUnsafePath, msg)
}

func openNoSymlinkPrivateDir(
	dir string,
	statCheck func(*unix.Stat_t, uint32, string) error,
	wrapErr func(string, error) error,
) (int, unix.Stat_t, error) {
	parts, err := security.ValidateLexicalAbsolutePath(dir)
	if err != nil || len(parts) == 0 {
		return -1, unix.Stat_t{}, wrapErr(fmt.Sprintf("invalid dir %q", dir), nil)
	}
	curFD, err := restoreOpenatNoEINTR(
		unix.AT_FDCWD, "/", unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0,
	)
	if err != nil {
		return -1, unix.Stat_t{}, wrapErr("open root", err)
	}
	for _, comp := range parts {
		nextFD, err := restoreOpenatNoEINTR(
			curFD, comp, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0,
		)
		_ = unix.Close(curFD)
		if err != nil {
			return -1, unix.Stat_t{}, wrapErr(fmt.Sprintf("open ancestor %q", comp), err)
		}
		var st unix.Stat_t
		if err := restoreFstatNoEINTR(nextFD, &st); err != nil {
			_ = unix.Close(nextFD)
			return -1, unix.Stat_t{}, wrapErr(fmt.Sprintf("fstat ancestor %q", comp), err)
		}
		if st.Mode&unix.S_IFMT != unix.S_IFDIR {
			_ = unix.Close(nextFD)
			return -1, unix.Stat_t{}, wrapErr(fmt.Sprintf("ancestor %q is not a directory", comp), nil)
		}
		curFD = nextFD
	}
	var st unix.Stat_t
	if err := restoreFstatNoEINTR(curFD, &st); err != nil {
		_ = unix.Close(curFD)
		return -1, unix.Stat_t{}, wrapErr(fmt.Sprintf("fstat dir %q", dir), err)
	}
	if err := statCheck(&st, uint32(os.Geteuid()), dir); err != nil {
		_ = unix.Close(curFD)
		return -1, unix.Stat_t{}, err
	}
	return curFD, st, nil
}

func revalidatePrivateDir(
	dir string,
	dirFD int,
	expected security.FileIdentity,
	euid uint32,
	statCheck func(*unix.Stat_t, uint32, string) error,
	openFn func(string) (int, unix.Stat_t, error),
	wrapErr func(string, error) error,
) error {
	var heldSt unix.Stat_t
	if err := restoreFstatNoEINTR(dirFD, &heldSt); err != nil {
		return wrapErr("fstat pinned dir", err)
	}
	if err := statCheck(&heldSt, euid, dir); err != nil {
		return err
	}
	if !security.FileIdentityFromStat(&heldSt).SameFile(expected) {
		return wrapErr("pinned dir identity mismatch", nil)
	}
	checkFD, checkSt, err := openFn(dir)
	if err != nil {
		return err
	}
	_ = unix.Close(checkFD)
	if !security.FileIdentityFromStat(&checkSt).SameFile(expected) {
		return wrapErr("dir replaced during operation", nil)
	}
	return nil
}

func openOwnedPrivateDir(dir string) (int, unix.Stat_t, error) {
	return openNoSymlinkPrivateDir(dir, validateOwnedPrivateDirStat, wrapUnsafePathErr)
}

// inspectOwnedPrivateParent walks dir from "/" using O_DIRECTORY|O_NOFOLLOW without
// creating missing directories. If dir exists, it returns a pinned dirFD and exists=true.
// If a trailing suffix of dir does not exist, it validates the deepest existing ancestor
// is symlink-free, euid-owned, and non-group/world-writable, then returns (-1, zero, false, nil).
func inspectOwnedPrivateParent(dir string) (int, unix.Stat_t, bool, error) {
	parts, err := security.ValidateLexicalAbsolutePath(dir)
	if err != nil || len(parts) == 0 {
		return -1, unix.Stat_t{}, false, fmt.Errorf("%w: invalid dir %q", ErrUnsafePath, dir)
	}
	euid := uint32(os.Geteuid())
	curFD, err := restoreOpenatNoEINTR(
		unix.AT_FDCWD, "/", unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0,
	)
	if err != nil {
		return -1, unix.Stat_t{}, false, fmt.Errorf("%w: open root: %v", ErrUnsafePath, err)
	}
	for i, comp := range parts {
		nextFD, err := restoreOpenatNoEINTR(
			curFD, comp, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0,
		)
		if err != nil {
			if errors.Is(err, unix.ENOENT) {
				var missSt unix.Stat_t
				if stErr := restoreFstatatNoEINTR(curFD, comp, &missSt, unix.AT_SYMLINK_NOFOLLOW); !errors.Is(stErr, unix.ENOENT) {
					_ = unix.Close(curFD)
					return -1, unix.Stat_t{}, false, fmt.Errorf("%w: unsafe ancestor %q", ErrUnsafePath, comp)
				}
				if i == 0 {
					_ = unix.Close(curFD)
					return -1, unix.Stat_t{}, false, fmt.Errorf("%w: root ancestor is not owned private", ErrUnsafePath)
				}
				var ancSt unix.Stat_t
				if fErr := restoreFstatNoEINTR(curFD, &ancSt); fErr != nil {
					_ = unix.Close(curFD)
					return -1, unix.Stat_t{}, false, fmt.Errorf("%w: fstat ancestor: %v", ErrUnsafePath, fErr)
				}
				_ = unix.Close(curFD)
				if vErr := validateOwnedPrivateDirStat(&ancSt, euid, dir); vErr != nil {
					return -1, unix.Stat_t{}, false, vErr
				}
				return -1, unix.Stat_t{}, false, nil
			}
			_ = unix.Close(curFD)
			return -1, unix.Stat_t{}, false, fmt.Errorf("%w: open ancestor %q: %v", ErrUnsafePath, comp, err)
		}
		_ = unix.Close(curFD)
		var st unix.Stat_t
		if err := restoreFstatNoEINTR(nextFD, &st); err != nil {
			_ = unix.Close(nextFD)
			return -1, unix.Stat_t{}, false, fmt.Errorf("%w: fstat ancestor %q: %v", ErrUnsafePath, comp, err)
		}
		if st.Mode&unix.S_IFMT != unix.S_IFDIR {
			_ = unix.Close(nextFD)
			return -1, unix.Stat_t{}, false, fmt.Errorf("%w: ancestor %q is not a directory", ErrUnsafePath, comp)
		}
		curFD = nextFD
	}
	var st unix.Stat_t
	if err := restoreFstatNoEINTR(curFD, &st); err != nil {
		_ = unix.Close(curFD)
		return -1, unix.Stat_t{}, false, fmt.Errorf("%w: fstat dir %q: %v", ErrUnsafePath, dir, err)
	}
	if err := validateOwnedPrivateDirStat(&st, euid, dir); err != nil {
		_ = unix.Close(curFD)
		return -1, unix.Stat_t{}, false, err
	}
	return curFD, st, true, nil
}

// openOrCreateOwnedPrivateDir walks dir from "/" using O_DIRECTORY|O_NOFOLLOW.
// Missing trailing components are created with mkdirat(..., 0o700) + fchmod(0o700)
// ONLY after verifying the existing ancestor chain is symlink-free and owned-private.
func openOrCreateOwnedPrivateDir(dir string) (int, unix.Stat_t, error) {
	parts, err := security.ValidateLexicalAbsolutePath(dir)
	if err != nil || len(parts) == 0 {
		return -1, unix.Stat_t{}, fmt.Errorf("%w: invalid dir %q", ErrUnsafePath, dir)
	}
	euid := uint32(os.Geteuid())
	curFD, err := restoreOpenatNoEINTR(
		unix.AT_FDCWD, "/", unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0,
	)
	if err != nil {
		return -1, unix.Stat_t{}, fmt.Errorf("%w: open root: %v", ErrUnsafePath, err)
	}
	creating := false
	for i, comp := range parts {
		if !creating {
			nextFD, err := restoreOpenatNoEINTR(
				curFD, comp, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0,
			)
			if err == nil {
				_ = unix.Close(curFD)
				var st unix.Stat_t
				if fErr := restoreFstatNoEINTR(nextFD, &st); fErr != nil {
					_ = unix.Close(nextFD)
					return -1, unix.Stat_t{}, fmt.Errorf("%w: fstat ancestor %q: %v", ErrUnsafePath, comp, fErr)
				}
				if st.Mode&unix.S_IFMT != unix.S_IFDIR {
					_ = unix.Close(nextFD)
					return -1, unix.Stat_t{}, fmt.Errorf("%w: ancestor %q is not a directory", ErrUnsafePath, comp)
				}
				curFD = nextFD
				continue
			}
			if !errors.Is(err, unix.ENOENT) {
				_ = unix.Close(curFD)
				return -1, unix.Stat_t{}, fmt.Errorf("%w: open ancestor %q: %v", ErrUnsafePath, comp, err)
			}
			var missSt unix.Stat_t
			if stErr := restoreFstatatNoEINTR(curFD, comp, &missSt, unix.AT_SYMLINK_NOFOLLOW); !errors.Is(stErr, unix.ENOENT) {
				_ = unix.Close(curFD)
				return -1, unix.Stat_t{}, fmt.Errorf("%w: unsafe ancestor %q", ErrUnsafePath, comp)
			}
			if i == 0 {
				_ = unix.Close(curFD)
				return -1, unix.Stat_t{}, fmt.Errorf("%w: root ancestor is not owned private", ErrUnsafePath)
			}
			var ancSt unix.Stat_t
			if fErr := restoreFstatNoEINTR(curFD, &ancSt); fErr != nil {
				_ = unix.Close(curFD)
				return -1, unix.Stat_t{}, fmt.Errorf("%w: fstat ancestor: %v", ErrUnsafePath, fErr)
			}
			if vErr := validateOwnedPrivateDirStat(&ancSt, euid, dir); vErr != nil {
				_ = unix.Close(curFD)
				return -1, unix.Stat_t{}, vErr
			}
			creating = true
		}

		if err := unix.Mkdirat(curFD, comp, 0o700); err != nil {
			_ = unix.Close(curFD)
			return -1, unix.Stat_t{}, fmt.Errorf("store: mkdir config parent %q: %w", comp, err)
		}
		nextFD, err := restoreOpenatNoEINTR(
			curFD, comp, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0,
		)
		if err != nil {
			_ = unix.Close(curFD)
			return -1, unix.Stat_t{}, fmt.Errorf("%w: open created dir %q: %v", ErrUnsafePath, comp, err)
		}
		if err := restoreFchmodNoEINTR(nextFD, 0o700); err != nil {
			_ = unix.Close(nextFD)
			_ = unix.Close(curFD)
			return -1, unix.Stat_t{}, err
		}
		if err := restoreFsyncNoEINTR(nextFD); err != nil {
			_ = unix.Close(nextFD)
			_ = unix.Close(curFD)
			return -1, unix.Stat_t{}, err
		}
		if err := restoreFsyncNoEINTR(curFD); err != nil {
			_ = unix.Close(nextFD)
			_ = unix.Close(curFD)
			return -1, unix.Stat_t{}, err
		}
		_ = unix.Close(curFD)
		curFD = nextFD
	}

	var st unix.Stat_t
	if err := restoreFstatNoEINTR(curFD, &st); err != nil {
		_ = unix.Close(curFD)
		return -1, unix.Stat_t{}, fmt.Errorf("%w: fstat dir %q: %v", ErrUnsafePath, dir, err)
	}
	if err := validateOwnedPrivateDirStat(&st, euid, dir); err != nil {
		_ = unix.Close(curFD)
		return -1, unix.Stat_t{}, err
	}
	return curFD, st, nil
}

func revalidateOwnedPrivateParent(
	dirFD int,
	parentPath string,
	expected security.FileIdentity,
	euid uint32,
) error {
	return revalidatePrivateDir(
		parentPath, dirFD, expected, euid,
		validateOwnedPrivateDirStat, openOwnedPrivateDir, wrapUnsafePathErr,
	)
}

func validateExistingConfigAt(dirFD int, name string, euid uint32, displayPath string) error {
	var st unix.Stat_t
	err := restoreFstatatNoEINTR(dirFD, name, &st, unix.AT_SYMLINK_NOFOLLOW)
	if err != nil {
		if errors.Is(err, unix.ENOENT) {
			return nil
		}
		return fmt.Errorf("%w: stat config %q: %v", ErrUnsafePath, displayPath, err)
	}
	return validatePrivateConfigStat(&st, euid, displayPath)
}

func readPrivateRegularFileAt(
	dirFD int,
	name string,
	displayPath string,
	maxBytes int64,
) ([]byte, security.FileIdentity, error) {
	euid := uint32(os.Geteuid())
	var preSt unix.Stat_t
	if err := restoreFstatatNoEINTR(dirFD, name, &preSt, unix.AT_SYMLINK_NOFOLLOW); err != nil {
		if errors.Is(err, unix.ENOENT) {
			return nil, security.FileIdentity{}, err
		}
		return nil, security.FileIdentity{}, fmt.Errorf("%w: stat config %q: %v", ErrUnsafePath, displayPath, err)
	}
	if err := validatePrivateConfigStat(&preSt, euid, displayPath); err != nil {
		return nil, security.FileIdentity{}, err
	}
	fd, err := restoreOpenatNoEINTR(
		dirFD, name, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC, 0,
	)
	if err != nil {
		if errors.Is(err, unix.ENOENT) {
			return nil, security.FileIdentity{}, err
		}
		return nil, security.FileIdentity{}, fmt.Errorf("%w: open config %q: %v", ErrUnsafePath, displayPath, err)
	}
	f := os.NewFile(uintptr(fd), displayPath)
	defer f.Close()

	var beforeSt unix.Stat_t
	if err := restoreFstatNoEINTR(fd, &beforeSt); err != nil {
		return nil, security.FileIdentity{}, err
	}
	if err := validatePrivateConfigStat(&beforeSt, euid, displayPath); err != nil {
		return nil, security.FileIdentity{}, err
	}
	beforeID := security.FileIdentityFromStat(&beforeSt)
	if !beforeID.SameFile(security.FileIdentityFromStat(&preSt)) {
		return nil, security.FileIdentity{}, fmt.Errorf("%w: config %q changed during open", ErrUnsafePath, displayPath)
	}
	if beforeSt.Size > maxBytes {
		return nil, security.FileIdentity{}, fmt.Errorf("%w: config %q exceeds %d bytes", ErrInvalidInput, displayPath, maxBytes)
	}
	raw, err := io.ReadAll(io.LimitReader(f, maxBytes+1))
	if err != nil {
		return nil, security.FileIdentity{}, err
	}
	if int64(len(raw)) > maxBytes {
		return nil, security.FileIdentity{}, fmt.Errorf("%w: config %q exceeds %d bytes", ErrInvalidInput, displayPath, maxBytes)
	}
	var afterSt, entrySt unix.Stat_t
	if err := restoreFstatNoEINTR(fd, &afterSt); err != nil {
		return nil, security.FileIdentity{}, err
	}
	if err := restoreFstatatNoEINTR(dirFD, name, &entrySt, unix.AT_SYMLINK_NOFOLLOW); err != nil {
		return nil, security.FileIdentity{}, fmt.Errorf("%w: re-stat config %q: %v", ErrUnsafePath, displayPath, err)
	}
	if !security.FileIdentityFromStat(&afterSt).SameStamp(beforeID) ||
		!security.FileIdentityFromStat(&entrySt).SameStamp(beforeID) {
		return nil, security.FileIdentity{}, fmt.Errorf("%w: config %q changed during read", ErrUnsafePath, displayPath)
	}
	return raw, beforeID, nil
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
	tmpFD, err := restoreOpenatNoEINTR(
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

	if err := restoreFchmodNoEINTR(tmpFD, 0o600); err != nil {
		return false, err
	}
	if err := restoreWriteAllFD(tmpFD, data); err != nil {
		return false, err
	}
	if err := restoreFsyncNoEINTR(tmpFD); err != nil {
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
	if err := restoreRenameatNoEINTR(dirFD, tmpName, dirFD, baseName); err != nil {
		return false, err
	}
	renamed = true
	if err := restoreFsyncNoEINTR(dirFD); err != nil {
		return true, err
	}
	return true, nil
}

func restoreOpenatNoEINTR(dirFD int, name string, flags int, mode uint32) (int, error) {
	for {
		fd, err := unix.Openat(dirFD, name, flags, mode)
		if !errors.Is(err, unix.EINTR) {
			return fd, err
		}
	}
}

func restoreFstatNoEINTR(fd int, st *unix.Stat_t) error {
	for {
		err := unix.Fstat(fd, st)
		if !errors.Is(err, unix.EINTR) {
			return err
		}
	}
}

func restoreFstatatNoEINTR(dirFD int, name string, st *unix.Stat_t, flags int) error {
	for {
		err := unix.Fstatat(dirFD, name, st, flags)
		if !errors.Is(err, unix.EINTR) {
			return err
		}
	}
}

func restoreFchmodNoEINTR(fd int, mode uint32) error {
	for {
		err := unix.Fchmod(fd, mode)
		if !errors.Is(err, unix.EINTR) {
			return err
		}
	}
}

func restoreFsyncNoEINTR(fd int) error {
	for {
		err := unix.Fsync(fd)
		if !errors.Is(err, unix.EINTR) {
			return err
		}
	}
}

func restoreRenameatNoEINTR(oldDirFD int, oldName string, newDirFD int, newName string) error {
	for {
		err := unix.Renameat(oldDirFD, oldName, newDirFD, newName)
		if !errors.Is(err, unix.EINTR) {
			return err
		}
	}
}

func restoreWriteAllFD(fd int, buf []byte) error {
	for len(buf) > 0 {
		n, err := unix.Write(fd, buf)
		if errors.Is(err, unix.EINTR) {
			continue
		}
		if err != nil {
			return err
		}
		buf = buf[n:]
	}
	return nil
}

func isPathInsideDir(p, dir string) bool {
	rel, err := filepath.Rel(dir, p)
	if err != nil {
		return false
	}
	return rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator))
}
