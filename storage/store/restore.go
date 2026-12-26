package store

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"

	"github.com/google/uuid"
)

type RestoreOfflineOptions struct {
	DataDir   string
	BackupDir string
	JobID     string
}

type RestoreResult struct {
	JobID       string
	DataDir     string
	RollbackDir string
}

// RestoreOffline holds the exclusive SiblingWriterLock, verifies the backup with PRAGMA quick_check,
// copies the existing DB to <parent>/<data_dir>.rollback-<job_id>, and swaps the restored DB into place.
func RestoreOffline(ctx context.Context, opts RestoreOfflineOptions) (*RestoreResult, error) {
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

	verified, err := VerifyBackup(opts.BackupDir)
	if err != nil {
		return nil, err
	}

	activeDir := lock.DataDir()
	storeDir := filepath.Join(activeDir, storeSubdirName)
	if err := os.MkdirAll(storeDir, 0o700); err != nil {
		return nil, fmt.Errorf("store: mkdir store dir: %w", err)
	}

	rollbackDir := filepath.Join(filepath.Dir(activeDir), filepath.Base(activeDir)+".rollback-"+jobID)
	if _, err := os.Lstat(rollbackDir); err == nil {
		return nil, fmt.Errorf("%w: rollback dir %q already exists", ErrConflict, rollbackDir)
	}
	if err := os.MkdirAll(rollbackDir, 0o700); err != nil {
		return nil, fmt.Errorf("store: mkdir rollback dir: %w", err)
	}

	liveDB := filepath.Join(storeDir, dbFileName)
	if _, err := os.Stat(liveDB); err == nil {
		if err := copyFileSynced(liveDB, filepath.Join(rollbackDir, dbFileName), 0o600); err != nil {
			return nil, &RestoreError{Cause: err, RollbackDir: rollbackDir}
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, &RestoreError{Cause: err, RollbackDir: rollbackDir}
	}

	stagedDB := filepath.Join(storeDir, ".restore-"+jobID+".sqlite")
	if err := copyFileSynced(verified.DBPath, stagedDB, 0o600); err != nil {
		_ = os.Remove(stagedDB)
		return nil, &RestoreError{Cause: err, RollbackDir: rollbackDir}
	}
	for _, suf := range []string{"-wal", "-shm"} {
		_ = os.Remove(liveDB + suf)
	}
	if err := os.Rename(stagedDB, liveDB); err != nil {
		_ = os.Remove(stagedDB)
		return nil, &RestoreError{Cause: err, RollbackDir: rollbackDir}
	}

	return &RestoreResult{
		JobID:       jobID,
		DataDir:     activeDir,
		RollbackDir: rollbackDir,
	}, nil
}

func copyFileSynced(src, dst string, mode os.FileMode) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	out, err := os.OpenFile(dst, os.O_CREATE|os.O_EXCL|os.O_WRONLY, mode)
	if err != nil {
		return err
	}
	_, copyErr := io.Copy(out, in)
	syncErr := out.Sync()
	closeErr := out.Close()
	if copyErr != nil {
		return copyErr
	}
	if syncErr != nil {
		return syncErr
	}
	return closeErr
}
