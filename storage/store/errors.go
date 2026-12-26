package store

import (
	"errors"
	"fmt"
)

var (
	ErrWriterAlreadyRunning = errors.New("store: writer already running")
	ErrStoreCorrupt         = errors.New("store: database corrupt or externally modified")
	ErrStoreClosed          = errors.New("store: handle closed")
	ErrNotFound             = errors.New("store: not found")
	ErrInvalidInput         = errors.New("store: invalid input")
	ErrConflict             = errors.New("store: conflict")
	ErrUnsafePath           = errors.New("store: unsafe filesystem path or permissions")
	// ErrBackupWALBusy is non-fatal: QuiesceForBackup aborts cleanly without closing or poisoning the writer.
	ErrBackupWALBusy     = errors.New("store: wal checkpoint busy during backup quiesce")
	ErrInsufficientSpace = errors.New("store: insufficient disk space for backup")
	ErrBackupCorrupt     = errors.New("store: backup verification failed")
	ErrRestoreFailed     = errors.New("store: offline restore failed")
)

type RestoreError struct {
	Cause             error
	RollbackDir       string
	ResidualCandidate string
	RollbackFailed    bool
}

func (e *RestoreError) Error() string {
	if e == nil {
		return "<nil>"
	}
	return fmt.Sprintf("store: restore failed (rollback_failed=%v rollback_dir=%q residual=%q): %v",
		e.RollbackFailed, e.RollbackDir, e.ResidualCandidate, e.Cause)
}

func (e *RestoreError) Unwrap() error {
	if e == nil {
		return nil
	}
	return e.Cause
}

func (e *RestoreError) Is(target error) bool {
	return target == ErrRestoreFailed
}
