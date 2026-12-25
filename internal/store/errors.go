package store

import (
	"errors"
	"fmt"
)

var (
	// ErrWriterAlreadyRunning indicates another process holds the sibling writer lock.
	ErrWriterAlreadyRunning = errors.New("store: writer already running")
	// ErrStoreCorrupt indicates external-write data_version poisoning, schema corruption, or lock/inode tampering.
	ErrStoreCorrupt = errors.New("store: database corrupt or externally modified")
	// ErrStoreClosed indicates the store handle has been closed.
	ErrStoreClosed = errors.New("store: handle closed")
	// ErrNotFound indicates the requested row or object does not exist.
	ErrNotFound = errors.New("store: not found")
	// ErrInvalidInput indicates invalid query, cursor, or mutation parameters.
	ErrInvalidInput = errors.New("store: invalid input")
	// ErrConflict indicates a state transition or idempotency conflict.
	ErrConflict = errors.New("store: conflict")
	// ErrUnsafePath indicates a symlink, invalid permissions, wrong owner, or unsafe lexical path.
	ErrUnsafePath = errors.New("store: unsafe filesystem path or permissions")
	// ErrBackupWALBusy indicates PRAGMA wal_checkpoint(TRUNCATE) returned busy!=0 during quiesce (non-fatal; writer stays healthy).
	ErrBackupWALBusy = errors.New("store: wal checkpoint busy during backup quiesce")
	// ErrInsufficientSpace indicates available filesystem space is below required backup size + safety reserve.
	ErrInsufficientSpace = errors.New("store: insufficient disk space for backup")
	// ErrBackupCorrupt indicates backup verification failed (manifest mismatch, sidecar present, SHA-256 or FTS parity error).
	ErrBackupCorrupt = errors.New("store: backup verification failed")
	// ErrRestoreFailed indicates an offline restore could not be completed.
	ErrRestoreFailed = errors.New("store: offline restore failed")
)

// RestoreError reports detailed failure locators when an offline restore fails
// during swap or config activation.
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
