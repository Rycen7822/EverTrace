package store

import (
	"context"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"strings"

	"evertrace/storage/sqlite"
	"github.com/google/uuid"
	"github.com/ncruces/go-sqlite3"
	"github.com/ncruces/go-sqlite3/ext/fts5"
)

type BackupOptions struct {
	JobID string
}

type BackupResult struct {
	JobID      string
	BackupDir  string
	DBPath     string
	SizeBytes  int64
	SeqCounter int64
	StoreUUID  string
}

func isSafeJobID(id string) bool {
	if id == "" || len(id) > 128 || strings.Contains(id, "..") {
		return false
	}
	for i := range len(id) {
		c := id[i]
		if !((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '-' || c == '_' || c == '.') {
			return false
		}
	}
	return true
}

// CreateBackup writes an online atomic SQLite backup via VACUUM INTO and verifies it with PRAGMA quick_check.
func (s *Store) CreateBackup(ctx context.Context, opts BackupOptions) (*BackupResult, error) {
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

	backupsDir := filepath.Join(s.dataDir, "backups")
	if err := os.MkdirAll(backupsDir, 0o700); err != nil {
		return nil, fmt.Errorf("store: mkdir backups: %w", err)
	}
	finalDir := filepath.Join(backupsDir, "backup-"+jobID)
	if _, err := os.Lstat(finalDir); err == nil {
		return nil, fmt.Errorf("%w: backup dir %q already exists", ErrConflict, finalDir)
	}

	stagingDir := filepath.Join(backupsDir, ".staging-"+jobID)
	_ = os.RemoveAll(stagingDir)
	if err := os.MkdirAll(stagingDir, 0o700); err != nil {
		return nil, fmt.Errorf("store: mkdir backup staging: %w", err)
	}
	keepStaging := false
	defer func() {
		if !keepStaging {
			_ = os.RemoveAll(stagingDir)
		}
	}()

	stagedDB := filepath.Join(stagingDir, dbFileName)
	escaped := strings.ReplaceAll(stagedDB, "'", "''")
	if err := s.runWriterMaintenance(ctx, false, func(ctx context.Context) error {
		oldCtx := s.writer.SetInterrupt(ctx)
		defer s.writer.SetInterrupt(oldCtx)
		if err := s.writer.Exec(`VACUUM INTO '` + escaped + `'`); err != nil {
			return fmt.Errorf("store: vacuum into backup: %w", err)
		}
		return nil
	}); err != nil {
		return nil, err
	}
	_ = os.Chmod(stagedDB, 0o600)

	verified, err := VerifyBackup(stagingDir)
	if err != nil {
		return nil, err
	}
	if err := os.Rename(stagingDir, finalDir); err != nil {
		return nil, fmt.Errorf("store: publish backup dir: %w", err)
	}
	keepStaging = true
	verified.JobID = jobID
	verified.BackupDir = finalDir
	verified.DBPath = filepath.Join(finalDir, dbFileName)
	return verified, nil
}

// VerifyBackup checks a backup directory (or standalone sqlite file) with PRAGMA quick_check, schema, and FTS parity.
func VerifyBackup(backupDir string) (*BackupResult, error) {
	ensureFTS5Registered()
	if backupDir == "" {
		return nil, fmt.Errorf("%w: empty backup path", ErrBackupCorrupt)
	}
	dbPath := backupDir
	fi, err := os.Lstat(backupDir)
	if err != nil {
		return nil, fmt.Errorf("%w: stat backup: %v", ErrBackupCorrupt, err)
	}
	if fi.IsDir() {
		dbPath = filepath.Join(backupDir, dbFileName)
		fi, err = os.Lstat(dbPath)
		if err != nil {
			return nil, fmt.Errorf("%w: stat backup db: %v", ErrBackupCorrupt, err)
		}
	}
	if !fi.Mode().IsRegular() {
		return nil, fmt.Errorf("%w: backup db is not a regular file", ErrBackupCorrupt)
	}

	uri := (&url.URL{Scheme: "file", Path: dbPath, RawQuery: "immutable=1"}).String()
	conn, err := sqlite3.OpenFlags(uri, sqlite3.OPEN_READONLY|sqlite3.OPEN_URI|sqlite3.OPEN_NOFOLLOW)
	if err != nil {
		return nil, fmt.Errorf("%w: open backup db: %v", ErrBackupCorrupt, err)
	}
	defer conn.Close()
	if err := fts5.Register(conn); err != nil {
		return nil, fmt.Errorf("%w: register fts5: %v", ErrBackupCorrupt, err)
	}
	if err := conn.Exec(`PRAGMA query_only = ON;`); err != nil {
		return nil, fmt.Errorf("%w: query_only: %v", ErrBackupCorrupt, err)
	}

	qc, err := queryPragmaText(conn, `PRAGMA quick_check`)
	if err != nil || qc != "ok" {
		return nil, fmt.Errorf("%w: quick_check=%q err=%v", ErrBackupCorrupt, qc, err)
	}
	appID, err := queryPragmaInt64(conn, `PRAGMA application_id`)
	if err != nil || appID != ApplicationID {
		return nil, fmt.Errorf("%w: bad application_id", ErrBackupCorrupt)
	}
	userVer, err := queryPragmaInt64(conn, `PRAGMA user_version`)
	if err != nil || userVer != UserVersion {
		return nil, fmt.Errorf("%w: bad user_version", ErrBackupCorrupt)
	}
	if err := validatePhysicalSchema(conn); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrBackupCorrupt, err)
	}
	docsCnt, err := sqlite.QuerySingleInt64(conn, `SELECT COUNT(*) FROM search_docs`)
	if err != nil {
		return nil, fmt.Errorf("%w: count search_docs: %v", ErrBackupCorrupt, err)
	}
	ftsCnt, err := sqlite.QuerySingleInt64(conn, `SELECT COUNT(*) FROM search_fts`)
	if err != nil || docsCnt != ftsCnt {
		return nil, fmt.Errorf("%w: fts parity mismatch docs=%d fts=%d err=%v", ErrBackupCorrupt, docsCnt, ftsCnt, err)
	}
	meta, err := (&ReadTx{ctx: context.Background(), conn: conn}).GetStoreMeta()
	if err != nil {
		return nil, fmt.Errorf("%w: read store_meta: %v", ErrBackupCorrupt, err)
	}
	return &BackupResult{
		BackupDir:  backupDir,
		DBPath:     dbPath,
		SizeBytes:  fi.Size(),
		SeqCounter: meta.SeqCounter,
		StoreUUID:  meta.StoreUUID,
	}, nil
}
