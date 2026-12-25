//go:build linux

package storage_and_recovery_test

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ncruces/go-sqlite3"

	"evertrace/internal/model"
	"evertrace/internal/store"
	"evertrace/internal/testkit"
	"evertrace/internal/vector"
)

func strPtr(s string) *string { return &s }
func int64Ptr(v int64) *int64 { return &v }

func testGuards(seed byte) model.ObjectDeletionGuards {
	h := strings.Repeat(string([]byte{'0' + seed}), 64)
	return model.ObjectDeletionGuards{
		SemanticKindHash:          h,
		CanonicalPayloadHash:      h,
		ScopeIdentityHash:         h,
		SourceDerivationGuardHash: h,
	}
}

func countTableRows(t *testing.T, conn *sqlite3.Conn, query string, args ...any) int64 {
	t.Helper()
	stmt, _, err := conn.Prepare(query)
	if err != nil {
		t.Fatalf("prepare %q: %v", query, err)
	}
	defer stmt.Close()
	for i, a := range args {
		idx := i + 1
		switch v := a.(type) {
		case string:
			_ = stmt.BindText(idx, v)
		case int64:
			_ = stmt.BindInt64(idx, v)
		case int:
			_ = stmt.BindInt(idx, v)
		default:
			t.Fatalf("unsupported bind arg type %T", a)
		}
	}
	if !stmt.Step() {
		if err := stmt.Err(); err != nil {
			t.Fatalf("step %q: %v", query, err)
		}
		t.Fatalf("query %q returned no rows", query)
	}
	return stmt.ColumnInt64(0)
}

func TestFreshStoreBootstrapReopenPrivateAndLazyVector(t *testing.T) {
	t.Parallel()
	env := testkit.NewEnv(t)

	vecIdx := vector.NewIndex()
	defer vecIdx.Close()

	st, err := store.OpenWriter(env.DataDir, store.WithVectorIndex(vecIdx))
	if err != nil {
		t.Fatalf("OpenWriter: %v", err)
	}

	// Single SQLite file exists with 0600 permissions inside 0700 store/.
	for _, dir := range []string{env.DataDir, filepath.Join(env.DataDir, "store")} {
		fi, err := os.Lstat(dir)
		if err != nil {
			t.Fatalf("Lstat(%s): %v", dir, err)
		}
		if fi.Mode().Perm() != 0o700 {
			t.Fatalf("dir %s mode=%#o want 0700", dir, fi.Mode().Perm())
		}
	}
	for _, f := range []string{st.DBPath(), st.LockPath()} {
		fi, err := os.Lstat(f)
		if err != nil {
			t.Fatalf("Lstat(%s): %v", f, err)
		}
		if fi.Mode().Perm() != 0o600 {
			t.Fatalf("file %s mode=%#o want 0600", f, fi.Mode().Perm())
		}
	}

	// Lazy vector index starts completely unloaded with zero rows/memory.
	if stats := vecIdx.Stats(); stats.Loaded || stats.DocCount != 0 {
		t.Fatalf("fresh store vector index must stay lazy: %+v", stats)
	}

	// Verify WAL sidecars are tightened to 0600 after first write.
	var storeUUID string
	if err := st.WithWriteTx(context.Background(), func(tx *store.Tx) error {
		meta, err := tx.GetStoreMeta()
		if err != nil {
			return err
		}
		storeUUID = meta.StoreUUID
		return nil
	}); err != nil {
		t.Fatalf("WithWriteTx: %v", err)
	}
	for _, suf := range []string{"-wal", "-shm"} {
		if fi, err := os.Lstat(st.DBPath() + suf); err == nil {
			if fi.Mode().Perm() != 0o600 {
				t.Fatalf("sidecar %s mode=%#o want 0600", suf, fi.Mode().Perm())
			}
		}
	}

	if err := st.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}

	// Reopen must preserve store_uuid, schema, and FTS parity idempotently.
	st2, err := store.OpenWriter(env.DataDir)
	if err != nil {
		t.Fatalf("reopen OpenWriter: %v", err)
	}
	defer st2.Close()

	if err := st2.WithReadTx(context.Background(), func(rx *store.ReadTx) error {
		meta, err := rx.GetStoreMeta()
		if err != nil {
			return err
		}
		if meta.StoreUUID != storeUUID {
			t.Fatalf("reopened StoreUUID=%q want %q", meta.StoreUUID, storeUUID)
		}
		docs, fts, ok, err := rx.CheckFTSParity()
		if err != nil || !ok || docs != 0 || fts != 0 {
			t.Fatalf("reopen FTS parity docs=%d fts=%d ok=%v err=%v", docs, fts, ok, err)
		}
		return nil
	}); err != nil {
		t.Fatalf("WithReadTx after reopen: %v", err)
	}
}

func TestSiblingWriterLockExclusivityRootSwapAndPathHardening(t *testing.T) {
	t.Parallel()
	env := testkit.NewEnv(t)

	// 1. Second writer is refused while first writer keeps the store functional.
	st, err := store.OpenWriter(env.DataDir)
	if err != nil {
		t.Fatalf("OpenWriter first: %v", err)
	}
	if _, err := store.OpenWriter(env.DataDir); !errors.Is(err, store.ErrWriterAlreadyRunning) {
		t.Fatalf("second OpenWriter err=%v want ErrWriterAlreadyRunning", err)
	}
	if err := st.WithWriteTx(context.Background(), func(tx *store.Tx) error {
		return tx.UpsertTask(store.Task{
			RevisionID:    model.NewRevisionID().String(),
			TaskID:        model.NewTaskID().String(),
			IsCurrent:     true,
			Lifecycle:     "active",
			CanonicalGoal: "first writer keeps store",
			CreatedAtUS:   100,
			OccurredAtUS:  100,
			IngestedAtUS:  100,
			PayloadJSON:   `{}`,
		})
	}); err != nil {
		t.Fatalf("first writer write after refused second writer: %v", err)
	}
	if err := st.Close(); err != nil {
		t.Fatalf("Close first: %v", err)
	}

	// 2. Sibling lock survives data_dir root swap when rebound, while still blocking a second locker.
	lock, err := store.AcquireSiblingWriterLock(env.DataDir)
	if err != nil {
		t.Fatalf("AcquireSiblingWriterLock: %v", err)
	}
	defer lock.Close()

	if _, err := store.AcquireSiblingWriterLock(env.DataDir); !errors.Is(err, store.ErrWriterAlreadyRunning) {
		t.Fatalf("competing AcquireSiblingWriterLock err=%v want ErrWriterAlreadyRunning", err)
	}
	oldBackup := env.DataDir + ".old-swap"
	newRoot := env.DataDir + ".new-swap"
	testkit.Mkdir700(t, newRoot)
	if err := os.Rename(env.DataDir, oldBackup); err != nil {
		t.Fatalf("rename old: %v", err)
	}
	if err := os.Rename(newRoot, env.DataDir); err != nil {
		t.Fatalf("rename new: %v", err)
	}
	if err := lock.ValidateHeld(); !errors.Is(err, store.ErrStoreCorrupt) {
		t.Fatalf("ValidateHeld before RebindRestoredRoot err=%v want ErrStoreCorrupt", err)
	}
	if _, err := store.AcquireSiblingWriterLock(env.DataDir); !errors.Is(err, store.ErrWriterAlreadyRunning) {
		t.Fatalf("lock must remain exclusive across root swap: err=%v", err)
	}

	// 3. Reject symlinks, wrong file types, and permissive modes on data_dir / lock file.
	root := testkit.TempDir(t)
	realDir := filepath.Join(root, "real")
	testkit.Mkdir700(t, realDir)
	symData := filepath.Join(root, "sym-data")
	if err := os.Symlink(realDir, symData); err != nil {
		t.Fatalf("symlink data_dir: %v", err)
	}
	if _, err := store.OpenWriter(symData); !errors.Is(err, store.ErrUnsafePath) {
		t.Fatalf("symlink data_dir err=%v want ErrUnsafePath", err)
	}

	badPermDir := filepath.Join(root, "perm-data")
	if err := os.Mkdir(badPermDir, 0o755); err != nil {
		t.Fatalf("mkdir 0755: %v", err)
	}
	if err := os.Chmod(badPermDir, 0o755); err != nil {
		t.Fatalf("chmod 0755: %v", err)
	}
	if _, err := store.OpenWriter(badPermDir); !errors.Is(err, store.ErrUnsafePath) {
		t.Fatalf("0755 data_dir err=%v want ErrUnsafePath", err)
	}

	badLockData := filepath.Join(root, "badlock-data")
	testkit.Mkdir700(t, badLockData)
	lockPath, err := store.SiblingLockPath(badLockData)
	if err != nil {
		t.Fatalf("SiblingLockPath: %v", err)
	}
	if err := os.WriteFile(lockPath, nil, 0o644); err != nil {
		t.Fatalf("write bad lock: %v", err)
	}
	if err := os.Chmod(lockPath, 0o644); err != nil {
		t.Fatalf("chmod bad lock: %v", err)
	}
	if _, err := store.OpenWriter(badLockData); !errors.Is(err, store.ErrUnsafePath) {
		t.Fatalf("0644 sibling lock err=%v want ErrUnsafePath", err)
	}
}

func TestWriteTxRollbackAtomicityAndAuditIdempotency(t *testing.T) {
	t.Parallel()
	env := testkit.NewEnv(t)

	st, err := store.OpenWriter(env.DataDir)
	if err != nil {
		t.Fatalf("OpenWriter: %v", err)
	}
	defer st.Close()

	// Preflight error inside WithWriteTx must roll back ALL partial mutations cleanly.
	sentinel := errors.New("preflight failure")
	taskID := model.NewTaskID().String()
	err = st.WithWriteTx(context.Background(), func(tx *store.Tx) error {
		if err := tx.UpsertTask(store.Task{
			RevisionID:    model.NewRevisionID().String(),
			TaskID:        taskID,
			IsCurrent:     true,
			Lifecycle:     "active",
			CanonicalGoal: "must rollback",
			CreatedAtUS:   100,
			OccurredAtUS:  100,
			IngestedAtUS:  100,
			PayloadJSON:   `{}`,
		}); err != nil {
			return err
		}
		return sentinel
	})
	if !errors.Is(err, sentinel) {
		t.Fatalf("expected sentinel error, got %v", err)
	}
	if err := st.WithReadTx(context.Background(), func(rx *store.ReadTx) error {
		if _, err := rx.GetCurrentTask(taskID); !errors.Is(err, store.ErrNotFound) {
			t.Fatalf("rolled-back task leaked into store: %v", err)
		}
		return nil
	}); err != nil {
		t.Fatalf("WithReadTx: %v", err)
	}

	// Relational idempotency key on governance_audit_events survives replay & reopen.
	reqID := model.NewRequestID().String()
	ev := store.GovernanceAuditEvent{
		AuditID:      "audit:" + model.NewRequestID().String(),
		RequestID:    reqID,
		Actor:        "web_user",
		Action:       "accept",
		TargetKind:   "proposal",
		TargetID:     model.NewRevisionProposalID().String(),
		OccurredAtUS: 200,
		PayloadJSON:  `{"decision":"accepted"}`,
	}
	if err := st.WithWriteTx(context.Background(), func(tx *store.Tx) error {
		replayed, err := tx.InsertGovernanceAuditEvent(ev)
		if err != nil || replayed {
			t.Fatalf("first InsertGovernanceAuditEvent replayed=%v err=%v", replayed, err)
		}
		replayed2, err := tx.InsertGovernanceAuditEvent(ev)
		if err != nil || !replayed2 {
			t.Fatalf("duplicate InsertGovernanceAuditEvent replayed=%v err=%v", replayed2, err)
		}
		return nil
	}); err != nil {
		t.Fatalf("WithWriteTx idempotency: %v", err)
	}
}

func TestExternalWriteDataVersionPoisoning(t *testing.T) {
	t.Parallel()
	env := testkit.NewEnv(t)

	st, err := store.OpenWriter(env.DataDir)
	if err != nil {
		t.Fatalf("OpenWriter: %v", err)
	}
	defer st.Close()

	// Baseline healthy write succeeds.
	if err := st.WithWriteTx(context.Background(), func(tx *store.Tx) error {
		return tx.UpsertTask(store.Task{
			RevisionID:    model.NewRevisionID().String(),
			TaskID:        model.NewTaskID().String(),
			IsCurrent:     true,
			Lifecycle:     "active",
			CanonicalGoal: "before external tamper",
			CreatedAtUS:   100,
			OccurredAtUS:  100,
			IngestedAtUS:  100,
			PayloadJSON:   `{}`,
		})
	}); err != nil {
		t.Fatalf("baseline WithWriteTx: %v", err)
	}
	if st.Poisoned() {
		t.Fatalf("healthy store reported Poisoned=true")
	}

	// Simulate an illicit external process mutating evertrace.sqlite directly,
	// bumping SQLite's PRAGMA data_version behind Store's back.
	rogueConn, err := sqlite3.OpenFlags(st.DBPath(), sqlite3.OPEN_READWRITE|sqlite3.OPEN_NOFOLLOW)
	if err != nil {
		t.Fatalf("open rogue sqlite conn: %v", err)
	}
	if err := rogueConn.Exec(`UPDATE store_meta SET seq_counter = seq_counter + 1 WHERE id = 1`); err != nil {
		_ = rogueConn.Close()
		t.Fatalf("rogue external write failed: %v", err)
	}
	_ = rogueConn.Close()

	// Next WithWriteTx MUST detect PRAGMA data_version drift, fail closed with
	// ErrStoreCorrupt, poison the handle, and reject subsequent writes & backups.
	err = st.WithWriteTx(context.Background(), func(tx *store.Tx) error {
		t.Errorf("tx callback must not execute on externally poisoned DB")
		return nil
	})
	if !errors.Is(err, store.ErrStoreCorrupt) {
		t.Fatalf("expected ErrStoreCorrupt on external write, got %v", err)
	}
	if !st.Poisoned() {
		t.Fatalf("expected Store.Poisoned() == true after external write")
	}

	// Subsequent writes & backup attempts stay permanently fail-closed.
	if err := st.WithWriteTx(context.Background(), func(tx *store.Tx) error { return nil }); !errors.Is(err, store.ErrStoreCorrupt) {
		t.Fatalf("subsequent write after poison err=%v want ErrStoreCorrupt", err)
	}
	if _, err := st.QuiesceForBackup(context.Background(), store.BackupOptions{JobID: "poison-check"}); !errors.Is(err, store.ErrStoreCorrupt) {
		t.Fatalf("backup after poison err=%v want ErrStoreCorrupt", err)
	}
}

func TestHookBinaryZeroSQLiteAndStoreDependencyBoundary(t *testing.T) {
	t.Parallel()
	cmd := exec.Command("go", "list", "-deps", "evertrace/cmd/evertrace-hook")
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("go list -deps evertrace/cmd/evertrace-hook: %v\n%s", err, string(out))
	}
	forbidden := []string{
		"ncruces/go-sqlite3",
		"modernc.org/sqlite",
		"mattn/go-sqlite3",
		"evertrace/internal/store",
		"evertrace/internal/sqliteutil",
		"evertrace/internal/adapter",
		"evertrace/internal/vector",
		"evertrace/internal/llm",
		"evertrace/internal/web",
	}
	for _, line := range strings.Split(strings.TrimSpace(string(out)), "\n") {
		pkg := strings.TrimSpace(line)
		if pkg == "net/http" {
			t.Fatalf("cmd/evertrace-hook illegally imports net/http")
		}
		for _, bad := range forbidden {
			if strings.Contains(pkg, bad) {
				t.Fatalf("cmd/evertrace-hook violated zero-DB boundary by importing %q", pkg)
			}
		}
	}
}
