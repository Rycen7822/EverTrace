package store

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/ncruces/go-sqlite3"
)

func TestStoreWithReadTxSnapshotIsolationAndWALCheckpointRelease(t *testing.T) {
	t.Parallel()
	s := openTestStore(t)
	ctx := context.Background()

	const (
		sessionID = "sess-readtx-snap"
		taskID1   = "task:019d0000-0000-7000-8000-000000000801"
		taskID2   = "task:019d0000-0000-7000-8000-000000000802"
		wsID      = "ws:019d0000-0000-7000-8000-000000000803"
		epID      = "ep:019d0000-0000-7000-8000-000000000804"
		epRevID   = "019d0000-0000-7000-8000-000000000805"
	)

	// Seed 1 baseline task before the read transaction begins.
	if err := s.WithWriteTx(ctx, func(tx *Tx) error {
		return tx.UpsertTask(Task{
			RevisionID:    "rev-task-1",
			TaskID:        taskID1,
			IsCurrent:     true,
			Lifecycle:     "active",
			CanonicalGoal: "baseline task",
			CreatedAtUS:   1000,
			OccurredAtUS:  1000,
			IngestedAtUS:  1000,
			PayloadJSON:   `{}`,
		})
	}); err != nil {
		t.Fatalf("seed baseline task: %v", err)
	}

	query1Done := make(chan struct{})
	writeCommitted := make(chan struct{})
	writeErrCh := make(chan error, 1)

	go func() {
		<-query1Done
		writeErrCh <- s.WithWriteTx(ctx, func(tx *Tx) error {
			if err := tx.UpsertTask(Task{
				RevisionID:    "rev-task-2",
				TaskID:        taskID2,
				IsCurrent:     true,
				Lifecycle:     "active",
				CanonicalGoal: "concurrently committed task",
				CreatedAtUS:   2000,
				OccurredAtUS:  2000,
				IngestedAtUS:  2000,
				PayloadJSON:   `{}`,
			}); err != nil {
				return err
			}
			if err := tx.UpsertWorkEpisode(WorkEpisode{
				RevisionID:        epRevID,
				EpisodeID:         epID,
				IsCurrent:         true,
				TaskID:            taskID2,
				WorkstreamID:      wsID,
				LifecycleStatus:   "closed",
				BoundaryStatus:    "confirmed",
				SourceWatermark:   1,
				SemanticWatermark: 1,
				OccurredAtUS:      2000,
				IngestedAtUS:      2000,
				PayloadJSON:       `{}`,
			}, sessionID); err != nil {
				return err
			}
			_, err := tx.UpsertSearchDoc(SearchDoc{
				DocID:                "doc:readtx-snap-1",
				RowVariant:           "object",
				InstructionAuthority: "none",
				Text:                 "concurrently committed search doc",
			})
			return err
		})
		close(writeCommitted)
	}()

	// Inside ONE WithReadTx: Query 1 pins the WAL snapshot, concurrent WithWriteTx
	// commits new rows, and Query 2 MUST observe the exact same snapshot as Query 1.
	if err := s.WithReadTx(ctx, func(rx *ReadTx) error {
		if rx.Conn().GetAutocommit() {
			close(query1Done)
			return fmt.Errorf("expected WithReadTx connection to be inside an active transaction, got autocommit=true")
		}

		// Query 1: observe pre-write state across tasks, session episodes, and FTS parity.
		cnt1, err := querySingleInt64(rx.Conn(), `SELECT COUNT(*) FROM tasks WHERE is_current = 1`)
		if err != nil {
			close(query1Done)
			return err
		}
		if cnt1 != 1 {
			close(query1Done)
			return fmt.Errorf("query 1 task count = %d, want 1", cnt1)
		}
		page1, err := rx.ListSessionEpisodes(SessionEpisodesQuery{
			SessionID:  sessionID,
			Descending: true,
			Limit:      10,
		})
		if err != nil {
			close(query1Done)
			return err
		}
		if len(page1.Items) != 0 {
			close(query1Done)
			return fmt.Errorf("query 1 episodes = %d, want 0", len(page1.Items))
		}
		docs1, fts1, ok1, err := rx.CheckFTSParity()
		if err != nil {
			close(query1Done)
			return err
		}
		if !ok1 || docs1 != 0 || fts1 != 0 {
			close(query1Done)
			return fmt.Errorf("query 1 FTS parity = (%d,%d,%v), want (0,0,true)", docs1, fts1, ok1)
		}

		// Release concurrent writer and wait until its COMMIT completes.
		close(query1Done)
		<-writeCommitted

		// Query 2 in the SAME WithReadTx: MUST see the exact same snapshot as Query 1.
		cnt2, err := querySingleInt64(rx.Conn(), `SELECT COUNT(*) FROM tasks WHERE is_current = 1`)
		if err != nil {
			return err
		}
		if cnt2 != cnt1 {
			return fmt.Errorf("torn snapshot: query 1 saw %d tasks, query 2 saw %d tasks", cnt1, cnt2)
		}
		epCount2, err := rx.CountSessionEpisodes(sessionID)
		if err != nil {
			return err
		}
		if epCount2 != int64(len(page1.Items)) {
			return fmt.Errorf("torn snapshot: ListSessionEpisodes saw %d episodes, CountSessionEpisodes saw %d",
				len(page1.Items), epCount2)
		}
		docs2, fts2, ok2, err := rx.CheckFTSParity()
		if err != nil {
			return err
		}
		if !ok2 || docs2 != docs1 || fts2 != fts1 {
			return fmt.Errorf("torn snapshot: FTS parity drifted (%d,%d,%v) -> (%d,%d,%v)",
				docs1, fts1, ok1, docs2, fts2, ok2)
		}
		return nil
	}); err != nil {
		t.Fatalf("WithReadTx snapshot isolation failed: %v", err)
	}

	if err := <-writeErrCh; err != nil {
		t.Fatalf("concurrent WithWriteTx failed: %v", err)
	}

	// Verify pooled idle reader connections returned to autocommit mode (no leaked tx).
	s.readerMu.Lock()
	idleCount := len(s.idleReaders)
	for i, pc := range s.idleReaders {
		if !pc.conn.GetAutocommit() {
			s.readerMu.Unlock()
			t.Fatalf("idle reader %d still has an open transaction after WithReadTx returned", i)
		}
	}
	s.readerMu.Unlock()
	if idleCount == 0 {
		t.Fatalf("expected clean reader connection to be returned to idle pool")
	}

	// Verify WAL read mark was immediately released so TRUNCATE checkpoint is NOT
	// blocked even while pooled idle reader connections remain open!
	s.writerMu.Lock()
	busy, cpErr := checkpointWALTruncate(s.writer)
	s.writerMu.Unlock()
	if cpErr != nil {
		t.Fatalf("checkpointWALTruncate after WithReadTx: %v", cpErr)
	}
	if busy != 0 {
		t.Fatalf("WAL checkpoint blocked (busy=%d) after WithReadTx returned; read mark leaked", busy)
	}

	// A subsequent WithReadTx MUST now see all concurrently committed rows.
	if err := s.WithReadTx(ctx, func(rx *ReadTx) error {
		cnt, err := querySingleInt64(rx.Conn(), `SELECT COUNT(*) FROM tasks WHERE is_current = 1`)
		if err != nil {
			return err
		}
		if cnt != 2 {
			return fmt.Errorf("post-tx task count = %d, want 2", cnt)
		}
		page, err := rx.ListSessionEpisodes(SessionEpisodesQuery{
			SessionID:  sessionID,
			Descending: true,
			Limit:      10,
		})
		if err != nil {
			return err
		}
		epCount, err := rx.CountSessionEpisodes(sessionID)
		if err != nil {
			return err
		}
		if len(page.Items) != 1 || epCount != 1 {
			return fmt.Errorf("post-tx session episodes list=%d count=%d, want 1", len(page.Items), epCount)
		}
		docs, fts, ok, err := rx.CheckFTSParity()
		if err != nil {
			return err
		}
		if !ok || docs != 1 || fts != 1 {
			return fmt.Errorf("post-tx FTS parity = (%d,%d,%v), want (1,1,true)", docs, fts, ok)
		}
		return nil
	}); err != nil {
		t.Fatalf("subsequent WithReadTx failed: %v", err)
	}
}

func TestStoreWithReadTxReleasesWALMarkOnErrorAndPanic(t *testing.T) {
	t.Parallel()
	s := openTestStore(t)
	ctx := context.Background()

	// 1. Error path: acquire a WAL read mark while a concurrent write commits, then return error.
	sentinel := errors.New("read callback failed")
	err := s.WithReadTx(ctx, func(rx *ReadTx) error {
		if _, qErr := querySingleInt64(rx.Conn(), `SELECT COUNT(*) FROM tasks`); qErr != nil {
			return qErr
		}
		if wErr := s.WithWriteTx(ctx, func(tx *Tx) error {
			return tx.UpsertTask(Task{
				RevisionID:    "rev-err-path",
				TaskID:        "task:err-path",
				IsCurrent:     true,
				Lifecycle:     "active",
				CanonicalGoal: "during error read tx",
				CreatedAtUS:   100,
				OccurredAtUS:  100,
				IngestedAtUS:  100,
				PayloadJSON:   `{}`,
			})
		}); wErr != nil {
			return wErr
		}
		return sentinel
	})
	if !errors.Is(err, sentinel) {
		t.Fatalf("expected sentinel error, got %v", err)
	}

	s.writerMu.Lock()
	busy, cpErr := checkpointWALTruncate(s.writer)
	s.writerMu.Unlock()
	if cpErr != nil || busy != 0 {
		t.Fatalf("WAL checkpoint blocked after WithReadTx error: busy=%d err=%v", busy, cpErr)
	}

	// 2. Panic path: acquire a WAL read mark while a concurrent write commits, then panic.
	var panicked any
	func() {
		defer func() {
			panicked = recover()
		}()
		_ = s.WithReadTx(ctx, func(rx *ReadTx) error {
			if _, qErr := querySingleInt64(rx.Conn(), `SELECT COUNT(*) FROM tasks`); qErr != nil {
				return qErr
			}
			if wErr := s.WithWriteTx(ctx, func(tx *Tx) error {
				return tx.UpsertTask(Task{
					RevisionID:    "rev-panic-path",
					TaskID:        "task:panic-path",
					IsCurrent:     true,
					Lifecycle:     "active",
					CanonicalGoal: "during panic read tx",
					CreatedAtUS:   200,
					OccurredAtUS:  200,
					IngestedAtUS:  200,
					PayloadJSON:   `{}`,
				})
			}); wErr != nil {
				return wErr
			}
			panic("simulated read callback panic")
		})
	}()
	if panicked != "simulated read callback panic" {
		t.Fatalf("expected original panic to propagate, got %v", panicked)
	}

	// Panicked connection must be closed and WAL read mark released immediately.
	s.writerMu.Lock()
	busy, cpErr = checkpointWALTruncate(s.writer)
	s.writerMu.Unlock()
	if cpErr != nil || busy != 0 {
		t.Fatalf("WAL checkpoint blocked after WithReadTx panic: busy=%d err=%v", busy, cpErr)
	}

	// Subsequent WithReadTx must succeed and see both committed tasks.
	if err := s.WithReadTx(ctx, func(rx *ReadTx) error {
		cnt, err := querySingleInt64(rx.Conn(), `SELECT COUNT(*) FROM tasks WHERE is_current = 1`)
		if err != nil {
			return err
		}
		if cnt != 2 {
			return fmt.Errorf("post-panic task count = %d, want 2", cnt)
		}
		return nil
	}); err != nil {
		t.Fatalf("WithReadTx after panic failed: %v", err)
	}
}

func TestStoreWriterBusyTimeoutRidesOutTransientContention(t *testing.T) {
	t.Parallel()
	ctx := context.Background()

	if WriterBusyTimeoutMs < 500 {
		t.Fatalf("WriterBusyTimeoutMs = %d, want >= 500", WriterBusyTimeoutMs)
	}

	// 1. Verify writer PRAGMA busy_timeout is non-zero (>= 500) and matches WriterBusyTimeoutMs.
	dataDir := filepath.Join(t.TempDir(), "data")
	s, err := Open(dataDir)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	t.Cleanup(func() { _ = s.Close() })

	if err := s.WithWriteTx(ctx, func(tx *Tx) error {
		bt, err := queryPragmaInt64(tx.Conn(), `PRAGMA busy_timeout`)
		if err != nil {
			return err
		}
		if bt != WriterBusyTimeoutMs || bt < 500 {
			return fmt.Errorf("writer PRAGMA busy_timeout = %d, want %d (>= 500)", bt, WriterBusyTimeoutMs)
		}
		return tx.UpsertTask(Task{
			RevisionID:    "rev-busy-seed",
			TaskID:        "task:busy-seed",
			IsCurrent:     true,
			Lifecycle:     "active",
			CanonicalGoal: "seed before busy test",
			CreatedAtUS:   100,
			OccurredAtUS:  100,
			IngestedAtUS:  100,
			PayloadJSON:   `{}`,
		})
	}); err != nil {
		t.Fatalf("seed write tx: %v", err)
	}

	// 2. Transient WAL_WRITE_LOCK contention during WithWriteTx (models post-SIGKILL
	//    mmap-backed -shm OFDLCK held briefly by kernel delayed_fput): a separate SQLite
	//    connection holds BEGIN IMMEDIATE for ~80ms then rolls back cleanly without
	//    writing. WithWriteTx must wait it out and succeed without SQLITE_BUSY.
	holdLock := func(dbPath string, hold time.Duration) (started <-chan struct{}, done <-chan error) {
		stCh := make(chan struct{})
		errCh := make(chan error, 1)
		go func() {
			ext, openErr := sqlite3.OpenFlags(dbPath, sqlite3.OPEN_READWRITE|sqlite3.OPEN_NOFOLLOW)
			if openErr != nil {
				close(stCh)
				errCh <- fmt.Errorf("open contender conn: %w", openErr)
				return
			}
			defer ext.Close()
			if err := ext.Exec(`PRAGMA busy_timeout = 2000; BEGIN IMMEDIATE;`); err != nil {
				close(stCh)
				errCh <- fmt.Errorf("contender BEGIN IMMEDIATE: %w", err)
				return
			}
			// Match production 0600 sidecar permissions when recreating -wal/-shm.
			for _, suffix := range []string{"-wal", "-shm"} {
				_ = os.Chmod(dbPath+suffix, 0o600)
			}
			close(stCh)
			time.Sleep(hold)
			errCh <- ext.Exec(`ROLLBACK`)
		}()
		return stCh, errCh
	}

	started, holderDone := holdLock(s.DBPath(), 80*time.Millisecond)
	<-started
	if err := s.WithWriteTx(ctx, func(tx *Tx) error {
		return tx.UpsertTask(Task{
			RevisionID:    "rev-busy-after-lock",
			TaskID:        "task:busy-after-lock",
			IsCurrent:     true,
			Lifecycle:     "active",
			CanonicalGoal: "committed after transient lock",
			CreatedAtUS:   200,
			OccurredAtUS:  200,
			IngestedAtUS:  200,
			PayloadJSON:   `{}`,
		})
	}); err != nil {
		t.Fatalf("WithWriteTx failed under transient writer lock contention: %v", err)
	}
	if err := <-holderDone; err != nil {
		t.Fatalf("lock holder rollback: %v", err)
	}
	if s.Poisoned() {
		t.Fatalf("store unexpectedly poisoned after transient lock contention")
	}

	// 3. Reopening an existing store while a transient write lock is still held
	//    (post-SIGKILL restart recovery) must also succeed cleanly without SQLITE_BUSY.
	dbPath := s.DBPath()
	if err := s.Close(); err != nil {
		t.Fatalf("close store before restart test: %v", err)
	}

	started2, holderDone2 := holdLock(dbPath, 80*time.Millisecond)
	<-started2
	s2, err := OpenWriter(dataDir)
	if err != nil {
		<-holderDone2
		t.Fatalf("OpenWriter failed under transient writer lock contention: %v", err)
	}
	t.Cleanup(func() { _ = s2.Close() })
	if err := s2.WithWriteTx(ctx, func(tx *Tx) error {
		return tx.UpsertTask(Task{
			RevisionID:    "rev-busy-post-restart",
			TaskID:        "task:busy-post-restart",
			IsCurrent:     true,
			Lifecycle:     "active",
			CanonicalGoal: "post-restart commit",
			CreatedAtUS:   300,
			OccurredAtUS:  300,
			IngestedAtUS:  300,
			PayloadJSON:   `{}`,
		})
	}); err != nil {
		t.Fatalf("post-restart WithWriteTx failed: %v", err)
	}
	if err := <-holderDone2; err != nil {
		t.Fatalf("lock holder 2 rollback: %v", err)
	}
	if s2.Poisoned() {
		t.Fatalf("reopened store unexpectedly poisoned")
	}
}

func TestStorePooledReadTxFTS5IntegrityCheckAfterWriterCommits(t *testing.T) {
	t.Parallel()
	ctx := context.Background()

	runIntegrityCheck := func(rx *ReadTx) error {
		stmt, _, err := rx.Conn().Prepare(`PRAGMA integrity_check`)
		if err != nil {
			return err
		}
		defer stmt.Close()
		var rows []string
		for stmt.Step() {
			rows = append(rows, stmt.ColumnText(0))
		}
		if err := stmt.Err(); err != nil {
			return err
		}
		if len(rows) != 1 || rows[0] != "ok" {
			return fmt.Errorf("PRAGMA integrity_check = %v, want [ok]", rows)
		}
		return nil
	}

	// 1. Sequential reuse with pool cap = 1 (15 iterations): warm pooled RO conn via
	//    SearchFTS, verify connection reuse when no write intervenes, then commit new/updated
	//    FTS5 docs on writer and verify pooled WithReadTx PRAGMA integrity_check returns "ok".
	t.Run("sequential_pool_cap_1", func(t *testing.T) {
		s := openTestStore(t, WithReaderPoolCapacity(1))
		for i := range 15 {
			docID := fmt.Sprintf("doc:fts-seq-%02d", i)
			if err := s.WithWriteTx(ctx, func(tx *Tx) error {
				_, err := tx.UpsertSearchDoc(SearchDoc{
					DocID:                docID,
					RowVariant:           "object",
					InstructionAuthority: "none",
					Text:                 fmt.Sprintf("alpha beta gamma seqtoken%02d", i),
				})
				return err
			}); err != nil {
				t.Fatalf("iter %d seed FTS doc: %v", i, err)
			}

			// Warm pooled RO conn via SearchFTS and record handle pointer.
			var firstConn *sqlite3.Conn
			if err := s.WithReadTx(ctx, func(rx *ReadTx) error {
				firstConn = rx.Conn()
				hits, err := rx.SearchFTS(FTSSearchRequest{
					Query: fmt.Sprintf("seqtoken%02d", i),
					Limit: 5,
				})
				if err != nil {
					return err
				}
				if len(hits) != 1 {
					return fmt.Errorf("iter %d expected 1 SearchFTS hit, got %d", i, len(hits))
				}
				return nil
			}); err != nil {
				t.Fatalf("iter %d warm SearchFTS: %v", i, err)
			}

			// With no intervening write, the next WithReadTx must reuse the pooled RO conn
			// and still pass PRAGMA integrity_check.
			if err := s.WithReadTx(ctx, func(rx *ReadTx) error {
				if rx.Conn() != firstConn {
					return fmt.Errorf("iter %d expected pooled RO conn reuse without intervening write", i)
				}
				return runIntegrityCheck(rx)
			}); err != nil {
				t.Fatalf("iter %d no-write pooled reuse integrity_check: %v", i, err)
			}

			// Commit a new FTS5 doc (and update an existing doc on odd iterations) on writer.
			if err := s.WithWriteTx(ctx, func(tx *Tx) error {
				if _, err := tx.UpsertSearchDoc(SearchDoc{
					DocID:                fmt.Sprintf("doc:fts-post-%02d", i),
					RowVariant:           "object",
					InstructionAuthority: "none",
					Text:                 fmt.Sprintf("delta epsilon zeta posttoken%02d", i),
				}); err != nil {
					return err
				}
				if i%2 == 1 {
					if _, err := tx.UpsertSearchDoc(SearchDoc{
						DocID:                docID,
						RowVariant:           "object",
						InstructionAuthority: "none",
						Text:                 fmt.Sprintf("updated alpha beta seqtoken%02d", i),
					}); err != nil {
						return err
					}
				}
				return nil
			}); err != nil {
				t.Fatalf("iter %d post-warm FTS write: %v", i, err)
			}

			// Pooled WithReadTx must recycle stale RO conn and return "ok" on PRAGMA integrity_check.
			if err := s.WithReadTx(ctx, func(rx *ReadTx) error {
				if rx.Conn() == firstConn {
					return fmt.Errorf("iter %d stale pooled RO conn was not recycled after writer FTS5 commit", i)
				}
				return runIntegrityCheck(rx)
			}); err != nil {
				t.Fatalf("iter %d post-write pooled integrity_check: %v", i, err)
			}
		}
	})

	// 2. Concurrent writers committing FTS5 docs while readers warm SearchFTS and run
	//    PRAGMA integrity_check on pooled WithReadTx (catches writeEpoch/data_version races).
	t.Run("concurrent_writers_and_pooled_integrity", func(t *testing.T) {
		s := openTestStore(t)
		done := make(chan struct{})
		errCh := make(chan error, 8)
		writersDone := make(chan struct{}, 2)

		for w := range 2 {
			go func(wid int) {
				defer func() { writersDone <- struct{}{} }()
				for i := 0; ; i++ {
					select {
					case <-done:
						return
					default:
					}
					if err := s.WithWriteTx(ctx, func(tx *Tx) error {
						_, err := tx.UpsertSearchDoc(SearchDoc{
							DocID:                fmt.Sprintf("doc:conc-fts-%d-%d", wid, i),
							RowVariant:           "object",
							InstructionAuthority: "none",
							Text:                 fmt.Sprintf("concurrent search document worker%d iter%d", wid, i),
						})
						return err
					}); err != nil {
						select {
						case errCh <- fmt.Errorf("writer %d iter %d: %w", wid, i, err):
						default:
						}
						return
					}
				}
			}(w)
		}

		for iter := range 25 {
			if err := s.WithReadTx(ctx, func(rx *ReadTx) error {
				_, err := rx.SearchFTS(FTSSearchRequest{
					Query: "concurrent search",
					Limit: 10,
				})
				return err
			}); err != nil {
				close(done)
				<-writersDone
				<-writersDone
				t.Fatalf("iter %d SearchFTS: %v", iter, err)
			}
			if err := s.WithReadTx(ctx, runIntegrityCheck); err != nil {
				close(done)
				<-writersDone
				<-writersDone
				t.Fatalf("iter %d pooled PRAGMA integrity_check failed: %v", iter, err)
			}
		}

		close(done)
		<-writersDone
		<-writersDone
		select {
		case err := <-errCh:
			t.Fatalf("concurrent writer failed: %v", err)
		default:
		}
	})

	// 3. Direct SQLite commit bypassing writeEpoch (e.g. external connection) must ALSO
	//    be detected via pinned PRAGMA data_version and recycle the stale pooled RO conn.
	t.Run("data_version_fallback_without_write_epoch", func(t *testing.T) {
		s := openTestStore(t, WithReaderPoolCapacity(1))
		if err := s.WithWriteTx(ctx, func(tx *Tx) error {
			_, err := tx.UpsertSearchDoc(SearchDoc{
				DocID:                "doc:dv-seed",
				RowVariant:           "object",
				InstructionAuthority: "none",
				Text:                 "dataversion seed token",
			})
			return err
		}); err != nil {
			t.Fatalf("seed write: %v", err)
		}

		var warmConn *sqlite3.Conn
		if err := s.WithReadTx(ctx, func(rx *ReadTx) error {
			warmConn = rx.Conn()
			hits, err := rx.SearchFTS(FTSSearchRequest{Query: "dataversion", Limit: 5})
			if err != nil {
				return err
			}
			if len(hits) != 1 {
				return fmt.Errorf("expected 1 hit, got %d", len(hits))
			}
			return nil
		}); err != nil {
			t.Fatalf("warm SearchFTS: %v", err)
		}

		// Commit an FTS5 row through a separate SQLite conn without touching s.writeEpoch.
		ext, err := sqlite3.OpenFlags(s.DBPath(), sqlite3.OPEN_READWRITE|sqlite3.OPEN_NOFOLLOW)
		if err != nil {
			t.Fatalf("open ext conn: %v", err)
		}
		if err := applyWriterPragmas(ext); err != nil {
			_ = ext.Close()
			t.Fatalf("applyWriterPragmas ext: %v", err)
		}
		if err := ext.Exec(`INSERT INTO search_fts(rowid, text_fts) VALUES (9999, 'external fts commit');`); err != nil {
			_ = ext.Close()
			t.Fatalf("ext FTS insert: %v", err)
		}
		_ = ext.Close()

		if err := s.WithReadTx(ctx, func(rx *ReadTx) error {
			if rx.Conn() == warmConn {
				return fmt.Errorf("expected PRAGMA data_version mismatch to recycle pooled RO conn")
			}
			return runIntegrityCheck(rx)
		}); err != nil {
			t.Fatalf("pooled integrity_check after external FTS commit: %v", err)
		}
	})
}

func TestStoreCallerCancelNeverPoisonsWriter(t *testing.T) {
	t.Parallel()
	bg := context.Background()

	assertHealthy := func(t *testing.T, s *Store, tag string) {
		t.Helper()
		if s.Poisoned() {
			t.Fatalf("%s: store was poisoned by routine caller cancellation", tag)
		}
		if err := s.WithWriteTx(bg, func(tx *Tx) error {
			_, err := tx.UpsertSearchDoc(SearchDoc{
				DocID:                "doc:health-" + tag,
				RowVariant:           "object",
				InstructionAuthority: "none",
				Text:                 "health check write after " + tag,
			})
			return err
		}); err != nil {
			t.Fatalf("%s: follow-up WithWriteTx failed: %v", tag, err)
		}
		if err := s.WithReadTx(bg, func(rx *ReadTx) error {
			stmt, _, err := rx.Conn().Prepare(`PRAGMA integrity_check`)
			if err != nil {
				return err
			}
			defer stmt.Close()
			var rows []string
			for stmt.Step() {
				rows = append(rows, stmt.ColumnText(0))
			}
			if err := stmt.Err(); err != nil {
				return err
			}
			if len(rows) != 1 || rows[0] != "ok" {
				return fmt.Errorf("integrity_check = %v, want [ok]", rows)
			}
			return nil
		}); err != nil {
			t.Fatalf("%s: follow-up WithReadTx integrity_check failed: %v", tag, err)
		}
	}

	// 1. WithWriteTx: blocked on writerMu cancellation, mid-callback cancel, and tight-timeout sweep.
	t.Run("with_write_tx", func(t *testing.T) {
		s := openTestStore(t)

		// 1a. Context expires while waiting on s.writerMu.Lock().
		holderEntered := make(chan struct{})
		releaseHolder := make(chan struct{})
		holderDone := make(chan error, 1)
		go func() {
			holderDone <- s.WithWriteTx(bg, func(tx *Tx) error {
				close(holderEntered)
				<-releaseHolder
				return nil
			})
		}()
		<-holderEntered

		waitCtx, waitCancel := context.WithTimeout(bg, 25*time.Millisecond)
		defer waitCancel()
		waitErrCh := make(chan error, 1)
		go func() {
			waitErrCh <- s.WithWriteTx(waitCtx, func(tx *Tx) error {
				return errors.New("callback should not run after waitCtx expired")
			})
		}()
		time.Sleep(50 * time.Millisecond)
		close(releaseHolder)
		if err := <-holderDone; err != nil {
			t.Fatalf("holder WithWriteTx: %v", err)
		}
		if err := <-waitErrCh; !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("expected context.DeadlineExceeded after writerMu wait, got %v", err)
		}
		assertHealthy(t, s, "writetx-wait-mu")

		// 1b. Explicit cancel inside fn(tx) during SQL query -> must roll back cleanly without poisoning.
		cbCtx, cbCancel := context.WithCancel(bg)
		cbErr := s.WithWriteTx(cbCtx, func(tx *Tx) error {
			cbCancel()
			return tx.Conn().Exec(`WITH RECURSIVE cnt(x) AS (SELECT 1 UNION ALL SELECT x + 1 FROM cnt) SELECT sum(x) FROM cnt`)
		})
		if cbErr == nil || errors.Is(cbErr, ErrStoreCorrupt) {
			t.Fatalf("expected non-corrupt interrupt error from cancelled fn(tx), got %v", cbErr)
		}
		assertHealthy(t, s, "writetx-mid-fn")

		// 1c. Tight-timeout sweep hitting BEGIN IMMEDIATE / post-BEGIN data_version / bumpSeqCounter / fn / COMMIT.
		var sawInterrupt int
		for i := range 60 {
			dur := time.Duration((i%20)+1) * 50 * time.Microsecond
			cctx, cancel := context.WithTimeout(bg, dur)
			err := s.WithWriteTx(cctx, func(tx *Tx) error {
				_, err := tx.UpsertSearchDoc(SearchDoc{
					DocID:                fmt.Sprintf("doc:cancel-wt-%02d", i),
					RowVariant:           "object",
					InstructionAuthority: "none",
					Text:                 fmt.Sprintf("tight timeout write tx iteration %d payload", i),
				})
				return err
			})
			cancel()
			if errors.Is(err, ErrStoreCorrupt) || s.Poisoned() {
				t.Fatalf("iter %d (timeout %v): WithWriteTx poisoned store: err=%v poisoned=%v", i, dur, err, s.Poisoned())
			}
			if err != nil {
				sawInterrupt++
			}
		}
		if sawInterrupt == 0 {
			t.Logf("note: tight-timeout WithWriteTx sweep completed all iterations before deadline")
		}
		assertHealthy(t, s, "writetx-sweep")
	})

	// 2. Optimize: blocked on writerMu cancellation + tight-timeout sweep.
	t.Run("optimize", func(t *testing.T) {
		s := openTestStore(t)
		if err := s.WithWriteTx(bg, func(tx *Tx) error {
			for i := range 80 {
				if _, err := tx.UpsertSearchDoc(SearchDoc{
					DocID:                fmt.Sprintf("doc:opt-seed-%03d", i),
					RowVariant:           "object",
					InstructionAuthority: "none",
					Text:                 fmt.Sprintf("optimize fts corpus token%03d alpha beta gamma delta", i),
				}); err != nil {
					return err
				}
			}
			return nil
		}); err != nil {
			t.Fatalf("seed optimize corpus: %v", err)
		}

		for i := range 40 {
			// Insert a fresh doc periodically so FTS5 optimize has segments to merge.
			if i%5 == 0 {
				if err := s.WithWriteTx(bg, func(tx *Tx) error {
					_, err := tx.UpsertSearchDoc(SearchDoc{
						DocID:                fmt.Sprintf("doc:opt-extra-%03d", i),
						RowVariant:           "object",
						InstructionAuthority: "none",
						Text:                 fmt.Sprintf("extra segment merge doc%03d epsilon zeta", i),
					})
					return err
				}); err != nil {
					t.Fatalf("iter %d seed extra doc: %v", i, err)
				}
			}

			dur := time.Duration((i%15)+1) * 100 * time.Microsecond
			cctx, cancel := context.WithTimeout(bg, dur)
			err := s.Optimize(cctx)
			cancel()
			if errors.Is(err, ErrStoreCorrupt) || s.Poisoned() {
				t.Fatalf("iter %d (timeout %v): Optimize poisoned store: err=%v poisoned=%v", i, dur, err, s.Poisoned())
			}
		}
		assertHealthy(t, s, "optimize-sweep")
	})

	// 3. Compact: blocked on fence.Lock() cancellation + tight-timeout VACUUM/checkpoint sweep.
	t.Run("compact", func(t *testing.T) {
		s := openTestStore(t)
		if err := s.WithWriteTx(bg, func(tx *Tx) error {
			for i := range 120 {
				if _, err := tx.UpsertSearchDoc(SearchDoc{
					DocID:                fmt.Sprintf("doc:cmp-seed-%03d", i),
					RowVariant:           "object",
					InstructionAuthority: "none",
					Text:                 fmt.Sprintf("compact vacuum corpus document %03d alpha beta gamma delta epsilon", i),
				}); err != nil {
					return err
				}
			}
			return nil
		}); err != nil {
			t.Fatalf("seed compact corpus: %v", err)
		}

		// 3a. Context expires while waiting on fence.Lock() held by PinnedReadLease.
		lease, err := s.AcquirePinnedReadLease(bg)
		if err != nil {
			t.Fatalf("AcquirePinnedReadLease: %v", err)
		}
		cctxWait, cancelWait := context.WithTimeout(bg, 25*time.Millisecond)
		defer cancelWait()
		compactWaitDone := make(chan error, 1)
		go func() {
			compactWaitDone <- s.Compact(cctxWait)
		}()
		time.Sleep(50 * time.Millisecond)
		if err := lease.Release(); err != nil {
			t.Fatalf("lease.Release: %v", err)
		}
		if err := <-compactWaitDone; !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("expected context.DeadlineExceeded after fence wait, got %v", err)
		}
		assertHealthy(t, s, "compact-wait-fence")

		// 3b. Tight-timeout sweep across FTS optimize + VACUUM + data_version refresh + checkpoint.
		var sawCompactInterrupt int
		for i := range 30 {
			dur := time.Duration((i%15)+1) * 500 * time.Microsecond
			cctx, cancel := context.WithTimeout(bg, dur)
			err := s.Compact(cctx)
			cancel()
			if errors.Is(err, ErrStoreCorrupt) || s.Poisoned() {
				t.Fatalf("iter %d (timeout %v): Compact poisoned store: err=%v poisoned=%v", i, dur, err, s.Poisoned())
			}
			if err != nil {
				sawCompactInterrupt++
			}
			// Verify immediately after EVERY cancelled/completed Compact that writer data_version
			// stays consistent and subsequent WithWriteTx does NOT trigger false external-write poison!
			assertHealthy(t, s, fmt.Sprintf("compact-iter-%02d", i))
		}
		if sawCompactInterrupt == 0 {
			t.Logf("note: tight-timeout Compact sweep completed all iterations before deadline")
		}
	})
}

func TestStorePinnedReadLeaseSnapshotIsolation(t *testing.T) {
	t.Parallel()
	s := openTestStore(t)
	ctx := context.Background()

	// Acquire a pinned lease on an empty search_docs/search_fts store; the lease
	// must immediately hold an active WAL read transaction (autocommit=false).
	lease, err := s.AcquirePinnedReadLease(ctx)
	if err != nil {
		t.Fatalf("AcquirePinnedReadLease: %v", err)
	}
	defer func() { _ = lease.Release() }()

	if lease.Conn().GetAutocommit() {
		t.Fatalf("expected PinnedReadLease conn inside active read tx, got autocommit=true")
	}

	// Step 1: Query 1 (search_docs count) on first ReadTx call.
	rx1, restore1, err := lease.ReadTx(ctx)
	if err != nil {
		t.Fatalf("lease.ReadTx #1: %v", err)
	}
	docs1, err := querySingleInt64(rx1.Conn(), `SELECT COUNT(*) FROM search_docs`)
	if err != nil {
		restore1()
		t.Fatalf("query 1 search_docs count: %v", err)
	}
	if docs1 != 0 {
		restore1()
		t.Fatalf("query 1 search_docs count = %d, want 0", docs1)
	}
	restore1()

	// restore() must NOT prematurely roll back the lease's pinned read transaction.
	if lease.Conn().GetAutocommit() {
		t.Fatalf("restore() rolled back PinnedReadLease tx unexpectedly")
	}

	// Step 2: Concurrent WithWriteTx commits a new search doc + FTS5 row.
	writeDone := make(chan error, 1)
	go func() {
		writeDone <- s.WithWriteTx(ctx, func(tx *Tx) error {
			_, err := tx.UpsertSearchDoc(SearchDoc{
				DocID:                "doc:pinned-snap-1",
				RowVariant:           "object",
				InstructionAuthority: "none",
				Text:                 "concurrent write during pinned lease snapshot",
			})
			return err
		})
	}()
	if err := <-writeDone; err != nil {
		t.Fatalf("concurrent WithWriteTx: %v", err)
	}

	// Step 3: Query 2 on the SAME PinnedReadLease (via a new ReadTx call) must
	// still observe the exact pre-write snapshot (0 == 0, CheckFTSParity ok).
	rx2, restore2, err := lease.ReadTx(ctx)
	if err != nil {
		t.Fatalf("lease.ReadTx #2: %v", err)
	}
	ftsDocSize2, err := querySingleInt64(rx2.Conn(), `SELECT COUNT(*) FROM search_fts_docsize`)
	if err != nil {
		restore2()
		t.Fatalf("query 2 search_fts_docsize count: %v", err)
	}
	if ftsDocSize2 != 0 {
		restore2()
		t.Fatalf("torn snapshot: query 1 search_docs=%d, query 2 search_fts_docsize=%d",
			docs1, ftsDocSize2)
	}
	pDocs, pFTS, ok, err := rx2.CheckFTSParity()
	restore2()
	if err != nil {
		t.Fatalf("CheckFTSParity on PinnedReadLease: %v", err)
	}
	if !ok || pDocs != 0 || pFTS != 0 {
		t.Fatalf("torn snapshot: CheckFTSParity=(%d,%d,%v), want (0,0,true)", pDocs, pFTS, ok)
	}

	// Also verify a lease acquired BEFORE any query pins the snapshot even if a
	// concurrent write commits before the first query on that lease runs.
	leasePreQuery, err := s.AcquirePinnedReadLease(ctx)
	if err != nil {
		t.Fatalf("AcquirePinnedReadLease pre-query: %v", err)
	}
	if err := s.WithWriteTx(ctx, func(tx *Tx) error {
		_, err := tx.UpsertSearchDoc(SearchDoc{
			DocID:                "doc:pinned-snap-2",
			RowVariant:           "object",
			InstructionAuthority: "none",
			Text:                 "committed before first query on second pinned lease",
		})
		return err
	}); err != nil {
		_ = leasePreQuery.Release()
		t.Fatalf("second concurrent WithWriteTx: %v", err)
	}
	rxPre, restorePre, err := leasePreQuery.ReadTx(ctx)
	if err != nil {
		_ = leasePreQuery.Release()
		t.Fatalf("leasePreQuery.ReadTx: %v", err)
	}
	preCnt, err := querySingleInt64(rxPre.Conn(), `SELECT COUNT(*) FROM search_docs`)
	restorePre()
	if err != nil {
		_ = leasePreQuery.Release()
		t.Fatalf("leasePreQuery search_docs count: %v", err)
	}
	if preCnt != 1 {
		_ = leasePreQuery.Release()
		t.Fatalf("pre-query pinned lease saw %d docs, want 1 (snapshot at Acquire time)", preCnt)
	}
	if err := leasePreQuery.Release(); err != nil {
		t.Fatalf("leasePreQuery.Release: %v", err)
	}

	// Release first lease and verify WAL TRUNCATE checkpoint is unblocked and a
	// fresh WithReadTx sees both committed docs.
	if err := lease.Release(); err != nil {
		t.Fatalf("lease.Release: %v", err)
	}
	// Second Release must be an idempotent no-op.
	if err := lease.Release(); err != nil {
		t.Fatalf("second lease.Release: %v", err)
	}

	s.writerMu.Lock()
	busy, cpErr := checkpointWALTruncate(s.writer)
	s.writerMu.Unlock()
	if cpErr != nil || busy != 0 {
		t.Fatalf("checkpointWALTruncate after Release: busy=%d err=%v, want busy=0 nil",
			busy, cpErr)
	}

	if err := s.WithReadTx(ctx, func(rx *ReadTx) error {
		docs, fts, ok, err := rx.CheckFTSParity()
		if err != nil {
			return err
		}
		if !ok || docs != 2 || fts != 2 {
			return fmt.Errorf("post-release CheckFTSParity=(%d,%d,%v), want (2,2,true)",
				docs, fts, ok)
		}
		return nil
	}); err != nil {
		t.Fatalf("post-release WithReadTx: %v", err)
	}
}

func TestStorePinnedReadLeaseFTS5IntegrityAndWALCheckpointRelease(t *testing.T) {
	t.Parallel()
	s := openTestStore(t)
	ctx := context.Background()

	runIntegrityCheck := func(rx *ReadTx) error {
		stmt, _, err := rx.Conn().Prepare(`PRAGMA integrity_check`)
		if err != nil {
			return err
		}
		defer stmt.Close()
		var rows []string
		for stmt.Step() {
			rows = append(rows, stmt.ColumnText(0))
		}
		if err := stmt.Err(); err != nil {
			return err
		}
		if len(rows) != 1 || rows[0] != "ok" {
			return fmt.Errorf("PRAGMA integrity_check = %v, want [ok]", rows)
		}
		return nil
	}

	// Seed an initial FTS5 document so SearchFTS warms FTS5 structures on the lease.
	if err := s.WithWriteTx(ctx, func(tx *Tx) error {
		_, err := tx.UpsertSearchDoc(SearchDoc{
			DocID:                "doc:pinned-fts-seed",
			RowVariant:           "object",
			InstructionAuthority: "none",
			Text:                 "pinned fts baseline alpha token",
		})
		return err
	}); err != nil {
		t.Fatalf("seed FTS5 doc: %v", err)
	}

	lease, err := s.AcquirePinnedReadLease(ctx)
	if err != nil {
		t.Fatalf("AcquirePinnedReadLease: %v", err)
	}
	defer func() { _ = lease.Release() }()

	// Step 1: Run SearchFTS on the PinnedReadLease before the concurrent write.
	rx1, restore1, err := lease.ReadTx(ctx)
	if err != nil {
		t.Fatalf("lease.ReadTx #1: %v", err)
	}
	hits1, err := rx1.SearchFTS(FTSSearchRequest{Query: "pinned fts", Limit: 10})
	restore1()
	if err != nil {
		t.Fatalf("SearchFTS before concurrent write: %v", err)
	}
	if len(hits1) != 1 || hits1[0].Doc.DocID != "doc:pinned-fts-seed" {
		t.Fatalf("SearchFTS before write = %v, want [doc:pinned-fts-seed]", hits1)
	}

	// Step 2: Concurrent WithWriteTx commits new & updated FTS5 docs.
	writeErrCh := make(chan error, 1)
	go func() {
		writeErrCh <- s.WithWriteTx(ctx, func(tx *Tx) error {
			if _, err := tx.UpsertSearchDoc(SearchDoc{
				DocID:                "doc:pinned-fts-concurrent",
				RowVariant:           "object",
				InstructionAuthority: "none",
				Text:                 "pinned fts concurrent beta token",
			}); err != nil {
				return err
			}
			_, err := tx.UpsertSearchDoc(SearchDoc{
				DocID:                "doc:pinned-fts-seed",
				RowVariant:           "object",
				InstructionAuthority: "none",
				Text:                 "pinned fts mutated alpha gamma token",
			})
			return err
		})
	}()
	if err := <-writeErrCh; err != nil {
		t.Fatalf("concurrent FTS5 WithWriteTx: %v", err)
	}

	// While the pinned lease holds the pre-write WAL snapshot, TRUNCATE checkpoint
	// must see the active WAL read mark (busy != 0).
	s.writerMu.Lock()
	busyHeld, cpHeldErr := checkpointWALTruncate(s.writer)
	s.writerMu.Unlock()
	if cpHeldErr != nil {
		t.Fatalf("checkpointWALTruncate while lease held: %v", cpHeldErr)
	}
	if busyHeld == 0 {
		t.Fatalf("expected WAL TRUNCATE checkpoint to be blocked while pinned lease holds snapshot")
	}

	// Step 3: PRAGMA integrity_check and SearchFTS on the SAME PinnedReadLease
	// must both succeed with "ok" (zero fts5: checksum mismatch) and preserve
	// the pre-write snapshot.
	rx2, restore2, err := lease.ReadTx(ctx)
	if err != nil {
		t.Fatalf("lease.ReadTx #2: %v", err)
	}
	if err := runIntegrityCheck(rx2); err != nil {
		restore2()
		t.Fatalf("PRAGMA integrity_check on PinnedReadLease after FTS5 write: %v", err)
	}
	hits2, err := rx2.SearchFTS(FTSSearchRequest{Query: "pinned fts", Limit: 10})
	if err != nil {
		restore2()
		t.Fatalf("SearchFTS on PinnedReadLease after FTS5 write: %v", err)
	}
	if len(hits2) != 1 || hits2[0].Doc.DocID != "doc:pinned-fts-seed" {
		restore2()
		t.Fatalf("SearchFTS after write on pinned lease = %v, want [doc:pinned-fts-seed]", hits2)
	}
	betaHits, err := rx2.SearchFTS(FTSSearchRequest{Query: "beta", Limit: 10})
	restore2()
	if err != nil {
		t.Fatalf("SearchFTS(beta) on PinnedReadLease: %v", err)
	}
	if len(betaHits) != 0 {
		t.Fatalf("pinned lease saw concurrently committed FTS5 doc: %v", betaHits)
	}

	// Step 4: An interrupted per-read context must not prematurely roll back the
	// lease; after restore, follow-up reads still pass integrity_check.
	intCtx, cancelInt := context.WithCancel(ctx)
	rxInt, restoreInt, err := lease.ReadTx(intCtx)
	if err != nil {
		cancelInt()
		t.Fatalf("lease.ReadTx interrupted: %v", err)
	}
	cancelInt()
	intErr := rxInt.Conn().Exec(
		`WITH RECURSIVE c(x) AS (SELECT 1 UNION ALL SELECT x + 1 FROM c) SELECT sum(x) FROM c`,
	)
	restoreInt()
	if intErr == nil {
		t.Fatalf("expected interrupted recursive query to fail")
	}

	rx3, restore3, err := lease.ReadTx(ctx)
	if err != nil {
		t.Fatalf("lease.ReadTx #3 after interrupt: %v", err)
	}
	if err := runIntegrityCheck(rx3); err != nil {
		restore3()
		t.Fatalf("PRAGMA integrity_check after interrupted ReadTx: %v", err)
	}

	// Release before deferred restore3 to verify late restore is a safe no-op.
	if err := lease.Release(); err != nil {
		restore3()
		t.Fatalf("lease.Release: %v", err)
	}
	restore3()

	// Release() must roll back the pinned tx and unblock checkpointWALTruncate!
	s.writerMu.Lock()
	busyAfter, cpAfterErr := checkpointWALTruncate(s.writer)
	s.writerMu.Unlock()
	if cpAfterErr != nil || busyAfter != 0 {
		t.Fatalf("checkpointWALTruncate after Release: busy=%d err=%v, want busy=0 nil",
			busyAfter, cpAfterErr)
	}

	// A new WithReadTx must see both FTS5 documents and pass integrity_check.
	// A new WithReadTx must see both FTS5 documents and pass integrity_check.
	if err := s.WithReadTx(ctx, func(rx *ReadTx) error {
		if err := runIntegrityCheck(rx); err != nil {
			return err
		}
		hits, err := rx.SearchFTS(FTSSearchRequest{Query: "pinned fts", Limit: 10})
		if err != nil {
			return err
		}
		if len(hits) != 2 {
			return fmt.Errorf("post-release SearchFTS hits = %d, want 2", len(hits))
		}
		return nil
	}); err != nil {
		t.Fatalf("post-release WithReadTx: %v", err)
	}

	// Verify AcquirePinnedReadLease with a canceled context fails cleanly
	// without leaking fence.RLock() (Compact acquires fence.Lock()).
	canceledCtx, cancelNow := context.WithCancel(ctx)
	cancelNow()
	if _, err := s.AcquirePinnedReadLease(canceledCtx); !errors.Is(err, context.Canceled) {
		t.Fatalf("AcquirePinnedReadLease(canceled) = %v, want context.Canceled", err)
	}
	if err := s.Compact(ctx); err != nil {
		t.Fatalf("Compact after canceled AcquirePinnedReadLease: %v", err)
	}
}

func strPtr(s string) *string { return &s }
func int64Ptr(v int64) *int64 { return &v }
