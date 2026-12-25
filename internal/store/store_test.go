package store

import (
	"context"
	"errors"
	"fmt"
	"testing"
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
	for i, c := range s.idleReaders {
		if !c.GetAutocommit() {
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
