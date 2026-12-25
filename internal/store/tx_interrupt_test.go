package store

import (
	"context"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/ncruces/go-sqlite3"
)

func TestWithTxWrapsSQLiteInterruptWithContextErr(t *testing.T) {
	t.Parallel()

	const infiniteQuery = `WITH RECURSIVE cnt(x) AS (` +
		`SELECT 1 UNION ALL SELECT x + 1 FROM cnt` +
		`) SELECT sum(x) FROM cnt`

	runInterruptedQuery := func(conn *sqlite3.Conn) error {
		stmt, _, err := conn.Prepare(infiniteQuery)
		if err != nil {
			return fmt.Errorf("test: prepare slow query: %w", err)
		}
		defer stmt.Close()
		for stmt.Step() {
		}
		if err := stmt.Err(); err != nil {
			return fmt.Errorf("test: step slow query: %w", err)
		}
		return nil
	}

	var cfgHash [32]byte
	cfgHash[0] = 0x53

	makeJob := func(jobID, rev string) Job {
		return Job{
			JobID:             jobID,
			IdempotencyKey:    "idem:" + jobID,
			Kind:              "capture_reconciliation_v1",
			TargetRevision:    rev,
			TargetWatermark:   1,
			TargetGeneration:  1,
			AlgorithmRevision: "capture_reconciliation_v1",
			Priority:          1,
			State:             "queued",
			Attempt:           1,
			ConfigHash:        cfgHash,
			BudgetJSON:        `{}`,
			OccurredAtUS:      1000,
		}
	}

	assertStoreHealthy := func(t *testing.T, s *Store, suffix string) {
		t.Helper()
		jobID := "job:healthy-" + suffix
		if err := s.WithWriteTx(context.Background(), func(tx *Tx) error {
			return tx.UpsertJob(makeJob(jobID, "healthy"))
		}); err != nil {
			t.Fatalf("subsequent WithWriteTx failed (store poisoned?): %v", err)
		}
		if err := s.WithReadTx(context.Background(), func(rx *ReadTx) error {
			got, err := rx.GetJob(jobID)
			if err != nil {
				return err
			}
			if got.TargetRevision != "healthy" {
				t.Fatalf("unexpected job target_revision %q", got.TargetRevision)
			}
			return nil
		}); err != nil {
			t.Fatalf("subsequent WithReadTx failed: %v", err)
		}
	}

	modes := []struct {
		name    string
		wantErr error
		newCtx  func() (context.Context, context.CancelFunc, func())
	}{
		{
			name:    "deadline_exceeded",
			wantErr: context.DeadlineExceeded,
			newCtx: func() (context.Context, context.CancelFunc, func()) {
				ctx, cancel := context.WithTimeout(context.Background(), 80*time.Millisecond)
				return ctx, cancel, func() {}
			},
		},
		{
			name:    "canceled",
			wantErr: context.Canceled,
			newCtx: func() (context.Context, context.CancelFunc, func()) {
				ctx, cancel := context.WithCancel(context.Background())
				trigger := func() {
					time.AfterFunc(15*time.Millisecond, cancel)
				}
				return ctx, cancel, trigger
			},
		},
	}

	for _, mode := range modes {
		t.Run("WithReadTx/"+mode.name, func(t *testing.T) {
			t.Parallel()
			s := openTestStore(t)

			// Warm up the pooled reader so deadline reliably fires mid-query.
			if err := s.WithReadTx(context.Background(), func(rx *ReadTx) error {
				_, err := querySingleInt64(rx.Conn(), `SELECT 1`)
				return err
			}); err != nil {
				t.Fatalf("warmup read: %v", err)
			}

			ctx, cancel, trigger := mode.newCtx()
			defer cancel()

			entered := false
			err := s.WithReadTx(ctx, func(rx *ReadTx) error {
				entered = true
				trigger()
				return runInterruptedQuery(rx.Conn())
			})
			if !entered {
				t.Fatalf("WithReadTx did not enter fn before ctx ended (err=%v)", err)
			}
			if !errors.Is(err, mode.wantErr) {
				t.Fatalf("expected errors.Is(err, %v)=true, got err=%v", mode.wantErr, err)
			}
			if !errors.Is(err, sqlite3.INTERRUPT) {
				t.Fatalf("expected errors.Is(err, sqlite3.INTERRUPT)=true, got err=%v", err)
			}

			assertStoreHealthy(t, s, "read-"+mode.name)
		})

		t.Run("WithWriteTx/"+mode.name, func(t *testing.T) {
			t.Parallel()
			s := openTestStore(t)

			// Warm up writer connection before timed/canceled tx.
			if err := s.WithWriteTx(context.Background(), func(tx *Tx) error {
				return tx.UpsertJob(makeJob("job:warm-"+mode.name, "warm"))
			}); err != nil {
				t.Fatalf("warmup write: %v", err)
			}

			ctx, cancel, trigger := mode.newCtx()
			defer cancel()

			abortedJobID := "job:aborted-" + mode.name
			entered := false
			err := s.WithWriteTx(ctx, func(tx *Tx) error {
				entered = true
				if err := tx.UpsertJob(makeJob(abortedJobID, "aborted")); err != nil {
					return err
				}
				trigger()
				return runInterruptedQuery(tx.Conn())
			})
			if !entered {
				t.Fatalf("WithWriteTx did not enter fn before ctx ended (err=%v)", err)
			}
			if !errors.Is(err, mode.wantErr) {
				t.Fatalf("expected errors.Is(err, %v)=true, got err=%v", mode.wantErr, err)
			}
			if !errors.Is(err, sqlite3.INTERRUPT) {
				t.Fatalf("expected errors.Is(err, sqlite3.INTERRUPT)=true, got err=%v", err)
			}

			// Partial write before the interrupt MUST have rolled back cleanly.
			if err := s.WithReadTx(context.Background(), func(rx *ReadTx) error {
				_, rErr := rx.GetJob(abortedJobID)
				if !errors.Is(rErr, ErrNotFound) {
					t.Fatalf("expected aborted write rolled back (ErrNotFound), got %v", rErr)
				}
				return nil
			}); err != nil {
				t.Fatalf("verify rollback read: %v", err)
			}

			assertStoreHealthy(t, s, "write-"+mode.name)
		})
	}
}
