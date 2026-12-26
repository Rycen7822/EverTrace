package store

import (
	"context"
	"errors"
	"testing"
)

func TestLeaseNextJobExcludesSupersededOlderGenerations(t *testing.T) {
	t.Parallel()

	const (
		nowUS        int64 = 10_000_000
		leaseUntilUS int64 = 20_000_000
	)
	var cfgHash [32]byte
	cfgHash[0] = 0x42

	makeJob := func(
		id, kind, idem string,
		gen, prio int64,
		state string,
		updatedSeq int64,
	) Job {
		return Job{
			JobID:             id,
			IdempotencyKey:    idem,
			Kind:              kind,
			TargetRevision:    "rev:" + id,
			TargetWatermark:   gen,
			TargetGeneration:  gen,
			AlgorithmRevision: kind,
			Priority:          prio,
			State:             state,
			Attempt:           1,
			ConfigHash:        cfgHash,
			BudgetJSON:        `{}`,
			OccurredAtUS:      nowUS,
			UpdatedSeq:        updatedSeq,
		}
	}

	leaseNext := func(t *testing.T, s *Store, now, leaseUntil int64, kinds []string) (*Job, error) {
		t.Helper()
		var got *Job
		err := s.WithWriteTx(context.Background(), func(tx *Tx) error {
			var lErr error
			got, lErr = tx.LeaseNextJob(now, leaseUntil, kinds)
			return lErr
		})
		return got, err
	}

	t.Run("queued_newer_gen_beats_higher_priority_and_earlier_seq_older_gen", func(t *testing.T) {
		t.Parallel()
		s := openTestStore(t)

		j1 := makeJob("job:gen1", "capture_reconciliation_v1", "cap:k1", 1, 0, "queued", 10)
		j2 := makeJob("job:gen2", "capture_reconciliation_v1", "cap:k1", 2, 10, "queued", 20)
		if err := s.WithWriteTx(context.Background(), func(tx *Tx) error {
			if err := tx.UpsertJob(j1); err != nil {
				return err
			}
			return tx.UpsertJob(j2)
		}); err != nil {
			t.Fatalf("seed jobs: %v", err)
		}

		// gen=2 MUST be leased despite gen=1 having higher priority (0 < 10) and earlier seq.
		leased, err := leaseNext(t, s, nowUS, leaseUntilUS, nil)
		if err != nil {
			t.Fatalf("LeaseNextJob: %v", err)
		}
		if leased.JobID != j2.JobID || leased.TargetGeneration != 2 || leased.State != "leased" {
			t.Fatalf("expected gen=2 leased, got %+v", leased)
		}
		if leased.Attempt != 1 || leased.LeaseUntilUS == nil || *leased.LeaseUntilUS != leaseUntilUS {
			t.Fatalf("expected attempt=1 and lease_until_us=%d, got %+v", leaseUntilUS, leased)
		}

		// Next LeaseNextJob MUST NOT fall back to superseded gen=1.
		again, err := leaseNext(t, s, nowUS, leaseUntilUS, nil)
		if !errors.Is(err, ErrNotFound) || again != nil {
			t.Fatalf("expected ErrNotFound with only superseded gen=1 queued, got (%+v, %v)", again, err)
		}

		// Superseded gen=1 row remains unleased.
		if err := s.WithReadTx(context.Background(), func(rx *ReadTx) error {
			got1, rErr := rx.GetJob(j1.JobID)
			if rErr != nil {
				return rErr
			}
			if got1.State != "queued" || got1.LeaseUntilUS != nil {
				t.Fatalf("expected gen=1 untouched queued, got %+v", got1)
			}
			return nil
		}); err != nil {
			t.Fatalf("read gen=1: %v", err)
		}
	})

	t.Run("newer_gen_in_any_state_and_requeued_expired_gen1_never_lease_stale", func(t *testing.T) {
		t.Parallel()
		futureBackoff := nowUS + 60_000_000
		activeLease := leaseUntilUS
		termOK := `{"outcome":"succeeded","reason":"completed"}`
		termFail := `{"outcome":"failed","reason":"source_unavailable"}`

		cases := []struct {
			name     string
			setupGen func(j *Job)
		}{
			{
				name: "newer_leased",
				setupGen: func(j *Job) {
					j.State = "leased"
					j.LeaseUntilUS = &activeLease
				},
			},
			{
				name: "newer_succeeded",
				setupGen: func(j *Job) {
					j.State = "succeeded"
					j.TerminalJSON = &termOK
				},
			},
			{
				name: "newer_failed",
				setupGen: func(j *Job) {
					j.State = "failed"
					j.TerminalJSON = &termFail
				},
			},
			{
				name: "newer_queued_with_future_backoff",
				setupGen: func(j *Job) {
					j.State = "queued"
					j.BackoffUntilUS = &futureBackoff
				},
			},
		}

		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				t.Parallel()
				s := openTestStore(t)

				// Simulate gen=1 initially leased, then superseded by gen=2 and returned to queued
				// (e.g. after lease expiry / crash reset).
				j1 := makeJob("job:stale-gen1", "capture_reconciliation_v1", "cap:k2", 1, 0, "queued", 10)
				if err := s.WithWriteTx(context.Background(), func(tx *Tx) error {
					return tx.UpsertJob(j1)
				}); err != nil {
					t.Fatalf("seed gen=1: %v", err)
				}
				initial, err := leaseNext(t, s, nowUS, leaseUntilUS, []string{"capture_reconciliation_v1"})
				if err != nil || initial.JobID != j1.JobID {
					t.Fatalf("initial gen=1 lease failed: (%+v, %v)", initial, err)
				}

				// Return gen=1 to queued (simulating expired lease recovery/reset) and insert gen=2.
				j2 := makeJob("job:new-gen2", "capture_reconciliation_v1", "cap:k2", 2, 5, "queued", 20)
				tc.setupGen(&j2)
				if err := s.WithWriteTx(context.Background(), func(tx *Tx) error {
					if _, err := tx.ResetLeasedJobsToQueued(); err != nil {
						return err
					}
					return tx.UpsertJob(j2)
				}); err != nil {
					t.Fatalf("reset gen=1 and seed gen=2: %v", err)
				}

				got, err := leaseNext(t, s, nowUS, leaseUntilUS+1000, []string{"capture_reconciliation_v1"})
				if !errors.Is(err, ErrNotFound) || got != nil {
					t.Fatalf("%s: superseded gen=1 must never be leased, got (%+v, %v)", tc.name, got, err)
				}

				// For future-backoff gen=2, advancing past backoff leases gen=2 (still never gen=1).
				if tc.name == "newer_queued_with_future_backoff" {
					after, err := leaseNext(t, s, futureBackoff, futureBackoff+5000, []string{"capture_reconciliation_v1"})
					if err != nil || after.JobID != j2.JobID || after.TargetGeneration != 2 {
						t.Fatalf("expected gen=2 leased after backoff expires, got (%+v, %v)", after, err)
					}
				}
			})
		}
	})

	t.Run("non_superseded_jobs_and_cross_kind_scope_lease_in_strict_priority_order", func(t *testing.T) {
		t.Parallel()
		s := openTestStore(t)

		activeLease := leaseUntilUS
		staleK1Gen1 := makeJob("job:k1-gen1-stale", "capture_reconciliation_v1", "cap:k1", 1, 0, "queued", 1)
		k1Gen2Leased := makeJob("job:k1-gen2-leased", "capture_reconciliation_v1", "cap:k1", 2, 10, "leased", 2)
		k1Gen2Leased.LeaseUntilUS = &activeLease

		// Different kind with SAME idempotency_key MUST NOT be superseded.
		otherKindK1Gen1 := makeJob("job:other-kind-k1", "support_closure_v1", "cap:k1", 1, 5, "queued", 3)

		// Same kind, different keys, testing strict (priority ASC, updated_seq ASC) ordering.
		k2Gen1 := makeJob("job:k2-gen1", "capture_reconciliation_v1", "cap:k2", 1, 2, "queued", 30)
		k4Gen2 := makeJob("job:k4-gen2", "capture_reconciliation_v1", "cap:k4", 2, 2, "queued", 10)

		// Multi-generation stack: gen=1 (prio 0), gen=2 (prio 1), gen=3 (prio 4) -> ONLY gen=3 eligible.
		k3Gen1 := makeJob("job:k3-gen1", "capture_reconciliation_v1", "cap:k3", 1, 0, "queued", 4)
		k3Gen2 := makeJob("job:k3-gen2", "capture_reconciliation_v1", "cap:k3", 2, 1, "queued", 5)
		k3Gen3 := makeJob("job:k3-gen3", "capture_reconciliation_v1", "cap:k3", 3, 4, "queued", 6)

		if err := s.WithWriteTx(context.Background(), func(tx *Tx) error {
			for _, j := range []Job{
				staleK1Gen1, k1Gen2Leased, otherKindK1Gen1,
				k2Gen1, k4Gen2, k3Gen1, k3Gen2, k3Gen3,
			} {
				if err := tx.UpsertJob(j); err != nil {
					return err
				}
			}
			return nil
		}); err != nil {
			t.Fatalf("seed mixed jobs: %v", err)
		}

		wantOrder := []string{
			k4Gen2.JobID,          // prio 2, updated_seq 10
			k2Gen1.JobID,          // prio 2, updated_seq 30
			k3Gen3.JobID,          // prio 4, highest generation (gen=3)
			otherKindK1Gen1.JobID, // prio 5, different kind not superseded by capture_reconciliation_v1 gen=2
		}
		for i, wantID := range wantOrder {
			got, err := leaseNext(t, s, nowUS, leaseUntilUS, nil)
			if err != nil {
				t.Fatalf("lease #%d: unexpected err: %v", i, err)
			}
			if got.JobID != wantID {
				t.Fatalf("lease #%d: got %s (gen=%d prio=%d), want %s",
					i, got.JobID, got.TargetGeneration, got.Priority, wantID)
			}
		}

		// Only superseded gen=1/gen=2 rows remain queued -> must return ErrNotFound.
		extra, err := leaseNext(t, s, nowUS, leaseUntilUS, nil)
		if !errors.Is(err, ErrNotFound) || extra != nil {
			t.Fatalf("expected ErrNotFound once only superseded jobs remain, got (%+v, %v)", extra, err)
		}

		// Resetting leased jobs to queued allows retrying all non-superseded max-generation
		// capture_reconciliation_v1 jobs (preserving attempt) while still excluding stale rows
		// and other kinds.
		if err := s.WithWriteTx(context.Background(), func(tx *Tx) error {
			_, err := tx.ResetLeasedJobsToQueued()
			return err
		}); err != nil {
			t.Fatalf("ResetLeasedJobsToQueued: %v", err)
		}
		wantRetryOrder := []string{
			k2Gen1.JobID,       // prio 2, job_id tie-break < job:k4-gen2 after shared reset seq
			k4Gen2.JobID,       // prio 2
			k3Gen3.JobID,       // prio 4, highest gen (gen=3)
			k1Gen2Leased.JobID, // prio 10, highest gen (gen=2)
		}
		for i, wantID := range wantRetryOrder {
			reLeased, err := leaseNext(t, s, nowUS, leaseUntilUS+5000, []string{"capture_reconciliation_v1"})
			if err != nil {
				t.Fatalf("re-lease #%d after reset: %v", i, err)
			}
			if reLeased.JobID != wantID || reLeased.Attempt != 1 {
				t.Fatalf("re-lease #%d: got (%s attempt=%d), want (%s attempt=1)",
					i, reLeased.JobID, reLeased.Attempt, wantID)
			}
		}
		afterRetry, err := leaseNext(t, s, nowUS, leaseUntilUS+5000, []string{"capture_reconciliation_v1"})
		if !errors.Is(err, ErrNotFound) || afterRetry != nil {
			t.Fatalf("expected ErrNotFound after draining capture_reconciliation_v1, got (%+v, %v)",
				afterRetry, err)
		}
	})
}
