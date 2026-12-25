package store

import (
	"context"
	"encoding/json"
	"path/filepath"
	"testing"
)

func TestRestoreOfflineFinalizesSelfBackupJobAndRequeuesOthers(t *testing.T) {
	ctx := context.Background()
	parent := t.TempDir()
	dataDir := filepath.Join(parent, "data")

	s, err := Open(dataDir)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}

	var cfgHash [32]byte
	cfgHash[0] = 0x5a

	const (
		selfBackupJobID  = "01945000-0000-7000-8000-000000000001"
		otherBackupJobID = "01945000-0000-7000-8000-000000000002"
		priorBackupJobID = "01945000-0000-7000-8000-000000000003"
		verifyJobID      = "01945000-0000-7000-8000-000000000004"
		otherSynthJobID  = "job:leased-synth-1"
		backupCreatedUS  = int64(5_000_000)
	)

	leaseUntil := int64(9_999_999)
	selfBackoff := int64(4_444_444)
	otherBackoff := int64(12_345)
	priorTermJSON := `{"outcome":"succeeded","reason":"completed","result_ref":"` + priorBackupJobID + `"}`

	if err := s.WithWriteTx(ctx, func(tx *Tx) error {
		jobs := []Job{
			{
				// The backup's own leased quiesced_backup_create_v1 job (snapshotted
				// mid-execution by QuiesceForBackup before the scheduler marks it succeeded).
				JobID:             selfBackupJobID,
				IdempotencyKey:    quiescedBackupCreateJobKind + ":" + selfBackupJobID,
				Kind:              quiescedBackupCreateJobKind,
				TargetRevision:    selfBackupJobID,
				TargetWatermark:   1,
				TargetGeneration:  1,
				AlgorithmRevision: "quiesced_backup_v1",
				Priority:          100,
				State:             "leased",
				Attempt:           1,
				LeaseUntilUS:      &leaseUntil,
				BackoffUntilUS:    &selfBackoff,
				ConfigHash:        cfgHash,
				BudgetJSON:        `{"max_items":100000,"max_wall_time_ms":86400000}`,
				OccurredAtUS:      1_000_000,
			},
			{
				// Unrelated leased synthesis job: MUST be reset to queued, preserving attempt & backoff.
				JobID:             otherSynthJobID,
				IdempotencyKey:    "idem:synth:1",
				Kind:              "semantic_synthesis_v1",
				TargetRevision:    "arev:1",
				TargetWatermark:   1,
				TargetGeneration:  1,
				AlgorithmRevision: "v1",
				Priority:          0,
				State:             "leased",
				Attempt:           3,
				LeaseUntilUS:      &leaseUntil,
				BackoffUntilUS:    &otherBackoff,
				ConfigHash:        cfgHash,
				BudgetJSON:        `{}`,
				OccurredAtUS:      1_000_100,
			},
			{
				// Unrelated leased quiesced_backup_create_v1 job for a different backup ID:
				// MUST still be reset to queued rather than falsely finalized.
				JobID:             otherBackupJobID,
				IdempotencyKey:    quiescedBackupCreateJobKind + ":" + otherBackupJobID,
				Kind:              quiescedBackupCreateJobKind,
				TargetRevision:    otherBackupJobID,
				TargetWatermark:   1,
				TargetGeneration:  1,
				AlgorithmRevision: "quiesced_backup_v1",
				Priority:          100,
				State:             "leased",
				Attempt:           1,
				LeaseUntilUS:      &leaseUntil,
				ConfigHash:        cfgHash,
				BudgetJSON:        `{"max_items":100000,"max_wall_time_ms":86400000}`,
				OccurredAtUS:      1_000_200,
			},
			{
				// Unrelated leased quiesced_backup_verify_v1 targeting selfBackupJobID:
				// different kind, so MUST be reset to queued rather than finalized.
				JobID:             verifyJobID,
				IdempotencyKey:    "quiesced_backup_verify_v1:" + verifyJobID,
				Kind:              "quiesced_backup_verify_v1",
				TargetRevision:    selfBackupJobID,
				TargetWatermark:   1,
				TargetGeneration:  1,
				AlgorithmRevision: "quiesced_backup_v1",
				Priority:          100,
				State:             "leased",
				Attempt:           1,
				LeaseUntilUS:      &leaseUntil,
				ConfigHash:        cfgHash,
				BudgetJSON:        `{"max_items":100000,"max_wall_time_ms":86400000}`,
				OccurredAtUS:      1_000_300,
			},
			{
				// Prior already-terminal backup job: MUST remain untouched.
				JobID:             priorBackupJobID,
				IdempotencyKey:    quiescedBackupCreateJobKind + ":" + priorBackupJobID,
				Kind:              quiescedBackupCreateJobKind,
				TargetRevision:    priorBackupJobID,
				TargetWatermark:   0,
				TargetGeneration:  1,
				AlgorithmRevision: "quiesced_backup_v1",
				Priority:          100,
				State:             "succeeded",
				Attempt:           1,
				ConfigHash:        cfgHash,
				BudgetJSON:        `{"max_items":100000,"max_wall_time_ms":86400000}`,
				TerminalJSON:      &priorTermJSON,
				OccurredAtUS:      500_000,
			},
		}
		for _, j := range jobs {
			if err := tx.UpsertJob(j); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		t.Fatalf("seed jobs: %v", err)
	}

	bRes, err := s.QuiesceForBackup(ctx, BackupOptions{
		JobID: selfBackupJobID,
		NowUS: backupCreatedUS,
	})
	if err != nil {
		t.Fatalf("QuiesceForBackup: %v", err)
	}
	extBackup := filepath.Join(parent, "external-backup-selfjob")
	if err := copyOptionalPrivateSubtree(bRes.BackupDir, extBackup); err != nil {
		t.Fatalf("copy backup outside dataDir: %v", err)
	}
	if err := s.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}

	restoreRes, err := RestoreOffline(ctx, RestoreOfflineOptions{
		DataDir:   dataDir,
		BackupDir: extBackup,
		JobID:     "restore-selfjob-1",
	})
	if err != nil {
		t.Fatalf("RestoreOffline: %v", err)
	}
	// Only the 3 unrelated leased jobs should be reset to queued; the self-backup job is finalized.
	if restoreRes.ResetLeasedJobs != 3 {
		t.Fatalf("ResetLeasedJobs = %d, want 3", restoreRes.ResetLeasedJobs)
	}

	restored, err := Open(dataDir)
	if err != nil {
		t.Fatalf("reopen restored store: %v", err)
	}
	defer restored.Close()

	if err := restored.WithReadTx(ctx, func(rx *ReadTx) error {
		// 1. Self-backup job MUST be terminal succeeded with cleared lease/backoff and terminal_json.
		selfJob, err := rx.GetJob(selfBackupJobID)
		if err != nil {
			t.Fatalf("GetJob(self): %v", err)
		}
		if selfJob.State != "succeeded" {
			t.Fatalf("self backup job state = %q, want succeeded", selfJob.State)
		}
		if selfJob.LeaseUntilUS != nil {
			t.Fatalf("self backup job lease_until_us = %v, want nil", *selfJob.LeaseUntilUS)
		}
		if selfJob.BackoffUntilUS != nil {
			t.Fatalf("self backup job backoff_until_us = %v, want nil", *selfJob.BackoffUntilUS)
		}
		if selfJob.OccurredAtUS != backupCreatedUS {
			t.Fatalf("self backup job occurred_at_us = %d, want %d", selfJob.OccurredAtUS, backupCreatedUS)
		}
		if selfJob.TerminalJSON == nil {
			t.Fatalf("self backup job terminal_json is nil, want completed audit JSON")
		}
		var audit restoreJobTerminalAudit
		if err := json.Unmarshal([]byte(*selfJob.TerminalJSON), &audit); err != nil {
			t.Fatalf("unmarshal self backup terminal_json %q: %v", *selfJob.TerminalJSON, err)
		}
		if audit.Outcome != "succeeded" || audit.Reason != "completed" || audit.ResultRef == nil || *audit.ResultRef != selfBackupJobID {
			t.Fatalf("unexpected self backup terminal audit: %+v (raw=%s)", audit, *selfJob.TerminalJSON)
		}

		// 2. Unrelated synthesis job MUST be reset to queued while preserving attempt & backoff.
		synthJob, err := rx.GetJob(otherSynthJobID)
		if err != nil {
			t.Fatalf("GetJob(synth): %v", err)
		}
		if synthJob.State != "queued" || synthJob.LeaseUntilUS != nil || synthJob.Attempt != 3 ||
			synthJob.BackoffUntilUS == nil || *synthJob.BackoffUntilUS != otherBackoff || synthJob.TerminalJSON != nil {
			t.Fatalf("unexpected restored synth job: %+v", synthJob)
		}

		// 3. Unrelated quiesced_backup_create_v1 job MUST be reset to queued.
		otherBk, err := rx.GetJob(otherBackupJobID)
		if err != nil {
			t.Fatalf("GetJob(otherBackup): %v", err)
		}
		if otherBk.State != "queued" || otherBk.LeaseUntilUS != nil || otherBk.TerminalJSON != nil {
			t.Fatalf("unexpected restored other backup job: %+v", otherBk)
		}

		// 4. Unrelated quiesced_backup_verify_v1 targeting selfBackupJobID MUST be reset to queued.
		verJob, err := rx.GetJob(verifyJobID)
		if err != nil {
			t.Fatalf("GetJob(verify): %v", err)
		}
		if verJob.State != "queued" || verJob.LeaseUntilUS != nil || verJob.TerminalJSON != nil {
			t.Fatalf("unexpected restored verify job: %+v", verJob)
		}

		// 5. Prior succeeded backup job MUST remain unchanged.
		priorJob, err := rx.GetJob(priorBackupJobID)
		if err != nil {
			t.Fatalf("GetJob(prior): %v", err)
		}
		if priorJob.State != "succeeded" || priorJob.OccurredAtUS != 500_000 ||
			priorJob.TerminalJSON == nil || *priorJob.TerminalJSON != priorTermJSON {
			t.Fatalf("prior succeeded backup job unexpectedly modified: %+v", priorJob)
		}
		return nil
	}); err != nil {
		t.Fatalf("post-restore assertions: %v", err)
	}
}

func TestRestoreOfflineFinalizesSelfBackupJobMatchedByTargetRevision(t *testing.T) {
	ctx := context.Background()
	parent := t.TempDir()
	dataDir := filepath.Join(parent, "data")

	s, err := Open(dataDir)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}

	var cfgHash [32]byte
	cfgHash[0] = 0x7c

	const (
		jobID          = "job:custom-backup-row"
		manifestJobID  = "01945000-0000-7000-8000-000000000099"
		backupCreated  = int64(7_000_000)
	)
	leaseUntil := int64(9_999_999)

	if err := s.WithWriteTx(ctx, func(tx *Tx) error {
		return tx.UpsertJob(Job{
			JobID:             jobID,
			IdempotencyKey:    quiescedBackupCreateJobKind + ":" + jobID,
			Kind:              quiescedBackupCreateJobKind,
			TargetRevision:    manifestJobID,
			TargetWatermark:   1,
			TargetGeneration:  1,
			AlgorithmRevision: "quiesced_backup_v1",
			Priority:          100,
			State:             "leased",
			Attempt:           1,
			LeaseUntilUS:      &leaseUntil,
			ConfigHash:        cfgHash,
			BudgetJSON:        `{"max_items":100000,"max_wall_time_ms":86400000}`,
			OccurredAtUS:      2_000_000,
		})
	}); err != nil {
		t.Fatalf("seed backup job: %v", err)
	}

	bRes, err := s.QuiesceForBackup(ctx, BackupOptions{
		JobID: manifestJobID,
		NowUS: backupCreated,
	})
	if err != nil {
		t.Fatalf("QuiesceForBackup: %v", err)
	}
	if err := s.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}

	// Restore directly from <dataDir>/backups/backup-<manifestJobID> (mirrors CLI workflow).
	restoreRes, err := RestoreOffline(ctx, RestoreOfflineOptions{
		DataDir:   dataDir,
		BackupDir: bRes.BackupDir,
		JobID:     "restore-target-rev-1",
	})
	if err != nil {
		t.Fatalf("RestoreOffline: %v", err)
	}
	if restoreRes.ResetLeasedJobs != 0 {
		t.Fatalf("ResetLeasedJobs = %d, want 0", restoreRes.ResetLeasedJobs)
	}

	restored, err := Open(dataDir)
	if err != nil {
		t.Fatalf("reopen restored store: %v", err)
	}
	defer restored.Close()

	if err := restored.WithReadTx(ctx, func(rx *ReadTx) error {
		got, err := rx.GetJob(jobID)
		if err != nil {
			t.Fatalf("GetJob: %v", err)
		}
		if got.State != "succeeded" || got.LeaseUntilUS != nil || got.OccurredAtUS != backupCreated || got.TerminalJSON == nil {
			t.Fatalf("expected finalized self backup job, got %+v", got)
		}
		var audit restoreJobTerminalAudit
		if err := json.Unmarshal([]byte(*got.TerminalJSON), &audit); err != nil {
			t.Fatalf("unmarshal terminal_json: %v", err)
		}
		if audit.Outcome != "succeeded" || audit.Reason != "completed" || audit.ResultRef == nil || *audit.ResultRef != manifestJobID {
			t.Fatalf("unexpected terminal audit: %+v", audit)
		}
		return nil
	}); err != nil {
		t.Fatalf("post-restore assertions: %v", err)
	}
}
