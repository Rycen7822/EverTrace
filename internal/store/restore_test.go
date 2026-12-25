package store

import (
	"context"
	"encoding/json"
	"errors"
	"path/filepath"
	"testing"

	"evertrace/internal/vector"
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
		jobID         = "job:custom-backup-row"
		manifestJobID = "01945000-0000-7000-8000-000000000099"
		backupCreated = int64(7_000_000)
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

func TestRestoreOfflineCompletesPreExistingIncompleteScopePurges(t *testing.T) {
	ctx := context.Background()
	parent := t.TempDir()
	srcDataDir := filepath.Join(parent, "src-data")
	targetDataDir := filepath.Join(parent, "target-data")

	vecIdx := vector.NewIndex()
	defer vecIdx.Close()
	s, err := Open(srcDataDir, WithVectorIndex(vecIdx))
	if err != nil {
		t.Fatalf("Open src: %v", err)
	}

	type incompleteCase struct {
		repoID     string
		stage      string
		delGen     int64
		purgeJobID string
		wtID       string
		sessID     string
		atomID     string
		atomRevID  string
		jobID      string
		needID     string
	}
	cases := []incompleteCase{
		{
			repoID:     "repo:01968abe-0000-7000-8000-000000000001",
			stage:      "pending",
			delGen:     1,
			purgeJobID: "purge-job:pending",
			wtID:       "wt:pending",
			sessID:     "sess:pending",
			atomID:     "atom:pending",
			atomRevID:  "arev:pending",
			jobID:      "job:pending-repo",
			needID:     "need:pending",
		},
		{
			repoID:     "repo:01968abe-0000-7000-8000-000000000002",
			stage:      "projection_closed",
			delGen:     2,
			purgeJobID: "purge-job:proj-closed",
			wtID:       "wt:proj-closed",
			sessID:     "sess:proj-closed",
			atomID:     "atom:proj-closed",
			atomRevID:  "arev:proj-closed",
			jobID:      "job:proj-closed-repo",
			needID:     "need:proj-closed",
		},
		{
			repoID:     "repo:01968abe-0000-7000-8000-000000000003",
			stage:      "physical_deleting",
			delGen:     3,
			purgeJobID: "purge-job:phys-deleting",
			wtID:       "wt:phys-deleting",
			sessID:     "sess:phys-deleting",
			atomID:     "atom:phys-deleting",
			atomRevID:  "arev:phys-deleting",
			jobID:      "job:phys-deleting-repo",
			needID:     "need:phys-deleting",
		},
	}

	const (
		repoSurvivor      = "repo:01968abe-0000-7000-8000-000000000099"
		repoAlreadyPurged = "repo:01968abe-0000-7000-8000-000000000004"
		alreadyPurgedJob  = "purge-job:already-purged"
	)

	var cfgHash [32]byte
	cfgHash[0] = 0x33
	leaseUntil := int64(9_999_999)

	if err := s.WithWriteTx(ctx, func(tx *Tx) error {
		seedRepo := func(repoID, wtID, sessID, atomID, atomRevID, jobID, needID string, vec []float32) error {
			rid := repoID
			if err := tx.UpsertRepository(Repository{
				RepositoryID:       repoID,
				RepositoryRevision: 1,
				ObjectFormat:       "sha1",
				CommonDirDev:       1,
				CommonDirIno:       1,
				CurrentPath:        "/repos/" + repoID,
				RecordedAtUS:       100,
				PayloadJSON:        `{}`,
			}); err != nil {
				return err
			}
			if err := tx.UpsertWorktree(Worktree{
				WorktreeID:       wtID,
				WorktreeRevision: 1,
				IsCurrent:        true,
				RepositoryID:     repoID,
				Kind:             "main",
				Lifecycle:        "active",
				RecordedAtUS:     100,
				PayloadJSON:      `{}`,
			}); err != nil {
				return err
			}
			if err := tx.UpsertSession(Session{
				SourceKey:               "sk:" + sessID,
				SessionID:               sessID,
				Revision:                1,
				SourcePath:              "/s/" + sessID,
				SourceFormat:            "codex",
				SourceRevision:          "r1",
				SourceFingerprint:       "fp",
				MetadataState:           "ready",
				BodyState:               "imported",
				WorkspaceResolutionKind: "resolved",
				ResolvedRepositoryID:    &rid,
				MetadataJSON:            `{}`,
			}); err != nil {
				return err
			}
			if err := tx.UpsertAtom(Atom{
				RevisionID:      atomRevID,
				AtomID:          atomID,
				IsCurrent:       true,
				Kind:            "fact",
				ScopeKind:       "repository",
				RepositoryID:    &rid,
				LifecycleStatus: "active",
				EpistemicStatus: "supported",
				Authority:       "user_explicit",
				Subject:         "s",
				Predicate:       "p",
				Text:            "atom for " + repoID,
				CreatedAtUS:     100,
				OccurredAtUS:    100,
				IngestedAtUS:    100,
				PayloadJSON:     `{}`,
			}); err != nil {
				return err
			}
			if _, err := tx.UpsertSearchDoc(SearchDoc{
				DocID:                atomRevID,
				RowVariant:           "object",
				SourceRef:            strPtr(atomID),
				ObjectKind:           strPtr("atom_revision"),
				Currentness:          strPtr("current"),
				Lifecycle:            strPtr("active"),
				InstructionAuthority: "none",
				RepositoryID:         &rid,
				Text:                 "atom for " + repoID,
			}); err != nil {
				return err
			}
			if err := tx.UpsertVectors("m1", 4, []vector.UpsertEntry{
				{DocID: atomRevID, ContentHash: "h:" + atomRevID, ObjectKind: "atom_revision", RepoID: repoID, Embedding: vec},
			}, 1000); err != nil {
				return err
			}
			if err := tx.UpsertJob(Job{
				JobID:             jobID,
				IdempotencyKey:    "idem:" + jobID,
				Kind:              "semantic_synthesis_v1",
				TargetRevision:    atomRevID,
				TargetWatermark:   1,
				TargetGeneration:  1,
				AlgorithmRevision: "v1",
				Priority:          0,
				State:             "leased",
				Attempt:           1,
				LeaseUntilUS:      &leaseUntil,
				ConfigHash:        cfgHash,
				BudgetJSON:        `{}`,
				OccurredAtUS:      100,
			}); err != nil {
				return err
			}
			if err := tx.UpsertRecallNeed(RecallNeed{
				RecallNeedID:      needID,
				RevisionID:        "nrev:" + needID,
				SessionID:         sessID,
				ExecutionLaneID:   "lane:" + sessID,
				TaskID:            "task:" + sessID,
				WorkstreamID:      "ws:" + sessID,
				EpisodeRevisionID: "ep:" + sessID,
				RepositoryID:      &rid,
				ObligationState:   "active",
				DeliveryState:     "claimed_for_boundary",
				AgentResponse:     "retrieval_claimed",
				PayloadJSON:       `{}`,
			}); err != nil {
				return err
			}
			return nil
		}

		for i, c := range cases {
			vec := []float32{0, 0, 0, 0}
			vec[i] = 1
			if err := seedRepo(c.repoID, c.wtID, c.sessID, c.atomID, c.atomRevID, c.jobID, c.needID, vec); err != nil {
				return err
			}
		}
		if err := seedRepo(
			repoSurvivor, "wt:survivor", "sess:survivor", "atom:survivor",
			"arev:survivor", "job:survivor", "need:survivor", []float32{0, 0, 0, 1},
		); err != nil {
			return err
		}

		// Simulate pre-existing incomplete scope_purges inside the backup DB
		// (e.g. captured mid-purge while repo rows still exist), plus one
		// already-completed 'purged' scope_purge row.
		for _, c := range cases {
			if err := execSQL(tx.conn, `
				INSERT INTO scope_purges (
					repository_id, repository_revision, stage, confirmation_frontier,
					deletion_generation, next_ordinal, purge_job_id, terminal_audit_ref,
					recorded_at_us, updated_seq, payload_json
				) VALUES (?, 1, ?, 1, ?, 0, ?, NULL, 500, 1, ?)
			`, c.repoID, c.stage, c.delGen, c.purgeJobID, `{"source":"backup-incomplete"}`); err != nil {
				return err
			}
		}
		if err := execSQL(tx.conn, `
			INSERT INTO scope_purges (
				repository_id, repository_revision, stage, confirmation_frontier,
				deletion_generation, next_ordinal, purge_job_id, terminal_audit_ref,
				recorded_at_us, updated_seq, payload_json
			) VALUES (?, 1, 'purged', 1, 4, 1, ?, ?, 500, 1, '{}')
		`, repoAlreadyPurged, alreadyPurgedJob, alreadyPurgedJob); err != nil {
			return err
		}
		if err := execSQL(tx.conn, `UPDATE store_meta SET scope_purge_generation = 4 WHERE id = 1`); err != nil {
			return err
		}
		return nil
	}); err != nil {
		t.Fatalf("seed backup source DB: %v", err)
	}

	bRes, err := s.QuiesceForBackup(ctx, BackupOptions{JobID: "bk-incomplete-sp"})
	if err != nil {
		t.Fatalf("QuiesceForBackup: %v", err)
	}
	extBackup := filepath.Join(parent, "external-backup-incomplete-sp")
	if err := copyOptionalPrivateSubtree(bRes.BackupDir, extBackup); err != nil {
		t.Fatalf("copy backup outside dataDir: %v", err)
	}
	if err := s.Close(); err != nil {
		t.Fatalf("close src store: %v", err)
	}

	// Restore into a live target store whose live ledger has ZERO scope_purges rows,
	// ensuring completion happens strictly from the backup DB's own incomplete rows.
	targetStore, err := Open(targetDataDir)
	if err != nil {
		t.Fatalf("Open target: %v", err)
	}
	if err := targetStore.Close(); err != nil {
		t.Fatalf("Close target: %v", err)
	}

	restoreRes, err := RestoreOffline(ctx, RestoreOfflineOptions{
		DataDir:   targetDataDir,
		BackupDir: extBackup,
		JobID:     "restore-incomplete-sp",
	})
	if err != nil {
		t.Fatalf("RestoreOffline: %v", err)
	}
	if restoreRes.ImportedScopePurges != 0 {
		t.Fatalf("ImportedScopePurges = %d, want 0 (no live ledger entries)", restoreRes.ImportedScopePurges)
	}
	if restoreRes.ResetLeasedJobs != 1 {
		t.Fatalf("ResetLeasedJobs = %d, want 1 (only survivor job)", restoreRes.ResetLeasedJobs)
	}
	if restoreRes.DowngradedRecallBoundaries != 1 {
		t.Fatalf("DowngradedRecallBoundaries = %d, want 1 (only survivor recall need)", restoreRes.DowngradedRecallBoundaries)
	}

	restored, err := Open(targetDataDir)
	if err != nil {
		t.Fatalf("reopen restored store: %v", err)
	}
	defer restored.Close()

	if err := restored.WithReadTx(ctx, func(rx *ReadTx) error {
		purges, err := rx.ListScopePurges()
		if err != nil {
			t.Fatalf("ListScopePurges: %v", err)
		}
		if len(purges) != len(cases)+1 {
			t.Fatalf("len(ListScopePurges) = %d, want %d: %+v", len(purges), len(cases)+1, purges)
		}
		byRepo := make(map[string]ScopePurge, len(purges))
		for _, sp := range purges {
			byRepo[sp.RepositoryID] = sp
		}

		for _, c := range cases {
			sp, ok := byRepo[c.repoID]
			if !ok {
				t.Fatalf("missing scope_purges row for %s", c.repoID)
			}
			if sp.Stage != "purged" {
				t.Fatalf("scope_purges[%s].stage = %q, want purged", c.repoID, sp.Stage)
			}
			if sp.DeletionGeneration != c.delGen {
				t.Fatalf("scope_purges[%s].deletion_generation = %d, want %d", c.repoID, sp.DeletionGeneration, c.delGen)
			}
			if sp.TerminalAuditRef == nil || *sp.TerminalAuditRef != c.purgeJobID {
				t.Fatalf("scope_purges[%s].terminal_audit_ref = %v, want %q", c.repoID, sp.TerminalAuditRef, c.purgeJobID)
			}

			// Verify physical erasure across all tables (raw counts, not filtered queries).
			checks := []struct {
				name  string
				query string
				args  []any
			}{
				{"repositories", `SELECT COUNT(*) FROM repositories WHERE repository_id = ?`, []any{c.repoID}},
				{"worktrees", `SELECT COUNT(*) FROM worktrees WHERE repository_id = ?`, []any{c.repoID}},
				{"sessions", `SELECT COUNT(*) FROM sessions WHERE resolved_repository_id = ? OR prospective_repository_id = ?`, []any{c.repoID, c.repoID}},
				{"atoms", `SELECT COUNT(*) FROM atoms WHERE repository_id = ?`, []any{c.repoID}},
				{"search_docs", `SELECT COUNT(*) FROM search_docs WHERE repository_id = ?`, []any{c.repoID}},
				{"search_vectors", `SELECT COUNT(*) FROM search_vectors WHERE doc_id = ?`, []any{c.atomRevID}},
				{"recall_needs", `SELECT COUNT(*) FROM recall_needs WHERE repository_id = ?`, []any{c.repoID}},
			}
			for _, chk := range checks {
				cnt, err := querySingleInt64(rx.Conn(), chk.query, chk.args...)
				if err != nil {
					t.Fatalf("count %s for %s: %v", chk.name, c.repoID, err)
				}
				if cnt != 0 {
					t.Fatalf("RESURRECTION BUG: %s still has %d rows for incomplete-purge repo %s (initial stage=%s)", chk.name, cnt, c.repoID, c.stage)
				}
			}

			if _, err := rx.GetRepository(c.repoID); !errors.Is(err, ErrNotFound) {
				t.Fatalf("GetRepository(%s) err = %v, want ErrNotFound", c.repoID, err)
			}
			j, err := rx.GetJob(c.jobID)
			if err != nil {
				t.Fatalf("GetJob(%s): %v", c.jobID, err)
			}
			if j.State != "failed" || j.LeaseUntilUS != nil {
				t.Fatalf("purged repo job %s state=%q lease=%v, want failed/nil", c.jobID, j.State, j.LeaseUntilUS)
			}
		}

		// Pre-existing already-purged row must remain 'purged' intact.
		ap, ok := byRepo[repoAlreadyPurged]
		if !ok || ap.Stage != "purged" || ap.TerminalAuditRef == nil || *ap.TerminalAuditRef != alreadyPurgedJob {
			t.Fatalf("already-purged scope_purge row corrupted: %+v", ap)
		}

		// Surviving repo and all its rows/vectors/jobs/recall_needs must remain intact.
		if _, err := rx.GetRepository(repoSurvivor); err != nil {
			t.Fatalf("surviving repo missing: %v", err)
		}
		if _, err := rx.GetCurrentWorktree("wt:survivor"); err != nil {
			t.Fatalf("surviving worktree missing: %v", err)
		}
		if _, err := rx.GetCurrentAtom("atom:survivor"); err != nil {
			t.Fatalf("surviving atom missing: %v", err)
		}
		survVecs, err := querySingleInt64(rx.Conn(), `SELECT COUNT(*) FROM search_vectors WHERE doc_id = 'arev:survivor'`)
		if err != nil || survVecs != 1 {
			t.Fatalf("surviving vector count = %d (err=%v), want 1", survVecs, err)
		}
		survJob, err := rx.GetJob("job:survivor")
		if err != nil || survJob.State != "queued" || survJob.LeaseUntilUS != nil {
			t.Fatalf("surviving job = %+v (err=%v), want queued/nil", survJob, err)
		}
		survNeed, err := rx.GetRecallNeed("need:survivor")
		if err != nil || survNeed.DeliveryState != "presentation_unknown" {
			t.Fatalf("surviving recall need = %+v (err=%v), want presentation_unknown", survNeed, err)
		}

		// Clean PRAGMA foreign_key_check.
		fkStmt, _, err := rx.Conn().Prepare(`PRAGMA foreign_key_check`)
		if err != nil {
			t.Fatalf("prepare PRAGMA foreign_key_check: %v", err)
		}
		defer fkStmt.Close()
		fkViolations := 0
		for fkStmt.Step() {
			fkViolations++
		}
		if err := fkStmt.Err(); err != nil {
			t.Fatalf("step PRAGMA foreign_key_check: %v", err)
		}
		if fkViolations != 0 {
			t.Fatalf("PRAGMA foreign_key_check found %d violations, want 0", fkViolations)
		}

		// Clean FTS parity (only survivor doc remains).
		docsCnt, ftsCnt, ok, err := rx.CheckFTSParity()
		if err != nil || !ok || docsCnt != 1 || ftsCnt != 1 {
			t.Fatalf("CheckFTSParity = (docs=%d, fts=%d, ok=%v, err=%v), want (1, 1, true, nil)", docsCnt, ftsCnt, ok, err)
		}
		return nil
	}); err != nil {
		t.Fatalf("post-restore assertions: %v", err)
	}

	// Verify a subsequent PurgeRepository succeeds cleanly without deletion_generation collision.
	if res, err := restored.PurgeRepository(ctx, PurgeRepositoryRequest{
		RepositoryID: repoSurvivor,
		RecordedAtUS: 2000,
	}); err != nil {
		t.Fatalf("post-restore PurgeRepository(survivor): %v", err)
	} else if res.Stage != "purged" || res.DeletionGeneration <= 4 {
		t.Fatalf("unexpected post-restore purge result: %+v", res)
	}
}
