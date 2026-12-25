package store

import (
	"context"
	"errors"
	"testing"

	"evertrace/internal/vector"
)

func assertForeignKeyCheckClean(t *testing.T, rx *ReadTx) {
	t.Helper()
	stmt, _, err := rx.Conn().Prepare(`PRAGMA foreign_key_check`)
	if err != nil {
		t.Fatalf("prepare PRAGMA foreign_key_check: %v", err)
	}
	defer stmt.Close()
	if stmt.Step() {
		t.Fatalf(
			"PRAGMA foreign_key_check violation: table=%q rowid=%d parent=%q fkid=%d",
			stmt.ColumnText(0), stmt.ColumnInt64(1), stmt.ColumnText(2), stmt.ColumnInt64(3),
		)
	}
	if err := stmt.Err(); err != nil {
		t.Fatalf("step PRAGMA foreign_key_check: %v", err)
	}
}

func assertSQLCount(t *testing.T, rx *ReadTx, want int64, q string, args ...any) {
	t.Helper()
	got, err := querySingleInt64(rx.Conn(), q, args...)
	if err != nil {
		t.Fatalf("count query %q failed: %v", q, err)
	}
	if got != want {
		t.Fatalf("count query %q = %d, want %d", q, got, want)
	}
}

func purgeTestTask(revID, taskID, goal string) Task {
	return Task{
		RevisionID:    revID,
		TaskID:        taskID,
		IsCurrent:     true,
		Lifecycle:     "active",
		CanonicalGoal: goal,
		CreatedAtUS:   100,
		OccurredAtUS:  100,
		IngestedAtUS:  100,
		PayloadJSON:   `{}`,
	}
}

func purgeTestAtom(
	revID, atomID, scopeKind string,
	repoID, taskID *string,
	text string,
) Atom {
	return Atom{
		RevisionID:      revID,
		AtomID:          atomID,
		IsCurrent:       true,
		Kind:            "fact",
		ScopeKind:       scopeKind,
		RepositoryID:    repoID,
		TaskID:          taskID,
		LifecycleStatus: "active",
		EpistemicStatus: "supported",
		Authority:       "user_explicit",
		Subject:         "s",
		Predicate:       "p",
		Text:            text,
		CreatedAtUS:     100,
		OccurredAtUS:    100,
		IngestedAtUS:    100,
		PayloadJSON:     `{}`,
	}
}

func purgeTestObjDoc(
	docID, candID, srcRef, objKind string,
	repoID, wtID, taskID *string,
	text string,
) SearchDoc {
	return SearchDoc{
		DocID:                docID,
		RowVariant:           "object",
		CandidateID:          strPtr(candID),
		SourceRef:            strPtr(srcRef),
		ObjectKind:           strPtr(objKind),
		Currentness:          strPtr("current"),
		Lifecycle:            strPtr("active"),
		InstructionAuthority: "none",
		RepositoryID:         repoID,
		WorktreeID:           wtID,
		TaskID:               taskID,
		Text:                 text,
	}
}

func purgeTestSurfDoc(
	docID, obsID string,
	wtID, taskID *string,
	text string,
) SearchDoc {
	return SearchDoc{
		DocID:                docID,
		RowVariant:           "evidence_surface",
		SourceRef:            strPtr(obsID),
		ObjectKind:           strPtr("evidence_surface"),
		Currentness:          strPtr("current"),
		Lifecycle:            strPtr("active"),
		InstructionAuthority: "none",
		WorktreeID:           wtID,
		TaskID:               taskID,
		Text:                 text,
	}
}

func purgeTestSourceRec(
	obsID, recID, instID, sessRef, key string,
	seq int64,
	wtID, taskID *string,
) SourceRecord {
	return SourceRecord{
		SourceObservationID:  obsID,
		SourceReceiptID:      recID,
		SourceInstanceID:     instID,
		SourceRevision:       "r1",
		SourceRecordIdentity: key,
		SourceSessionRef:     sessRef,
		SourceKind:           "codex",
		ObservationRole:      "message",
		ArchiveMode:          "external_indexed",
		SourceSequence:       seq,
		CasRef:               "cas:" + key,
		EventTimeUS:          100 + seq,
		RecordedAtUS:         100 + seq,
		WorktreeID:           wtID,
		TaskID:               taskID,
		ReceiptJSON:          `{}`,
		ObservationJSON:      `{}`,
	}
}

// TestPurgeRepositoryExclusiveTaskScopedClosure covers BUG-050 Case A:
// purging R1 MUST delete R1-exclusive tasks along with their task-scoped atoms,
// proposals, proposal_audits, memory_vitality, negative pairs, source_records,
// recall triggers/needs/ledger events, relations, owned support_contracts,
// search_docs/search_fts/search_vectors, and revoke active jobs, while keeping
// shared multi-repo tasks, R2 entities, and global entities intact.
func TestPurgeRepositoryExclusiveTaskScopedClosure(t *testing.T) {
	vecIdx := vector.NewIndex()
	defer vecIdx.Close()
	s := openTestStore(t, WithVectorIndex(vecIdx))

	ctx := context.Background()
	repoR1 := "repo:01950000-0000-7000-8000-000000000101"
	repoR2 := "repo:01950000-0000-7000-8000-000000000102"
	wtR1 := "wt:01950000-0000-7000-8000-000000000101"
	taskR1 := "task:01950000-0000-7000-8000-000000000101"
	taskShared := "task:01950000-0000-7000-8000-000000000199"
	wsR1 := "ws:01950000-0000-7000-8000-000000000101"
	wsSharedR1 := "ws:01950000-0000-7000-8000-000000000191"
	wsSharedR2 := "ws:01950000-0000-7000-8000-000000000192"
	var cfgHash [32]byte
	cfgHash[0] = 0x42

	if err := s.WithWriteTx(ctx, func(tx *Tx) error {
		for _, rid := range []string{repoR1, repoR2} {
			if err := tx.UpsertRepository(Repository{
				RepositoryID: rid, RepositoryRevision: 1, ObjectFormat: "sha1",
				CommonDirDev: 1, CommonDirIno: 1, CurrentPath: "/repos/" + rid,
				RecordedAtUS: 100, PayloadJSON: `{}`,
			}); err != nil {
				return err
			}
		}
		if err := tx.UpsertWorktree(Worktree{
			WorktreeID: wtR1, WorktreeRevision: 1, IsCurrent: true,
			RepositoryID: repoR1, Kind: "main", Lifecycle: "active",
			RecordedAtUS: 100, PayloadJSON: `{}`,
		}); err != nil {
			return err
		}

		// R1-exclusive task T1 + shared multi-repo task T_shared.
		for _, tk := range []Task{
			purgeTestTask("tkrev:r1", taskR1, "R1 exclusive task goal"),
			purgeTestTask("tkrev:shared", taskShared, "Shared multi-repo task goal"),
		} {
			if err := tx.UpsertTask(tk); err != nil {
				return err
			}
		}
		for _, ws := range []Workstream{
			{
				RevisionID: "wsrev:r1", WorkstreamID: wsR1, IsCurrent: true,
				TaskID: taskR1, RepositoryID: &repoR1, WorktreeID: &wtR1,
				Status: "active", PayloadJSON: `{}`,
			},
			{
				RevisionID: "wsrev:sh-r1", WorkstreamID: wsSharedR1, IsCurrent: true,
				TaskID: taskShared, RepositoryID: &repoR1,
				Status: "active", PayloadJSON: `{}`,
			},
			{
				RevisionID: "wsrev:sh-r2", WorkstreamID: wsSharedR2, IsCurrent: true,
				TaskID: taskShared, RepositoryID: &repoR2,
				Status: "active", PayloadJSON: `{}`,
			},
		} {
			if err := tx.UpsertWorkstream(ws); err != nil {
				return err
			}
		}

		// Case A: R1-exclusive task-scoped atom (historical + current, repository_id=NULL).
		oldAtom := purgeTestAtom("arev:t1-v1", "atom:t1", "task", nil, &taskR1, "R1_TASK_SECRET_CANARY_OLD")
		oldAtom.IsCurrent = false
		oldAtom.LifecycleStatus = "superseded"

		curAtom := purgeTestAtom("arev:t1-v2", "atom:t1", "task", nil, &taskR1, "R1_TASK_SECRET_CANARY_CUR")
		curAtom.ParentRevisionID = strPtr("arev:t1-v1")

		for _, a := range []Atom{
			oldAtom,
			curAtom,
			purgeTestAtom("arev:r1-core", "atom:r1-core", "repository", &repoR1, nil, "R1_REPO_CORE_CANARY"),
			purgeTestAtom("arev:shared-t", "atom:shared-t", "task", nil, &taskShared, "SHARED_TASK_SURVIVOR_CANARY"),
			purgeTestAtom("arev:global", "atom:global", "global", nil, nil, "GLOBAL_SURVIVOR_CANARY"),
		} {
			if err := tx.UpsertAtom(a); err != nil {
				return err
			}
		}

		// Repo-local core_membership + owned support_contract.
		if err := tx.UpsertCoreMembership(CoreMembership{
			MembershipRevisionID: "cmrev:r1", CoreMembershipID: "core:r1", IsCurrent: true,
			ScopeKind: "repository", RepositoryID: &repoR1, AtomRevisionID: "arev:r1-core",
			SupportContractRef: "sc:r1-core", Active: true,
			OccurredAtUS: 102, IngestedAtUS: 102, PayloadJSON: `{}`,
		}); err != nil {
			return err
		}
		if err := tx.UpsertSupportContract(SupportContract{
			SupportContractRevisionID: "sc:r1-core", SuccessorRef: "cmrev:r1",
			ValidationState: strPtr("valid"), ContractJSON: `{}`,
		}); err != nil {
			return err
		}

		// Task-scoped proposals + proposal_audits (R1-exclusive vs shared).
		if err := tx.UpsertProposal(Proposal{
			ProposalRevisionID: "prev:t1", ProposalID: "prop:t1", IsCurrent: true,
			TargetKind: "atom", TargetID: strPtr("atom:t1"), BaseRevisionID: strPtr("arev:t1-v2"),
			Operation: "replace", Status: "pending", CreatedBy: "agent",
			ScopeKind: strPtr("task"), TaskID: &taskR1,
			CreatedAtUS: 105, OccurredAtUS: 105, IngestedAtUS: 105, PayloadJSON: `{}`,
		}); err != nil {
			return err
		}
		if _, err := tx.RecordProposalAudit("prop:t1", "prev:t1", 1, 2, 105); err != nil {
			return err
		}
		if err := tx.UpsertProposal(Proposal{
			ProposalRevisionID: "prev:shared", ProposalID: "prop:shared", IsCurrent: true,
			TargetKind: "atom", TargetID: strPtr("atom:shared-t"),
			Operation: "replace", Status: "pending", CreatedBy: "agent",
			ScopeKind: strPtr("task"), TaskID: &taskShared,
			CreatedAtUS: 106, OccurredAtUS: 106, IngestedAtUS: 106, PayloadJSON: `{}`,
		}); err != nil {
			return err
		}
		if _, err := tx.RecordProposalAudit("prop:shared", "prev:shared", 1, 1, 106); err != nil {
			return err
		}

		// Vitality + deep_dream_negative_pairs + relations.
		for _, aid := range []string{"atom:t1", "atom:shared-t"} {
			if err := tx.UpsertMemoryVitality(MemoryVitality{
				ObjectKind: "atom", ObjectID: aid, State: "active",
				FadeMultiplierBPS: 10000, UpdatedAtUS: 100,
			}); err != nil {
				return err
			}
		}
		if err := tx.UpsertNegativePair("task", "atom:t1", "arev:t1-v2", "atom:global", "arev:global", 100); err != nil {
			return err
		}
		if err := tx.UpsertNegativePair("task", "atom:shared-t", "arev:shared-t", "atom:global", "arev:global", 100); err != nil {
			return err
		}
		if err := tx.UpsertRelation(Relation{
			RelationKind: "atom_from_source_observation", SourceID: "arev:t1-v2", TargetID: "obs:t1-only",
		}); err != nil {
			return err
		}
		if err := tx.UpsertRelation(Relation{
			RelationKind: "atom_supports", SourceID: "arev:shared-t", TargetID: "arev:global",
		}); err != nil {
			return err
		}

		// Task-scoped source_record (repository_id=NULL, worktree_id=NULL, task_id=taskR1).
		if err := tx.UpsertSourceRecord(purgeTestSourceRec(
			"obs:t1-only", "src:t1-only", "si:t1-only", "sess:t1-only", "k-t1", 1, nil, &taskR1,
		)); err != nil {
			return err
		}

		// Task-scoped recall_trigger, recall_need, recall_ledger_event, work_artifact, work_binding.
		if err := tx.UpsertRecallTrigger(RecallTrigger{
			ContractID: "rt:t1", SourceRevisionID: "arev:t1-v2", TaskID: &taskR1,
			SourceWatermark: 1, PayloadJSON: `{}`,
		}); err != nil {
			return err
		}
		if err := tx.UpsertRecallNeed(RecallNeed{
			RecallNeedID: "need:t1", RevisionID: "nrev:t1", SessionID: "sess:t1-only",
			ExecutionLaneID: "lane:1", TaskID: taskR1, WorkstreamID: wsR1,
			EpisodeRevisionID: "eprev:none", ObligationState: "active",
			DeliveryState: "detected", AgentResponse: "not_retrieved", PayloadJSON: `{}`,
		}); err != nil {
			return err
		}
		if _, err := tx.AppendRecallLedgerEvent(RecallLedgerEvent{
			RecallNeedID: "need:t1", EventKind: "need_recorded", OccurredAtUS: 100, PayloadJSON: `{}`,
		}); err != nil {
			return err
		}
		if err := tx.UpsertWorkArtifact(WorkArtifact{
			RevisionID: "artrev:t1", WorkArtifactID: "art:t1", IsCurrent: true,
			PayloadStatus: "inline", TaskID: &taskR1, CreatedAtUS: 100, PayloadJSON: `{}`,
		}); err != nil {
			return err
		}
		if err := tx.UpsertWorkBinding(WorkBinding{
			RecordID: "wb:t1", RecordKind: "work_binding", ObjectID: "obj:t1", RevisionID: "wbrev:t1",
			Generation: 1, IsCurrent: true, PrimaryTaskID: &taskR1, ResolutionState: "resolved",
			RecordedAtUS: 100, PayloadJSON: `{}`,
		}); err != nil {
			return err
		}

		// Search docs + vectors for every entity (including task-scoped atom with repository_id=NULL).
		oldDoc := purgeTestObjDoc(
			"arev:t1-v1", "arev:t1-v1", "atom:t1", "atom_revision",
			nil, nil, &taskR1, "R1_TASK_SECRET_CANARY_OLD",
		)
		oldDoc.Currentness = strPtr("historical")
		oldDoc.Lifecycle = strPtr("terminal")

		propDocID := "search:object:object:revision_proposal:revision_proposal_revision:prev:t1"
		taskDocID := "search:object:object:work:task:tkrev:r1"
		scDocID := "search:object:object:atom:global_support_contract:sc:r1-core"
		for _, sd := range []SearchDoc{
			oldDoc,
			purgeTestObjDoc("arev:t1-v2", "arev:t1-v2", "atom:t1", "atom_revision", nil, nil, &taskR1, "R1_TASK_SECRET_CANARY_CUR"),
			purgeTestObjDoc(propDocID, "prev:t1", "prop:t1", "revision_proposal_revision", nil, nil, &taskR1, "R1_TASK_PROPOSAL_CANARY"),
			purgeTestSurfDoc("surf:obs:t1-only", "obs:t1-only", nil, &taskR1, "R1_TASK_SOURCE_CANARY"),
			purgeTestObjDoc(taskDocID, "tkrev:r1", taskR1, "task", nil, nil, &taskR1, "R1_TASK_GOAL_CANARY"),
			purgeTestObjDoc(scDocID, "sc:r1-core", "sc:r1-core", "global_support_contract", nil, nil, nil, "R1_SUPPORT_CONTRACT_CANARY"),
			purgeTestObjDoc("arev:shared-t", "arev:shared-t", "atom:shared-t", "atom_revision", nil, nil, &taskShared, "SHARED_TASK_SURVIVOR_CANARY"),
			purgeTestObjDoc("arev:global", "arev:global", "atom:global", "atom_revision", nil, nil, nil, "GLOBAL_SURVIVOR_CANARY"),
		} {
			if _, err := tx.UpsertSearchDoc(sd); err != nil {
				return err
			}
		}
		if err := tx.UpsertVectors("m1", 4, []vector.UpsertEntry{
			{DocID: "arev:t1-v2", ContentHash: "h1", ObjectKind: "atom_revision", TaskID: taskR1, Embedding: []float32{1, 0, 0, 0}},
			{DocID: "surf:obs:t1-only", ContentHash: "h2", ObjectKind: "evidence_surface", TaskID: taskR1, Embedding: []float32{0, 1, 0, 0}},
			{DocID: taskDocID, ContentHash: "h2b", ObjectKind: "task", TaskID: taskR1, Embedding: []float32{1, 1, 0, 0}},
			{DocID: "arev:shared-t", ContentHash: "h3", ObjectKind: "atom_revision", TaskID: taskShared, Embedding: []float32{0, 0, 1, 0}},
			{DocID: "arev:global", ContentHash: "h4", ObjectKind: "atom_revision", Embedding: []float32{0, 0, 0, 1}},
		}, 1000); err != nil {
			return err
		}

		// Queued job targeting the R1-exclusive task-scoped atom + surviving job for shared task atom.
		if err := tx.UpsertJob(Job{
			JobID: "job:r1-t1", IdempotencyKey: "idem:arev:t1-v2", Kind: "deep_dream_v1",
			TargetRevision: "arev:t1-v2", TargetWatermark: 1, TargetGeneration: 1, AlgorithmRevision: "v1",
			State: "queued", Attempt: 1, ConfigHash: cfgHash, BudgetJSON: `{}`, OccurredAtUS: 100,
		}); err != nil {
			return err
		}
		return tx.UpsertJob(Job{
			JobID: "job:shared", IdempotencyKey: "idem:arev:shared-t", Kind: "deep_dream_v1",
			TargetRevision: "arev:shared-t", TargetWatermark: 1, TargetGeneration: 1, AlgorithmRevision: "v1",
			State: "queued", Attempt: 1, ConfigHash: cfgHash, BudgetJSON: `{}`, OccurredAtUS: 100,
		})
	}); err != nil {
		t.Fatalf("seed Case A: %v", err)
	}

	res, err := s.PurgeRepository(ctx, PurgeRepositoryRequest{
		RepositoryID: repoR1,
		RecordedAtUS: 5000,
	})
	if err != nil {
		t.Fatalf("PurgeRepository(R1): %v", err)
	}
	if res.Stage != "purged" || res.DeletedSearchDocs != 6 || res.RevokedJobs != 1 {
		t.Fatalf("unexpected PurgeRepositoryResult: %+v", res)
	}

	if err := s.WithReadTx(ctx, func(rx *ReadTx) error {
		assertForeignKeyCheckClean(t, rx)
		docsCnt, ftsCnt, ok, err := rx.CheckFTSParity()
		if err != nil || !ok || docsCnt != 2 || ftsCnt != 2 {
			t.Fatalf("FTS parity mismatch: docs=%d fts=%d ok=%v err=%v", docsCnt, ftsCnt, ok, err)
		}

		// All R1-exclusive task-scoped entities MUST be gone.
		if _, err := rx.GetCurrentTask(taskR1); !errors.Is(err, ErrNotFound) {
			t.Fatalf("R1-exclusive task %s still exists: %v", taskR1, err)
		}
		if _, err := rx.GetCurrentAtom("atom:t1"); !errors.Is(err, ErrNotFound) {
			t.Fatalf("R1-exclusive task-scoped atom:t1 leaked: %v", err)
		}
		assertSQLCount(t, rx, 0, `SELECT COUNT(*) FROM atoms WHERE atom_id IN ('atom:t1', 'atom:r1-core')`)
		assertSQLCount(t, rx, 0, `SELECT COUNT(*) FROM proposals WHERE proposal_id = 'prop:t1'`)
		assertSQLCount(t, rx, 0, `SELECT COUNT(*) FROM proposal_audits WHERE proposal_id = 'prop:t1'`)
		assertSQLCount(t, rx, 0, `SELECT COUNT(*) FROM memory_vitality WHERE object_id = 'atom:t1'`)
		assertSQLCount(t, rx, 0, `SELECT COUNT(*) FROM deep_dream_negative_pairs WHERE left_id = 'atom:t1' OR right_id = 'atom:t1'`)
		assertSQLCount(t, rx, 0, `SELECT COUNT(*) FROM source_records WHERE source_observation_id = 'obs:t1-only'`)
		assertSQLCount(t, rx, 0, `SELECT COUNT(*) FROM recall_triggers WHERE contract_id = 'rt:t1'`)
		assertSQLCount(t, rx, 0, `SELECT COUNT(*) FROM recall_needs WHERE recall_need_id = 'need:t1'`)
		assertSQLCount(t, rx, 0, `SELECT COUNT(*) FROM recall_ledger_events WHERE recall_need_id = 'need:t1'`)
		assertSQLCount(t, rx, 0, `SELECT COUNT(*) FROM work_artifacts WHERE work_artifact_id = 'art:t1'`)
		assertSQLCount(t, rx, 0, `SELECT COUNT(*) FROM work_bindings WHERE record_id = 'wb:t1'`)
		assertSQLCount(t, rx, 0, `SELECT COUNT(*) FROM core_memberships WHERE core_membership_id = 'core:r1'`)
		assertSQLCount(t, rx, 0, `SELECT COUNT(*) FROM support_contracts WHERE support_contract_revision_id = 'sc:r1-core'`)
		assertSQLCount(t, rx, 0, `SELECT COUNT(*) FROM relations WHERE source_id = 'arev:t1-v2' OR target_id = 'obs:t1-only'`)
		assertSQLCount(t, rx, 0, `
			SELECT COUNT(*) FROM search_vectors
			WHERE doc_id IN ('arev:t1-v2', 'surf:obs:t1-only', 'search:object:object:work:task:tkrev:r1')
		`)

		for _, canary := range []string{
			"R1_TASK_SECRET_CANARY_OLD",
			"R1_TASK_SECRET_CANARY_CUR",
			"R1_TASK_PROPOSAL_CANARY",
			"R1_TASK_SOURCE_CANARY",
			"R1_TASK_GOAL_CANARY",
			"R1_SUPPORT_CONTRACT_CANARY",
		} {
			hits, err := rx.SearchFTS(FTSSearchRequest{Query: canary, Limit: 10})
			if err != nil {
				t.Fatalf("SearchFTS(%q): %v", canary, err)
			}
			if len(hits) != 0 {
				t.Fatalf("purged canary %q leaked in SearchFTS: %+v", canary, hits)
			}
		}

		// Revoked job for R1 task atom vs surviving job for shared task atom.
		jR1, err := rx.GetJob("job:r1-t1")
		if err != nil || jR1.State != "failed" {
			t.Fatalf("expected job:r1-t1 revoked (failed), got (%+v, %v)", jR1, err)
		}
		jSh, err := rx.GetJob("job:shared")
		if err != nil || jSh.State != "queued" {
			t.Fatalf("expected job:shared queued, got (%+v, %v)", jSh, err)
		}

		// Shared multi-repo task + R2 + Global entities MUST stay intact!
		if _, err := rx.GetCurrentTask(taskShared); err != nil {
			t.Fatalf("shared multi-repo task deleted: %v", err)
		}
		if _, err := rx.GetCurrentAtom("atom:shared-t"); err != nil {
			t.Fatalf("shared task-scoped atom deleted: %v", err)
		}
		if _, err := rx.GetCurrentAtom("atom:global"); err != nil {
			t.Fatalf("global atom deleted: %v", err)
		}
		assertSQLCount(t, rx, 1, `SELECT COUNT(*) FROM workstreams WHERE workstream_id = ?`, wsSharedR2)
		assertSQLCount(t, rx, 1, `SELECT COUNT(*) FROM proposals WHERE proposal_id = 'prop:shared'`)
		assertSQLCount(t, rx, 1, `SELECT COUNT(*) FROM proposal_audits WHERE proposal_id = 'prop:shared'`)
		assertSQLCount(t, rx, 1, `SELECT COUNT(*) FROM memory_vitality WHERE object_id = 'atom:shared-t'`)
		assertSQLCount(t, rx, 1, `
			SELECT COUNT(*) FROM deep_dream_negative_pairs
			WHERE left_id = 'atom:shared-t' OR right_id = 'atom:shared-t'
		`)
		assertSQLCount(t, rx, 1, `SELECT COUNT(*) FROM relations WHERE source_id = 'arev:shared-t' AND target_id = 'arev:global'`)
		assertSQLCount(t, rx, 2, `SELECT COUNT(*) FROM search_vectors WHERE doc_id IN ('arev:shared-t', 'arev:global')`)

		for _, survivor := range []string{"SHARED_TASK_SURVIVOR_CANARY", "GLOBAL_SURVIVOR_CANARY"} {
			hits, err := rx.SearchFTS(FTSSearchRequest{Query: survivor, Limit: 10})
			if err != nil || len(hits) != 1 {
				t.Fatalf("expected survivor %q in SearchFTS, got len=%d err=%v", survivor, len(hits), err)
			}
		}
		return nil
	}); err != nil {
		t.Fatalf("verify Case A: %v", err)
	}
}

// TestPurgeRepositoryWorkstreamAndSessionLinkedNullRepoClosure covers BUG-050 Case B
// (and BUG-059 Part 2): purging R1 MUST delete workstream-linked work_episodes (and
// their episode_sessions, work_checkpoints, derivation_runs, semantic_digests,
// work_attempts/result_evidence, recall_needs/recall_ledger_events, and R1-exclusive
// tasks), worktree/session-linked source_records, worktree-scoped procedures, and all
// associated search_docs/search_fts/search_vectors EVEN WHEN repository_id IS NULL,
// while preserving R2 and shared-task rows.
func TestPurgeRepositoryWorkstreamAndSessionLinkedNullRepoClosure(t *testing.T) {
	vecIdx := vector.NewIndex()
	defer vecIdx.Close()
	s := openTestStore(t, WithVectorIndex(vecIdx))

	ctx := context.Background()
	repoR1 := "repo:01950000-0000-7000-8000-000000000201"
	repoR2 := "repo:01950000-0000-7000-8000-000000000202"
	wtR1 := "wt:01950000-0000-7000-8000-000000000201"
	wtR2 := "wt:01950000-0000-7000-8000-000000000202"
	sessR1 := "sess:01950000-0000-7000-8000-000000000201"
	sessR2 := "sess:01950000-0000-7000-8000-000000000202"
	siR1 := "si:01950000-0000-7000-8000-000000000201"
	siR2 := "si:01950000-0000-7000-8000-000000000202"
	taskR1 := "task:01950000-0000-7000-8000-000000000201"
	taskR2 := "task:01950000-0000-7000-8000-000000000202"
	taskShared := "task:01950000-0000-7000-8000-000000000299"
	wsR1 := "ws:01950000-0000-7000-8000-000000000201"
	wsR2 := "ws:01950000-0000-7000-8000-000000000202"
	wsSharedR1 := "ws:01950000-0000-7000-8000-000000000291"
	wsSharedR2 := "ws:01950000-0000-7000-8000-000000000292"
	resEvDocID := "search:object:object:work:result_evidence:resrev:r1"

	if err := s.WithWriteTx(ctx, func(tx *Tx) error {
		// Repositories, worktrees, sessions, watermarks, capture_gaps.
		for _, rid := range []string{repoR1, repoR2} {
			if err := tx.UpsertRepository(Repository{
				RepositoryID: rid, RepositoryRevision: 1, ObjectFormat: "sha1",
				CommonDirDev: 1, CommonDirIno: 1, CurrentPath: "/repos/" + rid,
				RecordedAtUS: 100, PayloadJSON: `{}`,
			}); err != nil {
				return err
			}
		}
		for _, wt := range []Worktree{
			{
				WorktreeID: wtR1, WorktreeRevision: 1, IsCurrent: true,
				RepositoryID: repoR1, Kind: "main", Lifecycle: "active",
				RecordedAtUS: 100, PayloadJSON: `{}`,
			},
			{
				WorktreeID: wtR2, WorktreeRevision: 1, IsCurrent: true,
				RepositoryID: repoR2, Kind: "main", Lifecycle: "active",
				RecordedAtUS: 100, PayloadJSON: `{}`,
			},
		} {
			if err := tx.UpsertWorktree(wt); err != nil {
				return err
			}
		}
		for _, sess := range []Session{
			{
				SourceKey: siR1, SessionID: sessR1, SourceInstanceID: &siR1, Revision: 1,
				SourcePath: "/s/r1", SourceFormat: "codex", SourceRevision: "r1",
				SourceFingerprint: "fp1", MetadataState: "ready", BodyState: "imported",
				WorkspaceResolutionKind: "resolved",
				ResolvedRepositoryID:    &repoR1, ResolvedWorktreeID: &wtR1, MetadataJSON: `{}`,
			},
			{
				SourceKey: siR2, SessionID: sessR2, SourceInstanceID: &siR2, Revision: 1,
				SourcePath: "/s/r2", SourceFormat: "codex", SourceRevision: "r1",
				SourceFingerprint: "fp2", MetadataState: "ready", BodyState: "imported",
				WorkspaceResolutionKind: "resolved",
				ResolvedRepositoryID:    &repoR2, ResolvedWorktreeID: &wtR2, MetadataJSON: `{}`,
			},
		} {
			if err := tx.UpsertSession(sess); err != nil {
				return err
			}
		}
		for _, wm := range []SourceWatermark{
			{SourceInstanceID: siR1, SourceRevision: "r1", AdmissionSeq: 1, SourceSequence: 10},
			{SourceInstanceID: siR2, SourceRevision: "r1", AdmissionSeq: 1, SourceSequence: 10},
			{SourceInstanceID: "si:wt-only-r1", SourceRevision: "r1", AdmissionSeq: 1, SourceSequence: 5},
		} {
			if err := tx.UpsertSourceWatermark(wm); err != nil {
				return err
			}
		}
		for _, gap := range []CaptureGap{
			{MarkerID: "gap:r1", SourceInstanceID: &siR1, SessionRef: sessR1, ReconciliationRevision: 1, PayloadJSON: `{}`},
			{MarkerID: "gap:r2", SourceInstanceID: &siR2, SessionRef: sessR2, ReconciliationRevision: 1, PayloadJSON: `{}`},
		} {
			if err := tx.UpsertCaptureGap(gap); err != nil {
				return err
			}
		}

		// Tasks & workstreams (R1-exclusive, R2-exclusive, and shared R1+R2).
		for _, tk := range []Task{
			purgeTestTask("tkrev:r1", taskR1, "R1 ws-linked task"),
			purgeTestTask("tkrev:r2", taskR2, "R2 ws-linked task"),
			purgeTestTask("tkrev:sh", taskShared, "Shared task"),
		} {
			if err := tx.UpsertTask(tk); err != nil {
				return err
			}
		}
		for _, ws := range []Workstream{
			{
				RevisionID: "wsrev:r1", WorkstreamID: wsR1, IsCurrent: true,
				TaskID: taskR1, RepositoryID: &repoR1, Status: "active", PayloadJSON: `{}`,
			},
			{
				RevisionID: "wsrev:r2", WorkstreamID: wsR2, IsCurrent: true,
				TaskID: taskR2, RepositoryID: &repoR2, Status: "active", PayloadJSON: `{}`,
			},
			{
				RevisionID: "wsrev:sh-r1", WorkstreamID: wsSharedR1, IsCurrent: true,
				TaskID: taskShared, RepositoryID: &repoR1, Status: "active", PayloadJSON: `{}`,
			},
			{
				RevisionID: "wsrev:sh-r2", WorkstreamID: wsSharedR2, IsCurrent: true,
				TaskID: taskShared, RepositoryID: &repoR2, Status: "active", PayloadJSON: `{}`,
			},
		} {
			if err := tx.UpsertWorkstream(ws); err != nil {
				return err
			}
		}

		// Case B: Work episodes linked ONLY via workstream_id (repository_id=NULL, worktree_id=NULL!).
		for _, ep := range []struct {
			row  WorkEpisode
			sess string
		}{
			{
				row: WorkEpisode{
					RevisionID: "eprev:r1-null", EpisodeID: "ep:r1-null", IsCurrent: true,
					TaskID: taskR1, WorkstreamID: wsR1,
					LifecycleStatus: "closed", BoundaryStatus: "confirmed",
					SourceWatermark: 10, SemanticWatermark: 10,
					OccurredAtUS: 100, IngestedAtUS: 100, PayloadJSON: `{}`,
				},
				sess: sessR1,
			},
			{
				row: WorkEpisode{
					RevisionID: "eprev:sh-r1-null", EpisodeID: "ep:sh-r1-null", IsCurrent: true,
					TaskID: taskShared, WorkstreamID: wsSharedR1,
					LifecycleStatus: "closed", BoundaryStatus: "confirmed",
					SourceWatermark: 11, SemanticWatermark: 11,
					OccurredAtUS: 101, IngestedAtUS: 101, PayloadJSON: `{}`,
				},
				sess: sessR1,
			},
			{
				row: WorkEpisode{
					RevisionID: "eprev:r2-null", EpisodeID: "ep:r2-null", IsCurrent: true,
					TaskID: taskR2, WorkstreamID: wsR2,
					LifecycleStatus: "closed", BoundaryStatus: "confirmed",
					SourceWatermark: 10, SemanticWatermark: 10,
					OccurredAtUS: 100, IngestedAtUS: 100, PayloadJSON: `{}`,
				},
				sess: sessR2,
			},
			{
				row: WorkEpisode{
					RevisionID: "eprev:sh-r2-null", EpisodeID: "ep:sh-r2-null", IsCurrent: true,
					TaskID: taskShared, WorkstreamID: wsSharedR2,
					LifecycleStatus: "closed", BoundaryStatus: "confirmed",
					SourceWatermark: 12, SemanticWatermark: 12,
					OccurredAtUS: 102, IngestedAtUS: 102, PayloadJSON: `{}`,
				},
				sess: sessR2,
			},
		} {
			if err := tx.UpsertWorkEpisode(ep.row, ep.sess); err != nil {
				return err
			}
		}

		// Dependent rows on ep:r1-null (all with repository_id=NULL!).
		if err := tx.UpsertWorkCheckpoint(WorkCheckpoint{
			CheckpointKey: "ck:r1", EpisodeRevisionID: "eprev:r1-null", PayloadJSON: `{}`,
		}); err != nil {
			return err
		}
		if err := tx.UpsertWorkCheckpoint(WorkCheckpoint{
			CheckpointKey: "ck:r2", EpisodeRevisionID: "eprev:r2-null", PayloadJSON: `{}`,
		}); err != nil {
			return err
		}
		if err := tx.UpsertDerivationRun(DerivationRun{
			DerivationRunID: "drun:r1", EpisodeID: strPtr("ep:r1-null"), EpisodeRevisionID: strPtr("eprev:r1-null"),
			ToWatermark: 10, Status: "succeeded", CreatedAtUS: 100, UsageJSON: `{}`, PayloadJSON: `{}`,
		}); err != nil {
			return err
		}
		if err := tx.UpsertDerivationRun(DerivationRun{
			DerivationRunID: "drun:r2", EpisodeID: strPtr("ep:r2-null"), EpisodeRevisionID: strPtr("eprev:r2-null"),
			ToWatermark: 10, Status: "succeeded", CreatedAtUS: 100, UsageJSON: `{}`, PayloadJSON: `{}`,
		}); err != nil {
			return err
		}
		if err := tx.UpsertWorkAttempt(WorkAttempt{
			RevisionID: "attrev:r1", AttemptID: "att:r1", IsCurrent: true,
			TaskID: taskR1, WorkstreamID: wsR1, EpisodeID: strPtr("ep:r1-null"),
			LifecycleStatus: "closed", PayloadJSON: `{}`,
		}); err != nil {
			return err
		}
		if err := tx.UpsertResultEvidence(ResultEvidence{
			RevisionID: "resrev:r1", ResultEvidenceID: "res:r1", IsCurrent: true,
			AttemptID: "att:r1", Completeness: "complete", CreatedAtUS: 100, PayloadJSON: `{}`,
		}); err != nil {
			return err
		}
		if err := tx.UpsertRecallNeed(RecallNeed{
			RecallNeedID: "need:ep-r1", RevisionID: "nrev:ep-r1", SessionID: sessR1,
			ExecutionLaneID: "lane:1", TaskID: taskR1, WorkstreamID: wsR1,
			EpisodeRevisionID: "eprev:r1-null", ObligationState: "active",
			DeliveryState: "detected", AgentResponse: "not_retrieved", PayloadJSON: `{}`,
		}); err != nil {
			return err
		}
		if _, err := tx.AppendRecallLedgerEvent(RecallLedgerEvent{
			RecallNeedID: "need:ep-r1", EventKind: "need_recorded", OccurredAtUS: 100, PayloadJSON: `{}`,
		}); err != nil {
			return err
		}

		// Semantic digests with repository_id=NULL: episode-linked + legacy session-linked.
		for _, dig := range []SemanticDigest{
			{
				SemanticDigestID: "sdig:ep-r1", EpisodeID: strPtr("ep:r1-null"),
				Status: "applied", TriggerKind: "episode_close", FromWatermark: 1, ToWatermark: 10,
				CreatedAtUS: 100, OccurredAtUS: 100, IngestedAtUS: 100, PayloadJSON: `{}`,
			},
			{
				SemanticDigestID: "sdig:ep-sh-r1", EpisodeID: strPtr("ep:sh-r1-null"),
				Status: "applied", TriggerKind: "episode_close", FromWatermark: 1, ToWatermark: 11,
				CreatedAtUS: 101, OccurredAtUS: 101, IngestedAtUS: 101, PayloadJSON: `{}`,
			},
			{
				SemanticDigestID: "sdig:sess-r1", SourceInstanceID: &siR1,
				Status: "applied", TriggerKind: "legacy", FromWatermark: 1, ToWatermark: 5,
				CreatedAtUS: 100, OccurredAtUS: 100, IngestedAtUS: 100, PayloadJSON: `{}`,
			},
			{
				SemanticDigestID: "sdig:ep-r2", EpisodeID: strPtr("ep:r2-null"),
				Status: "applied", TriggerKind: "episode_close", FromWatermark: 1, ToWatermark: 10,
				CreatedAtUS: 100, OccurredAtUS: 100, IngestedAtUS: 100, PayloadJSON: `{}`,
			},
			{
				SemanticDigestID: "sdig:sess-r2", SourceInstanceID: &siR2,
				Status: "applied", TriggerKind: "legacy", FromWatermark: 1, ToWatermark: 5,
				CreatedAtUS: 100, OccurredAtUS: 100, IngestedAtUS: 100, PayloadJSON: `{}`,
			},
		} {
			if err := tx.UpsertSemanticDigest(dig); err != nil {
				return err
			}
		}

		// Source records with repository_id=NULL (worktree-linked, session-linked, and R2 survivors).
		for _, sr := range []SourceRecord{
			purgeTestSourceRec("obs:r1-wt", "src:r1-wt", "si:wt-only-r1", "sess:wt-only-r1", "k1", 1, &wtR1, nil),
			purgeTestSourceRec("obs:r1-sess", "src:r1-sess", siR1, sessR1, "k2", 2, nil, nil),
			purgeTestSourceRec("obs:r2-wt", "src:r2-wt", siR2, sessR2, "k3", 1, &wtR2, nil),
			purgeTestSourceRec("obs:r2-sess", "src:r2-sess", siR2, sessR2, "k4", 2, nil, nil),
		} {
			if err := tx.UpsertSourceRecord(sr); err != nil {
				return err
			}
		}

		// Worktree-scoped procedure with repository_id=NULL on wtR1.
		if err := tx.UpsertProcedure(Procedure{
			RevisionID: "prev:wt-r1", ProcedureID: "proc:wt-r1", IsCurrent: true,
			ScopeKind: "worktree", WorktreeID: &wtR1, PublicationState: "active_probationary",
			Title: "R1 WT Proc", Summary: "R1_WT_PROC_CANARY",
			CreatedAtUS: 100, OccurredAtUS: 100, IngestedAtUS: 100, PayloadJSON: `{}`,
		}); err != nil {
			return err
		}
		if err := tx.UpsertProcedureStateEvent(ProcedureStateEvent{
			StateEventID: "pse:wt-r1", ProcedureRevisionID: "prev:wt-r1",
			ToState: "active_probationary", Reason: "init", IsCurrent: true, CreatedAtUS: 100, PayloadJSON: `{}`,
		}); err != nil {
			return err
		}
		if err := tx.UpsertProcedureUsage(ProcedureUsage{
			UsageRevisionID: "purev:wt-r1", ProcedureUsageID: "pu:wt-r1", ProcedureRevisionID: "prev:wt-r1",
			IsCurrent: true, TaskID: taskR1, WorkstreamID: wsR1, OutcomeSupported: "true", PayloadJSON: `{}`,
		}); err != nil {
			return err
		}
		if err := tx.UpsertProcedureNegativeEvidence(ProcedureNegativeEvidence{
			NegativeEvidenceID: "pneg:wt-r1", ProcedureRevisionID: "prev:wt-r1",
			TaskID: taskR1, Level: "suspected", ReviewStatus: "pending", PayloadJSON: `{}`,
		}); err != nil {
			return err
		}
		if err := tx.UpsertMemoryVitality(MemoryVitality{
			ObjectKind: "procedure", ObjectID: "proc:wt-r1", State: "active",
			FadeMultiplierBPS: 10000, UpdatedAtUS: 100,
		}); err != nil {
			return err
		}

		// Shared task atom (MUST survive even though ep:sh-r1-null on wsSharedR1 is purged!).
		if err := tx.UpsertAtom(purgeTestAtom(
			"arev:sh-keep", "atom:sh-keep", "task", nil, &taskShared, "SHARED_TASK_CASEB_SURVIVOR",
		)); err != nil {
			return err
		}

		// Search docs + vectors for purged NULL-repo items AND surviving R2/shared-task items.
		epDoc := func(docID, epID string, tid *string, text string) SearchDoc {
			d := purgeTestObjDoc(docID, epID, epID, "work_episode", nil, nil, tid, text)
			d.Lifecycle = strPtr("terminal")
			return d
		}
		for _, sd := range []SearchDoc{
			epDoc("eprev:r1-null", "ep:r1-null", &taskR1, "R1_WS_EPISODE_NULL_REPO_CANARY"),
			epDoc("eprev:sh-r1-null", "ep:sh-r1-null", &taskShared, "R1_SHARED_WS_EPISODE_CANARY"),
			purgeTestObjDoc("sdig:ep-r1", "sdig:ep-r1", "sdig:ep-r1", "semantic_digest", nil, nil, nil, "R1_EP_DIGEST_NULL_REPO_CANARY"),
			purgeTestObjDoc("sdig:ep-sh-r1", "sdig:ep-sh-r1", "sdig:ep-sh-r1", "semantic_digest", nil, nil, nil, "R1_SH_EP_DIGEST_CANARY"),
			purgeTestObjDoc("sdig:sess-r1", "sdig:sess-r1", "sdig:sess-r1", "semantic_digest", nil, nil, nil, "R1_SESS_DIGEST_CANARY"),
			purgeTestSurfDoc("surf:obs:r1-wt", "obs:r1-wt", &wtR1, nil, "R1_WT_SOURCE_NULL_REPO_CANARY"),
			purgeTestSurfDoc("search:evidence:obs:r1-sess:span1", "obs:r1-sess", nil, nil, "R1_SESS_SOURCE_NULL_REPO_CANARY"),
			purgeTestObjDoc("prev:wt-r1", "prev:wt-r1", "proc:wt-r1", "procedure_revision", nil, &wtR1, nil, "R1_WT_PROC_CANARY"),
			purgeTestObjDoc(resEvDocID, "resrev:r1", "res:r1", "result_evidence", nil, nil, nil, "R1_RESULT_EVIDENCE_NULL_REPO_CANARY"),
			// Survivors:
			epDoc("eprev:r2-null", "ep:r2-null", &taskR2, "R2_WS_EPISODE_SURVIVOR"),
			purgeTestObjDoc("sdig:ep-r2", "sdig:ep-r2", "sdig:ep-r2", "semantic_digest", nil, nil, nil, "R2_EP_DIGEST_SURVIVOR"),
			purgeTestSurfDoc("surf:obs:r2-wt", "obs:r2-wt", &wtR2, nil, "R2_WT_SOURCE_SURVIVOR"),
			purgeTestSurfDoc("surf:obs:r2-sess", "obs:r2-sess", nil, nil, "R2_SESS_SOURCE_SURVIVOR"),
			purgeTestObjDoc("arev:sh-keep", "arev:sh-keep", "atom:sh-keep", "atom_revision", nil, nil, &taskShared, "SHARED_TASK_CASEB_SURVIVOR"),
		} {
			if _, err := tx.UpsertSearchDoc(sd); err != nil {
				return err
			}
		}
		return tx.UpsertVectors("m1", 4, []vector.UpsertEntry{
			{DocID: "eprev:r1-null", ContentHash: "v1", ObjectKind: "work_episode", Embedding: []float32{1, 0, 0, 0}},
			{DocID: "sdig:ep-r1", ContentHash: "v2", ObjectKind: "semantic_digest", Embedding: []float32{1, 0, 0, 0}},
			{DocID: "surf:obs:r1-wt", ContentHash: "v3", ObjectKind: "evidence_surface", Embedding: []float32{1, 0, 0, 0}},
			{DocID: "search:evidence:obs:r1-sess:span1", ContentHash: "v4", ObjectKind: "evidence_surface", Embedding: []float32{1, 0, 0, 0}},
			{DocID: "prev:wt-r1", ContentHash: "v5", ObjectKind: "procedure_revision", Embedding: []float32{1, 0, 0, 0}},
			{DocID: resEvDocID, ContentHash: "v5b", ObjectKind: "result_evidence", Embedding: []float32{1, 0, 0, 0}},
			{DocID: "eprev:r2-null", ContentHash: "v6", ObjectKind: "work_episode", Embedding: []float32{0, 1, 0, 0}},
			{DocID: "arev:sh-keep", ContentHash: "v7", ObjectKind: "atom_revision", Embedding: []float32{0, 0, 1, 0}},
		}, 1000)
	}); err != nil {
		t.Fatalf("seed Case B: %v", err)
	}

	res, err := s.PurgeRepository(ctx, PurgeRepositoryRequest{
		RepositoryID: repoR1,
		RecordedAtUS: 6000,
	})
	if err != nil {
		t.Fatalf("PurgeRepository(R1): %v", err)
	}
	if res.Stage != "purged" || res.DeletedSearchDocs != 9 {
		t.Fatalf("unexpected PurgeRepositoryResult: %+v", res)
	}

	if err := s.WithReadTx(ctx, func(rx *ReadTx) error {
		assertForeignKeyCheckClean(t, rx)
		docsCnt, ftsCnt, ok, err := rx.CheckFTSParity()
		if err != nil || !ok || docsCnt != 5 || ftsCnt != 5 {
			t.Fatalf("FTS parity mismatch: docs=%d fts=%d ok=%v err=%v", docsCnt, ftsCnt, ok, err)
		}

		// ListSessionEpisodes for purged R1 session MUST be completely empty!
		r1Page, err := rx.ListSessionEpisodes(SessionEpisodesQuery{
			SessionID: sessR1, SourceInstanceID: siR1, Limit: 20,
		})
		if err != nil {
			t.Fatalf("ListSessionEpisodes(R1): %v", err)
		}
		if len(r1Page.Items) != 0 || len(r1Page.LegacyDigests) != 0 {
			t.Fatalf("purged R1 session episodes/digests leaked: items=%d legacy=%d",
				len(r1Page.Items), len(r1Page.LegacyDigests))
		}

		// R1-exclusive task (computed AFTER deleting R1 workstream episodes!) and closure MUST be gone.
		if _, err := rx.GetCurrentTask(taskR1); !errors.Is(err, ErrNotFound) {
			t.Fatalf("R1-exclusive task %s still exists after workstream episode purge: %v", taskR1, err)
		}
		assertSQLCount(t, rx, 0, `SELECT COUNT(*) FROM work_episodes WHERE episode_id IN ('ep:r1-null', 'ep:sh-r1-null')`)
		assertSQLCount(t, rx, 0, `SELECT COUNT(*) FROM episode_sessions WHERE episode_id IN ('ep:r1-null', 'ep:sh-r1-null')`)
		assertSQLCount(t, rx, 0, `SELECT COUNT(*) FROM work_checkpoints WHERE checkpoint_key = 'ck:r1'`)
		assertSQLCount(t, rx, 0, `SELECT COUNT(*) FROM derivation_runs WHERE derivation_run_id = 'drun:r1'`)
		assertSQLCount(t, rx, 0, `SELECT COUNT(*) FROM work_attempts WHERE attempt_id = 'att:r1'`)
		assertSQLCount(t, rx, 0, `SELECT COUNT(*) FROM result_evidence WHERE result_evidence_id = 'res:r1'`)
		assertSQLCount(t, rx, 0, `SELECT COUNT(*) FROM recall_needs WHERE recall_need_id = 'need:ep-r1'`)
		assertSQLCount(t, rx, 0, `SELECT COUNT(*) FROM recall_ledger_events WHERE recall_need_id = 'need:ep-r1'`)
		assertSQLCount(t, rx, 0, `
			SELECT COUNT(*) FROM semantic_digests
			WHERE semantic_digest_id IN ('sdig:ep-r1', 'sdig:ep-sh-r1', 'sdig:sess-r1')
		`)
		assertSQLCount(t, rx, 0, `SELECT COUNT(*) FROM source_records WHERE source_observation_id IN ('obs:r1-wt', 'obs:r1-sess')`)
		assertSQLCount(t, rx, 0, `SELECT COUNT(*) FROM source_watermarks WHERE source_instance_id IN (?, 'si:wt-only-r1')`, siR1)
		assertSQLCount(t, rx, 0, `SELECT COUNT(*) FROM capture_gaps WHERE marker_id = 'gap:r1'`)
		assertSQLCount(t, rx, 0, `SELECT COUNT(*) FROM procedures WHERE procedure_id = 'proc:wt-r1'`)
		assertSQLCount(t, rx, 0, `SELECT COUNT(*) FROM procedure_state_events WHERE state_event_id = 'pse:wt-r1'`)
		assertSQLCount(t, rx, 0, `SELECT COUNT(*) FROM procedure_usages WHERE procedure_usage_id = 'pu:wt-r1'`)
		assertSQLCount(t, rx, 0, `SELECT COUNT(*) FROM procedure_negative_evidence WHERE negative_evidence_id = 'pneg:wt-r1'`)
		assertSQLCount(t, rx, 0, `SELECT COUNT(*) FROM memory_vitality WHERE object_id = 'proc:wt-r1'`)
		assertSQLCount(t, rx, 0, `
			SELECT COUNT(*) FROM search_vectors
			WHERE doc_id IN (
				'eprev:r1-null', 'sdig:ep-r1', 'surf:obs:r1-wt',
				'search:evidence:obs:r1-sess:span1', 'prev:wt-r1', ?
			)
		`, resEvDocID)

		for _, canary := range []string{
			"R1_WS_EPISODE_NULL_REPO_CANARY",
			"R1_SHARED_WS_EPISODE_CANARY",
			"R1_EP_DIGEST_NULL_REPO_CANARY",
			"R1_SH_EP_DIGEST_CANARY",
			"R1_SESS_DIGEST_CANARY",
			"R1_WT_SOURCE_NULL_REPO_CANARY",
			"R1_SESS_SOURCE_NULL_REPO_CANARY",
			"R1_WT_PROC_CANARY",
			"R1_RESULT_EVIDENCE_NULL_REPO_CANARY",
		} {
			hits, err := rx.SearchFTS(FTSSearchRequest{Query: canary, Limit: 10})
			if err != nil {
				t.Fatalf("SearchFTS(%q): %v", canary, err)
			}
			if len(hits) != 0 {
				t.Fatalf("purged Case B canary %q leaked in SearchFTS: %+v", canary, hits)
			}
		}

		// R2 & shared-task survivors MUST remain completely intact!
		r2Page, err := rx.ListSessionEpisodes(SessionEpisodesQuery{
			SessionID: sessR2, SourceInstanceID: siR2, Limit: 20,
		})
		if err != nil {
			t.Fatalf("ListSessionEpisodes(R2): %v", err)
		}
		if len(r2Page.Items) != 2 || len(r2Page.LegacyDigests) != 1 {
			t.Fatalf("unexpected R2 session episodes after R1 purge: items=%d legacy=%d",
				len(r2Page.Items), len(r2Page.LegacyDigests))
		}
		if _, err := rx.GetCurrentTask(taskR2); err != nil {
			t.Fatalf("R2 task deleted: %v", err)
		}
		if _, err := rx.GetCurrentTask(taskShared); err != nil {
			t.Fatalf("shared task deleted: %v", err)
		}
		if _, err := rx.GetCurrentAtom("atom:sh-keep"); err != nil {
			t.Fatalf("shared task atom deleted: %v", err)
		}
		assertSQLCount(t, rx, 2, `SELECT COUNT(*) FROM source_records WHERE source_observation_id IN ('obs:r2-wt', 'obs:r2-sess')`)
		assertSQLCount(t, rx, 1, `SELECT COUNT(*) FROM source_watermarks WHERE source_instance_id = ?`, siR2)
		assertSQLCount(t, rx, 1, `SELECT COUNT(*) FROM capture_gaps WHERE marker_id = 'gap:r2'`)
		assertSQLCount(t, rx, 1, `SELECT COUNT(*) FROM work_checkpoints WHERE checkpoint_key = 'ck:r2'`)
		assertSQLCount(t, rx, 1, `SELECT COUNT(*) FROM derivation_runs WHERE derivation_run_id = 'drun:r2'`)
		assertSQLCount(t, rx, 2, `SELECT COUNT(*) FROM search_vectors WHERE doc_id IN ('eprev:r2-null', 'arev:sh-keep')`)

		for _, survivor := range []string{
			"R2_WS_EPISODE_SURVIVOR",
			"R2_EP_DIGEST_SURVIVOR",
			"R2_WT_SOURCE_SURVIVOR",
			"R2_SESS_SOURCE_SURVIVOR",
			"SHARED_TASK_CASEB_SURVIVOR",
		} {
			hits, err := rx.SearchFTS(FTSSearchRequest{Query: survivor, Limit: 10})
			if err != nil || len(hits) != 1 {
				t.Fatalf("expected Case B survivor %q in SearchFTS, got len=%d err=%v", survivor, len(hits), err)
			}
		}
		return nil
	}); err != nil {
		t.Fatalf("verify Case B: %v", err)
	}
}

// TestForgetObjectCascadedCoreMembershipAndProposalSearchDocs covers BUG-059:
// ForgetObject(atom) MUST purge search_docs/search_fts/search_vectors for
// cascaded core_memberships, owned support_contracts, and targeting proposals,
// and ForgetObject(procedure) MUST purge search_docs/search_fts/search_vectors
// for cascaded proposals (while keeping unrelated entities intact).
func TestForgetObjectCascadedCoreMembershipAndProposalSearchDocs(t *testing.T) {
	vecIdx := vector.NewIndex()
	defer vecIdx.Close()
	s := openTestStore(t, WithVectorIndex(vecIdx))

	ctx := context.Background()
	repoID := "repo:01950000-0000-7000-8000-000000000301"

	cmFgDoc := "search:object:object:atom:core_membership:cmrev:fg-1"
	cmKeepDoc := "search:object:object:atom:core_membership:cmrev:keep-1"
	scFgDoc := "search:object:object:atom:global_support_contract:sc:cm-fg-1"
	propAtomDoc := "search:object:object:revision_proposal:revision_proposal_revision:proprev:atom-fg"
	propCoreDoc := "search:object:object:revision_proposal:revision_proposal_revision:proprev:core-fg"
	propProcTDoc := "search:object:object:revision_proposal:revision_proposal_revision:proprev:proc-fg-t"
	propKeepDoc := "search:object:object:revision_proposal:revision_proposal_revision:proprev:proc-keep"

	if err := s.WithWriteTx(ctx, func(tx *Tx) error {
		// Target atom + surviving atom.
		for _, a := range []Atom{
			purgeTestAtom("arev:fg-1", "atom:fg-1", "repository", &repoID, nil, "FORGET_ATOM_CANARY"),
			purgeTestAtom("arev:keep-1", "atom:keep-1", "repository", &repoID, nil, "KEEP_ATOM_SURVIVOR"),
		} {
			if err := tx.UpsertAtom(a); err != nil {
				return err
			}
		}

		// Cascaded core_membership + owned support_contract vs surviving counterpart.
		for _, cm := range []CoreMembership{
			{
				MembershipRevisionID: "cmrev:fg-1", CoreMembershipID: "core:fg-1", IsCurrent: true,
				ScopeKind: "repository", RepositoryID: &repoID, AtomRevisionID: "arev:fg-1",
				SupportContractRef: "sc:cm-fg-1", Active: true,
				OccurredAtUS: 100, IngestedAtUS: 100, PayloadJSON: `{}`,
			},
			{
				MembershipRevisionID: "cmrev:keep-1", CoreMembershipID: "core:keep-1", IsCurrent: true,
				ScopeKind: "repository", RepositoryID: &repoID, AtomRevisionID: "arev:keep-1",
				SupportContractRef: "sc:cm-keep-1", Active: true,
				OccurredAtUS: 101, IngestedAtUS: 101, PayloadJSON: `{}`,
			},
		} {
			if err := tx.UpsertCoreMembership(cm); err != nil {
				return err
			}
		}
		for _, sc := range []SupportContract{
			{
				SupportContractRevisionID: "sc:cm-fg-1", SuccessorRef: "cmrev:fg-1",
				ValidationState: strPtr("valid"), ContractJSON: `{}`,
			},
			{
				SupportContractRevisionID: "sc:cm-keep-1", SuccessorRef: "cmrev:keep-1",
				ValidationState: strPtr("valid"), ContractJSON: `{}`,
			},
		} {
			if err := tx.UpsertSupportContract(sc); err != nil {
				return err
			}
		}

		// Target procedure + surviving procedure.
		for _, p := range []Procedure{
			{
				RevisionID: "prev:fg-1", ProcedureID: "proc:fg-1", IsCurrent: true,
				ScopeKind: "repository", RepositoryID: &repoID, PublicationState: "active_stable",
				Title: "Forget Proc", Summary: "FORGET_PROC_CANARY",
				CreatedAtUS: 100, OccurredAtUS: 100, IngestedAtUS: 100, PayloadJSON: `{}`,
			},
			{
				RevisionID: "prev:keep-1", ProcedureID: "proc:keep-1", IsCurrent: true,
				ScopeKind: "repository", RepositoryID: &repoID, PublicationState: "active_stable",
				Title: "Keep Proc", Summary: "KEEP_PROC_SURVIVOR",
				CreatedAtUS: 101, OccurredAtUS: 101, IngestedAtUS: 101, PayloadJSON: `{}`,
			},
		} {
			if err := tx.UpsertProcedure(p); err != nil {
				return err
			}
		}

		// Proposals targeting atom:fg-1, cascaded core:fg-1, proc:fg-1 (target_id and base_revision_id),
		// plus surviving proposal for proc:keep-1.
		for _, pr := range []Proposal{
			{
				ProposalRevisionID: "proprev:atom-fg", ProposalID: "prop:atom-fg", IsCurrent: true,
				TargetKind: "atom", TargetID: strPtr("atom:fg-1"), BaseRevisionID: strPtr("arev:fg-1"),
				Operation: "replace", Status: "pending", CreatedBy: "agent",
				ScopeKind: strPtr("repository"), RepositoryID: &repoID,
				CreatedAtUS: 100, OccurredAtUS: 100, IngestedAtUS: 100, PayloadJSON: `{}`,
			},
			{
				ProposalRevisionID: "proprev:core-fg", ProposalID: "prop:core-fg", IsCurrent: true,
				TargetKind: "core_membership", TargetID: strPtr("core:fg-1"),
				BaseRevisionID: strPtr("cmrev:fg-1"),
				Operation:      "deprecate", Status: "pending", CreatedBy: "agent",
				ScopeKind: strPtr("repository"), RepositoryID: &repoID,
				CreatedAtUS: 100, OccurredAtUS: 100, IngestedAtUS: 100, PayloadJSON: `{}`,
			},
			{
				ProposalRevisionID: "proprev:proc-fg-t", ProposalID: "prop:proc-fg-t", IsCurrent: true,
				TargetKind: "procedure", TargetID: strPtr("proc:fg-1"),
				Operation: "replace", Status: "pending", CreatedBy: "agent",
				ScopeKind: strPtr("repository"), RepositoryID: &repoID,
				CreatedAtUS: 100, OccurredAtUS: 100, IngestedAtUS: 100, PayloadJSON: `{}`,
			},
			{
				ProposalRevisionID: "proprev:proc-fg-b", ProposalID: "prop:proc-fg-b", IsCurrent: true,
				TargetKind: "procedure", BaseRevisionID: strPtr("prev:fg-1"),
				Operation: "merge", Status: "pending", CreatedBy: "agent",
				ScopeKind: strPtr("repository"), RepositoryID: &repoID,
				CreatedAtUS: 100, OccurredAtUS: 100, IngestedAtUS: 100, PayloadJSON: `{}`,
			},
			{
				ProposalRevisionID: "proprev:proc-keep", ProposalID: "prop:proc-keep", IsCurrent: true,
				TargetKind: "procedure", TargetID: strPtr("proc:keep-1"),
				Operation: "replace", Status: "pending", CreatedBy: "agent",
				ScopeKind: strPtr("repository"), RepositoryID: &repoID,
				CreatedAtUS: 101, OccurredAtUS: 101, IngestedAtUS: 101, PayloadJSON: `{}`,
			},
		} {
			if err := tx.UpsertProposal(pr); err != nil {
				return err
			}
			if _, err := tx.RecordProposalAudit(pr.ProposalID, pr.ProposalRevisionID, 1, 1, 100); err != nil {
				return err
			}
		}

		// Search docs + vectors for target entities, cascaded core_membership/contracts/proposals, and survivors.
		for _, sd := range []SearchDoc{
			purgeTestObjDoc("arev:fg-1", "arev:fg-1", "atom:fg-1", "atom_revision", &repoID, nil, nil, "FORGET_ATOM_CANARY"),
			purgeTestObjDoc(cmFgDoc, "cmrev:fg-1", "core:fg-1", "core_membership", &repoID, nil, nil, "FORGET_COREMEM_CANARY"),
			purgeTestObjDoc(scFgDoc, "sc:cm-fg-1", "sc:cm-fg-1", "global_support_contract", nil, nil, nil, "FORGET_COREMEM_SC_CANARY"),
			purgeTestObjDoc(propAtomDoc, "proprev:atom-fg", "prop:atom-fg", "revision_proposal_revision", &repoID, nil, nil, "FORGET_ATOM_PROP_CANARY"),
			purgeTestObjDoc(propCoreDoc, "proprev:core-fg", "prop:core-fg", "revision_proposal_revision", &repoID, nil, nil, "FORGET_CORE_PROP_CANARY"),
			purgeTestObjDoc("prev:fg-1", "prev:fg-1", "proc:fg-1", "procedure_revision", &repoID, nil, nil, "FORGET_PROC_CANARY"),
			purgeTestObjDoc(
				propProcTDoc, "proprev:proc-fg-t", "prop:proc-fg-t",
				"revision_proposal_revision", &repoID, nil, nil, "FORGET_PROC_PROP_TARGET_CANARY",
			),
			purgeTestObjDoc(
				"proprev:proc-fg-b", "proprev:proc-fg-b", "prop:proc-fg-b",
				"revision_proposal_revision", &repoID, nil, nil, "FORGET_PROC_PROP_BASE_CANARY",
			),
			// Survivors:
			purgeTestObjDoc("arev:keep-1", "arev:keep-1", "atom:keep-1", "atom_revision", &repoID, nil, nil, "KEEP_ATOM_SURVIVOR"),
			purgeTestObjDoc(cmKeepDoc, "cmrev:keep-1", "core:keep-1", "core_membership", &repoID, nil, nil, "KEEP_COREMEM_SURVIVOR"),
			purgeTestObjDoc("prev:keep-1", "prev:keep-1", "proc:keep-1", "procedure_revision", &repoID, nil, nil, "KEEP_PROC_SURVIVOR"),
			purgeTestObjDoc(propKeepDoc, "proprev:proc-keep", "prop:proc-keep", "revision_proposal_revision", &repoID, nil, nil, "KEEP_PROC_PROP_SURVIVOR"),
		} {
			if _, err := tx.UpsertSearchDoc(sd); err != nil {
				return err
			}
		}
		return tx.UpsertVectors("m1", 4, []vector.UpsertEntry{
			{DocID: cmFgDoc, ContentHash: "c1", ObjectKind: "core_membership", Embedding: []float32{1, 0, 0, 0}},
			{DocID: propAtomDoc, ContentHash: "c2", ObjectKind: "revision_proposal_revision", Embedding: []float32{1, 0, 0, 0}},
			{DocID: propProcTDoc, ContentHash: "c3", ObjectKind: "revision_proposal_revision", Embedding: []float32{1, 0, 0, 0}},
			{DocID: "proprev:proc-fg-b", ContentHash: "c4", ObjectKind: "revision_proposal_revision", Embedding: []float32{1, 0, 0, 0}},
			{DocID: cmKeepDoc, ContentHash: "c5", ObjectKind: "core_membership", Embedding: []float32{0, 1, 0, 0}},
			{DocID: propKeepDoc, ContentHash: "c6", ObjectKind: "revision_proposal_revision", Embedding: []float32{0, 0, 1, 0}},
		}, 1000)
	}); err != nil {
		t.Fatalf("seed BUG-059: %v", err)
	}

	// 1. Forget atom:fg-1 -> MUST erase cascaded core_membership, support_contract, and proposals.
	atomRes, err := s.ForgetObject(ctx, ForgetObjectRequest{
		TargetKind:   "atom",
		TargetID:     "atom:fg-1",
		Guards:       testGuards(5),
		RecordedAtUS: 5000,
	})
	if err != nil {
		t.Fatalf("ForgetObject(atom:fg-1): %v", err)
	}
	if atomRes.DeletedSearchDocs != 5 {
		t.Fatalf("expected 5 search_docs deleted on ForgetObject(atom:fg-1), got %+v", atomRes)
	}

	// 2. Forget proc:fg-1 -> MUST erase cascaded proposal search_docs/FTS/vectors.
	procRes, err := s.ForgetObject(ctx, ForgetObjectRequest{
		TargetKind:   "procedure",
		TargetID:     "proc:fg-1",
		Guards:       testGuards(6),
		RecordedAtUS: 5001,
	})
	if err != nil {
		t.Fatalf("ForgetObject(proc:fg-1): %v", err)
	}
	if procRes.DeletedSearchDocs != 3 {
		t.Fatalf("expected 3 search_docs deleted on ForgetObject(proc:fg-1), got %+v", procRes)
	}

	if err := s.WithReadTx(ctx, func(rx *ReadTx) error {
		assertForeignKeyCheckClean(t, rx)
		docsCnt, ftsCnt, ok, err := rx.CheckFTSParity()
		if err != nil || !ok || docsCnt != 4 || ftsCnt != 4 {
			t.Fatalf("FTS parity mismatch: docs=%d fts=%d ok=%v err=%v", docsCnt, ftsCnt, ok, err)
		}

		assertSQLCount(t, rx, 0, `SELECT COUNT(*) FROM core_memberships WHERE core_membership_id = 'core:fg-1'`)
		assertSQLCount(t, rx, 0, `SELECT COUNT(*) FROM support_contracts WHERE support_contract_revision_id = 'sc:cm-fg-1'`)
		assertSQLCount(t, rx, 0, `
			SELECT COUNT(*) FROM proposals
			WHERE proposal_id IN ('prop:atom-fg', 'prop:core-fg', 'prop:proc-fg-t', 'prop:proc-fg-b')
		`)
		assertSQLCount(t, rx, 0, `
			SELECT COUNT(*) FROM proposal_audits
			WHERE proposal_id IN ('prop:atom-fg', 'prop:core-fg', 'prop:proc-fg-t', 'prop:proc-fg-b')
		`)
		assertSQLCount(t, rx, 0, `
			SELECT COUNT(*) FROM search_vectors
			WHERE doc_id IN (?, ?, ?, 'proprev:proc-fg-b')
		`, cmFgDoc, propAtomDoc, propProcTDoc)

		for _, canary := range []string{
			"FORGET_ATOM_CANARY",
			"FORGET_COREMEM_CANARY",
			"FORGET_COREMEM_SC_CANARY",
			"FORGET_ATOM_PROP_CANARY",
			"FORGET_CORE_PROP_CANARY",
			"FORGET_PROC_CANARY",
			"FORGET_PROC_PROP_TARGET_CANARY",
			"FORGET_PROC_PROP_BASE_CANARY",
		} {
			hits, err := rx.SearchFTS(FTSSearchRequest{Query: canary, Limit: 10})
			if err != nil {
				t.Fatalf("SearchFTS(%q): %v", canary, err)
			}
			if len(hits) != 0 {
				t.Fatalf("forgotten cascaded canary %q leaked in SearchFTS: %+v", canary, hits)
			}
		}

		// Survivors MUST remain intact!
		assertSQLCount(t, rx, 1, `SELECT COUNT(*) FROM core_memberships WHERE core_membership_id = 'core:keep-1'`)
		assertSQLCount(t, rx, 1, `SELECT COUNT(*) FROM support_contracts WHERE support_contract_revision_id = 'sc:cm-keep-1'`)
		assertSQLCount(t, rx, 1, `SELECT COUNT(*) FROM proposals WHERE proposal_id = 'prop:proc-keep'`)
		assertSQLCount(t, rx, 1, `SELECT COUNT(*) FROM proposal_audits WHERE proposal_id = 'prop:proc-keep'`)
		assertSQLCount(t, rx, 2, `
			SELECT COUNT(*) FROM search_vectors
			WHERE doc_id IN (?, ?)
		`, cmKeepDoc, propKeepDoc)

		for _, survivor := range []string{
			"KEEP_ATOM_SURVIVOR",
			"KEEP_COREMEM_SURVIVOR",
			"KEEP_PROC_SURVIVOR",
			"KEEP_PROC_PROP_SURVIVOR",
		} {
			hits, err := rx.SearchFTS(FTSSearchRequest{Query: survivor, Limit: 10})
			if err != nil || len(hits) != 1 {
				t.Fatalf("expected survivor %q in SearchFTS, got len=%d err=%v", survivor, len(hits), err)
			}
		}
		return nil
	}); err != nil {
		t.Fatalf("verify BUG-059: %v", err)
	}
}
