package store

import (
	"context"
	"errors"
	"path/filepath"
	"testing"

	"evertrace/internal/vector"
)

func seedPurgeReposAndWorktrees(
	t *testing.T,
	tx *Tx,
	repoR1, wtR1, repoR2, wtR2 string,
) {
	t.Helper()
	for _, rid := range []string{repoR1, repoR2} {
		if err := tx.UpsertRepository(Repository{
			RepositoryID: rid, RepositoryRevision: 1, ObjectFormat: "sha1",
			CommonDirDev: 1, CommonDirIno: 1, CurrentPath: "/repos/" + rid,
			RecordedAtUS: 100, PayloadJSON: `{}`,
		}); err != nil {
			t.Fatalf("UpsertRepository(%s): %v", rid, err)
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
			t.Fatalf("UpsertWorktree(%s): %v", wt.WorktreeID, err)
		}
	}
}

// TestPurgeRepositoryTaskScopeMembershipsClosure covers R3-BUG-014 Repro 1:
// tasks linked to R1 via tasks.payload_json.scope_memberships (by repository
// or worktree fields) MUST be purged together with all task-scoped children
// (atoms, proposals, digests, artifacts, episodes, attempts, sources, vitality,
// relations, search_docs, search_fts, search_vectors) with clean FTS parity.
func TestPurgeRepositoryTaskScopeMembershipsClosure(t *testing.T) {
	vecIdx := vector.NewIndex()
	defer vecIdx.Close()
	s := openTestStore(t, WithVectorIndex(vecIdx))

	ctx := context.Background()
	repoR1 := "repo:01950000-0000-7000-8000-000000000901"
	repoR2 := "repo:01950000-0000-7000-8000-000000000902"
	wtR1 := "wt:01950000-0000-7000-8000-000000000901"
	wtR2 := "wt:01950000-0000-7000-8000-000000000902"

	taskRepoInst := "task:01950000-0000-7000-8000-000000000911"
	taskWtInsts := "task:01950000-0000-7000-8000-000000000912"
	taskAltKeys := "task:01950000-0000-7000-8000-000000000913"
	taskWtSingle := "task:01950000-0000-7000-8000-000000000914"
	taskR2 := "task:01950000-0000-7000-8000-000000000921"

	if err := s.WithWriteTx(ctx, func(tx *Tx) error {
		seedPurgeReposAndWorktrees(t, tx, repoR1, wtR1, repoR2, wtR2)

		tasks := []Task{
			{
				RevisionID: "tkrev:sm-repo", TaskID: taskRepoInst, IsCurrent: true,
				Lifecycle: "active", CanonicalGoal: "SM repo goal",
				CreatedAtUS: 100, OccurredAtUS: 100, IngestedAtUS: 100,
				PayloadJSON: `{"scope_memberships":[{"repository_instance_id":"` + repoR1 +
					`","worktree_instance_ids":["` + wtR1 + `"]}]}`,
			},
			{
				RevisionID: "tkrev:sm-wts", TaskID: taskWtInsts, IsCurrent: true,
				Lifecycle: "active", CanonicalGoal: "SM wt list goal",
				CreatedAtUS: 101, OccurredAtUS: 101, IngestedAtUS: 101,
				PayloadJSON: `{"scope_memberships":[{"worktree_instance_ids":["` + wtR1 + `"]}]}`,
			},
			{
				RevisionID: "tkrev:sm-alt", TaskID: taskAltKeys, IsCurrent: true,
				Lifecycle: "active", CanonicalGoal: "SM alt keys goal",
				CreatedAtUS: 102, OccurredAtUS: 102, IngestedAtUS: 102,
				PayloadJSON: `{"scope_memberships":[{"repository_id":"` + repoR1 +
					`","worktree_instance_id":"` + wtR1 + `"}]}`,
			},
			{
				RevisionID: "tkrev:sm-wt1", TaskID: taskWtSingle, IsCurrent: true,
				Lifecycle: "active", CanonicalGoal: "SM single wt goal",
				CreatedAtUS: 103, OccurredAtUS: 103, IngestedAtUS: 103,
				PayloadJSON: `{"scope_memberships":[{"worktree_id":"` + wtR1 + `"}]}`,
			},
			{
				RevisionID: "tkrev:sm-r2", TaskID: taskR2, IsCurrent: true,
				Lifecycle: "active", CanonicalGoal: "SM R2 survivor",
				CreatedAtUS: 104, OccurredAtUS: 104, IngestedAtUS: 104,
				PayloadJSON: `{"scope_memberships":[{"repository_instance_id":"` + repoR2 + `"}]}`,
			},
		}
		for _, tk := range tasks {
			if err := tx.UpsertTask(tk); err != nil {
				return err
			}
		}

		// Task-scoped atoms (repository_id=NULL, worktree_id=NULL) for all tasks.
		atoms := []Atom{
			purgeTestAtom("arev:sm-repo", "atom:sm-repo", "task", nil, &taskRepoInst, "R1_SM_REPO_ATOM_CANARY"),
			purgeTestAtom("arev:sm-wts", "atom:sm-wts", "task", nil, &taskWtInsts, "R1_SM_WTS_ATOM_CANARY"),
			purgeTestAtom("arev:sm-alt", "atom:sm-alt", "task", nil, &taskAltKeys, "R1_SM_ALT_ATOM_CANARY"),
			purgeTestAtom("arev:sm-wt1", "atom:sm-wt1", "task", nil, &taskWtSingle, "R1_SM_WT1_ATOM_CANARY"),
			purgeTestAtom("arev:sm-r2", "atom:sm-r2", "task", nil, &taskR2, "R2_SM_SURVIVOR_ATOM"),
		}
		for _, a := range atoms {
			if err := tx.UpsertAtom(a); err != nil {
				return err
			}
		}

		// Task-scoped children for taskRepoInst: proposal (+ audit), digest,
		// episode (NULL repo/wt), attempt (+ result_evidence), artifact,
		// source_record, vitality, relation.
		if err := tx.UpsertProposal(Proposal{
			ProposalRevisionID: "prev:sm-repo", ProposalID: "prop:sm-repo", IsCurrent: true,
			TargetKind: "atom", TargetID: strPtr("atom:sm-repo"), BaseRevisionID: strPtr("arev:sm-repo"),
			Operation: "replace", Status: "pending", CreatedBy: "agent",
			ScopeKind: strPtr("task"), TaskID: &taskRepoInst,
			CreatedAtUS: 105, OccurredAtUS: 105, IngestedAtUS: 105, PayloadJSON: `{}`,
		}); err != nil {
			return err
		}
		if _, err := tx.RecordProposalAudit("prop:sm-repo", "prev:sm-repo", 1, 1, 105); err != nil {
			return err
		}
		if err := tx.UpsertSemanticDigest(SemanticDigest{
			SemanticDigestID: "sdig:sm-repo", TaskID: &taskRepoInst,
			Status: "applied", TriggerKind: "episode_close", FromWatermark: 1, ToWatermark: 2,
			CreatedAtUS: 105, OccurredAtUS: 105, IngestedAtUS: 105, PayloadJSON: `{}`,
		}); err != nil {
			return err
		}
		if err := tx.UpsertWorkEpisode(WorkEpisode{
			RevisionID: "eprev:sm-repo", EpisodeID: "ep:sm-repo", IsCurrent: true,
			TaskID: taskRepoInst, WorkstreamID: "ws:inline-only",
			LifecycleStatus: "closed", BoundaryStatus: "confirmed",
			SourceWatermark: 1, SemanticWatermark: 1,
			OccurredAtUS: 105, IngestedAtUS: 105, PayloadJSON: `{}`,
		}); err != nil {
			return err
		}
		if err := tx.UpsertWorkAttempt(WorkAttempt{
			RevisionID: "attrev:sm-repo", AttemptID: "att:sm-repo", IsCurrent: true,
			TaskID: taskRepoInst, WorkstreamID: "ws:inline-only", EpisodeID: strPtr("ep:sm-repo"),
			LifecycleStatus: "closed", PayloadJSON: `{}`,
		}); err != nil {
			return err
		}
		if err := tx.UpsertResultEvidence(ResultEvidence{
			RevisionID: "resrev:sm-repo", ResultEvidenceID: "res:sm-repo", IsCurrent: true,
			AttemptID: "att:sm-repo", Completeness: "complete", CreatedAtUS: 105, PayloadJSON: `{}`,
		}); err != nil {
			return err
		}
		if err := tx.UpsertWorkArtifact(WorkArtifact{
			RevisionID: "artrev:sm-repo", WorkArtifactID: "art:sm-repo", IsCurrent: true,
			PayloadStatus: "inline", TaskID: &taskRepoInst, CreatedAtUS: 105, PayloadJSON: `{}`,
		}); err != nil {
			return err
		}
		if err := tx.UpsertSourceRecord(purgeTestSourceRec(
			"obs:sm-repo", "src:sm-repo", "si:sm-repo", "sess:sm-repo", "k-sm", 1, nil, &taskRepoInst,
		)); err != nil {
			return err
		}
		if err := tx.UpsertMemoryVitality(MemoryVitality{
			ObjectKind: "atom", ObjectID: "atom:sm-repo", State: "active",
			FadeMultiplierBPS: 10000, UpdatedAtUS: 105,
		}); err != nil {
			return err
		}
		if err := tx.UpsertRelation(Relation{
			RelationKind: "atom_from_source_observation", SourceID: "arev:sm-repo", TargetID: "obs:sm-repo",
		}); err != nil {
			return err
		}

		// Search docs + vectors for all task-scoped entities (repository_id=NULL).
		docs := []SearchDoc{
			purgeTestObjDoc("tkrev:sm-repo", "tkrev:sm-repo", taskRepoInst, "task", nil, nil, &taskRepoInst, "R1_SM_TASK_CANARY"),
			purgeTestObjDoc("arev:sm-repo", "arev:sm-repo", "atom:sm-repo", "atom_revision", nil, nil, &taskRepoInst, "R1_SM_REPO_ATOM_CANARY"),
			purgeTestObjDoc("prev:sm-repo", "prev:sm-repo", "prop:sm-repo", "revision_proposal_revision", nil, nil, &taskRepoInst, "R1_SM_PROP_CANARY"),
			purgeTestObjDoc("sdig:sm-repo", "sdig:sm-repo", "sdig:sm-repo", "semantic_digest", nil, nil, &taskRepoInst, "R1_SM_DIGEST_CANARY"),
			purgeTestObjDoc("eprev:sm-repo", "ep:sm-repo", "ep:sm-repo", "work_episode", nil, nil, &taskRepoInst, "R1_SM_EPISODE_CANARY"),
			purgeTestObjDoc("arev:sm-wts", "arev:sm-wts", "atom:sm-wts", "atom_revision", nil, nil, &taskWtInsts, "R1_SM_WTS_ATOM_CANARY"),
			purgeTestObjDoc("arev:sm-alt", "arev:sm-alt", "atom:sm-alt", "atom_revision", nil, nil, &taskAltKeys, "R1_SM_ALT_ATOM_CANARY"),
			purgeTestObjDoc("arev:sm-wt1", "arev:sm-wt1", "atom:sm-wt1", "atom_revision", nil, nil, &taskWtSingle, "R1_SM_WT1_ATOM_CANARY"),
			purgeTestObjDoc("arev:sm-r2", "arev:sm-r2", "atom:sm-r2", "atom_revision", nil, nil, &taskR2, "R2_SM_SURVIVOR_ATOM"),
		}
		for _, sd := range docs {
			if _, err := tx.UpsertSearchDoc(sd); err != nil {
				return err
			}
		}
		return tx.UpsertVectors("m1", 4, []vector.UpsertEntry{
			{DocID: "arev:sm-repo", ContentHash: "h1", ObjectKind: "atom_revision", TaskID: taskRepoInst, Embedding: []float32{1, 0, 0, 0}},
			{DocID: "arev:sm-wts", ContentHash: "h2", ObjectKind: "atom_revision", TaskID: taskWtInsts, Embedding: []float32{0, 1, 0, 0}},
			{DocID: "arev:sm-r2", ContentHash: "h3", ObjectKind: "atom_revision", TaskID: taskR2, Embedding: []float32{0, 0, 1, 0}},
		}, 1000)
	}); err != nil {
		t.Fatalf("seed Repro 1: %v", err)
	}

	res, err := s.PurgeRepository(ctx, PurgeRepositoryRequest{
		RepositoryID: repoR1,
		RecordedAtUS: 5000,
	})
	if err != nil {
		t.Fatalf("PurgeRepository(R1): %v", err)
	}
	if res.Stage != "purged" || res.DeletedSearchDocs != 8 {
		t.Fatalf("unexpected PurgeRepositoryResult: %+v", res)
	}

	if err := s.WithReadTx(ctx, func(rx *ReadTx) error {
		assertForeignKeyCheckClean(t, rx)
		docsCnt, ftsCnt, ok, err := rx.CheckFTSParity()
		if err != nil || !ok || docsCnt != 1 || ftsCnt != 1 {
			t.Fatalf("FTS parity mismatch: docs=%d fts=%d ok=%v err=%v", docsCnt, ftsCnt, ok, err)
		}

		for _, purgedTask := range []string{taskRepoInst, taskWtInsts, taskAltKeys, taskWtSingle} {
			if _, err := rx.GetCurrentTask(purgedTask); !errors.Is(err, ErrNotFound) {
				t.Fatalf("purged task %s still exists: %v", purgedTask, err)
			}
		}
		assertSQLCount(t, rx, 0, `SELECT COUNT(*) FROM tasks WHERE task_id <> ?`, taskR2)
		assertSQLCount(t, rx, 0, `SELECT COUNT(*) FROM atoms WHERE atom_id <> 'atom:sm-r2'`)
		assertSQLCount(t, rx, 0, `SELECT COUNT(*) FROM proposals WHERE proposal_id = 'prop:sm-repo'`)
		assertSQLCount(t, rx, 0, `SELECT COUNT(*) FROM proposal_audits WHERE proposal_id = 'prop:sm-repo'`)
		assertSQLCount(t, rx, 0, `SELECT COUNT(*) FROM semantic_digests WHERE semantic_digest_id = 'sdig:sm-repo'`)
		assertSQLCount(t, rx, 0, `SELECT COUNT(*) FROM work_episodes WHERE episode_id = 'ep:sm-repo'`)
		assertSQLCount(t, rx, 0, `SELECT COUNT(*) FROM work_attempts WHERE attempt_id = 'att:sm-repo'`)
		assertSQLCount(t, rx, 0, `SELECT COUNT(*) FROM result_evidence WHERE result_evidence_id = 'res:sm-repo'`)
		assertSQLCount(t, rx, 0, `SELECT COUNT(*) FROM work_artifacts WHERE work_artifact_id = 'art:sm-repo'`)
		assertSQLCount(t, rx, 0, `SELECT COUNT(*) FROM source_records WHERE source_observation_id = 'obs:sm-repo'`)
		assertSQLCount(t, rx, 0, `SELECT COUNT(*) FROM memory_vitality WHERE object_id = 'atom:sm-repo'`)
		assertSQLCount(t, rx, 0, `SELECT COUNT(*) FROM relations WHERE source_id = 'arev:sm-repo'`)
		assertSQLCount(t, rx, 0, `SELECT COUNT(*) FROM search_vectors WHERE doc_id IN ('arev:sm-repo', 'arev:sm-wts')`)

		for _, canary := range []string{
			"R1_SM_TASK_CANARY",
			"R1_SM_REPO_ATOM_CANARY",
			"R1_SM_PROP_CANARY",
			"R1_SM_DIGEST_CANARY",
			"R1_SM_EPISODE_CANARY",
			"R1_SM_WTS_ATOM_CANARY",
			"R1_SM_ALT_ATOM_CANARY",
			"R1_SM_WT1_ATOM_CANARY",
		} {
			hits, err := rx.SearchFTS(FTSSearchRequest{Query: canary, Limit: 10})
			if err != nil {
				t.Fatalf("SearchFTS(%q): %v", canary, err)
			}
			if len(hits) != 0 {
				t.Fatalf("purged canary %q leaked in SearchFTS: %+v", canary, hits)
			}
		}

		// R2 task and atom survive cleanly.
		if _, err := rx.GetCurrentTask(taskR2); err != nil {
			t.Fatalf("R2 task deleted: %v", err)
		}
		if _, err := rx.GetCurrentAtom("atom:sm-r2"); err != nil {
			t.Fatalf("R2 atom deleted: %v", err)
		}
		assertSQLCount(t, rx, 1, `SELECT COUNT(*) FROM search_vectors WHERE doc_id = 'arev:sm-r2'`)
		hits, err := rx.SearchFTS(FTSSearchRequest{Query: "R2_SM_SURVIVOR_ATOM", Limit: 10})
		if err != nil || len(hits) != 1 {
			t.Fatalf("expected R2 survivor in SearchFTS, got len=%d err=%v", len(hits), err)
		}
		return nil
	}); err != nil {
		t.Fatalf("verify Repro 1: %v", err)
	}
}

// TestPurgeRepositoryWorkBindingsAndAttemptsWorktreeTaskClosure covers R3-BUG-014
// Repro 2: work_bindings with repository_id=NULL and worktree_id=WT1 (or matching
// primary_workstream_id / episode_id) and work_attempts with worktree_id=WT1 MUST
// feed primary_task_id/task_id into candidateTaskIDs BEFORE deletion so zero
// unattributed searchable task/atom orphans survive PurgeRepository(R1).
func TestPurgeRepositoryWorkBindingsAndAttemptsWorktreeTaskClosure(t *testing.T) {
	vecIdx := vector.NewIndex()
	defer vecIdx.Close()
	s := openTestStore(t, WithVectorIndex(vecIdx))

	ctx := context.Background()
	repoR1 := "repo:01950000-0000-7000-8000-000000000931"
	repoR2 := "repo:01950000-0000-7000-8000-000000000932"
	wtR1 := "wt:01950000-0000-7000-8000-000000000931"
	wtR2 := "wt:01950000-0000-7000-8000-000000000932"

	taskWBWt := "task:01950000-0000-7000-8000-000000000941"
	taskWBWs := "task:01950000-0000-7000-8000-000000000942"
	taskWBEp := "task:01950000-0000-7000-8000-000000000943"
	taskAttWt := "task:01950000-0000-7000-8000-000000000944"
	taskAnchorR1 := "task:01950000-0000-7000-8000-000000000945"
	wsR1 := "ws:01950000-0000-7000-8000-000000000945"
	epR1 := "ep:01950000-0000-7000-8000-000000000945"

	if err := s.WithWriteTx(ctx, func(tx *Tx) error {
		seedPurgeReposAndWorktrees(t, tx, repoR1, wtR1, repoR2, wtR2)

		for _, tk := range []Task{
			purgeTestTask("tkrev:wb-wt", taskWBWt, "WB worktree-only task"),
			purgeTestTask("tkrev:wb-ws", taskWBWs, "WB workstream-linked task"),
			purgeTestTask("tkrev:wb-ep", taskWBEp, "WB episode-linked task"),
			purgeTestTask("tkrev:att-wt", taskAttWt, "Attempt worktree-only task"),
			purgeTestTask("tkrev:anchor", taskAnchorR1, "R1 anchor task"),
		} {
			if err := tx.UpsertTask(tk); err != nil {
				return err
			}
		}

		// Anchor R1 workstream & episode (used by work_bindings for taskWBWs & taskWBEp).
		if err := tx.UpsertWorkstream(Workstream{
			RevisionID: "wsrev:anchor", WorkstreamID: wsR1, IsCurrent: true,
			TaskID: taskAnchorR1, RepositoryID: &repoR1, WorktreeID: &wtR1,
			Status: "active", PayloadJSON: `{}`,
		}); err != nil {
			return err
		}
		if err := tx.UpsertWorkEpisode(WorkEpisode{
			RevisionID: "eprev:anchor", EpisodeID: epR1, IsCurrent: true,
			TaskID: taskAnchorR1, WorkstreamID: wsR1,
			LifecycleStatus: "closed", BoundaryStatus: "confirmed",
			SourceWatermark: 1, SemanticWatermark: 1,
			OccurredAtUS: 100, IngestedAtUS: 100, PayloadJSON: `{}`,
		}); err != nil {
			return err
		}

		// Repro 2 core: work_bindings with repository_id=NULL and worktree_id=WT1 (or wsR1 / epR1).
		for _, wb := range []WorkBinding{
			{
				RecordID: "wb:wt-only", RecordKind: "work_binding", ObjectID: "wbobj:wt-only",
				RevisionID: "wbrev:wt-only", Generation: 1, IsCurrent: true,
				PrimaryTaskID: &taskWBWt, WorktreeID: &wtR1,
				ResolutionState: "resolved", RecordedAtUS: 100, PayloadJSON: `{}`,
			},
			{
				RecordID: "wb:ws-only", RecordKind: "work_binding", ObjectID: "wbobj:ws-only",
				RevisionID: "wbrev:ws-only", Generation: 1, IsCurrent: true,
				PrimaryTaskID: &taskWBWs, PrimaryWorkstreamID: &wsR1,
				ResolutionState: "resolved", RecordedAtUS: 101, PayloadJSON: `{}`,
			},
			{
				RecordID: "wb:ep-only", RecordKind: "work_binding", ObjectID: "wbobj:ep-only",
				RevisionID: "wbrev:ep-only", Generation: 1, IsCurrent: true,
				PrimaryTaskID: &taskWBEp, EpisodeID: &epR1,
				ResolutionState: "resolved", RecordedAtUS: 102, PayloadJSON: `{}`,
			},
		} {
			if err := tx.UpsertWorkBinding(wb); err != nil {
				return err
			}
		}

		// Work attempt with repository_id=NULL and worktree_id=WT1.
		if err := tx.UpsertWorkAttempt(WorkAttempt{
			RevisionID: "attrev:wt-only", AttemptID: "att:wt-only", IsCurrent: true,
			TaskID: taskAttWt, WorkstreamID: "ws:unseeded", WorktreeID: &wtR1,
			LifecycleStatus: "closed", PayloadJSON: `{}`,
		}); err != nil {
			return err
		}

		// Task-scoped atoms & search_docs (all repository_id=NULL, worktree_id=NULL).
		for _, a := range []Atom{
			purgeTestAtom("arev:wb-wt", "atom:wb-wt", "task", nil, &taskWBWt, "R1_WB_WT_ORPHAN_CANARY"),
			purgeTestAtom("arev:wb-ws", "atom:wb-ws", "task", nil, &taskWBWs, "R1_WB_WS_ORPHAN_CANARY"),
			purgeTestAtom("arev:wb-ep", "atom:wb-ep", "task", nil, &taskWBEp, "R1_WB_EP_ORPHAN_CANARY"),
			purgeTestAtom("arev:att-wt", "atom:att-wt", "task", nil, &taskAttWt, "R1_ATT_WT_ORPHAN_CANARY"),
		} {
			if err := tx.UpsertAtom(a); err != nil {
				return err
			}
		}
		for _, sd := range []SearchDoc{
			purgeTestObjDoc("arev:wb-wt", "arev:wb-wt", "atom:wb-wt", "atom_revision", nil, nil, &taskWBWt, "R1_WB_WT_ORPHAN_CANARY"),
			purgeTestObjDoc("wb:wt-only", "wbrev:wt-only", "wbobj:wt-only", "work_binding", nil, nil, nil, "R1_WB_DOC_CANARY"),
			purgeTestObjDoc("arev:wb-ws", "arev:wb-ws", "atom:wb-ws", "atom_revision", nil, nil, &taskWBWs, "R1_WB_WS_ORPHAN_CANARY"),
			purgeTestObjDoc("arev:wb-ep", "arev:wb-ep", "atom:wb-ep", "atom_revision", nil, nil, &taskWBEp, "R1_WB_EP_ORPHAN_CANARY"),
			purgeTestObjDoc("arev:att-wt", "arev:att-wt", "atom:att-wt", "atom_revision", nil, nil, &taskAttWt, "R1_ATT_WT_ORPHAN_CANARY"),
		} {
			if _, err := tx.UpsertSearchDoc(sd); err != nil {
				return err
			}
		}
		return tx.UpsertVectors("m1", 4, []vector.UpsertEntry{
			{DocID: "arev:wb-wt", ContentHash: "h1", ObjectKind: "atom_revision", TaskID: taskWBWt, Embedding: []float32{1, 0, 0, 0}},
			{DocID: "arev:att-wt", ContentHash: "h2", ObjectKind: "atom_revision", TaskID: taskAttWt, Embedding: []float32{0, 1, 0, 0}},
		}, 1000)
	}); err != nil {
		t.Fatalf("seed Repro 2: %v", err)
	}

	res, err := s.PurgeRepository(ctx, PurgeRepositoryRequest{
		RepositoryID: repoR1,
		RecordedAtUS: 6000,
	})
	if err != nil {
		t.Fatalf("PurgeRepository(R1): %v", err)
	}
	if res.Stage != "purged" || res.DeletedSearchDocs != 5 {
		t.Fatalf("unexpected PurgeRepositoryResult: %+v", res)
	}

	if err := s.WithReadTx(ctx, func(rx *ReadTx) error {
		assertForeignKeyCheckClean(t, rx)
		docsCnt, ftsCnt, ok, err := rx.CheckFTSParity()
		if err != nil || !ok || docsCnt != 0 || ftsCnt != 0 {
			t.Fatalf("FTS parity mismatch: docs=%d fts=%d ok=%v err=%v", docsCnt, ftsCnt, ok, err)
		}

		assertSQLCount(t, rx, 0, `SELECT COUNT(*) FROM work_bindings`)
		assertSQLCount(t, rx, 0, `SELECT COUNT(*) FROM work_attempts`)
		assertSQLCount(t, rx, 0, `SELECT COUNT(*) FROM tasks`)
		assertSQLCount(t, rx, 0, `SELECT COUNT(*) FROM atoms`)
		assertSQLCount(t, rx, 0, `SELECT COUNT(*) FROM search_docs`)
		assertSQLCount(t, rx, 0, `SELECT COUNT(*) FROM search_vectors`)

		for _, canary := range []string{
			"R1_WB_WT_ORPHAN_CANARY",
			"R1_WB_DOC_CANARY",
			"R1_WB_WS_ORPHAN_CANARY",
			"R1_WB_EP_ORPHAN_CANARY",
			"R1_ATT_WT_ORPHAN_CANARY",
		} {
			hits, err := rx.SearchFTS(FTSSearchRequest{Query: canary, Limit: 10})
			if err != nil {
				t.Fatalf("SearchFTS(%q): %v", canary, err)
			}
			if len(hits) != 0 {
				t.Fatalf("orphan canary %q leaked in SearchFTS: %+v", canary, hits)
			}
		}
		return nil
	}); err != nil {
		t.Fatalf("verify Repro 2: %v", err)
	}
}

// TestPurgeRepositoryMultiRepoTaskSurvivesAcrossAllRefTypes verifies that tasks
// retaining ANY surviving non-R1 reference (in scope_memberships, workstreams,
// work_episodes, work_attempts, or work_bindings) are NOT deleted when R1 is
// purged, and ARE cleanly deleted once R2 is also purged.
func TestPurgeRepositoryMultiRepoTaskSurvivesAcrossAllRefTypes(t *testing.T) {
	vecIdx := vector.NewIndex()
	defer vecIdx.Close()
	s := openTestStore(t, WithVectorIndex(vecIdx))

	ctx := context.Background()
	repoR1 := "repo:01950000-0000-7000-8000-000000000951"
	repoR2 := "repo:01950000-0000-7000-8000-000000000952"
	wtR1 := "wt:01950000-0000-7000-8000-000000000951"
	wtR2 := "wt:01950000-0000-7000-8000-000000000952"

	taskScopeRepo := "task:01950000-0000-7000-8000-000000000961"
	taskScopeWt := "task:01950000-0000-7000-8000-000000000962"
	taskMultiWB := "task:01950000-0000-7000-8000-000000000963"
	taskMultiWS := "task:01950000-0000-7000-8000-000000000964"
	taskMultiAtt := "task:01950000-0000-7000-8000-000000000965"
	taskMultiEp := "task:01950000-0000-7000-8000-000000000966"

	allMultiTasks := []struct {
		id, atomID, revID, canary string
	}{
		{taskScopeRepo, "atom:m-srepo", "arev:m-srepo", "MULTI_SCOPE_REPO_SURVIVOR"},
		{taskScopeWt, "atom:m-swt", "arev:m-swt", "MULTI_SCOPE_WT_SURVIVOR"},
		{taskMultiWB, "atom:m-wb", "arev:m-wb", "MULTI_WB_SURVIVOR"},
		{taskMultiWS, "atom:m-ws", "arev:m-ws", "MULTI_WS_SURVIVOR"},
		{taskMultiAtt, "atom:m-att", "arev:m-att", "MULTI_ATT_SURVIVOR"},
		{taskMultiEp, "atom:m-ep", "arev:m-ep", "MULTI_EP_SURVIVOR"},
	}

	if err := s.WithWriteTx(ctx, func(tx *Tx) error {
		seedPurgeReposAndWorktrees(t, tx, repoR1, wtR1, repoR2, wtR2)

		tasks := []Task{
			{
				RevisionID: "tkrev:m-srepo", TaskID: taskScopeRepo, IsCurrent: true,
				Lifecycle: "active", CanonicalGoal: "Multi scope repo",
				CreatedAtUS: 100, OccurredAtUS: 100, IngestedAtUS: 100,
				PayloadJSON: `{"scope_memberships":[` +
					`{"repository_instance_id":"` + repoR1 + `","worktree_instance_ids":["` + wtR1 + `"]},` +
					`{"repository_instance_id":"` + repoR2 + `"}]}`,
			},
			{
				RevisionID: "tkrev:m-swt", TaskID: taskScopeWt, IsCurrent: true,
				Lifecycle: "active", CanonicalGoal: "Multi scope wt",
				CreatedAtUS: 101, OccurredAtUS: 101, IngestedAtUS: 101,
				PayloadJSON: `{"scope_memberships":[` +
					`{"repository_instance_id":"` + repoR1 + `"},` +
					`{"worktree_instance_ids":["` + wtR2 + `"]}]}`,
			},
			purgeTestTask("tkrev:m-wb", taskMultiWB, "Multi work_bindings"),
			{
				RevisionID: "tkrev:m-ws", TaskID: taskMultiWS, IsCurrent: true,
				Lifecycle: "active", CanonicalGoal: "Multi workstream",
				CreatedAtUS: 103, OccurredAtUS: 103, IngestedAtUS: 103,
				PayloadJSON: `{"scope_memberships":[{"repository_instance_id":"` + repoR1 + `"}]}`,
			},
			purgeTestTask("tkrev:m-att", taskMultiAtt, "Multi attempt"),
			{
				RevisionID: "tkrev:m-ep", TaskID: taskMultiEp, IsCurrent: true,
				Lifecycle: "active", CanonicalGoal: "Multi episode",
				CreatedAtUS: 105, OccurredAtUS: 105, IngestedAtUS: 105,
				PayloadJSON: `{"scope_memberships":[{"repository_instance_id":"` + repoR1 + `"}]}`,
			},
		}
		for _, tk := range tasks {
			if err := tx.UpsertTask(tk); err != nil {
				return err
			}
		}

		// Multi work_bindings: R1 wt binding + R2 wt binding.
		for _, wb := range []WorkBinding{
			{
				RecordID: "wb:m-r1", RecordKind: "work_binding", ObjectID: "wbobj:m-r1",
				RevisionID: "wbrev:m-r1", Generation: 1, IsCurrent: true,
				PrimaryTaskID: &taskMultiWB, WorktreeID: &wtR1,
				ResolutionState: "resolved", RecordedAtUS: 100, PayloadJSON: `{}`,
			},
			{
				RecordID: "wb:m-r2", RecordKind: "work_binding", ObjectID: "wbobj:m-r2",
				RevisionID: "wbrev:m-r2", Generation: 1, IsCurrent: true,
				PrimaryTaskID: &taskMultiWB, WorktreeID: &wtR2,
				ResolutionState: "resolved", RecordedAtUS: 101, PayloadJSON: `{}`,
			},
			{
				RecordID: "wb:m-att-r1", RecordKind: "work_binding", ObjectID: "wbobj:m-att-r1",
				RevisionID: "wbrev:m-att-r1", Generation: 1, IsCurrent: true,
				PrimaryTaskID: &taskMultiAtt, WorktreeID: &wtR1,
				ResolutionState: "resolved", RecordedAtUS: 102, PayloadJSON: `{}`,
			},
		} {
			if err := tx.UpsertWorkBinding(wb); err != nil {
				return err
			}
		}

		// Surviving R2 workstream for taskMultiWS.
		if err := tx.UpsertWorkstream(Workstream{
			RevisionID: "wsrev:m-r2", WorkstreamID: "ws:m-r2", IsCurrent: true,
			TaskID: taskMultiWS, RepositoryID: &repoR2, Status: "active", PayloadJSON: `{}`,
		}); err != nil {
			return err
		}

		// Surviving R2 work_attempt (worktree_id=wtR2) for taskMultiAtt.
		if err := tx.UpsertWorkAttempt(WorkAttempt{
			RevisionID: "attrev:m-r2", AttemptID: "att:m-r2", IsCurrent: true,
			TaskID: taskMultiAtt, WorkstreamID: "ws:unseeded-r2", WorktreeID: &wtR2,
			LifecycleStatus: "closed", PayloadJSON: `{}`,
		}); err != nil {
			return err
		}

		// Surviving R2 work_episode for taskMultiEp.
		if err := tx.UpsertWorkEpisode(WorkEpisode{
			RevisionID: "eprev:m-r2", EpisodeID: "ep:m-r2", IsCurrent: true,
			TaskID: taskMultiEp, WorkstreamID: "ws:unseeded-ep-r2", RepositoryID: &repoR2,
			LifecycleStatus: "closed", BoundaryStatus: "confirmed",
			SourceWatermark: 1, SemanticWatermark: 1,
			OccurredAtUS: 100, IngestedAtUS: 100, PayloadJSON: `{}`,
		}); err != nil {
			return err
		}

		for _, mt := range allMultiTasks {
			tid := mt.id
			if err := tx.UpsertAtom(purgeTestAtom(mt.revID, mt.atomID, "task", nil, &tid, mt.canary)); err != nil {
				return err
			}
			if _, err := tx.UpsertSearchDoc(purgeTestObjDoc(
				mt.revID, mt.revID, mt.atomID, "atom_revision", nil, nil, &tid, mt.canary,
			)); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		t.Fatalf("seed multi-repo control: %v", err)
	}

	// Step 1: Purge R1 -> ALL 6 multi-repo tasks & their atoms/search_docs MUST survive!
	res1, err := s.PurgeRepository(ctx, PurgeRepositoryRequest{
		RepositoryID: repoR1,
		RecordedAtUS: 7000,
	})
	if err != nil {
		t.Fatalf("PurgeRepository(R1): %v", err)
	}
	if res1.Stage != "purged" || res1.DeletedSearchDocs != 0 {
		t.Fatalf("unexpected PurgeRepository(R1) result: %+v", res1)
	}

	if err := s.WithReadTx(ctx, func(rx *ReadTx) error {
		assertForeignKeyCheckClean(t, rx)
		docsCnt, ftsCnt, ok, err := rx.CheckFTSParity()
		if err != nil || !ok || docsCnt != 6 || ftsCnt != 6 {
			t.Fatalf("FTS parity after R1 purge: docs=%d fts=%d ok=%v err=%v", docsCnt, ftsCnt, ok, err)
		}

		// R1 work_bindings are gone; R2 work_binding/workstream/attempt/episode survive.
		assertSQLCount(t, rx, 0, `SELECT COUNT(*) FROM work_bindings WHERE record_id IN ('wb:m-r1', 'wb:m-att-r1')`)
		assertSQLCount(t, rx, 1, `SELECT COUNT(*) FROM work_bindings WHERE record_id = 'wb:m-r2'`)
		assertSQLCount(t, rx, 1, `SELECT COUNT(*) FROM workstreams WHERE workstream_id = 'ws:m-r2'`)
		assertSQLCount(t, rx, 1, `SELECT COUNT(*) FROM work_attempts WHERE attempt_id = 'att:m-r2'`)
		assertSQLCount(t, rx, 1, `SELECT COUNT(*) FROM work_episodes WHERE episode_id = 'ep:m-r2'`)

		for _, mt := range allMultiTasks {
			if _, err := rx.GetCurrentTask(mt.id); err != nil {
				t.Fatalf("multi-repo task %s wrongly deleted on R1 purge: %v", mt.id, err)
			}
			if _, err := rx.GetCurrentAtom(mt.atomID); err != nil {
				t.Fatalf("multi-repo atom %s wrongly deleted on R1 purge: %v", mt.atomID, err)
			}
			hits, err := rx.SearchFTS(FTSSearchRequest{Query: mt.canary, Limit: 10})
			if err != nil || len(hits) != 1 {
				t.Fatalf("expected multi-repo canary %q after R1 purge, got len=%d err=%v", mt.canary, len(hits), err)
			}
		}
		return nil
	}); err != nil {
		t.Fatalf("verify after R1 purge: %v", err)
	}

	// Step 2: Purge R2 -> now BOTH R1 and R2 are purged, so ALL 6 tasks and their
	// atoms/search_docs MUST be cleanly erased with zero residual rows!
	res2, err := s.PurgeRepository(ctx, PurgeRepositoryRequest{
		RepositoryID: repoR2,
		RecordedAtUS: 8000,
	})
	if err != nil {
		t.Fatalf("PurgeRepository(R2): %v", err)
	}
	if res2.Stage != "purged" || res2.DeletedSearchDocs != 6 {
		t.Fatalf("unexpected PurgeRepository(R2) result: %+v", res2)
	}

	if err := s.WithReadTx(ctx, func(rx *ReadTx) error {
		assertForeignKeyCheckClean(t, rx)
		docsCnt, ftsCnt, ok, err := rx.CheckFTSParity()
		if err != nil || !ok || docsCnt != 0 || ftsCnt != 0 {
			t.Fatalf("FTS parity after R2 purge: docs=%d fts=%d ok=%v err=%v", docsCnt, ftsCnt, ok, err)
		}
		assertSQLCount(t, rx, 0, `SELECT COUNT(*) FROM tasks`)
		assertSQLCount(t, rx, 0, `SELECT COUNT(*) FROM atoms`)
		assertSQLCount(t, rx, 0, `SELECT COUNT(*) FROM work_bindings`)
		assertSQLCount(t, rx, 0, `SELECT COUNT(*) FROM workstreams`)
		assertSQLCount(t, rx, 0, `SELECT COUNT(*) FROM work_attempts`)
		assertSQLCount(t, rx, 0, `SELECT COUNT(*) FROM work_episodes`)
		assertSQLCount(t, rx, 0, `SELECT COUNT(*) FROM search_docs`)
		return nil
	}); err != nil {
		t.Fatalf("verify after R2 purge: %v", err)
	}
}

// TestRestoreOfflineAntiResurrectionTaskScopeClosure verifies that restoring a
// pre-purge backup after PurgeRepository(R1) replays full task closure for
// tasks.payload_json.scope_memberships and work_bindings(worktree_id=WT1)
// without resurrecting task-scoped atoms/search_docs or harming multi-repo tasks.
func TestRestoreOfflineAntiResurrectionTaskScopeClosure(t *testing.T) {
	ctx := context.Background()
	parent := t.TempDir()
	dataDir := filepath.Join(parent, "data")

	s, err := Open(dataDir)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}

	repoR1 := "repo:01950000-0000-7000-8000-000000000971"
	repoR2 := "repo:01950000-0000-7000-8000-000000000972"
	wtR1 := "wt:01950000-0000-7000-8000-000000000971"
	wtR2 := "wt:01950000-0000-7000-8000-000000000972"
	taskSM := "task:01950000-0000-7000-8000-000000000981"
	taskWB := "task:01950000-0000-7000-8000-000000000982"
	taskMulti := "task:01950000-0000-7000-8000-000000000983"

	if err := s.WithWriteTx(ctx, func(tx *Tx) error {
		seedPurgeReposAndWorktrees(t, tx, repoR1, wtR1, repoR2, wtR2)

		for _, tk := range []Task{
			{
				RevisionID: "tkrev:rst-sm", TaskID: taskSM, IsCurrent: true,
				Lifecycle: "active", CanonicalGoal: "restore sm task",
				CreatedAtUS: 100, OccurredAtUS: 100, IngestedAtUS: 100,
				PayloadJSON: `{"scope_memberships":[{"repository_instance_id":"` + repoR1 + `"}]}`,
			},
			purgeTestTask("tkrev:rst-wb", taskWB, "restore wb task"),
			{
				RevisionID: "tkrev:rst-multi", TaskID: taskMulti, IsCurrent: true,
				Lifecycle: "active", CanonicalGoal: "restore multi task",
				CreatedAtUS: 102, OccurredAtUS: 102, IngestedAtUS: 102,
				PayloadJSON: `{"scope_memberships":[` +
					`{"repository_instance_id":"` + repoR1 + `"},` +
					`{"repository_instance_id":"` + repoR2 + `"}]}`,
			},
		} {
			if err := tx.UpsertTask(tk); err != nil {
				return err
			}
		}
		if err := tx.UpsertWorkBinding(WorkBinding{
			RecordID: "wb:rst-wt", RecordKind: "work_binding", ObjectID: "wbobj:rst-wt",
			RevisionID: "wbrev:rst-wt", Generation: 1, IsCurrent: true,
			PrimaryTaskID: &taskWB, WorktreeID: &wtR1,
			ResolutionState: "resolved", RecordedAtUS: 100, PayloadJSON: `{}`,
		}); err != nil {
			return err
		}
		for _, a := range []Atom{
			purgeTestAtom("arev:rst-sm", "atom:rst-sm", "task", nil, &taskSM, "RESTORE_SM_CANARY"),
			purgeTestAtom("arev:rst-wb", "atom:rst-wb", "task", nil, &taskWB, "RESTORE_WB_CANARY"),
			purgeTestAtom("arev:rst-multi", "atom:rst-multi", "task", nil, &taskMulti, "RESTORE_MULTI_SURVIVOR"),
		} {
			if err := tx.UpsertAtom(a); err != nil {
				return err
			}
		}
		for _, sd := range []SearchDoc{
			purgeTestObjDoc("arev:rst-sm", "arev:rst-sm", "atom:rst-sm", "atom_revision", nil, nil, &taskSM, "RESTORE_SM_CANARY"),
			purgeTestObjDoc("arev:rst-wb", "arev:rst-wb", "atom:rst-wb", "atom_revision", nil, nil, &taskWB, "RESTORE_WB_CANARY"),
			purgeTestObjDoc("arev:rst-multi", "arev:rst-multi", "atom:rst-multi", "atom_revision", nil, nil, &taskMulti, "RESTORE_MULTI_SURVIVOR"),
		} {
			if _, err := tx.UpsertSearchDoc(sd); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		t.Fatalf("seed pre-purge backup: %v", err)
	}

	bRes, err := s.QuiesceForBackup(ctx, BackupOptions{
		JobID: "01950000-0000-7000-8000-000000000999",
		NowUS: 2000,
	})
	if err != nil {
		t.Fatalf("QuiesceForBackup: %v", err)
	}
	extBackup := filepath.Join(parent, "backup-pre-purge")
	if err := copyOptionalPrivateSubtree(bRes.BackupDir, extBackup); err != nil {
		t.Fatalf("copy backup: %v", err)
	}

	// Purge R1 on live DB after backup.
	if _, err := s.PurgeRepository(ctx, PurgeRepositoryRequest{
		RepositoryID: repoR1,
		RecordedAtUS: 5000,
	}); err != nil {
		t.Fatalf("PurgeRepository(R1): %v", err)
	}
	if err := s.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}

	// Restore pre-purge backup: anti-resurrection MUST re-erase taskSM & taskWB.
	if _, err := RestoreOffline(ctx, RestoreOfflineOptions{
		DataDir:   dataDir,
		BackupDir: extBackup,
		JobID:     "restore-anti-resurrect-1",
	}); err != nil {
		t.Fatalf("RestoreOffline: %v", err)
	}

	restored, err := Open(dataDir)
	if err != nil {
		t.Fatalf("reopen restored store: %v", err)
	}
	defer restored.Close()

	if err := restored.WithReadTx(ctx, func(rx *ReadTx) error {
		assertForeignKeyCheckClean(t, rx)
		docsCnt, ftsCnt, ok, err := rx.CheckFTSParity()
		if err != nil || !ok || docsCnt != 1 || ftsCnt != 1 {
			t.Fatalf("FTS parity after restore: docs=%d fts=%d ok=%v err=%v", docsCnt, ftsCnt, ok, err)
		}
		assertSQLCount(t, rx, 0, `SELECT COUNT(*) FROM work_bindings`)
		assertSQLCount(t, rx, 0, `SELECT COUNT(*) FROM tasks WHERE task_id IN (?, ?)`, taskSM, taskWB)
		assertSQLCount(t, rx, 0, `SELECT COUNT(*) FROM atoms WHERE atom_id IN ('atom:rst-sm', 'atom:rst-wb')`)
		for _, canary := range []string{"RESTORE_SM_CANARY", "RESTORE_WB_CANARY"} {
			hits, err := rx.SearchFTS(FTSSearchRequest{Query: canary, Limit: 10})
			if err != nil || len(hits) != 0 {
				t.Fatalf("resurrected canary %q in SearchFTS: len=%d err=%v", canary, len(hits), err)
			}
		}
		if _, err := rx.GetCurrentTask(taskMulti); err != nil {
			t.Fatalf("multi-repo task missing after restore: %v", err)
		}
		if _, err := rx.GetCurrentAtom("atom:rst-multi"); err != nil {
			t.Fatalf("multi-repo atom missing after restore: %v", err)
		}
		hits, err := rx.SearchFTS(FTSSearchRequest{Query: "RESTORE_MULTI_SURVIVOR", Limit: 10})
		if err != nil || len(hits) != 1 {
			t.Fatalf("expected multi-repo survivor after restore, got len=%d err=%v", len(hits), err)
		}
		return nil
	}); err != nil {
		t.Fatalf("verify restored store: %v", err)
	}
}
