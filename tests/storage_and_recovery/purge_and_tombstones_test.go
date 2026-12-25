//go:build linux

package storage_and_recovery_test

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"evertrace/internal/model"
	"evertrace/internal/store"
	"evertrace/internal/testkit"
	"evertrace/internal/vector"
)

func TestHardPurgeForgetCascadeSharedSourceAndZeroResidualVectors(t *testing.T) {
	t.Parallel()
	env := testkit.NewEnv(t)

	vecIdx := vector.NewIndex()
	st, err := store.OpenWriter(env.DataDir, store.WithVectorIndex(vecIdx))
	if err != nil {
		t.Fatalf("OpenWriter: %v", err)
	}

	atomForget := model.NewAtomID().String()
	atomForgetRev := model.NewRevisionID().String()
	atomKeep := model.NewAtomID().String()
	atomKeepRev := model.NewRevisionID().String()
	procGlobal := model.NewProcedureID().String()
	procGlobalRev := model.NewRevisionID().String()
	contractRev := model.NewRevisionID().String()
	propID := model.NewRevisionProposalID().String()
	propRev := model.NewRevisionID().String()
	needID := model.NewRecallNeedID().String()
	hashShared := strings.Repeat("a", 64)
	hashExclusive := strings.Repeat("b", 64)

	if err := st.WithWriteTx(context.Background(), func(tx *store.Tx) error {
		// Shared and exclusive source records.
		for _, sr := range []store.SourceRecord{
			{
				SourceObservationID: "obs:shared-1", SourceReceiptID: "src:shared-1",
				SourceInstanceID: "si:1", SourceRevision: "r1", SourceRecordIdentity: "k1",
				SourceSessionRef: "sess:1", SourceKind: "codex", ObservationRole: "message",
				ArchiveMode: "external_indexed", SourceSequence: 1, CasRef: "cas:1",
				EventTimeUS: 100, RecordedAtUS: 100, SuppressionRefHash: &hashShared,
				ReceiptJSON: `{}`, ObservationJSON: `{}`,
			},
			{
				SourceObservationID: "obs:excl-1", SourceReceiptID: "src:excl-1",
				SourceInstanceID: "si:1", SourceRevision: "r1", SourceRecordIdentity: "k2",
				SourceSessionRef: "sess:1", SourceKind: "codex", ObservationRole: "message",
				ArchiveMode: "external_indexed", SourceSequence: 2, CasRef: "cas:2",
				EventTimeUS: 101, RecordedAtUS: 101, SuppressionRefHash: &hashExclusive,
				ReceiptJSON: `{}`, ObservationJSON: `{}`,
			},
		} {
			if err := tx.UpsertSourceRecord(sr); err != nil {
				return err
			}
		}

		// Two atoms: atomForget (to be forgotten) and atomKeep (surviving, shares obs:shared-1).
		if err := tx.UpsertAtom(store.Atom{
			RevisionID: atomForgetRev, AtomID: atomForget, IsCurrent: true,
			Kind: "fact", ScopeKind: "global", LifecycleStatus: "active",
			EpistemicStatus: "supported", Authority: "user_explicit",
			Subject: "s", Predicate: "p", Text: "atom to forget hard purge cascade",
			CreatedAtUS: 100, OccurredAtUS: 100, IngestedAtUS: 100, PayloadJSON: `{}`,
		}); err != nil {
			return err
		}
		if err := tx.UpsertAtom(store.Atom{
			RevisionID: atomKeepRev, AtomID: atomKeep, IsCurrent: true,
			Kind: "fact", ScopeKind: "global", LifecycleStatus: "active",
			EpistemicStatus: "supported", Authority: "user_explicit",
			Subject: "s", Predicate: "p", Text: "surviving sibling atom",
			CreatedAtUS: 101, OccurredAtUS: 101, IngestedAtUS: 101, PayloadJSON: `{}`,
		}); err != nil {
			return err
		}

		// Relations, vitality, negative pair, proposal + audit, recall trigger + need.
		for _, rel := range []store.Relation{
			{RelationKind: "atom_from_source_observation", SourceID: atomForgetRev, TargetID: "obs:shared-1"},
			{RelationKind: "atom_from_source_observation", SourceID: atomForgetRev, TargetID: "obs:excl-1"},
			{RelationKind: "atom_from_source_observation", SourceID: atomKeepRev, TargetID: "obs:shared-1"},
		} {
			if err := tx.UpsertRelation(rel); err != nil {
				return err
			}
		}
		if err := tx.UpsertMemoryVitality(store.MemoryVitality{
			ObjectKind: "atom", ObjectID: atomForget, State: "active",
			StrongUseCount: 5, FadeMultiplierBPS: 10000, UpdatedAtUS: 200,
		}); err != nil {
			return err
		}
		if err := tx.UpsertNegativePair("global", atomForget, atomForgetRev, atomKeep, atomKeepRev, 200); err != nil {
			return err
		}
		if err := tx.UpsertProposal(store.Proposal{
			ProposalRevisionID: propRev, ProposalID: propID, IsCurrent: true,
			TargetKind: "atom", TargetID: &atomForget, BaseRevisionID: &atomForgetRev,
			Operation: "replace", Status: "pending", CreatedBy: "agent",
			ScopeKind: strPtr("global"), CreatedAtUS: 150, OccurredAtUS: 150, IngestedAtUS: 150,
			PayloadJSON: `{}`,
		}); err != nil {
			return err
		}
		if _, err := tx.RecordProposalAudit(propID, propRev, 1, 1, 160); err != nil {
			return err
		}
		if err := tx.UpsertRecallTrigger(store.RecallTrigger{
			ContractID: "trig:1", SourceRevisionID: atomForgetRev,
			SourceWatermark: 1, PayloadJSON: `{}`,
		}); err != nil {
			return err
		}
		if err := tx.UpsertRecallNeed(store.RecallNeed{
			RecallNeedID: needID, RevisionID: atomForgetRev,
			SessionID: "sess:1", ExecutionLaneID: model.NewExecutionLaneID().String(),
			TaskID: model.NewTaskID().String(), WorkstreamID: model.NewWorkstreamID().String(),
			EpisodeRevisionID: model.NewRevisionID().String(),
			ObligationState: "active", DeliveryState: "pending", AgentResponse: "none",
			PayloadJSON: `{}`,
		}); err != nil {
			return err
		}

		// Surviving Global Procedure depending on atomForgetRev via Global SupportContract.
		if err := tx.UpsertProcedure(store.Procedure{
			RevisionID: procGlobalRev, ProcedureID: procGlobal, IsCurrent: true,
			ScopeKind: "global", PublicationState: "active_stable",
			SupportState: strPtr("valid"), Title: "Global Deploy", Summary: "S",
			CreatedAtUS: 100, OccurredAtUS: 100, IngestedAtUS: 100, PayloadJSON: `{}`,
		}); err != nil {
			return err
		}
		if err := tx.UpsertSupportContract(store.SupportContract{
			SupportContractRevisionID: contractRev,
			SuccessorRef:              procGlobalRev,
			DependencyGeneration:      1,
			ValidationState:           strPtr("valid"),
			ContractJSON:              `{"supporting_atom_revisions":["` + atomForgetRev + `"]}`,
		}); err != nil {
			return err
		}
		if err := tx.UpsertRelation(store.Relation{
			RelationKind: "support_contract_supports_revision",
			SourceID:     contractRev,
			TargetID:     atomForgetRev,
		}); err != nil {
			return err
		}

		// Search docs + vectors.
		for _, sd := range []store.SearchDoc{
			{DocID: atomForgetRev, RowVariant: "object", SourceRef: &atomForget, ObjectKind: strPtr("atom_revision"), Currentness: strPtr("current"), Lifecycle: strPtr("active"), InstructionAuthority: "none", Text: "atom to forget hard purge cascade"},
			{DocID: atomKeepRev, RowVariant: "object", SourceRef: &atomKeep, ObjectKind: strPtr("atom_revision"), Currentness: strPtr("current"), Lifecycle: strPtr("active"), InstructionAuthority: "none", Text: "surviving sibling atom"},
		} {
			if _, err := tx.UpsertSearchDoc(sd); err != nil {
				return err
			}
		}
		return tx.UpsertVectors("emb-m1", 4, []vector.UpsertEntry{
			{DocID: atomForgetRev, ContentHash: "hf", ObjectKind: "atom_revision", Embedding: []float32{1, 0, 0, 0}},
			{DocID: atomKeepRev, ContentHash: "hk", ObjectKind: "atom_revision", Embedding: []float32{0, 1, 0, 0}},
		}, 1000)
	}); err != nil {
		t.Fatalf("seed forget cascade: %v", err)
	}

	// Execute hard ForgetObject.
	res, err := st.ForgetObject(context.Background(), store.ForgetObjectRequest{
		TargetKind:   "atom",
		TargetID:     atomForget,
		Guards:       testGuards(2),
		RecordedAtUS: 5000,
	})
	if err != nil {
		t.Fatalf("ForgetObject: %v", err)
	}
	if res.SharedSourceCount != 1 || len(res.SuppressedRefHashes) != 1 || res.SuppressedRefHashes[0] != hashExclusive {
		t.Fatalf("shared/exclusive suppression mismatch: %+v", res)
	}
	if len(res.CascadedContracts) != 1 || res.CascadedContracts[0] != contractRev {
		t.Fatalf("expected contract cascade on %s, got %+v", contractRev, res.CascadedContracts)
	}
	if len(res.CascadedProcedures) != 1 || res.CascadedProcedures[0] != procGlobal {
		t.Fatalf("expected procedure cascade on %s, got %+v", procGlobal, res.CascadedProcedures)
	}

	// Verify live state (zero residual rows/vectors, downstream review_hold + resume_state).
	verifyForgetState := func(s *store.Store) {
		t.Helper()
		if err := s.WithReadTx(context.Background(), func(rx *store.ReadTx) error {
			if _, err := rx.GetCurrentAtom(atomForget); !errors.Is(err, store.ErrNotFound) {
				t.Fatalf("forgotten atom still found: %v", err)
			}
			if _, err := rx.GetCurrentAtom(atomKeep); err != nil {
				t.Fatalf("surviving atom missing: %v", err)
			}
			for _, tblCheck := range []struct {
				name, sql string
				arg       string
			}{
				{"memory_vitality", `SELECT COUNT(*) FROM memory_vitality WHERE object_id=?`, atomForget},
				{"negative_pairs", `SELECT COUNT(*) FROM deep_dream_negative_pairs WHERE left_id=? OR right_id=?`, atomForget},
				{"proposals", `SELECT COUNT(*) FROM proposals WHERE proposal_id=?`, propID},
				{"proposal_audits", `SELECT COUNT(*) FROM proposal_audits WHERE proposal_id=?`, propID},
				{"recall_triggers", `SELECT COUNT(*) FROM recall_triggers WHERE source_revision_id=?`, atomForgetRev},
				{"recall_needs", `SELECT COUNT(*) FROM recall_needs WHERE recall_need_id=?`, needID},
				{"search_vectors", `SELECT COUNT(*) FROM search_vectors WHERE doc_id=?`, atomForgetRev},
			} {
				var cnt int64
				if tblCheck.name == "negative_pairs" {
					cnt = countTableRows(t, rx.Conn(), tblCheck.sql, tblCheck.arg, tblCheck.arg)
				} else {
					cnt = countTableRows(t, rx.Conn(), tblCheck.sql, tblCheck.arg)
				}
				if cnt != 0 {
					t.Fatalf("%s leaked %d row(s) after ForgetObject", tblCheck.name, cnt)
				}
			}

			// Shared hash MUST NOT be suppressed; exclusive hash MUST be suppressed.
			if cnt := countTableRows(t, rx.Conn(), `SELECT COUNT(*) FROM suppression_hashes WHERE ref_hash=?`, hashShared); cnt != 0 {
				t.Fatalf("shared suppression hash was wrongly suppressed")
			}
			if cnt := countTableRows(t, rx.Conn(), `SELECT COUNT(*) FROM suppression_hashes WHERE ref_hash=?`, hashExclusive); cnt != 1 {
				t.Fatalf("exclusive suppression hash missing")
			}

			// Downstream contract & global procedure cascaded cleanly.
			sc, err := rx.GetSupportContract(contractRev)
			if err != nil || sc.ValidationState == nil || *sc.ValidationState != "revalidation_pending" || sc.DependencyGeneration != 2 {
				t.Fatalf("unexpected support_contract after cascade: %+v err=%v", sc, err)
			}
			proc, err := rx.GetCurrentProcedure(procGlobal)
			if err != nil || proc.PublicationState != "review_hold" {
				t.Fatalf("expected global procedure in review_hold, got %+v err=%v", proc, err)
			}
			if cnt := countTableRows(t, rx.Conn(), `SELECT COUNT(*) FROM procedure_state_events WHERE procedure_revision_id=? AND to_state='review_hold' AND resume_state='active_stable' AND is_current=1`, procGlobalRev); cnt != 1 {
				t.Fatalf("expected review_hold state event preserving resume_state=active_stable, cnt=%d", cnt)
			}

			// Vector search returns ONLY surviving atomKeepRev (zero residual vectors!).
			hits, err := rx.SearchVectors(context.Background(), "emb-m1", []float32{1, 1, 0, 0}, vector.ScopeFilter{}, 10)
			if err != nil {
				t.Fatalf("SearchVectors: %v", err)
			}
			if len(hits) != 1 || hits[0].DocID != atomKeepRev {
				t.Fatalf("expected only surviving vector %s, got %+v", atomKeepRev, hits)
			}

			docs, fts, ok, err := rx.CheckFTSParity()
			if err != nil || !ok || docs != 1 || fts != 1 {
				t.Fatalf("FTS parity mismatch: docs=%d fts=%d ok=%v err=%v", docs, fts, ok, err)
			}
			return nil
		}); err != nil {
			t.Fatalf("verifyForgetState: %v", err)
		}
	}

	verifyForgetState(st)
	if err := st.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	_ = vecIdx.Close()

	// Reopen offline with fresh SQ8Index -> zero residual vectors persist across reopen!
	vecIdx2 := vector.NewIndex()
	defer vecIdx2.Close()
	st2, err := store.OpenWriter(env.DataDir, store.WithVectorIndex(vecIdx2))
	if err != nil {
		t.Fatalf("reopen store: %v", err)
	}
	defer st2.Close()
	verifyForgetState(st2)
}

func TestHardPurgeRepositoryClosureAndUnifiedVitalitySurvivesDBCopy(t *testing.T) {
	t.Parallel()
	env := testkit.NewEnv(t)

	vecIdx := vector.NewIndex()
	st, err := store.OpenWriter(env.DataDir, store.WithVectorIndex(vecIdx))
	if err != nil {
		t.Fatalf("OpenWriter: %v", err)
	}

	repoPurge := model.NewRepositoryID().String()
	repoKeep := model.NewRepositoryID().String()
	wtPurge := model.NewWorktreeID().String()
	wtKeep := model.NewWorktreeID().String()
	atomPurge := model.NewAtomID().String()
	atomPurgeRev := model.NewRevisionID().String()
	atomKeep := model.NewAtomID().String()
	atomKeepRev := model.NewRevisionID().String()
	epPurge := model.NewWorkEpisodeID().String()
	epPurgeRev := model.NewRevisionID().String()
	taskPurge := model.NewTaskID().String()
	wsPurge := model.NewWorkstreamID().String()

	if err := st.WithWriteTx(context.Background(), func(tx *store.Tx) error {
		for _, r := range []store.Repository{
			{RepositoryID: repoPurge, RepositoryRevision: 1, ObjectFormat: "sha1", CommonDirDev: 1, CommonDirIno: 201, CurrentPath: "/tmp/purge-r1", RecordedAtUS: 100, PayloadJSON: `{}`},
			{RepositoryID: repoKeep, RepositoryRevision: 1, ObjectFormat: "sha1", CommonDirDev: 1, CommonDirIno: 202, CurrentPath: "/tmp/keep-r2", RecordedAtUS: 100, PayloadJSON: `{}`},
		} {
			if err := tx.UpsertRepository(r); err != nil {
				return err
			}
		}
		for _, wt := range []store.Worktree{
			{WorktreeID: wtPurge, WorktreeRevision: 1, IsCurrent: true, RepositoryID: repoPurge, Kind: "main", Lifecycle: "active", CurrentPath: strPtr("/tmp/purge-r1"), RecordedAtUS: 100, PayloadJSON: `{}`},
			{WorktreeID: wtKeep, WorktreeRevision: 1, IsCurrent: true, RepositoryID: repoKeep, Kind: "main", Lifecycle: "active", CurrentPath: strPtr("/tmp/keep-r2"), RecordedAtUS: 100, PayloadJSON: `{}`},
		} {
			if err := tx.UpsertWorktree(wt); err != nil {
				return err
			}
		}
		if err := tx.UpsertSession(store.Session{
			SourceKey: "codex:purge-sess", SessionID: "sess-purge-1", SourceInstanceID: strPtr("si:purge-1"),
			Revision: 1, SourcePath: "/tmp/purge.jsonl", SourceFormat: "codex", SourceRevision: "rev1",
			SourceFingerprint: "fp1", MetadataState: "ready", BodyState: "imported",
			WorkspaceResolutionKind: "resolved", ResolvedRepositoryID: &repoPurge, ResolvedWorktreeID: &wtPurge,
			FileSize: 100, FileMtimeUS: 100, UpdatedAtUS: 100, MetadataJSON: `{}`,
		}); err != nil {
			return err
		}
		if err := tx.UpsertTask(store.Task{
			RevisionID: model.NewRevisionID().String(), TaskID: taskPurge, IsCurrent: true,
			Lifecycle: "active", CanonicalGoal: "purge task", CreatedAtUS: 100, OccurredAtUS: 100, IngestedAtUS: 100, PayloadJSON: `{}`,
		}); err != nil {
			return err
		}
		if err := tx.UpsertWorkstream(store.Workstream{
			RevisionID: model.NewRevisionID().String(), WorkstreamID: wsPurge, IsCurrent: true,
			TaskID: taskPurge, RepositoryID: &repoPurge, WorktreeID: &wtPurge, Status: "active", PayloadJSON: `{}`,
		}); err != nil {
			return err
		}
		if err := tx.UpsertWorkEpisode(store.WorkEpisode{
			RevisionID: epPurgeRev, EpisodeID: epPurge, IsCurrent: true,
			TaskID: taskPurge, WorkstreamID: wsPurge, RepositoryID: &repoPurge, WorktreeID: &wtPurge,
			LifecycleStatus: "closed", BoundaryStatus: "closed", SourceWatermark: 10, SemanticWatermark: 10,
			OccurredAtUS: 100, IngestedAtUS: 100, PayloadJSON: `{}`,
		}, "sess-purge-1"); err != nil {
			return err
		}
		for _, a := range []store.Atom{
			{RevisionID: atomPurgeRev, AtomID: atomPurge, IsCurrent: true, Kind: "fact", ScopeKind: "repository", RepositoryID: &repoPurge, LifecycleStatus: "active", EpistemicStatus: "supported", Authority: "agent_inferred", Subject: "s", Predicate: "p", Text: "repo purge atom", CreatedAtUS: 100, OccurredAtUS: 100, IngestedAtUS: 100, PayloadJSON: `{}`},
			{RevisionID: atomKeepRev, AtomID: atomKeep, IsCurrent: true, Kind: "fact", ScopeKind: "repository", RepositoryID: &repoKeep, LifecycleStatus: "active", EpistemicStatus: "supported", Authority: "agent_inferred", Subject: "s", Predicate: "p", Text: "repo keep atom", CreatedAtUS: 100, OccurredAtUS: 100, IngestedAtUS: 100, PayloadJSON: `{}`},
		} {
			if err := tx.UpsertAtom(a); err != nil {
				return err
			}
		}
		if err := tx.UpsertMemoryVitality(store.MemoryVitality{
			ObjectKind: "atom", ObjectID: atomKeep, State: "fading",
			StrongUseCount: 7, WeakStreak: 2, FadeMultiplierBPS: 8500, UpdatedAtUS: 500,
		}); err != nil {
			return err
		}
		for _, sd := range []store.SearchDoc{
			{DocID: atomPurgeRev, RowVariant: "object", SourceRef: &atomPurge, ObjectKind: strPtr("atom_revision"), Currentness: strPtr("current"), Lifecycle: strPtr("active"), InstructionAuthority: "none", RepositoryID: &repoPurge, Text: "repo purge atom"},
			{DocID: atomKeepRev, RowVariant: "object", SourceRef: &atomKeep, ObjectKind: strPtr("atom_revision"), Currentness: strPtr("current"), Lifecycle: strPtr("active"), InstructionAuthority: "none", RepositoryID: &repoKeep, Text: "repo keep atom"},
		} {
			if _, err := tx.UpsertSearchDoc(sd); err != nil {
				return err
			}
		}
		return tx.UpsertVectors("emb-m2", 4, []vector.UpsertEntry{
			{DocID: atomPurgeRev, ContentHash: "hp", ObjectKind: "atom_revision", RepoID: repoPurge, Embedding: []float32{1, 0, 0, 0}},
			{DocID: atomKeepRev, ContentHash: "hk", ObjectKind: "atom_revision", RepoID: repoKeep, Embedding: []float32{0, 1, 0, 0}},
		}, 1000)
	}); err != nil {
		t.Fatalf("seed repo purge: %v", err)
	}

	purgeRes, err := st.PurgeRepository(context.Background(), store.PurgeRepositoryRequest{
		RepositoryID: repoPurge,
		RecordedAtUS: 6000,
	})
	if err != nil {
		t.Fatalf("PurgeRepository: %v", err)
	}
	if purgeRes.Stage != "purged" || purgeRes.DeletedSearchDocs != 1 {
		t.Fatalf("unexpected PurgeRepositoryResult: %+v", purgeRes)
	}

	if err := st.WithReadTx(context.Background(), func(rx *store.ReadTx) error {
		if _, err := rx.GetRepository(repoPurge); !errors.Is(err, store.ErrNotFound) {
			t.Fatalf("purged repo still present: %v", err)
		}
		if cnt := countTableRows(t, rx.Conn(), `SELECT COUNT(*) FROM worktrees WHERE repository_id=?`, repoPurge); cnt != 0 {
			t.Fatalf("purged worktrees leaked: %d", cnt)
		}
		if cnt := countTableRows(t, rx.Conn(), `SELECT COUNT(*) FROM sessions WHERE resolved_repository_id=?`, repoPurge); cnt != 0 {
			t.Fatalf("purged sessions leaked: %d", cnt)
		}
		if cnt := countTableRows(t, rx.Conn(), `SELECT COUNT(*) FROM work_episodes WHERE repository_id=?`, repoPurge); cnt != 0 {
			t.Fatalf("purged episodes leaked: %d", cnt)
		}
		if cnt := countTableRows(t, rx.Conn(), `SELECT COUNT(*) FROM search_vectors WHERE doc_id=?`, atomPurgeRev); cnt != 0 {
			t.Fatalf("purged vector leaked: %d", cnt)
		}
		if cnt := countTableRows(t, rx.Conn(), `SELECT COUNT(*) FROM scope_purges WHERE repository_id=? AND stage='purged'`, repoPurge); cnt != 1 {
			t.Fatalf("scope_purges tombstone missing: %d", cnt)
		}
		hits, err := rx.SearchVectors(context.Background(), "emb-m2", []float32{1, 1, 0, 0}, vector.ScopeFilter{}, 10)
		if err != nil || len(hits) != 1 || hits[0].DocID != atomKeepRev {
			t.Fatalf("expected only repoKeep vector, got hits=%+v err=%v", hits, err)
		}
		return nil
	}); err != nil {
		t.Fatalf("verify purge: %v", err)
	}

	// Verify T-16: unified memory_vitality survives copying evertrace.sqlite to a
	// completely new directory / inode (no separate vitality.sqlite dev/ino wipe!).
	bkpRes, err := st.CreateBackup(context.Background(), store.BackupOptions{JobID: "vitality-copy"})
	if err != nil {
		t.Fatalf("CreateBackup for copy test: %v", err)
	}
	_ = st.Close()
	_ = vecIdx.Close()

	envCopy := testkit.NewEnv(t)
	srcDBBytes, err := os.ReadFile(filepath.Join(bkpRes.BackupDir, "store", "evertrace.sqlite"))
	if err != nil {
		t.Fatalf("read backup db: %v", err)
	}
	testkit.WriteFile600(t, filepath.Join(envCopy.StoreDir, "evertrace.sqlite"), srcDBBytes)

	stCopy, err := store.OpenWriter(envCopy.DataDir)
	if err != nil {
		t.Fatalf("open copied store at new inode: %v", err)
	}
	defer stCopy.Close()

	if err := stCopy.WithReadTx(context.Background(), func(rx *store.ReadTx) error {
		mv, err := rx.GetMemoryVitality("atom", atomKeep)
		if err != nil {
			t.Fatalf("GetMemoryVitality after DB copy to new inode: %v", err)
		}
		if mv.State != "fading" || mv.StrongUseCount != 7 || mv.WeakStreak != 2 || mv.FadeMultiplierBPS != 8500 {
			t.Fatalf("unified vitality mutated or wiped across inode copy: %+v", mv)
		}
		return nil
	}); err != nil {
		t.Fatalf("read copied vitality: %v", err)
	}
}
