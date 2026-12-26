package store

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
)

func TestAll15PaginatedListQueriesAndCRUD(t *testing.T) {
	s := openTestStore(t)

	var cfgHash1, cfgHash2 [32]byte
	cfgHash1[0] = 0x11
	cfgHash2[0] = 0x22

	// Seed rich fixture covering every table & every sort order tie-break.
	if err := s.WithWriteTx(context.Background(), func(tx *Tx) error {
		// Repositories (#15a)
		for _, rid := range []string{"repo:01950000-0000-7000-8000-000000000001", "repo:01950000-0000-7000-8000-000000000002"} {
			if err := tx.UpsertRepository(Repository{
				RepositoryID: rid, RepositoryRevision: 1, ObjectFormat: "sha1",
				CommonDirDev: 1, CommonDirIno: 1, CurrentPath: "/p/" + rid,
				RecordedAtUS: 1000, PayloadJSON: `{}`,
			}); err != nil {
				return err
			}
		}
		// Worktrees (#15b)
		for _, wt := range []Worktree{
			{WorktreeID: "wt:01950000-0000-7000-8000-000000000001", WorktreeRevision: 1, IsCurrent: true, RepositoryID: "repo:01950000-0000-7000-8000-000000000001", Kind: "main", Lifecycle: "active", RecordedAtUS: 1000, UpdatedSeq: 10, PayloadJSON: `{}`},
			{WorktreeID: "wt:01950000-0000-7000-8000-000000000002", WorktreeRevision: 1, IsCurrent: true, RepositoryID: "repo:01950000-0000-7000-8000-000000000001", Kind: "linked", Lifecycle: "active", RecordedAtUS: 1001, UpdatedSeq: 20, PayloadJSON: `{}`},
		} {
			if err := tx.UpsertWorktree(wt); err != nil {
				return err
			}
		}
		// Capability inventories (#15c): 10 rows -> default LIMIT 8 returns newest 8 by (recorded_at_us DESC, job_id DESC).
		for i := range 10 {
			if err := tx.UpsertCapabilityInventory(CapabilityInventory{
				JobID: fmt.Sprintf("job-inv-%02d", i), RepositoryID: "repo:01950000-0000-7000-8000-000000000001",
				WorktreeID: "wt:01950000-0000-7000-8000-000000000001", Cwd: "/p",
				RepositoryRevision: 1, SnapshotCasRef: "cas:abc",
				RecordedAtUS: int64(1000 + i), PayloadJSON: `{}`,
			}); err != nil {
				return err
			}
		}
		// Tasks (#3 Scopes)
		if err := tx.UpsertTask(Task{
			RevisionID: "trev-1", TaskID: "task:01950000-0000-7000-8000-000000000001", IsCurrent: true,
			Lifecycle: "active", CanonicalGoal: "goal", CreatedAtUS: 100, OccurredAtUS: 100, IngestedAtUS: 100, UpdatedSeq: 15, PayloadJSON: `{}`,
		}); err != nil {
			return err
		}
		if err := tx.UpsertWorkstream(Workstream{
			RevisionID: "wsrev-1", WorkstreamID: "ws:1", IsCurrent: true,
			TaskID: "task:01950000-0000-7000-8000-000000000001", RepositoryID: strPtr("repo:01950000-0000-7000-8000-000000000001"),
			Status: "active", PayloadJSON: `{}`,
		}); err != nil {
			return err
		}

		// Sessions (#8 Source Catalog): test updated_at_us DESC + source_key ASC tie, source_missing, is_subagent, prefix.
		sessions := []Session{
			{SourceKey: "src-a", SessionID: "abcd1111-sess", SourceInstanceID: strPtr("inst-1"), Revision: 1, SourcePath: "/s/a", SourceFormat: "codex", SourceRevision: "rev-cur", SourceFingerprint: "fp1", MetadataState: "ready", BodyState: "imported", WorkspaceResolutionKind: "resolved", EndedAtUS: int64Ptr(500), UpdatedAtUS: 500, MetadataJSON: `{}`},
			{SourceKey: "src-b", SessionID: "abcd2222-sess", SourceInstanceID: strPtr("inst-2"), Revision: 1, SourcePath: "/s/b", SourceFormat: "pi", SourceRevision: "r1", SourceFingerprint: "fp2", MetadataState: "ready", BodyState: "unimported", WorkspaceResolutionKind: "resolved", EndedAtUS: int64Ptr(500), UpdatedAtUS: 500, MetadataJSON: `{}`},
			{SourceKey: "src-c", SessionID: "wxyz3333-sess", SourceInstanceID: strPtr("inst-3"), Revision: 1, SourcePath: "/s/c", SourceFormat: "agy", SourceRevision: "r1", SourceFingerprint: "fp3", MetadataState: "ready", BodyState: "imported", WorkspaceResolutionKind: "resolved", EndedAtUS: int64Ptr(900), UpdatedAtUS: 900, MetadataJSON: `{}`},
			{SourceKey: "src-sub", SessionID: "subagent-sess", SourceInstanceID: strPtr("inst-sub"), Revision: 1, SourcePath: "/s/sub", SourceFormat: "pi", SourceRevision: "r1", SourceFingerprint: "fp4", IsSubagent: true, MetadataState: "ready", BodyState: "imported", WorkspaceResolutionKind: "resolved", EndedAtUS: int64Ptr(1200), UpdatedAtUS: 1200, MetadataJSON: `{}`},
			{SourceKey: "src-missing", SessionID: "missing-sess", SourceInstanceID: strPtr("inst-miss"), Revision: 1, SourcePath: "/s/miss", SourceFormat: "codex", SourceRevision: "r1", SourceFingerprint: "fp5", SourceMissing: true, MetadataState: "ready", BodyState: "imported", WorkspaceResolutionKind: "resolved", EndedAtUS: int64Ptr(1500), UpdatedAtUS: 1500, MetadataJSON: `{}`},
		}
		for _, sess := range sessions {
			if err := tx.UpsertSession(sess); err != nil {
				return err
			}
		}

		// Source watermarks (#9 Source Archive Revisions): current revision rev-cur has LOWER admission_seq
		// than non-current rev-old-high, yet MUST still sort FIRST (is_current DESC)!
		for _, wm := range []SourceWatermark{
			{SourceInstanceID: "inst-1", SourceRevision: "rev-cur", AdmissionSeq: 10, SourceSequence: 5},
			{SourceInstanceID: "inst-1", SourceRevision: "rev-newer-noncur", AdmissionSeq: 99, SourceSequence: 50},
			{SourceInstanceID: "inst-1", SourceRevision: "rev-older-noncur", AdmissionSeq: 20, SourceSequence: 10},
		} {
			if err := tx.UpsertSourceWatermark(wm); err != nil {
				return err
			}
		}

		// Source records (#10 Source Archive Records & #14 Passive Source Recent & #11 pending_uncut_count).
		for _, rec := range []SourceRecord{
			{SourceObservationID: "obs:1", SourceReceiptID: "src:b", SourceInstanceID: "inst-1", SourceRevision: "rev-cur", SourceRecordIdentity: "id1", SourceSessionRef: "abcd1111-sess", SourceKind: "codex", ObservationRole: "message", ArchiveMode: "external_indexed", SourceSequence: 2, CasRef: "cas:1", EventTimeUS: 200, RecordedAtUS: 200, UpdatedSeq: 30, ReceiptJSON: `{}`, ObservationJSON: `{}`},
			{SourceObservationID: "obs:2", SourceReceiptID: "src:a", SourceInstanceID: "inst-1", SourceRevision: "rev-cur", SourceRecordIdentity: "id2", SourceSessionRef: "abcd1111-sess", SourceKind: "codex", ObservationRole: "message", ArchiveMode: "external_indexed", SourceSequence: 2, CasRef: "cas:2", EventTimeUS: 200, RecordedAtUS: 200, UpdatedSeq: 31, ReceiptJSON: `{}`, ObservationJSON: `{}`},
			{SourceObservationID: "obs:3", SourceReceiptID: "src:c", SourceInstanceID: "inst-1", SourceRevision: "rev-cur", SourceRecordIdentity: "id3", SourceSessionRef: "abcd1111-sess", SourceKind: "codex", ObservationRole: "message", ArchiveMode: "external_indexed", SourceSequence: 1, CasRef: "cas:3", EventTimeUS: 100, RecordedAtUS: 100, UpdatedSeq: 29, ReceiptJSON: `{}`, ObservationJSON: `{}`},
			{SourceObservationID: "obs:uncut", SourceReceiptID: "src:uncut", SourceInstanceID: "inst-1", SourceRevision: "rev-cur", SourceRecordIdentity: "id4", SourceSessionRef: "abcd1111-sess", SourceKind: "codex", ObservationRole: "message", ArchiveMode: "external_indexed", SourceSequence: 50, CasRef: "cas:4", EventTimeUS: 500, RecordedAtUS: 500, UpdatedSeq: 32, ReceiptJSON: `{}`, ObservationJSON: `{}`},
		} {
			if err := tx.UpsertSourceRecord(rec); err != nil {
				return err
			}
		}

		// Work episodes (#11 Session Episodes & #5b Overview Work) + DerivationRuns.
		bigPayload := `{"body":"` + strings.Repeat("x", 150*1024) + `"}`
		for _, ep := range []WorkEpisode{
			{RevisionID: "eprev-1", EpisodeID: "ep:1", IsCurrent: true, TaskID: "task:01950000-0000-7000-8000-000000000001", WorkstreamID: "ws:1", LifecycleStatus: "closed", BoundaryStatus: "closed", SourceWatermark: 10, SemanticWatermark: 10, HasOpenLoops: true, OpenLoopCount: 2, Actionable: true, OccurredAtUS: 1000, IngestedAtUS: 1000, UpdatedSeq: 40, PayloadJSON: bigPayload},
			{RevisionID: "eprev-2", EpisodeID: "ep:2", IsCurrent: true, TaskID: "task:01950000-0000-7000-8000-000000000001", WorkstreamID: "ws:1", LifecycleStatus: "open", BoundaryStatus: "open", SourceWatermark: 20, SemanticWatermark: 10, HasOpenLoops: false, OpenLoopCount: 0, Actionable: false, OccurredAtUS: 2000, IngestedAtUS: 2000, UpdatedSeq: 50, PayloadJSON: bigPayload},
		} {
			if err := tx.UpsertWorkEpisode(ep, "abcd1111-sess"); err != nil {
				return err
			}
		}
		if err := tx.UpsertDerivationRun(DerivationRun{DerivationRunID: "srun:1", EpisodeID: strPtr("ep:1"), ToWatermark: 10, Status: "succeeded", CreatedAtUS: 100, UsageJSON: `{}`, PayloadJSON: `{}`}); err != nil {
			return err
		}
		if err := tx.UpsertDerivationRun(DerivationRun{DerivationRunID: "srun:2", EpisodeID: strPtr("ep:1"), ToWatermark: 10, Status: "succeeded", CreatedAtUS: 200, UsageJSON: `{}`, PayloadJSON: `{}`}); err != nil {
			return err
		}

		// Resumed attempt excluded from Inbox (#2), non-resumed attempt included.
		if err := tx.UpsertWorkAttempt(WorkAttempt{RevisionID: "attrev-1", AttemptID: "att:1", IsCurrent: true, TaskID: "task:01950000-0000-7000-8000-000000000001", WorkstreamID: "ws:1", LifecycleStatus: "failed", Actionable: true, UpdatedSeq: 60, PayloadJSON: `{}`}); err != nil {
			return err
		}
		if err := tx.UpsertWorkAttempt(WorkAttempt{RevisionID: "attrev-2", AttemptID: "att:2", IsCurrent: true, TaskID: "task:01950000-0000-7000-8000-000000000001", WorkstreamID: "ws:1", ResumesFromAttemptID: strPtr("att:1"), LifecycleStatus: "active", Actionable: true, UpdatedSeq: 61, PayloadJSON: `{}`}); err != nil {
			return err
		}

		// Semantic digests, atoms (with history for #7 Revisions), procedures + usages (#13), proposals (#12 AutoAccept & #2 Inbox).
		if err := tx.UpsertSemanticDigest(SemanticDigest{SemanticDigestID: "sdig:1", EpisodeID: strPtr("ep:1"), Status: "llm_enriched", TriggerKind: "episode_finalization", FromWatermark: 1, ToWatermark: 10, CreatedAtUS: 100, OccurredAtUS: 100, IngestedAtUS: 100, UpdatedSeq: 70, PayloadJSON: `{}`}); err != nil {
			return err
		}
		if err := tx.UpsertAtom(Atom{RevisionID: "arev-old", AtomID: "atom:1", IsCurrent: false, Kind: "fact", ScopeKind: "global", LifecycleStatus: "superseded", EpistemicStatus: "supported", Authority: "user_explicit", Subject: "s", Predicate: "p", Text: "old", CreatedAtUS: 100, OccurredAtUS: 9000, IngestedAtUS: 100, UpdatedSeq: 10, PayloadJSON: `{}`}); err != nil {
			return err
		}
		if err := tx.UpsertAtom(Atom{RevisionID: "arev-cur", AtomID: "atom:1", IsCurrent: true, Kind: "fact", ScopeKind: "global", LifecycleStatus: "active", EpistemicStatus: "supported", Authority: "user_explicit", Subject: "s", Predicate: "p", Text: "cur", CreatedAtUS: 200, OccurredAtUS: 500, IngestedAtUS: 200, UpdatedSeq: 80, PayloadJSON: `{}`}); err != nil {
			return err
		}
		if err := tx.UpsertAtom(Atom{RevisionID: "arev-2", AtomID: "atom:2", IsCurrent: true, Kind: "fact", ScopeKind: "repository", RepositoryID: strPtr("repo:01950000-0000-7000-8000-000000000001"), LifecycleStatus: "active", EpistemicStatus: "supported", Authority: "agent_inferred", Subject: "s2", Predicate: "p2", Text: "two", CreatedAtUS: 300, OccurredAtUS: 9999, IngestedAtUS: 300, UpdatedSeq: 75, PayloadJSON: `{}`}); err != nil {
			return err
		}
		if err := tx.UpsertProcedure(Procedure{RevisionID: "prev-1", ProcedureID: "proc:1", IsCurrent: true, ScopeKind: "global", PublicationState: "active_stable", Title: "P1", Summary: "S1", CreatedAtUS: 250, OccurredAtUS: 250, IngestedAtUS: 250, UpdatedSeq: 85, PayloadJSON: `{}`}); err != nil {
			return err
		}
		for _, urev := range []string{"urev-01", "urev-03", "urev-02"} {
			if err := tx.UpsertProcedureUsage(ProcedureUsage{UsageRevisionID: urev, ProcedureUsageID: "puse:" + urev, ProcedureRevisionID: "prev-1", IsCurrent: true, TaskID: "task:01950000-0000-7000-8000-000000000001", WorkstreamID: "ws:1", OutcomeSupported: "true", PayloadJSON: `{}`}); err != nil {
				return err
			}
		}

		// Proposals: 1 pending (inbox), 2 auto-accepted (#12), 1 web-accepted (must be excluded from #12).
		if err := tx.UpsertProposal(Proposal{ProposalRevisionID: "prop-rev-pend", ProposalID: "proposal:pend", IsCurrent: true, TargetKind: "atom", Operation: "create", Status: "pending", CreatedBy: "synthesis", CreatedAtUS: 300, OccurredAtUS: 300, IngestedAtUS: 300, UpdatedSeq: 90, PayloadJSON: `{}`}); err != nil {
			return err
		}
		if err := tx.UpsertProposal(Proposal{ProposalRevisionID: "prop-rev-auto-1", ProposalID: "proposal:auto1", IsCurrent: true, TargetKind: "atom", Operation: "create", Status: "accepted", CreatedBy: "deep_dream", AcceptanceAuthority: strPtr("deep_dream_descriptive"), CreatedAtUS: 301, OccurredAtUS: 301, IngestedAtUS: 301, UpdatedSeq: 91, PayloadJSON: `{}`}); err != nil {
			return err
		}
		if err := tx.UpsertProposal(Proposal{ProposalRevisionID: "prop-rev-auto-2", ProposalID: "proposal:auto2", IsCurrent: true, TargetKind: "atom", Operation: "create", Status: "accepted", CreatedBy: "core", AcceptanceAuthority: strPtr("core_automatic"), CreatedAtUS: 302, OccurredAtUS: 302, IngestedAtUS: 302, UpdatedSeq: 92, PayloadJSON: `{}`}); err != nil {
			return err
		}
		if err := tx.UpsertProposal(Proposal{ProposalRevisionID: "prop-rev-web", ProposalID: "proposal:web", IsCurrent: true, TargetKind: "atom", Operation: "create", Status: "accepted", CreatedBy: "user", AcceptanceAuthority: strPtr("web_acceptance"), CreatedAtUS: 303, OccurredAtUS: 303, IngestedAtUS: 303, UpdatedSeq: 93, PayloadJSON: `{}`}); err != nil {
			return err
		}

		// Jobs (#1): older job_id updated LAST must rank FIRST! Non-unique idempotency_key across generations!
		for _, j := range []Job{
			{JobID: "job-01-old-updated-last", IdempotencyKey: "idem:shared", Kind: "semantic_synthesis_v1", TargetRevision: "t1", TargetWatermark: 1, TargetGeneration: 1, AlgorithmRevision: "v1", Priority: 10, State: "queued", Attempt: 1, ConfigHash: cfgHash1, BudgetJSON: `{}`, OccurredAtUS: 1000, UpdatedSeq: 500},
			{JobID: "job-02-new-gen-high-prio", IdempotencyKey: "idem:shared", Kind: "semantic_synthesis_v1", TargetRevision: "t1", TargetWatermark: 2, TargetGeneration: 2, AlgorithmRevision: "v1", Priority: 0, State: "queued", Attempt: 1, ConfigHash: cfgHash1, BudgetJSON: `{}`, OccurredAtUS: 2000, UpdatedSeq: 300},
			{JobID: "job-03-mid-prio-other-cfg", IdempotencyKey: "idem:other", Kind: "deep_dream_v1", TargetRevision: "t2", TargetWatermark: 1, TargetGeneration: 1, AlgorithmRevision: "v1", Priority: 2, State: "queued", Attempt: 1, ConfigHash: cfgHash2, BudgetJSON: `{}`, OccurredAtUS: 3000, UpdatedSeq: 400},
		} {
			if err := tx.UpsertJob(j); err != nil {
				return err
			}
		}

		// Governance audit idempotency + RecoveryBundle + WorkCheckpoint/Artifact/Result/Binding.
		replayed, err := tx.InsertGovernanceAuditEvent(GovernanceAuditEvent{AuditID: "aud:1", RequestID: "req:1", Actor: "web_user", Action: "accept", TargetKind: "proposal", TargetID: "proposal:pend", OccurredAtUS: 100, PayloadJSON: `{"ok":true}`})
		if err != nil || replayed {
			return fmt.Errorf("first audit insert: replayed=%v err=%v", replayed, err)
		}
		replayed, err = tx.InsertGovernanceAuditEvent(GovernanceAuditEvent{AuditID: "aud:1b", RequestID: "req:1", Actor: "web_user", Action: "accept", TargetKind: "proposal", TargetID: "proposal:pend", OccurredAtUS: 100, PayloadJSON: `{"ok":true}`})
		if err != nil || !replayed {
			return fmt.Errorf("idempotent audit replay failed: replayed=%v err=%v", replayed, err)
		}
		if _, err := tx.InsertGovernanceAuditEvent(GovernanceAuditEvent{AuditID: "aud:1c", RequestID: "req:1", Actor: "web_user", Action: "reject", TargetKind: "proposal", TargetID: "proposal:pend", OccurredAtUS: 100, PayloadJSON: `{"ok":false}`}); !errors.Is(err, ErrConflict) {
			return fmt.Errorf("expected ErrConflict on mismatched request_id, got %v", err)
		}
		if err := tx.UpsertRecoveryBundle(RecoveryBundle{BundleID: "rec:1", RequestID: "recreq:1", RepositoryID: "repo:01950000-0000-7000-8000-000000000001", WorktreeID: "wt:01950000-0000-7000-8000-000000000001", Status: "pending", CreatedAtUS: 100, MetadataJSON: `{}`}); err != nil {
			return err
		}
		if err := tx.UpsertWorkCheckpoint(WorkCheckpoint{CheckpointKey: "cp:1", EpisodeRevisionID: "eprev-1", PayloadJSON: `{}`}); err != nil {
			return err
		}
		if err := tx.UpsertWorkArtifact(WorkArtifact{RevisionID: "artrev-1", WorkArtifactID: "art:1", IsCurrent: true, PayloadStatus: "inline", CreatedAtUS: 100, PayloadJSON: `{}`}); err != nil {
			return err
		}
		if err := tx.UpsertResultEvidence(ResultEvidence{RevisionID: "resrev-1", ResultEvidenceID: "result:1", IsCurrent: true, AttemptID: "att:2", Completeness: "complete", CreatedAtUS: 100, PayloadJSON: `{}`}); err != nil {
			return err
		}
		if err := tx.UpsertWorkBinding(WorkBinding{RecordID: "wb:1", RecordKind: "work_binding", ObjectID: "wb:1", RevisionID: "wbrev-1", Generation: 1, IsCurrent: true, ResolutionState: "resolved", RecordedAtUS: 100, PayloadJSON: `{}`}); err != nil {
			return err
		}
		return nil
	}); err != nil {
		t.Fatalf("seed fixture: %v", err)
	}

	// Verify all 15 queries!
	if err := s.WithReadTx(context.Background(), func(rx *ReadTx) error {
		// #1 Jobs: updated_seq DESC, job_id DESC (job-01 updated at seq 500 ranks BEFORE job-03@400 and job-02@300!)
		jobs1, more, err := rx.ListJobs("", 2, 0)
		if err != nil || !more || len(jobs1) != 2 || jobs1[0].JobID != "job-01-old-updated-last" || jobs1[1].JobID != "job-03-mid-prio-other-cfg" {
			t.Fatalf("#1 ListJobs page 1 failed: more=%v jobs=%+v err=%v", more, jobs1, err)
		}
		jobs2, more2, err := rx.ListJobs(jobs1[1].JobID, 2, 0)
		if err != nil || more2 || len(jobs2) != 1 || jobs2[0].JobID != "job-02-new-gen-high-prio" {
			t.Fatalf("#1 ListJobs page 2 failed: more=%v jobs=%+v err=%v", more2, jobs2, err)
		}
		latestIdem, err := rx.LatestJobByIdempotencyKey("semantic_synthesis_v1", "idem:shared")
		if err != nil || latestIdem.TargetGeneration != 2 {
			t.Fatalf("idx_jobs_idem_gen failed: %+v err=%v", latestIdem, err)
		}
		budgetJobs, err := rx.ListDailyBudgetJobs(1500)
		if err != nil || len(budgetJobs) != 2 {
			t.Fatalf("ListDailyBudgetJobs failed: len=%d err=%v", len(budgetJobs), err)
		}

		// #2 Inbox: updated_seq DESC, row_id DESC; excludes resumed att:1!
		inbox, _, err := rx.ListInbox("", 20)
		if err != nil {
			return err
		}
		if len(inbox) != 3 || inbox[0].RowID != "proposal:prop-rev-pend" || inbox[1].RowID != "work_attempt:attrev-2" || inbox[2].RowID != "work_episode:eprev-1" {
			t.Fatalf("#2 ListInbox order/exclusion mismatch: %+v", inbox)
		}

		// #3 Scopes: kind_tier ASC (0=repo, 1=task, 2=wt), updated_seq DESC, id DESC.
		scopes, _, err := rx.ListScopes("", 64)
		if err != nil {
			return err
		}
		if len(scopes) != 5 || scopes[0].Kind != "repository" || scopes[1].Kind != "repository" || scopes[2].Kind != "task" || scopes[3].Kind != "worktree" || scopes[4].Kind != "worktree" {
			t.Fatalf("#3 ListScopes tier order mismatch: %+v", scopes)
		}
		if scopes[3].ID != "wt:01950000-0000-7000-8000-000000000002" {
			t.Fatalf("#3 ListScopes worktree updated_seq DESC mismatch: got %s first", scopes[3].ID)
		}

		// #4 Memories: 4 sort orders + All excludes digests & proposals!
		memRecNew, _, err := rx.ListMemories(MemoryBrowseQuery{Order: MemoryOrderRecordedNewest, Filter: MemoryFilterAll, Limit: 10})
		if err != nil || len(memRecNew) != 3 {
			t.Fatalf("#4 ListMemories All expected 3 (2 atoms + 1 proc, NO digest/proposal), got %d err=%v", len(memRecNew), err)
		}
		if memRecNew[0].RowID != "procedure:prev-1" || memRecNew[1].RowID != "atom:arev-cur" || memRecNew[2].RowID != "atom:arev-2" {
			t.Fatalf("#4 RecordedNewest order mismatch: %+v", memRecNew)
		}
		memRecOld, _, err := rx.ListMemories(MemoryBrowseQuery{Order: MemoryOrderRecordedOldest, Filter: MemoryFilterAll, Limit: 10})
		if err != nil || memRecOld[0].RowID != "atom:arev-2" {
			t.Fatalf("#4 RecordedOldest order mismatch: %+v", memRecOld)
		}
		memEvNew, _, err := rx.ListMemories(MemoryBrowseQuery{Order: MemoryOrderEventNewest, Filter: MemoryFilterAll, Limit: 10})
		if err != nil || memEvNew[0].RowID != "atom:arev-2" || memEvNew[1].RowID != "atom:arev-cur" || memEvNew[2].RowID != "procedure:prev-1" {
			t.Fatalf("#4 EventNewest order mismatch: %+v", memEvNew)
		}
		memEvOld, _, err := rx.ListMemories(MemoryBrowseQuery{Order: MemoryOrderEventOldest, Filter: MemoryFilterAll, Limit: 10})
		if err != nil || memEvOld[0].RowID != "procedure:prev-1" {
			t.Fatalf("#4 EventOldest order mismatch: %+v", memEvOld)
		}
		// Strict event-time cursor validation rejects tampered EventTimeUS.
		if _, _, err := rx.ListMemories(MemoryBrowseQuery{
			Order: MemoryOrderEventNewest, Filter: MemoryFilterAll, Limit: 10,
			After: &MemoryBrowseCursor{EventTimeUS: 12345, SourceEventSeq: memEvNew[0].UpdatedSeq, RowID: memEvNew[0].RowID},
		}); !errors.Is(err, ErrInvalidInput) {
			t.Fatalf("#4 expected ErrInvalidInput on bad event cursor, got %v", err)
		}

		// #5 Overview Review & Work (has_open_loops=1 + last_run max by created_at_us).
		revRes, err := rx.ListOverviewReviewPage(OverviewQuery{UseEventTime: true, Limit: 10})
		if err != nil || len(revRes.Items) == 0 || revRes.Items[0].RowID != "work_episode:eprev-1" {
			t.Fatalf("#5a ListOverviewReviewPage event-time order mismatch: %+v err=%v", revRes, err)
		}
		ow, err := rx.ListOverviewWorkQuery(OverviewQuery{UseEventTime: false, Limit: 10})
		if err != nil || ow.WorkCount != 2 || ow.OpenWorkCount != 1 || ow.LoopCount != 2 || len(ow.Items) != 1 ||
			ow.Items[0].LastRun == nil || ow.Items[0].LastRun.DerivationRunID != "srun:2" {
			t.Fatalf("#5b ListOverviewWorkQuery mismatch: %+v err=%v", ow, err)
		}

		// #6 References: updated_seq DESC, stable_key DESC + strict cursor reject.
		refs, _, err := rx.ListReferences("", 10)
		if err != nil || len(refs) == 0 || refs[0].StableKey != "proposal:web" {
			t.Fatalf("#6 ListReferences mismatch: %+v err=%v", refs, err)
		}
		if _, _, err := rx.ListReferences("nonexistent-key", 10); !errors.Is(err, ErrInvalidInput) {
			t.Fatalf("#6 expected ErrInvalidInput for unseen cursor, got %v", err)
		}

		// #7 Revisions: updated_seq DESC, revision_id ASC.
		revs, _, err := rx.ListRevisions("atom", "atom:1", nil, 10)
		if err != nil || len(revs) != 2 || revs[0].RevisionID != "arev-cur" || revs[1].RevisionID != "arev-old" {
			t.Fatalf("#7 ListRevisions mismatch: %+v err=%v", revs, err)
		}

		// #8 Source Catalog: updated_at_us DESC, source_key ASC; hides source_missing & is_subagent; >=4 prefix; composite cursor.
		cat, err := rx.ListSourceCatalog(SourceCatalogQuery{Limit: 2})
		if err != nil || cat.TotalCount != 3 || !cat.HasMore || len(cat.Items) != 2 || cat.Items[0].SourceKey != "src-c" || cat.Items[1].SourceKey != "src-a" {
			t.Fatalf("#8 ListSourceCatalog page 1 mismatch: %+v err=%v", cat, err)
		}
		cat2, err := rx.ListSourceCatalog(SourceCatalogQuery{Limit: 2, AfterCursor: cat.NextCursor})
		if err != nil || cat2.HasMore || len(cat2.Items) != 1 || cat2.Items[0].SourceKey != "src-b" {
			t.Fatalf("#8 ListSourceCatalog page 2 mismatch: %+v err=%v", cat2, err)
		}
		// Hidden subagent cursor rejected!
		if _, err := rx.ListSourceCatalog(SourceCatalogQuery{AfterCursor: FormatSourceCatalogCursor(1200, "src-sub")}); !errors.Is(err, ErrInvalidInput) {
			t.Fatalf("#8 expected ErrInvalidInput for hidden subagent cursor, got %v", err)
		}
		// Exact session_id finds subagent; prefix < 4 rejected; prefix >= 4 matches!
		catSub, err := rx.ListSourceCatalog(SourceCatalogQuery{SessionID: "subagent-sess"})
		if err != nil || len(catSub.Items) != 1 || catSub.Items[0].SourceKey != "src-sub" {
			t.Fatalf("#8 exact subagent lookup failed: %+v err=%v", catSub, err)
		}
		if _, err := rx.ListSourceCatalog(SourceCatalogQuery{SessionIDPrefix: "abc"}); !errors.Is(err, ErrInvalidInput) {
			t.Fatalf("#8 expected ErrInvalidInput for <4 char prefix, got %v", err)
		}
		catPref, err := rx.ListSourceCatalog(SourceCatalogQuery{SessionIDPrefix: "abcd"})
		if err != nil || len(catPref.Items) != 2 {
			t.Fatalf("#8 >=4 char prefix failed: %+v err=%v", catPref, err)
		}

		// #9 Source Archive Revisions: is_current DESC pins rev-cur FIRST!
		arcRevs, _, err := rx.ListSourceArchiveRevisions("inst-1", "", nil, 10)
		if err != nil || len(arcRevs) != 3 || !arcRevs[0].IsCurrent || arcRevs[0].Watermark.SourceRevision != "rev-cur" || arcRevs[1].Watermark.SourceRevision != "rev-newer-noncur" {
			t.Fatalf("#9 ListSourceArchiveRevisions mismatch: %+v err=%v", arcRevs, err)
		}

		// #10 Source Archive Records: source_sequence ASC, source_receipt_id ASC.
		arcRecs, _, err := rx.ListSourceArchiveRecords(SourceArchiveRecordsQuery{SourceInstanceID: "inst-1", SourceRevision: "rev-cur", Limit: 10})
		if err != nil || len(arcRecs) != 4 || arcRecs[0].SourceReceiptID != "src:c" || arcRecs[1].SourceReceiptID != "src:a" || arcRecs[2].SourceReceiptID != "src:b" {
			t.Fatalf("#10 ListSourceArchiveRecords mismatch: %+v err=%v", arcRecs, err)
		}

		// #11 Session Episodes: Descending toggle + 224 KiB byte cap (2 x 150 KiB -> 1 item per page!) + pending_uncut_count=1.
		epDesc, err := rx.ListSessionEpisodes(SessionEpisodesQuery{SessionID: "abcd1111-sess", Descending: true, Limit: 10})
		if err != nil || !epDesc.HasMore || len(epDesc.Items) != 1 || epDesc.Items[0].Episode.EpisodeID != "ep:2" || epDesc.PendingUncutCount != 1 {
			t.Fatalf("#11 ListSessionEpisodes DESC+bytecap mismatch: items=%d hasMore=%v uncut=%d err=%v", len(epDesc.Items), epDesc.HasMore, epDesc.PendingUncutCount, err)
		}
		epAsc, err := rx.ListSessionEpisodes(SessionEpisodesQuery{SessionID: "abcd1111-sess", Descending: false, Limit: 10})
		if err != nil || !epAsc.HasMore || len(epAsc.Items) != 1 || epAsc.Items[0].Episode.EpisodeID != "ep:1" || len(epAsc.Items[0].Digests) != 1 {
			t.Fatalf("#11 ListSessionEpisodes ASC mismatch: items=%d hasMore=%v err=%v", len(epAsc.Items), epAsc.HasMore, err)
		}

		// #12 Automatic Acceptance Refs: proposal_revision_id DESC, excludes web_acceptance.
		autoRefs, _, err := rx.ListAutomaticAcceptanceRefs("", 10)
		if err != nil || len(autoRefs) != 2 || autoRefs[0].ProposalRevisionID != "prop-rev-auto-2" || autoRefs[1].ProposalRevisionID != "prop-rev-auto-1" {
			t.Fatalf("#12 ListAutomaticAcceptanceRefs mismatch: %+v err=%v", autoRefs, err)
		}

		// #13 Procedure Usage Refs: usage_revision_id DESC.
		usageRefs, _, err := rx.ListProcedureUsageRefs("prev-1", "", 10)
		if err != nil || len(usageRefs) != 3 || usageRefs[0].UsageRevisionID != "urev-03" || usageRefs[1].UsageRevisionID != "urev-02" || usageRefs[2].UsageRevisionID != "urev-01" {
			t.Fatalf("#13 ListProcedureUsageRefs mismatch: %+v err=%v", usageRefs, err)
		}

		// #14 Passive Source Recent: updated_seq DESC.
		passive, trunc, err := rx.ListPassiveSourceRecent("", 3)
		if err != nil || !trunc || len(passive) != 3 || passive[0].Kind != "semantic_digest" {
			t.Fatalf("#14 ListPassiveSourceRecent mismatch: trunc=%v items=%+v err=%v", trunc, passive, err)
		}

		// #15 Repositories, Worktrees, Capability Inventories (default LIMIT 8).
		repos, _, err := rx.ListRepositories("", 10)
		if err != nil || len(repos) != 2 || repos[0].RepositoryID != "repo:01950000-0000-7000-8000-000000000002" {
			t.Fatalf("#15a ListRepositories mismatch: %+v err=%v", repos, err)
		}
		wts, _, err := rx.ListWorktrees("", "", 10)
		if err != nil || len(wts) != 2 || wts[0].WorktreeID != "wt:01950000-0000-7000-8000-000000000002" {
			t.Fatalf("#15b ListWorktrees mismatch: %+v err=%v", wts, err)
		}
		invs, err := rx.ListCapabilityInventories("", "", "", 0)
		if err != nil || len(invs) != 8 || invs[0].JobID != "job-inv-09" || invs[7].JobID != "job-inv-02" {
			t.Fatalf("#15c ListCapabilityInventories mismatch: len=%d first=%v err=%v", len(invs), invs, err)
		}
		return nil
	}); err != nil {
		t.Fatalf("15 queries verify failed: %v", err)
	}

	// Verify job scheduling priority ASC, config eviction without leasing (attempt stays 1), and pending recovery reconcile.
	if err := s.WithWriteTx(context.Background(), func(tx *Tx) error {
		evicted, err := tx.FailIncompatibleQueuedJobs(cfgHash1, `{"reason":"unsupported"}`)
		if err != nil || evicted != 1 {
			t.Fatalf("FailIncompatibleQueuedJobs: evicted=%d err=%v", evicted, err)
		}
		evJob, err := tx.GetJob("job-03-mid-prio-other-cfg")
		if err != nil || evJob.State != "failed" || evJob.Attempt != 1 {
			t.Fatalf("evicted job must remain attempt=1: %+v err=%v", evJob, err)
		}
		// Highest priority = lowest numeric priority (0 before 10!).
		leased, err := tx.LeaseNextJob(5000, 9000, nil)
		if err != nil || leased.JobID != "job-02-new-gen-high-prio" || leased.State != "leased" {
			t.Fatalf("LeaseNextJob priority ASC failed: %+v err=%v", leased, err)
		}
		nRec, err := tx.ReconcilePendingRecoveryBundles()
		if err != nil || nRec != 1 {
			t.Fatalf("ReconcilePendingRecoveryBundles: n=%d err=%v", nRec, err)
		}
		return nil
	}); err != nil {
		t.Fatalf("job scheduling & recovery reconcile: %v", err)
	}
}
