package store

import (
	"context"
	"errors"
	"math"
	"slices"
	"testing"

	"evertrace/internal/model"
)

func TestTypedByRefGettersVisibilityAndDaemonImporterAPIs(t *testing.T) {
	t.Parallel()
	s := openTestStore(t)
	ctx := context.Background()

	const (
		repoAct   = "repo:01992000-0000-7000-8000-000000000001"
		repoDis   = "repo:01992000-0000-7000-8000-000000000002"
		repoUnreg = "repo:01992000-0000-7000-8000-000000000099"
		wtAct     = "wt:01992000-0000-7000-8000-000000000001"
		wtDis     = "wt:01992000-0000-7000-8000-000000000002"
		taskDis   = "task:01992000-0000-7000-8000-000000000002"
	)

	if err := s.WithWriteTx(ctx, func(tx *Tx) error {
		if err := tx.UpsertRepository(Repository{
			RepositoryID: repoAct, RepositoryRevision: 1, ObjectFormat: "sha1",
			CurrentPath: "/tmp/act", RecordedAtUS: 100, PayloadJSON: `{}`,
		}); err != nil {
			return err
		}
		if err := tx.UpsertRepository(Repository{
			RepositoryID: repoDis, RepositoryRevision: 1, ObjectFormat: "sha1",
			CurrentPath: "/tmp/dis", UserDisabled: true, RecordedAtUS: 100, PayloadJSON: `{}`,
		}); err != nil {
			return err
		}
		if err := tx.UpsertWorktree(Worktree{
			WorktreeID: wtAct, WorktreeRevision: 1, IsCurrent: true, RepositoryID: repoAct,
			Kind: "main", Lifecycle: "active", CurrentPath: strPtr("/tmp/act"), PayloadJSON: `{}`,
		}); err != nil {
			return err
		}
		if err := tx.UpsertWorktree(Worktree{
			WorktreeID: wtDis, WorktreeRevision: 1, IsCurrent: true, RepositoryID: repoDis,
			Kind: "main", Lifecycle: "active", CurrentPath: strPtr("/tmp/dis"), PayloadJSON: `{}`,
		}); err != nil {
			return err
		}
		if err := tx.UpsertTask(Task{
			RevisionID: "trev-dis", TaskID: taskDis, IsCurrent: true,
			Lifecycle: "active", CanonicalGoal: "dis task", PayloadJSON: `{}`,
		}); err != nil {
			return err
		}
		if err := tx.UpsertWorkstream(Workstream{
			RevisionID: "wsrev-dis", WorkstreamID: "ws-dis", IsCurrent: true,
			TaskID: taskDis, RepositoryID: strPtr(repoDis), Status: "active", PayloadJSON: `{}`,
		}); err != nil {
			return err
		}

		// Seed entities for by-ref getters.
		if err := tx.UpsertAtom(Atom{
			RevisionID: "arev-1", AtomID: "atom:1", IsCurrent: true, Kind: "fact",
			ScopeKind: "repository", RepositoryID: strPtr(repoAct), LifecycleStatus: "active",
			EpistemicStatus: "confirmed", Authority: "user_explicit", Subject: "s", Predicate: "p",
			Text: "t", PayloadJSON: `{}`,
		}); err != nil {
			return err
		}
		if err := tx.UpsertProcedure(Procedure{
			RevisionID: "prev-1", ProcedureID: "proc:1", IsCurrent: true, ScopeKind: "repository",
			RepositoryID: strPtr(repoAct), PublicationState: "active_full", Title: "t", Summary: "s",
			PayloadJSON: `{}`,
		}); err != nil {
			return err
		}
		if err := tx.UpsertProcedureNegativeEvidence(ProcedureNegativeEvidence{
			NegativeEvidenceID: "pneg:1", ProcedureRevisionID: "prev-1", TaskID: "t1",
			RepositoryID: strPtr(repoAct), Level: "suspected_harm", ReviewStatus: "pending",
			LatestReviewID: strPtr("pnegr:1"), PayloadJSON: `{}`,
		}); err != nil {
			return err
		}
		if err := tx.UpsertWorkEpisode(WorkEpisode{
			RevisionID: "erev-1", EpisodeID: "ep:1", IsCurrent: true, TaskID: taskDis,
			WorkstreamID: "ws-dis", RepositoryID: strPtr(repoAct), LifecycleStatus: "open",
			BoundaryStatus: "open", SourceWatermark: 1, PayloadJSON: `{}`,
		}, "sess-ep-dis"); err != nil {
			return err
		}
		if err := tx.UpsertSemanticDigest(SemanticDigest{
			SemanticDigestID: "sdig:1", Status: "llm_enriched", TriggerKind: "manual",
			RepositoryID: strPtr(repoAct), PayloadJSON: `{}`,
		}); err != nil {
			return err
		}
		if err := tx.UpsertProposal(Proposal{
			ProposalRevisionID: "prrev-1", ProposalID: "prop:1", IsCurrent: true,
			TargetKind: "atom", Operation: "create", Status: "pending", CreatedBy: "agent",
			RepositoryID: strPtr(repoAct), PayloadJSON: `{}`,
		}); err != nil {
			return err
		}
		if err := tx.UpsertCoreMembership(CoreMembership{
			MembershipRevisionID: "cmrev-1", CoreMembershipID: "core:1", IsCurrent: true,
			ScopeKind: "repository", RepositoryID: strPtr(repoAct), AtomRevisionID: "arev-1",
			SupportContractRef: "sc:1", Active: true, PayloadJSON: `{}`,
		}); err != nil {
			return err
		}

		// Sessions: active, revoked, missing, and episode-linked to disabled workstream.
		if err := tx.UpsertSession(Session{
			SourceKey: "sk-act", SessionID: "sess-act", SourceInstanceID: strPtr("inst-act"),
			Revision: 1, SourcePath: "/tmp/s1.jsonl", SourceFormat: "codex",
			SourceRevision: "r1", SourceFingerprint: "f1", MetadataState: "ready", BodyState: "imported",
			WorkspaceResolutionKind: "repository", ResolvedRepositoryID: strPtr(repoAct), MetadataJSON: `{}`,
		}); err != nil {
			return err
		}
		if err := tx.UpsertSession(Session{
			SourceKey: "sk-rev", SessionID: "sess-rev", SourceInstanceID: strPtr("inst-rev"),
			Revision: 1, SourcePath: "/tmp/s2.jsonl", SourceFormat: "codex", SourceMissing: true,
			SourceRevision: "r2", SourceFingerprint: "f2", MetadataState: "ready", BodyState: "imported",
			AccessDecision: strPtr("revoked"), WorkspaceResolutionKind: "repository",
			ResolvedRepositoryID: strPtr(repoAct), MetadataJSON: `{}`,
		}); err != nil {
			return err
		}
		if err := tx.UpsertSession(Session{
			SourceKey: "sk-ep-dis", SessionID: "sess-ep-dis", SourceInstanceID: strPtr("inst-ep-dis"),
			Revision: 1, SourcePath: "/tmp/s3.jsonl", SourceFormat: "codex",
			SourceRevision: "r3", SourceFingerprint: "f3", MetadataState: "ready", BodyState: "imported",
			WorkspaceResolutionKind: "repository", ResolvedRepositoryID: strPtr(repoAct), MetadataJSON: `{}`,
		}); err != nil {
			return err
		}

		if err := tx.UpsertSourceRecord(SourceRecord{
			SourceObservationID: "obs:1", SourceReceiptID: "src:1", SourceInstanceID: "inst-act",
			SourceRevision: "r1", SourceRecordIdentity: "i1", SourceSessionRef: "sess-act",
			SourceKind: "codex", ObservationRole: "message", ArchiveMode: "exact",
			SourceSequence: 1, CasRef: "cas1", ReceiptJSON: `{}`, ObservationJSON: `{}`,
		}); err != nil {
			return err
		}
		if err := tx.UpsertSourceRecord(SourceRecord{
			SourceObservationID: "obs:2", SourceReceiptID: "src:2", SourceInstanceID: "inst-rev",
			SourceRevision: "r2", SourceRecordIdentity: "i2", SourceSessionRef: "sess-rev",
			SourceKind: "codex", ObservationRole: "message", ArchiveMode: "exact",
			SourceSequence: 1, CasRef: "cas2", ReceiptJSON: `{}`, ObservationJSON: `{}`,
		}); err != nil {
			return err
		}

		if _, err := tx.InsertGovernanceAuditEvent(GovernanceAuditEvent{
			AuditID: "aud:1", RequestID: "req:1", Actor: "web_user", Action: "trigger_deep_dream",
			TargetKind: "repository", TargetID: repoAct, OccurredAtUS: 100, PayloadJSON: `{"ok":true}`,
		}); err != nil {
			return err
		}
		if err := tx.UpsertJob(Job{
			JobID: "job:1", IdempotencyKey: "k1", Kind: "session_import_v1", TargetRevision: "r1",
			AlgorithmRevision: "v1", Priority: 10, State: "queued", Attempt: 1, BudgetJSON: `{}`,
		}); err != nil {
			return err
		}
		if err := tx.UpsertJob(Job{
			JobID: "job:2", IdempotencyKey: "k2", Kind: "session_import_v1", TargetRevision: "r2",
			AlgorithmRevision: "v1", Priority: 5, State: "queued", Attempt: 1,
			BackoffUntilUS: int64Ptr(999999), BudgetJSON: `{}`,
		}); err != nil {
			return err
		}

		// InsertPendingRecoveryBundle replaces stale pending row for same request_id.
		if err := tx.InsertPendingRecoveryBundle(RecoveryBundle{
			BundleID: "rb:old", RequestID: "rcr:1", RepositoryID: repoAct, WorktreeID: wtAct,
			Status: "pending", CreatedAtUS: 10, MetadataJSON: `{}`,
		}); err != nil {
			return err
		}
		return tx.InsertPendingRecoveryBundle(RecoveryBundle{
			BundleID: "rb:new", RequestID: "rcr:1", RepositoryID: repoAct, WorktreeID: wtAct,
			Status: "pending", CreatedAtUS: 20, MetadataJSON: `{}`,
		})
	}); err != nil {
		t.Fatalf("seed lookups: %v", err)
	}

	if err := s.WithReadTx(ctx, func(rx *ReadTx) error {
		if a, err := rx.GetAtomByRef("atom:1"); err != nil || a.RevisionID != "arev-1" {
			t.Fatalf("GetAtomByRef = (%+v, %v)", a, err)
		}
		if p, err := rx.GetProcedureByRef("prev-1"); err != nil || p.ProcedureID != "proc:1" {
			t.Fatalf("GetProcedureByRef = (%+v, %v)", p, err)
		}
		if ep, err := rx.GetWorkEpisodeByRef("ep:1"); err != nil || ep.RevisionID != "erev-1" {
			t.Fatalf("GetWorkEpisodeByRef = (%+v, %v)", ep, err)
		}
		if d, err := rx.GetSemanticDigestByID("sdig:1"); err != nil || d.Status != "llm_enriched" {
			t.Fatalf("GetSemanticDigestByID = (%+v, %v)", d, err)
		}
		if pr, err := rx.GetProposalByRef("prop:1"); err != nil || pr.ProposalRevisionID != "prrev-1" {
			t.Fatalf("GetProposalByRef = (%+v, %v)", pr, err)
		}
		if cm, err := rx.GetCoreMembershipByRef("core:1"); err != nil || cm.MembershipRevisionID != "cmrev-1" {
			t.Fatalf("GetCoreMembershipByRef = (%+v, %v)", cm, err)
		}
		if sr, err := rx.GetSourceRecordByRef("src:1", ""); err != nil || sr.SourceObservationID != "obs:1" {
			t.Fatalf("GetSourceRecordByRef = (%+v, %v)", sr, err)
		}
		negs, err := rx.ListProcedureNegativesByRevision("prev-1", 0)
		if err != nil || len(negs) != 1 || negs[0].NegativeEvidenceID != "pneg:1" {
			t.Fatalf("ListProcedureNegativesByRevision = (%+v, %v)", negs, err)
		}
		if neg, err := rx.GetNegativeEvidenceByRef("pnegr:1"); err != nil || neg.NegativeEvidenceID != "pneg:1" {
			t.Fatalf("GetNegativeEvidenceByRef(latest_review_id) = (%+v, %v)", neg, err)
		}
		if _, err := rx.GetAtomByRef("missing"); !errors.Is(err, ErrNotFound) {
			t.Fatalf("expected ErrNotFound, got %v", err)
		}

		// Visibility predicates: unregistered repo -> true; disabled -> false; revoked session -> false;
		// episode/workstream linked to disabled repo -> IsSessionReadable false.
		if ok, err := rx.IsRepositoryReadable(repoUnreg); err != nil || !ok {
			t.Fatalf("IsRepositoryReadable(unregistered) = (%v, %v), want (true, nil)", ok, err)
		}
		if ok, err := rx.IsRepositoryReadable(repoDis); err != nil || ok {
			t.Fatalf("IsRepositoryReadable(disabled) = (%v, %v), want (false, nil)", ok, err)
		}
		if ok, err := rx.IsScopeReadable("", wtDis, ""); err != nil || ok {
			t.Fatalf("IsScopeReadable(wtDis) = (%v, %v), want (false, nil)", ok, err)
		}
		if ok, err := rx.IsSourceInstanceReadable("inst-rev"); err != nil || ok {
			t.Fatalf("IsSourceInstanceReadable(revoked) = (%v, %v), want (false, nil)", ok, err)
		}
		if ok, err := rx.IsSessionReadable("sess-ep-dis", "inst-ep-dis"); err != nil || ok {
			t.Fatalf("IsSessionReadable(disabled workstream episode) = (%v, %v), want (false, nil)", ok, err)
		}
		if ok, err := rx.IsSessionReadable("sess-act", "inst-act"); err != nil || !ok {
			t.Fatalf("IsSessionReadable(active) = (%v, %v), want (true, nil)", ok, err)
		}
		recRev, _ := rx.GetSourceRecordByRef("obs:2", "")
		if ok, err := rx.IsSourceRecordReadable(recRev); err != nil || ok {
			t.Fatalf("IsSourceRecordReadable(revoked session) = (%v, %v), want (false, nil)", ok, err)
		}

		// Daemon/Importer queries.
		wts, err := rx.ListActiveAdmittedWorktrees("")
		if err != nil || len(wts) != 1 || wts[0].WorktreeID != wtAct {
			t.Fatalf("ListActiveAdmittedWorktrees = (%+v, %v), want [wtAct]", wts, err)
		}
		if ev, err := rx.GetGovernanceAuditByRequestID("req:1"); err != nil || ev.AuditID != "aud:1" {
			t.Fatalf("GetGovernanceAuditByRequestID = (%+v, %v)", ev, err)
		}
		if keys, err := rx.ResolveSessionSourceKeys("sess-act"); err != nil || !slices.Equal(keys, []string{"sk-act"}) {
			t.Fatalf("ResolveSessionSourceKeys = (%v, %v)", keys, err)
		}
		if allSess, err := rx.ListAllSessions(); err != nil || len(allSess) != 3 {
			t.Fatalf("ListAllSessions len=%d err=%v, want 3 (incl source_missing)", len(allSess), err)
		}
		if sess, err := rx.GetSessionByPath("codex", "/tmp/s1.jsonl"); err != nil || sess.SourceKey != "sk-act" {
			t.Fatalf("GetSessionByPath = (%+v, %v)", sess, err)
		}
		if jobs, err := rx.ListQueuedJobsByKind("session_import_v1", 500, 10); err != nil || len(jobs) != 1 || jobs[0].JobID != "job:1" {
			t.Fatalf("ListQueuedJobsByKind = (%+v, %v)", jobs, err)
		}
		if _, err := rx.GetRecoveryBundle("rb:old"); !errors.Is(err, ErrNotFound) {
			t.Fatalf("stale pending bundle rb:old should be deleted, got %v", err)
		}
		if b, err := rx.GetRecoveryBundleByRequest("rcr:1"); err != nil || b.BundleID != "rb:new" {
			t.Fatalf("GetRecoveryBundleByRequest = (%+v, %v)", b, err)
		}
		return rx.VerifyStoreIntegrity()
	}); err != nil {
		t.Fatalf("read tx: %v", err)
	}
}

func TestMigrateRawUpsertsAndQuotaHelpers(t *testing.T) {
	t.Parallel()
	s := openTestStore(t)
	ctx := context.Background()

	var cfgHash [32]byte
	cfgHash[0] = 0xab
	if err := s.WithWriteTx(ctx, func(tx *Tx) error {
		if err := tx.UpsertObjectDeletion(ObjectDeletion{
			TargetKind: "atom", TargetID: "atom:m1", Phase: "purged", DeletionGeneration: 7,
			PurgeJobID: "pj:1", SemanticKindHash: "a", CanonicalPayloadHash: "b",
			ScopeIdentityHash: "c", SourceDerivationGuardHash: "d", ExactRevisionIDsJSON: `[]`,
			RecordedAtUS: 100, UpdatedSeq: 42, PayloadJSON: `{}`,
		}); err != nil {
			return err
		}
		if err := tx.UpsertSuppressionHash(SuppressionHash{
			RefHash: "h1", TargetKind: "atom", TargetID: "atom:m1",
		}); err != nil {
			return err
		}
		// Duplicate suppression hash is idempotent DO NOTHING.
		if err := tx.UpsertSuppressionHash(SuppressionHash{
			RefHash: "h1", TargetKind: "atom", TargetID: "atom:m1",
		}); err != nil {
			return err
		}
		if err := tx.UpsertScopePurge(ScopePurge{
			RepositoryID: "repo:m1", RepositoryRevision: 2, Stage: "purged",
			ConfirmationFrontier: 10, DeletionGeneration: 5, PurgeJobID: "spj:1",
			RecordedAtUS: 100, UpdatedSeq: 42, PayloadJSON: `{}`,
		}); err != nil {
			return err
		}
		if err := tx.UpsertProposalAuditRaw(ProposalAudit{
			ProposalID: "prop:m1", ProposalRevisionID: "prev:m1",
			DeepDreamIgnoreCount: 3, RecurrenceCount: 2, LastRecurredAtUS: 500, UpdatedAtUS: 600,
		}); err != nil {
			return err
		}
		if err := tx.UpsertNegativePairRaw("v1:repo:a:b", "a", "ra", "b", "rb", 700); err != nil {
			return err
		}
		return tx.SetMigrationMeta(MigrationMeta{
			SeqCounter: 99, ObjectDeletionGeneration: 7, ScopePurgeGeneration: 5,
			ConfigVersion: 3, EffectiveConfigHash: cfgHash,
		})
	}); err != nil {
		t.Fatalf("migrate upserts: %v", err)
	}

	if err := s.WithReadTx(ctx, func(rx *ReadTx) error {
		meta, err := rx.GetStoreMeta()
		if err != nil {
			return err
		}
		if meta.SeqCounter != 99 || meta.ObjectDeletionGeneration != 7 ||
			meta.ScopePurgeGeneration != 5 || meta.EffectiveConfigHash != cfgHash {
			t.Fatalf("unexpected migrated meta: %+v", meta)
		}
		pa, err := rx.GetProposalAudit("prop:m1")
		if err != nil || pa.DeepDreamIgnoreCount != 3 || pa.RecurrenceCount != 2 {
			t.Fatalf("unexpected migrated proposal audit: %+v err=%v", pa, err)
		}
		if ok, err := rx.HasMatchingNegativePair("repo", "a", "ra", "b", "rb"); err != nil || !ok {
			t.Fatalf("expected raw negative pair to match, got (%v, %v)", ok, err)
		}
		return nil
	}); err != nil {
		t.Fatalf("verify migrate upserts: %v", err)
	}

	// UTCDayBoundsUS: negative timestamp & MaxInt64 saturation.
	negStart, negEnd := UTCDayBoundsUS(-1)
	if negStart != -dailyUsageUTCDayUS || negEnd != 0 {
		t.Fatalf("UTCDayBoundsUS(-1) = (%d, %d), want (%d, 0)", negStart, negEnd, -dailyUsageUTCDayUS)
	}
	_, maxEnd := UTCDayBoundsUS(math.MaxInt64)
	if maxEnd != math.MaxInt64 {
		t.Fatalf("UTCDayBoundsUS(MaxInt64) end = %d, want MaxInt64", maxEnd)
	}
	sum := AddQuotaUsage(
		model.DerivationQuotaUsage{InputTokens: math.MaxUint64 - 1, Calls: math.MaxUint32},
		model.DerivationQuotaUsage{InputTokens: 10, Calls: 1, OutputTokens: 5, WallTimeUS: 7},
	)
	if sum.InputTokens != math.MaxUint64 || sum.Calls != math.MaxUint32 || sum.OutputTokens != 5 || sum.WallTimeUS != 7 {
		t.Fatalf("unexpected AddQuotaUsage saturation: %+v", sum)
	}
}
