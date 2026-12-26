package store

import (
	"context"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"testing"

	"evertrace/core/model"
)

func TestResolveTaskScopeClosuresAndWorktreeBatch(t *testing.T) {
	t.Parallel()
	s := openTestStore(t)
	ctx := context.Background()

	const (
		repo1 = "repo:01990000-0000-7000-8000-000000000001"
		repo2 = "repo:01990000-0000-7000-8000-000000000002"
		repo3 = "repo:01990000-0000-7000-8000-000000000003"
		repo4 = "repo:01990000-0000-7000-8000-000000000004"
		wt1   = "wt:01990000-0000-7000-8000-000000000001"
		wt2   = "wt:01990000-0000-7000-8000-000000000002"
		wtUn1 = "wt:01990000-0000-7000-8000-000000000098"
		wtUn2 = "wt:01990000-0000-7000-8000-000000000099"
	)

	taskAlias := "task:01990000-0000-7000-8000-000000000100"
	taskIDs := make([]string, 0, 72)
	taskIDs = append(taskIDs, taskAlias)

	if err := s.WithWriteTx(ctx, func(tx *Tx) error {
		for _, rid := range []string{repo1, repo2, repo3, repo4} {
			if err := tx.UpsertRepository(Repository{
				RepositoryID: rid, RepositoryRevision: 1, ObjectFormat: "sha1",
				CurrentPath: "/tmp/" + rid, RecordedAtUS: 100, PayloadJSON: `{}`,
			}); err != nil {
				return err
			}
		}
		for _, pair := range [][2]string{{wt1, repo1}, {wt2, repo2}} {
			if err := tx.UpsertWorktree(Worktree{
				WorktreeID: pair[0], WorktreeRevision: 1, IsCurrent: true,
				RepositoryID: pair[1], Kind: "main", Lifecycle: "active",
				RecordedAtUS: 100, PayloadJSON: `{}`,
			}); err != nil {
				return err
			}
		}

		payload := fmt.Sprintf(`{
			"scope":{"repository_id":%q,"worktree_id":%q},
			"scope_memberships":[
				{"repository_instance_id":%q,"worktree_ids":[%q]},
				{"worktree_instance_id":%q,"worktree_instance_ids":[%q]}
			]
		}`, repo3, wtUn1, repo4, wt1, wt2, wtUn2)
		if err := tx.UpsertTask(Task{
			RevisionID: "trev-alias", TaskID: taskAlias, IsCurrent: true,
			Lifecycle: "active", CanonicalGoal: "alias closure", PayloadJSON: payload,
		}); err != nil {
			return err
		}

		for i := 0; i < 70; i++ {
			tid := fmt.Sprintf("task:01990000-0000-7000-8000-%012d", 200+i)
			taskIDs = append(taskIDs, tid)
			if err := tx.UpsertTask(Task{
				RevisionID: fmt.Sprintf("trev-%03d", i), TaskID: tid, IsCurrent: true,
				Lifecycle: "active", CanonicalGoal: "batch task", PayloadJSON: `{}`,
			}); err != nil {
				return err
			}
			if err := tx.UpsertWorkstream(Workstream{
				RevisionID: fmt.Sprintf("wsrev-%03d", i), WorkstreamID: fmt.Sprintf("ws-%03d", i),
				IsCurrent: true, TaskID: tid, WorktreeID: strPtr(wt1), Status: "active", PayloadJSON: `{}`,
			}); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		t.Fatalf("seed tasks: %v", err)
	}

	if err := s.WithReadTx(ctx, func(rx *ReadTx) error {
		closures, err := ResolveTaskScopeClosures(ctx, rx, taskIDs)
		if err != nil {
			return err
		}
		if len(closures) != 71 {
			t.Fatalf("got %d closures, want 71", len(closures))
		}
		cl := closures[taskAlias]
		wantRepos := []string{repo1, repo2, repo3, repo4}
		if !slices.Equal(cl.Repos, wantRepos) {
			t.Fatalf("alias Repos = %v, want %v", cl.Repos, wantRepos)
		}
		wantWts := []string{wt1, wt2, wtUn1, wtUn2}
		if !slices.Equal(cl.Worktrees, wantWts) {
			t.Fatalf("alias Worktrees = %v, want %v", cl.Worktrees, wantWts)
		}
		if !slices.Equal(cl.UnresolvedWorktrees, []string{wtUn1, wtUn2}) {
			t.Fatalf("UnresolvedWorktrees = %v, want [%s %s]", cl.UnresolvedWorktrees, wtUn1, wtUn2)
		}
		if !slices.Equal(cl.StrictUnresolvedWorktrees, []string{wtUn2}) {
			t.Fatalf("StrictUnresolvedWorktrees = %v, want [%s]", cl.StrictUnresolvedWorktrees, wtUn2)
		}
		lastBatch := closures[taskIDs[len(taskIDs)-1]]
		if !slices.Equal(lastBatch.Repos, []string{repo1}) {
			t.Fatalf("chunked task >64 Repos = %v, want [%s]", lastBatch.Repos, repo1)
		}

		linked, err := rx.ListWorktreeLinkedTaskIDs(wt2)
		if err != nil {
			return err
		}
		if !slices.Equal(linked, []string{taskAlias}) {
			t.Fatalf("ListWorktreeLinkedTaskIDs(wt2) = %v, want [%s]", linked, taskAlias)
		}

		cctx, cancel := context.WithCancel(ctx)
		cancel()
		if _, err := ResolveTaskScopeClosures(cctx, rx, taskIDs); err == nil {
			t.Fatalf("expected error on canceled ctx")
		}
		return nil
	}); err != nil {
		t.Fatalf("read tx: %v", err)
	}
}

func TestReadGatesInspectSourceRefsAndMarkTrustRevoked(t *testing.T) {
	t.Parallel()
	s := openTestStore(t)
	ctx := context.Background()

	const (
		repoActive  = "repo:01991000-0000-7000-8000-000000000001"
		repoDis     = "repo:01991000-0000-7000-8000-000000000002"
		repoRevoke  = "repo:01991000-0000-7000-8000-000000000003"
		repoPurged  = "repo:01991000-0000-7000-8000-000000000004"
		repoMissing = "repo:01991000-0000-7000-8000-000000000099"
		repoRestr   = "repo:01991000-0000-7000-8000-000000000005"
		wtActive    = "wt:01991000-0000-7000-8000-000000000001"
		taskID      = "task:01991000-0000-7000-8000-000000000001"
		obsOK       = "obs:1111111111111111111111111111111111111111111111111111111111111111"
		recOK       = "src:1111111111111111111111111111111111111111111111111111111111111111"
		obsSup      = "obs:2222222222222222222222222222222222222222222222222222222222222222"
		recSup      = "src:2222222222222222222222222222222222222222222222222222222222222222"
		obsSessBlk  = "obs:3333333333333333333333333333333333333333333333333333333333333333"
		recSessBlk  = "src:3333333333333333333333333333333333333333333333333333333333333333"
		obsMissing  = "obs:4444444444444444444444444444444444444444444444444444444444444444"
		supHash     = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
		atomDel     = "atom:01991000-0000-7000-8000-000000000010"
	)

	if err := s.WithWriteTx(ctx, func(tx *Tx) error {
		seedRepo := func(id string, disabled bool, payload string) error {
			return tx.UpsertRepository(Repository{
				RepositoryID: id, RepositoryRevision: 2, ObjectFormat: "sha1",
				CurrentPath: "/tmp/" + id, UserDisabled: disabled, RecordedAtUS: 1000,
				PayloadJSON: payload,
			})
		}
		if err := seedRepo(repoActive, false, `{"repository_id":"`+repoActive+`","repository_revision":2}`); err != nil {
			return err
		}
		if err := seedRepo(repoDis, true, `{}`); err != nil {
			return err
		}
		if err := seedRepo(repoRevoke, false,
			`{"repository_id":"`+repoRevoke+`","repository_revision":2,"capability_state":{"trust_revoked":false}}`,
		); err != nil {
			return err
		}
		if err := seedRepo(repoPurged, false, `{}`); err != nil {
			return err
		}
		if _, err := tx.PurgeRepository(PurgeRepositoryRequest{
			RepositoryID: repoPurged, RepositoryRevision: 2, RecordedAtUS: 2000,
		}); err != nil {
			return err
		}
		if _, err := tx.ForgetObject(ForgetObjectRequest{
			TargetKind: "atom", TargetID: atomDel, RecordedAtUS: 2000,
			Guards: model.ObjectDeletionGuards{
				SemanticKindHash: "sk", CanonicalPayloadHash: "cp",
				ScopeIdentityHash: "si", SourceDerivationGuardHash: "sd",
			},
			CandidateSuppressionRefHashes: []string{supHash},
		}); err != nil {
			return err
		}

		if err := tx.UpsertSession(Session{
			SourceKey: "inst-ok", SessionID: "sess-ok", SourceInstanceID: strPtr("inst-ok"),
			Revision: 1, SourcePath: "/tmp/ok.jsonl", SourceFormat: "codex_session_jsonl",
			SourceRevision: "r1", SourceFingerprint: "fp1", MetadataState: "ready", BodyState: "imported",
			WorkspaceResolutionKind: "repository", ResolvedRepositoryID: strPtr(repoActive),
			ResolvedWorktreeID: strPtr(wtActive), MetadataJSON: `{"repository_read_restrictions":["` + repoRestr + `"]}`,
		}); err != nil {
			return err
		}
		if err := tx.UpsertSession(Session{
			SourceKey: "inst-blk", SessionID: "sess-blk", SourceInstanceID: strPtr("inst-blk"),
			Revision: 1, SourcePath: "/tmp/blk.jsonl", SourceFormat: "codex_session_jsonl",
			SourceRevision: "r2", SourceFingerprint: "fp2", MetadataState: "ready", BodyState: "blocked_untrusted",
			WorkspaceResolutionKind: "repository", ResolvedRepositoryID: strPtr(repoActive),
			MetadataJSON: `{}`,
		}); err != nil {
			return err
		}

		if err := tx.UpsertSourceRecord(SourceRecord{
			SourceObservationID: obsOK, SourceReceiptID: recOK, SourceInstanceID: "inst-ok",
			SourceRevision: "r1", SourceRecordIdentity: "id1", SourceSessionRef: "sess-ok",
			SourceKind: "codex_session_jsonl", ObservationRole: "message", ArchiveMode: "exact",
			SourceSequence: 1, CasRef: "cas1", RepositoryID: strPtr(repoActive), TaskID: strPtr(taskID),
			ReceiptJSON: `{}`, ObservationJSON: `{}`,
		}); err != nil {
			return err
		}
		if err := tx.UpsertSourceRecord(SourceRecord{
			SourceObservationID: obsSup, SourceReceiptID: recSup, SourceInstanceID: "inst-ok",
			SourceRevision: "r1", SourceRecordIdentity: "id2", SourceSessionRef: "sess-ok",
			SourceKind: "codex_session_jsonl", ObservationRole: "message", ArchiveMode: "exact",
			SourceSequence: 2, CasRef: "cas2", SuppressionRefHash: strPtr(supHash),
			ReceiptJSON: `{}`, ObservationJSON: `{}`,
		}); err != nil {
			return err
		}
		return tx.UpsertSourceRecord(SourceRecord{
			SourceObservationID: obsSessBlk, SourceReceiptID: recSessBlk, SourceInstanceID: "inst-blk",
			SourceRevision: "r2", SourceRecordIdentity: "id3", SourceSessionRef: "sess-blk",
			SourceKind: "codex_session_jsonl", ObservationRole: "message", ArchiveMode: "exact",
			SourceSequence: 1, CasRef: "cas3", ReceiptJSON: `{}`, ObservationJSON: `{}`,
		})
	}); err != nil {
		t.Fatalf("seed gates: %v", err)
	}

	if err := s.WithWriteTx(ctx, func(tx *Tx) error {
		updated, err := tx.MarkRepositoryTrustRevoked(repoRevoke, 9999)
		if err != nil || !updated {
			t.Fatalf("MarkRepositoryTrustRevoked(repoRevoke) = (%v, %v), want (true, nil)", updated, err)
		}
		updatedAgain, err := tx.MarkRepositoryTrustRevoked(repoRevoke, 10000)
		if err != nil || updatedAgain {
			t.Fatalf("second MarkRepositoryTrustRevoked = (%v, %v), want (false, nil)", updatedAgain, err)
		}
		if upd, err := tx.MarkRepositoryTrustRevoked(repoPurged, 9999); err != nil || upd {
			t.Fatalf("purged MarkRepositoryTrustRevoked = (%v, %v), want (false, nil)", upd, err)
		}
		if upd, err := tx.MarkRepositoryTrustRevoked(repoMissing, 9999); err != nil || upd {
			t.Fatalf("missing MarkRepositoryTrustRevoked = (%v, %v), want (false, nil)", upd, err)
		}
		return nil
	}); err != nil {
		t.Fatalf("mark revoked tx: %v", err)
	}

	if err := s.WithReadTx(ctx, func(rx *ReadTx) error {
		r, err := rx.GetRepository(repoRevoke)
		if err != nil {
			return err
		}
		if !r.TrustRevoked || r.RepositoryRevision != 3 || r.PredecessorRevision == nil || *r.PredecessorRevision != 2 || r.RecordedAtUS != 9999 {
			t.Fatalf("unexpected revoked repo row: %+v", r)
		}
		var payload map[string]any
		if err := json.Unmarshal([]byte(r.PayloadJSON), &payload); err != nil {
			t.Fatalf("unmarshal payload: %v", err)
		}
		if payload["trust_revoked"] != true || payload["repository_revision"] != float64(3) {
			t.Fatalf("payload_json not patched consistently: %s", r.PayloadJSON)
		}
		cs, _ := payload["capability_state"].(map[string]any)
		if cs == nil || cs["trust_revoked"] != true {
			t.Fatalf("capability_state.trust_revoked not patched: %s", r.PayloadJSON)
		}

		if blocked, err := IsRepositoryBlocked(rx, repoActive); err != nil || blocked {
			t.Fatalf("repoActive blocked=(%v,%v), want (false,nil)", blocked, err)
		}
		for _, bid := range []string{repoDis, repoRevoke, repoPurged} {
			if blocked, err := IsRepositoryBlocked(rx, bid); err != nil || !blocked {
				t.Fatalf("repo %s blocked=(%v,%v), want (true,nil)", bid, blocked, err)
			}
		}
		blockedMap, err := BlockedRepositories(rx, []string{repoActive, repoDis, repoRevoke, repoPurged, repoMissing})
		if err != nil || len(blockedMap) != 3 {
			t.Fatalf("BlockedRepositories = %v err=%v, want 3 entries", blockedMap, err)
		}
		if anyBlk, err := AnyRepositoryBlocked(rx, []string{repoActive, repoMissing}); err != nil || anyBlk {
			t.Fatalf("AnyRepositoryBlocked(active) = (%v,%v), want (false,nil)", anyBlk, err)
		}
		if anyBlk, err := AnyRepositoryBlocked(rx, []string{repoActive, repoRevoke}); err != nil || !anyBlk {
			t.Fatalf("AnyRepositoryBlocked(revoked) = (%v,%v), want (true,nil)", anyBlk, err)
		}

		states, err := GetRepositoryGateStates(rx, []string{repoActive, repoPurged, repoMissing})
		if err != nil {
			return err
		}
		if len(states) != 2 || states[repoActive].Repository == nil || states[repoActive].Purged || !states[repoPurged].Purged {
			t.Fatalf("unexpected GetRepositoryGateStates: %+v", states)
		}

		if IsSessionBlocked("imported", "allowed") ||
			!IsSessionBlocked("blocked_untrusted", "") ||
			!IsSessionBlocked("blocked_unapproved", "") ||
			!IsSessionBlocked("blocked_scope_unresolved", "") ||
			!IsSessionBlocked("imported", "revoked") {
			t.Fatalf("IsSessionBlocked contract mismatch")
		}

		if del, err := IsObjectDeleted(rx, "atom", atomDel); err != nil || !del {
			t.Fatalf("IsObjectDeleted(atomDel) = (%v,%v), want (true,nil)", del, err)
		}
		if del, err := IsObjectDeleted(rx, "atom", "atom:other"); err != nil || del {
			t.Fatalf("IsObjectDeleted(other) = (%v,%v), want (false,nil)", del, err)
		}

		scOK, err := InspectSourceRefsScope(rx, []string{recOK}, SourceRefsScopeOpts{FailOnMissingObs: true})
		if err != nil {
			return err
		}
		if scOK.Blocked || scOK.Suppressed || scOK.SessionBlocked || len(scOK.MissingRefs) != 0 {
			t.Fatalf("expected clean scope, got %+v", scOK)
		}
		if !slices.Equal(scOK.ObservationIDs, []string{obsOK}) ||
			!slices.Equal(scOK.Repos, []string{repoActive, repoRestr}) ||
			!slices.Equal(scOK.Worktrees, []string{wtActive}) ||
			!slices.Equal(scOK.Tasks, []string{taskID}) {
			t.Fatalf("unexpected clean scope details: %+v", scOK)
		}

		scSup, err := InspectSourceRefsScope(rx, []string{obsSup}, SourceRefsScopeOpts{})
		if err != nil || !scSup.Suppressed || !scSup.Blocked {
			t.Fatalf("expected suppressed blocked, got %+v err=%v", scSup, err)
		}

		scBlk, err := InspectSourceRefsScope(rx, []string{obsSessBlk}, SourceRefsScopeOpts{})
		if err != nil || !scBlk.SessionBlocked || !scBlk.Blocked {
			t.Fatalf("expected session blocked, got %+v err=%v", scBlk, err)
		}

		scMissStrict, err := InspectSourceRefsScope(rx, []string{obsMissing}, SourceRefsScopeOpts{FailOnMissingObs: true})
		if err != nil || !scMissStrict.Blocked || !slices.Equal(scMissStrict.MissingRefs, []string{obsMissing}) {
			t.Fatalf("expected fail-closed missing obs, got %+v err=%v", scMissStrict, err)
		}
		scMissRelaxed, err := InspectSourceRefsScope(rx, []string{obsMissing}, SourceRefsScopeOpts{FailOnMissingObs: false})
		if err != nil || scMissRelaxed.Blocked || !strings.EqualFold(scMissRelaxed.MissingRefs[0], obsMissing) {
			t.Fatalf("expected non-blocked missing obs when FailOnMissingObs=false, got %+v err=%v", scMissRelaxed, err)
		}

		stActive, err := LoadRepositoryGateState(rx, repoActive)
		if err != nil || stActive.Blocked() || stActive.Repository == nil {
			t.Fatalf("LoadRepositoryGateState(active) = (%+v,%v), want non-blocked", stActive, err)
		}
		stDis, err := LoadRepositoryGateState(rx, repoDis)
		if err != nil || !stDis.Blocked() || stDis.Purged {
			t.Fatalf("LoadRepositoryGateState(disabled) = (%+v,%v), want blocked non-purged", stDis, err)
		}
		stPurged, err := LoadRepositoryGateState(rx, repoPurged)
		if err != nil || !stPurged.Blocked() || !stPurged.Purged {
			t.Fatalf("LoadRepositoryGateState(purged) = (%+v,%v), want purged blocked", stPurged, err)
		}
		stMissing, err := LoadRepositoryGateState(rx, repoMissing)
		if err != nil || !stMissing.Blocked() || stMissing.Repository != nil {
			t.Fatalf("LoadRepositoryGateState(missing) = (%+v,%v), want missing blocked", stMissing, err)
		}
		return nil
	}); err != nil {
		t.Fatalf("read tx: %v", err)
	}
}

func TestResolveSourceRefsClosureAndRevisionSearchHelpers(t *testing.T) {
	t.Parallel()
	s := openTestStore(t)
	ctx := context.Background()

	repoOK := model.NewRepositoryID().String()
	repoBlk := model.NewRepositoryID().String()
	wtOK := model.NewWorktreeID().String()
	wtBlk := model.NewWorktreeID().String()
	atomOK := model.NewAtomID().String()
	atomDel := model.NewAtomID().String()
	revParent := model.NewRevisionID().String()
	revChild := model.NewRevisionID().String()
	revDel := model.NewRevisionID().String()
	propID := model.NewRevisionProposalID().String()
	propRev := model.NewRevisionID().String()

	if err := s.WithWriteTx(ctx, func(tx *Tx) error {
		if err := tx.UpsertRepository(Repository{
			RepositoryID: repoOK, RepositoryRevision: 1, ObjectFormat: "sha1",
			CommonDirDev: 1, CommonDirIno: 1, CurrentPath: "/ok", RecordedAtUS: 100, PayloadJSON: `{}`,
		}); err != nil {
			return err
		}
		if err := tx.UpsertRepository(Repository{
			RepositoryID: repoBlk, RepositoryRevision: 1, ObjectFormat: "sha1",
			CommonDirDev: 1, CommonDirIno: 2, CurrentPath: "/blk", UserDisabled: true,
			RecordedAtUS: 100, PayloadJSON: `{}`,
		}); err != nil {
			return err
		}
		if err := tx.UpsertWorktree(Worktree{
			WorktreeID: wtOK, WorktreeRevision: 1, IsCurrent: true,
			RepositoryID: repoOK, Kind: "main", Lifecycle: "active", RecordedAtUS: 100, PayloadJSON: `{}`,
		}); err != nil {
			return err
		}
		if err := tx.UpsertWorktree(Worktree{
			WorktreeID: wtBlk, WorktreeRevision: 1, IsCurrent: true,
			RepositoryID: repoBlk, Kind: "main", Lifecycle: "active", RecordedAtUS: 100, PayloadJSON: `{}`,
		}); err != nil {
			return err
		}
		for _, a := range []Atom{
			{
				RevisionID: revParent, AtomID: atomOK, IsCurrent: false, Kind: "fact",
				ScopeKind: "repository", RepositoryID: &repoOK, WorktreeID: &wtOK,
				LifecycleStatus: "active", EpistemicStatus: "supported", Authority: "user_explicit",
				Subject: "s", Predicate: "p", Text: "v1", CreatedAtUS: 100, OccurredAtUS: 100,
				IngestedAtUS: 100, PayloadJSON: `{}`,
			},
			{
				RevisionID: revChild, AtomID: atomOK, IsCurrent: true, ParentRevisionID: &revParent,
				Kind: "fact", ScopeKind: "repository", RepositoryID: &repoOK, WorktreeID: &wtOK,
				LifecycleStatus: "active", EpistemicStatus: "supported", Authority: "user_explicit",
				Subject: "s", Predicate: "p", Text: "v2", CreatedAtUS: 200, OccurredAtUS: 200,
				IngestedAtUS: 200, PayloadJSON: `{}`,
			},
			{
				RevisionID: revDel, AtomID: atomDel, IsCurrent: true, Kind: "fact",
				ScopeKind: "repository", RepositoryID: &repoOK,
				LifecycleStatus: "active", EpistemicStatus: "supported", Authority: "user_explicit",
				Subject: "s", Predicate: "p", Text: "del", CreatedAtUS: 150, OccurredAtUS: 150,
				IngestedAtUS: 150, PayloadJSON: `{}`,
			},
		} {
			if err := tx.UpsertAtom(a); err != nil {
				return err
			}
		}
		if err := tx.UpsertProposal(Proposal{
			ProposalRevisionID: propRev, ProposalID: propID, IsCurrent: true,
			TargetKind: "atom", TargetID: &atomOK, BaseRevisionID: &revChild,
			Operation: "revise", Status: "pending", CreatedBy: "test",
			WorktreeID: &wtBlk, CreatedAtUS: 210, OccurredAtUS: 210, IngestedAtUS: 210, PayloadJSON: `{}`,
		}); err != nil {
			return err
		}
		cur := "current"
		srcKind := "object_projection"
		suppHash := "hash-keep"
		if _, err := tx.UpsertSearchDoc(SearchDoc{
			DocID: revParent, RowVariant: "object", CandidateID: &revParent, SourceRef: &atomOK,
			SourceKind: &srcKind, Currentness: &cur, SuppressionRefHash: &suppHash,
			InstructionAuthority: "none", SourceSequence: 42, Text: "parent doc",
		}); err != nil {
			return err
		}
		if err := tx.MarkParentSearchDocsHistorical(revParent); err != nil {
			return err
		}
		if err := tx.UpsertRevisionSearchDoc(SearchDoc{
			DocID: revParent, RowVariant: "object", CandidateID: &revParent, SourceRef: &atomOK,
			Currentness: &cur, InstructionAuthority: "none", Text: "parent doc updated",
		}); err != nil {
			return err
		}
		if err := tx.MarkParentSearchDocsHistorical(revParent); err != nil {
			return err
		}
		_, err := tx.ForgetObject(ForgetObjectRequest{
			TargetKind: "atom", TargetID: atomDel, ExactRevisionIDs: []string{revDel},
		})
		return err
	}); err != nil {
		t.Fatalf("seed write tx: %v", err)
	}

	if err := s.WithReadTx(ctx, func(rx *ReadTx) error {
		doc, err := rx.GetSearchDoc(revParent)
		if err != nil {
			return err
		}
		if doc.Currentness == nil || *doc.Currentness != "historical" {
			t.Fatalf("expected historical currentness, got %v", doc.Currentness)
		}
		if doc.SourceKind == nil || *doc.SourceKind != "object_projection" ||
			doc.SuppressionRefHash == nil || *doc.SuppressionRefHash != "hash-keep" ||
			doc.SourceSequence != 42 {
			t.Fatalf("UpsertRevisionSearchDoc lost preserved metadata: %+v", doc)
		}

		items, total, hasMore, err := rx.ListRevisionsWithTotal(ctx, "atom", atomOK, nil, 1)
		if err != nil {
			return err
		}
		if total != 2 || len(items) != 1 || !hasMore {
			t.Fatalf("ListRevisionsWithTotal page1 = (len=%d total=%d hasMore=%v), want (1,2,true)",
				len(items), total, hasMore)
		}
		page2, total2, hasMore2, err := rx.ListRevisionsWithTotal(ctx, "atom", atomOK, &RevisionCursor{
			UpdatedSeq: items[0].UpdatedSeq, RevisionID: items[0].RevisionID,
		}, 1)
		if err != nil || total2 != 2 || len(page2) != 1 || hasMore2 {
			t.Fatalf("ListRevisionsWithTotal page2 = (len=%d total=%d hasMore=%v err=%v), want (1,2,false,nil)",
				len(page2), total2, hasMore2, err)
		}

		clOK, err := ResolveSourceRefsClosure(ctx, rx, []string{atomOK})
		if err != nil || clOK.Blocked || !slices.Equal(clOK.Repos, []string{repoOK}) {
			t.Fatalf("ResolveSourceRefsClosure(atomOK) = (%+v,%v), want clean repoOK", clOK, err)
		}
		clDel, err := ResolveSourceRefsClosure(ctx, rx, []string{revDel})
		if err != nil || !clDel.ObjectDeleted || !clDel.Blocked {
			t.Fatalf("ResolveSourceRefsClosure(revDel) = (%+v,%v), want ObjectDeleted+Blocked", clDel, err)
		}
		clProp, err := ResolveSourceRefsClosure(ctx, rx, []string{propID})
		if err != nil || !clProp.RepoBlocked || !clProp.Blocked {
			t.Fatalf("ResolveSourceRefsClosure(propID) = (%+v,%v), want RepoBlocked+Blocked", clProp, err)
		}
		return nil
	}); err != nil {
		t.Fatalf("verify read tx: %v", err)
	}
}
