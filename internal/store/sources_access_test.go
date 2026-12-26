package store

import (
	"context"
	"fmt"
	"strings"
	"testing"
)

func TestSourceLineageAndAutomaticAcceptanceAccessFiltering(t *testing.T) {
	s := openTestStore(t)
	ctx := context.Background()

	const (
		repoActive   = "repo:01970000-0000-7000-8000-000000000001"
		repoDisabled = "repo:01970000-0000-7000-8000-000000000002"
		repoRevoked  = "repo:01970000-0000-7000-8000-000000000003"
		repoPurged   = "repo:01970000-0000-7000-8000-000000000004"

		wtActive   = "wt:01970000-0000-7000-8000-000000000001"
		wtDisabled = "wt:01970000-0000-7000-8000-000000000002"
		wtRevoked  = "wt:01970000-0000-7000-8000-000000000003"
		wtPurged   = "wt:01970000-0000-7000-8000-000000000004"
	)

	type repoSpec struct {
		tag, repoID, wtID, sessID, instID, srcRev, atomID, atomRev, propID, propRev string
		disabled, revoked                                                           bool
	}
	specs := []repoSpec{
		{
			tag: "active", repoID: repoActive, wtID: wtActive,
			sessID: "sess-acc-active", instID: "session-rollout:sess-acc-active:live",
			srcRev: strings.Repeat("1", 64),
			atomID: "atom:acc-active", atomRev: "arev-acc-active",
			propID: "proposal:auto-active", propRev: "prev-auto-active",
		},
		{
			tag: "disabled", repoID: repoDisabled, wtID: wtDisabled,
			sessID: "sess-acc-disabled", instID: "session-rollout:sess-acc-disabled:live",
			srcRev: strings.Repeat("2", 64),
			atomID: "atom:acc-disabled", atomRev: "arev-acc-disabled",
			propID: "proposal:auto-disabled", propRev: "prev-auto-disabled",
			disabled: true,
		},
		{
			tag: "revoked", repoID: repoRevoked, wtID: wtRevoked,
			sessID: "sess-acc-revoked", instID: "session-rollout:sess-acc-revoked:live",
			srcRev: strings.Repeat("3", 64),
			atomID: "atom:acc-revoked", atomRev: "arev-acc-revoked",
			propID: "proposal:auto-revoked", propRev: "prev-auto-revoked",
			revoked: true,
		},
		{
			tag: "purged", repoID: repoPurged, wtID: wtPurged,
			sessID: "sess-acc-purged", instID: "session-rollout:sess-acc-purged:live",
			srcRev: strings.Repeat("4", 64),
			atomID: "atom:acc-purged", atomRev: "arev-acc-purged",
			propID: "proposal:auto-purged", propRev: "prev-auto-purged",
		},
	}

	if err := s.WithWriteTx(ctx, func(tx *Tx) error {
		for i, sp := range specs {
			if err := tx.UpsertRepository(Repository{
				RepositoryID: sp.repoID, RepositoryRevision: 1, ObjectFormat: "sha1",
				CommonDirDev: 1, CommonDirIno: int64(100 + i),
				CurrentPath: fmt.Sprintf("/repo/%s", sp.tag),
				UserDisabled: sp.disabled, TrustRevoked: sp.revoked,
				RecordedAtUS: 1000, PayloadJSON: `{}`,
			}); err != nil {
				return err
			}
			if err := tx.UpsertWorktree(Worktree{
				WorktreeID: sp.wtID, WorktreeRevision: 1, IsCurrent: true,
				RepositoryID: sp.repoID, Kind: "main", Lifecycle: "active",
				RecordedAtUS: 1000, PayloadJSON: `{}`,
			}); err != nil {
				return err
			}

			rCopy, wCopy, instCopy := sp.repoID, sp.wtID, sp.instID
			if err := tx.UpsertSession(Session{
				SourceKey: sp.instID, SessionID: sp.sessID, SourceInstanceID: &instCopy,
				Revision: 1, SourcePath: fmt.Sprintf("/tmp/%s.jsonl", sp.tag),
				SourceFormat: "codex_session_jsonl", SourceRevision: sp.srcRev,
				SourceFingerprint: sp.srcRev, MetadataState: "indexed", BodyState: "imported",
				WorkspaceResolutionKind: "repository", ResolvedRepositoryID: &rCopy,
				ResolvedWorktreeID: &wCopy, UpdatedAtUS: int64(5000 - i*100), MetadataJSON: `{}`,
			}); err != nil {
				return err
			}
			if err := tx.UpsertSourceWatermark(SourceWatermark{
				SourceInstanceID: sp.instID, SourceRevision: sp.srcRev,
				AdmissionSeq: 1, SourceSequence: 5,
			}); err != nil {
				return err
			}
			surfText := "SECRET_TRANSCRIPT_" + sp.tag
			if err := tx.UpsertSourceRecord(SourceRecord{
				SourceObservationID: "obs:" + sp.srcRev, SourceReceiptID: "src:" + sp.srcRev,
				SourceInstanceID: sp.instID, SourceRevision: sp.srcRev,
				SourceRecordIdentity: "rec-" + sp.tag, SourceSessionRef: sp.sessID,
				SourceKind: "codex_session_jsonl", ObservationRole: "message",
				ArchiveMode: "exact", SourceSequence: 10, CasRef: "cas:" + sp.tag,
				ProtectedLength: int64(len(surfText)), OriginalLength: int64(len(surfText)),
				EventTimeUS: 2000, RecordedAtUS: 2000,
				RepositoryID: &rCopy, WorktreeID: &wCopy, SurfaceText: &surfText,
				ReceiptJSON: `{}`, ObservationJSON: `{}`,
			}); err != nil {
				return err
			}
			epID := "ep:acc-" + sp.tag
			epRev := "eprev-acc-" + sp.tag
			if err := tx.UpsertWorkEpisode(WorkEpisode{
				RevisionID: epRev, EpisodeID: epID, IsCurrent: true,
				TaskID: "task:acc-" + sp.tag, WorkstreamID: "ws:acc-" + sp.tag,
				RepositoryID: &rCopy, WorktreeID: &wCopy,
				LifecycleStatus: "closed", BoundaryStatus: "confirmed",
				SourceWatermark: 5, SemanticWatermark: 5,
				OccurredAtUS: 1000, IngestedAtUS: 1000, PayloadJSON: `{}`,
			}, sp.sessID); err != nil {
				return err
			}
			epIDCopy := epID
			if err := tx.UpsertSemanticDigest(SemanticDigest{
				SemanticDigestID: "sdig:ep-" + sp.tag, EpisodeID: &epIDCopy,
				Status: "llm_enriched", TriggerKind: "episode_finalization",
				FromWatermark: 1, ToWatermark: 5, RepositoryID: &rCopy, WorktreeID: &wCopy,
				CreatedAtUS: 1000, OccurredAtUS: 1000, IngestedAtUS: 1000, PayloadJSON: `{}`,
			}); err != nil {
				return err
			}
			if err := tx.UpsertSemanticDigest(SemanticDigest{
				SemanticDigestID: "sdig:leg-" + sp.tag, EpisodeID: nil,
				SourceInstanceID: &instCopy, Status: "llm_enriched",
				TriggerKind: "source_messages", FromWatermark: 0, ToWatermark: 2,
				RepositoryID: &rCopy, WorktreeID: &wCopy,
				CreatedAtUS: 1000, OccurredAtUS: 1000, IngestedAtUS: 1000, PayloadJSON: `{}`,
			}); err != nil {
				return err
			}
			if err := tx.UpsertAtom(Atom{
				RevisionID: sp.atomRev, AtomID: sp.atomID, IsCurrent: true,
				Kind: "fact", ScopeKind: "repository", RepositoryID: &rCopy, WorktreeID: &wCopy,
				LifecycleStatus: "active", EpistemicStatus: "confirmed", Authority: "user_explicit",
				Subject: "sub-" + sp.tag, Predicate: "is", Text: "text-" + sp.tag,
				CreatedAtUS: 1000, OccurredAtUS: 1000, IngestedAtUS: 1000, PayloadJSON: `{}`,
			}); err != nil {
				return err
			}
			auth := "deep_dream_descriptive"
			if err := tx.UpsertProposal(Proposal{
				ProposalRevisionID: sp.propRev, ProposalID: sp.propID, IsCurrent: true,
				TargetKind: "atom", Operation: "create", Status: "accepted",
				CreatedBy: "deep_dream", AcceptanceAuthority: &auth,
				ScopeKind: strPtr("repository"), RepositoryID: &rCopy, WorktreeID: &wCopy,
				CreatedAtUS: 1000, OccurredAtUS: 1000, IngestedAtUS: 1000, PayloadJSON: `{}`,
			}); err != nil {
				return err
			}
			// Pending proposal so we also verify store.ListInbox stays purge-only (#829).
			if err := tx.UpsertProposal(Proposal{
				ProposalRevisionID: "pend-rev-" + sp.tag, ProposalID: "proposal:pend-" + sp.tag,
				IsCurrent: true, TargetKind: "atom", Operation: "create", Status: "pending",
				CreatedBy: "agent", ScopeKind: strPtr("repository"),
				RepositoryID: &rCopy, WorktreeID: &wCopy,
				CreatedAtUS: 1000, OccurredAtUS: 1000, IngestedAtUS: 1000, PayloadJSON: `{}`,
			}); err != nil {
				return err
			}
		}

		// Worktree-only automatic acceptance on disabled repo (repository_id NULL, worktree_id set).
		authWT := "core_automatic"
		wtDisCopy := wtDisabled
		if err := tx.UpsertProposal(Proposal{
			ProposalRevisionID: "prev-auto-wt-disabled", ProposalID: "proposal:auto-wt-disabled",
			IsCurrent: true, TargetKind: "atom", Operation: "create", Status: "accepted",
			CreatedBy: "system", AcceptanceAuthority: &authWT,
			ScopeKind: strPtr("worktree"), WorktreeID: &wtDisCopy,
			CreatedAtUS: 1000, OccurredAtUS: 1000, IngestedAtUS: 1000, PayloadJSON: `{}`,
		}); err != nil {
			return err
		}

		// Mark repoPurged in scope_purges.
		return execSQL(tx.conn, `
			INSERT INTO scope_purges (
				repository_id, repository_revision, stage, confirmation_frontier,
				deletion_generation, next_ordinal, purge_job_id, recorded_at_us, updated_seq, payload_json
			) VALUES (?, 1, 'purged', 1, 1, 0, 'job:purge-acc-1', 1000, 10, '{}')
		`, repoPurged)
	}); err != nil {
		t.Fatalf("seed access fixtures: %v", err)
	}

	if err := s.WithReadTx(ctx, func(rx *ReadTx) error {
		// 1. ListSourceCatalog: only active session visible in all, repo filter, and exact lookup.
		catAll, err := rx.ListSourceCatalog(SourceCatalogQuery{Limit: 20})
		if err != nil {
			return err
		}
		if catAll.TotalCount != 1 || len(catAll.Items) != 1 || catAll.Items[0].SessionID != "sess-acc-active" {
			t.Fatalf("ListSourceCatalog(all) leaked non-active sessions: total=%d items=%+v",
				catAll.TotalCount, catAll.Items)
		}
		for _, sp := range specs[1:] {
			byRepo, err := rx.ListSourceCatalog(SourceCatalogQuery{RepositoryID: sp.repoID, Limit: 20})
			if err != nil || byRepo.TotalCount != 0 || len(byRepo.Items) != 0 {
				t.Fatalf("ListSourceCatalog(repo=%s) leaked: total=%d items=%+v err=%v",
					sp.tag, byRepo.TotalCount, byRepo.Items, err)
			}
			byInst, err := rx.ListSourceCatalog(SourceCatalogQuery{SourceInstanceID: sp.instID, Limit: 1})
			if err != nil || byInst.TotalCount != 0 || len(byInst.Items) != 0 {
				t.Fatalf("ListSourceCatalog(exact=%s) leaked: total=%d items=%+v err=%v",
					sp.tag, byInst.TotalCount, byInst.Items, err)
			}
		}

		// 2. SourceArchive revisions & records: active readable, disabled/revoked/purged hidden.
		for _, sp := range specs {
			want := int64(0)
			if sp.tag == "active" {
				want = 1
			}
			revCnt, err := rx.CountSourceArchiveRevisions(sp.instID)
			if err != nil || revCnt != want {
				t.Fatalf("CountSourceArchiveRevisions(%s)=%d err=%v want %d", sp.tag, revCnt, err, want)
			}
			revs, _, err := rx.ListSourceArchiveRevisions(sp.instID, "", nil, 10)
			if err != nil || int64(len(revs)) != want {
				t.Fatalf("ListSourceArchiveRevisions(%s)=%d err=%v want %d", sp.tag, len(revs), err, want)
			}
			recQ := SourceArchiveRecordsQuery{SourceInstanceID: sp.instID, SourceRevision: sp.srcRev, Limit: 10}
			recCnt, err := rx.CountSourceArchiveRecords(recQ)
			if err != nil || recCnt != want {
				t.Fatalf("CountSourceArchiveRecords(%s)=%d err=%v want %d", sp.tag, recCnt, err, want)
			}
			recs, _, err := rx.ListSourceArchiveRecords(recQ)
			if err != nil || int64(len(recs)) != want {
				t.Fatalf("ListSourceArchiveRecords(%s)=%d err=%v want %d", sp.tag, len(recs), err, want)
			}
		}

		// 3. SessionEpisodes: active returns episode + digest + legacy + uncut; non-active returns all 0.
		for _, sp := range specs {
			epCnt, err := rx.CountSessionEpisodes(sp.sessID)
			if err != nil {
				return err
			}
			epPage, err := rx.ListSessionEpisodes(SessionEpisodesQuery{
				SessionID: sp.sessID, SourceInstanceID: sp.instID, Limit: 10,
			})
			if err != nil {
				return err
			}
			if sp.tag == "active" {
				if epCnt != 1 || len(epPage.Items) != 1 || len(epPage.Items[0].Digests) != 1 ||
					len(epPage.LegacyDigests) != 1 || epPage.PendingUncutCount != 1 {
					t.Fatalf("active SessionEpisodes mismatch: cnt=%d page=%+v", epCnt, epPage)
				}
			} else if epCnt != 0 || len(epPage.Items) != 0 || len(epPage.LegacyDigests) != 0 ||
				epPage.PendingUncutCount != 0 {
				t.Fatalf("%s SessionEpisodes leaked: cnt=%d items=%d legacy=%d uncut=%d",
					sp.tag, epCnt, len(epPage.Items), len(epPage.LegacyDigests), epPage.PendingUncutCount)
			}
		}

		// 4. ListRevisions & CountReadableRevisions: only active atom visible.
		for _, sp := range specs {
			want := int64(0)
			if sp.tag == "active" {
				want = 1
			}
			cnt, err := rx.CountReadableRevisions("atom", sp.atomID)
			if err != nil || cnt != want {
				t.Fatalf("CountReadableRevisions(%s)=%d err=%v want %d", sp.tag, cnt, err, want)
			}
			revs, _, err := rx.ListRevisions("atom", sp.atomID, nil, 10)
			if err != nil || int64(len(revs)) != want {
				t.Fatalf("ListRevisions(%s)=%d err=%v want %d", sp.tag, len(revs), err, want)
			}
		}

		// 5. ListAutomaticAcceptanceRefs: ONLY active automatic proposal visible.
		autos, _, err := rx.ListAutomaticAcceptanceRefs("", 20)
		if err != nil {
			return err
		}
		if len(autos) != 1 || autos[0].ProposalRevisionID != "prev-auto-active" {
			t.Fatalf("ListAutomaticAcceptanceRefs leaked non-readable proposals: %+v", autos)
		}

		// 6. Store-level ListInbox MUST remain purge-only (preserving #829 contract).
		inbox, _, err := rx.ListInbox("", 20)
		if err != nil {
			return err
		}
		if len(inbox) != 3 {
			t.Fatalf("ListInbox purge-only contract broken: got %d items (want active+disabled+revoked): %+v",
				len(inbox), inbox)
		}
		return nil
	}); err != nil {
		t.Fatalf("read tx: %v", err)
	}
}
