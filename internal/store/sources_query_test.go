package store

import (
	"context"
	"errors"
	"fmt"
	"testing"
)

func TestListSourceCatalogUnassignedOnlyInSQL(t *testing.T) {
	s := openTestStore(t)
	ctx := context.Background()

	repoID := "repo:01950000-0000-7000-8000-000000000101"
	wtID := "wt:01950000-0000-7000-8000-000000000101"

	if err := s.WithWriteTx(ctx, func(tx *Tx) error {
		if err := tx.UpsertRepository(Repository{
			RepositoryID: repoID, RepositoryRevision: 1, ObjectFormat: "sha1",
			CommonDirDev: 1, CommonDirIno: 1, CurrentPath: "/p/repo",
			RecordedAtUS: 1000, PayloadJSON: `{}`,
		}); err != nil {
			return err
		}
		for _, sess := range []Session{
			{
				SourceKey: "src-assigned-newest", SessionID: "sess-assigned-newest",
				SourceInstanceID: strPtr("inst-assigned-newest"), Revision: 1,
				SourcePath: "/s/1", SourceFormat: "codex_session_jsonl",
				SourceRevision: "r1", SourceFingerprint: "fp1",
				MetadataState: "indexed", BodyState: "imported",
				WorkspaceResolutionKind: "repository",
				ResolvedRepositoryID:    strPtr(repoID),
				UpdatedAtUS:             3000, MetadataJSON: `{}`,
			},
			{
				SourceKey: "src-wt-only", SessionID: "sess-wt-only",
				SourceInstanceID: strPtr("inst-wt-only"), Revision: 1,
				SourcePath: "/s/2", SourceFormat: "codex_session_jsonl",
				SourceRevision: "r1", SourceFingerprint: "fp2",
				MetadataState: "indexed", BodyState: "imported",
				WorkspaceResolutionKind: "worktree",
				ResolvedWorktreeID:      strPtr(wtID),
				UpdatedAtUS:             2500, MetadataJSON: `{}`,
			},
			{
				SourceKey: "src-unassigned-1", SessionID: "sess-unassigned-1",
				SourceInstanceID: strPtr("inst-unassigned-1"), Revision: 1,
				SourcePath: "/s/3", SourceFormat: "codex_session_jsonl",
				SourceRevision: "r1", SourceFingerprint: "fp3",
				MetadataState: "indexed", BodyState: "not_imported",
				WorkspaceResolutionKind: "unresolved",
				UpdatedAtUS:             2000, MetadataJSON: `{}`,
			},
			{
				SourceKey: "src-unassigned-2", SessionID: "sess-unassigned-2",
				SourceInstanceID: strPtr("inst-unassigned-2"), Revision: 1,
				SourcePath: "/s/4", SourceFormat: "codex_session_jsonl",
				SourceRevision: "r1", SourceFingerprint: "fp4",
				MetadataState: "indexed", BodyState: "not_imported",
				WorkspaceResolutionKind: "unresolved",
				UpdatedAtUS:             1000, MetadataJSON: `{}`,
			},
		} {
			if err := tx.UpsertSession(sess); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		t.Fatalf("seed sessions: %v", err)
	}

	if err := s.WithReadTx(ctx, func(rx *ReadTx) error {
		p1, err := rx.ListSourceCatalog(SourceCatalogQuery{UnassignedOnly: true, Limit: 1})
		if err != nil {
			return err
		}
		if p1.TotalCount != 2 || len(p1.Items) != 1 || !p1.HasMore || p1.Items[0].SourceKey != "src-unassigned-1" {
			t.Fatalf("unassigned page 1 mismatch: total=%d items=%d hasMore=%v got=%+v", p1.TotalCount, len(p1.Items), p1.HasMore, p1.Items)
		}

		p2, err := rx.ListSourceCatalog(SourceCatalogQuery{UnassignedOnly: true, Limit: 1, AfterCursor: p1.NextCursor})
		if err != nil {
			return err
		}
		if p2.TotalCount != 2 || len(p2.Items) != 1 || p2.HasMore || p2.Items[0].SourceKey != "src-unassigned-2" {
			t.Fatalf("unassigned page 2 mismatch: total=%d items=%d hasMore=%v got=%+v", p2.TotalCount, len(p2.Items), p2.HasMore, p2.Items)
		}

		// Assigned session cursor must be rejected under UnassignedOnly=true.
		if _, err := rx.ListSourceCatalog(SourceCatalogQuery{
			UnassignedOnly: true,
			AfterCursor:    FormatSourceCatalogCursor(3000, "src-assigned-newest"),
		}); !errors.Is(err, ErrInvalidInput) {
			t.Fatalf("expected ErrInvalidInput for assigned cursor under UnassignedOnly, got %v", err)
		}
		return nil
	}); err != nil {
		t.Fatalf("read tx: %v", err)
	}
}

func TestSourceArchiveCountsAndRevisionsCount(t *testing.T) {
	s := openTestStore(t)
	ctx := context.Background()

	const (
		instID = "session-rollout:archive-count-test:live"
		revCur = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
		revOld = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
		revMid = "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc"
	)

	if err := s.WithWriteTx(ctx, func(tx *Tx) error {
		if err := tx.UpsertSession(Session{
			SourceKey: instID, SessionID: "archive-count-test",
			SourceInstanceID: strPtr(instID), Revision: 1,
			SourcePath: "/s/arc", SourceFormat: "codex_session_jsonl",
			SourceRevision: revCur, SourceFingerprint: revCur,
			MetadataState: "indexed", BodyState: "imported",
			WorkspaceResolutionKind: "unresolved", UpdatedAtUS: 1000, MetadataJSON: `{}`,
		}); err != nil {
			return err
		}
		for _, wm := range []SourceWatermark{
			{SourceInstanceID: instID, SourceRevision: revCur, AdmissionSeq: 1, SourceSequence: 10},
			{SourceInstanceID: instID, SourceRevision: revMid, AdmissionSeq: 5, SourceSequence: 50},
			{SourceInstanceID: instID, SourceRevision: revOld, AdmissionSeq: 2, SourceSequence: 20},
		} {
			if err := tx.UpsertSourceWatermark(wm); err != nil {
				return err
			}
		}
		for seq := int64(1); seq <= 5; seq++ {
			if err := tx.UpsertSourceRecord(SourceRecord{
				SourceObservationID:  fmt.Sprintf("obs:arc-%d", seq),
				SourceReceiptID:      fmt.Sprintf("src:arc-%d", seq),
				SourceInstanceID:     instID,
				SourceRevision:       revCur,
				SourceRecordIdentity: fmt.Sprintf("rec-%d", seq),
				SourceSessionRef:     "archive-count-test",
				SourceKind:           "codex_session_jsonl",
				ObservationRole:      "message",
				ArchiveMode:          "exact",
				SourceSequence:       seq,
				CasRef:               fmt.Sprintf("cas:%d", seq),
				EventTimeUS:          1000 + seq,
				RecordedAtUS:         1000 + seq,
				ReceiptJSON:          `{}`,
				ObservationJSON:      `{}`,
			}); err != nil {
				return err
			}
		}
		for i := 1; i <= 3; i++ {
			if err := tx.UpsertAtom(Atom{
				RevisionID:      fmt.Sprintf("01960000-0000-7000-8000-00000000000%d", i),
				AtomID:          "atom:count-test",
				IsCurrent:       i == 3,
				Kind:            "claim",
				ScopeKind:       "global",
				LifecycleStatus: "active",
				EpistemicStatus: "unverified",
				Authority:       "agent_inferred",
				Subject:         "s",
				Predicate:       "p",
				Text:            fmt.Sprintf("rev %d", i),
				CreatedAtUS:     int64(i * 100),
				OccurredAtUS:    int64(i * 100),
				IngestedAtUS:    int64(i * 100),
				UpdatedSeq:      int64(i * 10),
				PayloadJSON:     `{}`,
			}); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		t.Fatalf("seed archive & revisions: %v", err)
	}

	if err := s.WithReadTx(ctx, func(rx *ReadTx) error {
		revCnt, err := rx.CountSourceArchiveRevisions(instID)
		if err != nil || revCnt != 3 {
			t.Fatalf("CountSourceArchiveRevisions=%d err=%v, want 3", revCnt, err)
		}

		// Paginate archive revisions 1 at a time: revCur -> revMid -> revOld.
		var seenRevs []string
		var cur *SourceArchiveRevisionCursor
		for step := range 5 {
			page, hasMore, err := rx.ListSourceArchiveRevisions(instID, "", cur, 1)
			if err != nil {
				return fmt.Errorf("step %d: %w", step, err)
			}
			if len(page) != 1 {
				t.Fatalf("step %d expected 1 revision, got %d", step, len(page))
			}
			seenRevs = append(seenRevs, page[0].Watermark.SourceRevision)
			if !hasMore {
				break
			}
			cur = &SourceArchiveRevisionCursor{
				IsCurrent:      page[0].IsCurrent,
				AdmissionSeq:   page[0].Watermark.AdmissionSeq,
				SourceSequence: page[0].Watermark.SourceSequence,
				SourceRevision: page[0].Watermark.SourceRevision,
			}
		}
		if len(seenRevs) != 3 || seenRevs[0] != revCur || seenRevs[1] != revMid || seenRevs[2] != revOld {
			t.Fatalf("archive revisions pagination mismatch: %v", seenRevs)
		}

		// Empty cursor must be rejected.
		if _, _, err := rx.ListSourceArchiveRevisions(instID, "", &SourceArchiveRevisionCursor{}, 1); !errors.Is(err, ErrInvalidInput) {
			t.Fatalf("expected ErrInvalidInput for empty archive revision cursor, got %v", err)
		}

		// CountSourceArchiveRecords full vs ranged [2, 4).
		allCnt, err := rx.CountSourceArchiveRecords(SourceArchiveRecordsQuery{
			SourceInstanceID: instID, SourceRevision: revCur,
		})
		if err != nil || allCnt != 5 {
			t.Fatalf("CountSourceArchiveRecords full=%d err=%v, want 5", allCnt, err)
		}
		fromSeq, untilSeq := int64(2), int64(4)
		rangeCnt, err := rx.CountSourceArchiveRecords(SourceArchiveRecordsQuery{
			SourceInstanceID: instID, SourceRevision: revCur,
			FromSequence: &fromSeq, UntilSequence: &untilSeq,
		})
		if err != nil || rangeCnt != 2 {
			t.Fatalf("CountSourceArchiveRecords [2,4)=%d err=%v, want 2", rangeCnt, err)
		}

		// CountReadableRevisions across valid and invalid kinds.
		atomRevCnt, err := rx.CountReadableRevisions("atom", "atom:count-test")
		if err != nil || atomRevCnt != 3 {
			t.Fatalf("CountReadableRevisions(atom)=%d err=%v, want 3", atomRevCnt, err)
		}
		if _, err := rx.CountReadableRevisions("unknown_kind", "x"); !errors.Is(err, ErrInvalidInput) {
			t.Fatalf("expected ErrInvalidInput for unknown revision kind, got %v", err)
		}
		return nil
	}); err != nil {
		t.Fatalf("read tx: %v", err)
	}
}
