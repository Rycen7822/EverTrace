package store

import (
	"context"
	"path/filepath"
	"strings"
	"testing"

	"evertrace/core/model"
)

func strPtr(s string) *string { return &s }
func int64Ptr(v int64) *int64 { return &v }

func openTestStore(t *testing.T, opts ...Option) *Store {
	t.Helper()
	dataDir := filepath.Join(t.TempDir(), "data")
	s, err := Open(dataDir, opts...)
	if err != nil {
		t.Fatalf("Open(%q): %v", dataDir, err)
	}
	t.Cleanup(func() { _ = s.Close() })
	return s
}

func mustWriteTx(t *testing.T, s *Store, fn func(tx *Tx) error) {
	t.Helper()
	if err := s.WithWriteTx(context.Background(), fn); err != nil {
		t.Fatalf("WithWriteTx: %v", err)
	}
}

func mustReadTx(t *testing.T, s *Store, fn func(rx *ReadTx) error) {
	t.Helper()
	if err := s.WithReadTx(context.Background(), fn); err != nil {
		t.Fatalf("WithReadTx: %v", err)
	}
}

func testGuards(seed byte) model.ObjectDeletionGuards {
	h := strings.Repeat(string([]byte{'0' + seed}), 64)
	return model.ObjectDeletionGuards{
		SemanticKindHash:          h,
		CanonicalPayloadHash:      h,
		ScopeIdentityHash:         h,
		SourceDerivationGuardHash: h,
	}
}

func searchFTS(rx *ReadTx, query string, limit int) ([]FTSSearchHit, error) {
	mq, ok := BuildMatchQuery(query)
	if !ok {
		return []FTSSearchHit{}, nil
	}
	return QueryFTSWithTieBreak(rx, `search_fts MATCH ?`, []any{mq}, limit)
}

func seedRepo(tx *Tx, repoID, path string, ino int64, disabled, revoked bool) error {
	return tx.UpsertRepository(Repository{
		RepositoryID: repoID, RepositoryRevision: 1, ObjectFormat: "sha1",
		CommonDirDev: 1, CommonDirIno: ino, CurrentPath: path,
		UserDisabled: disabled, TrustRevoked: revoked, RecordedAtUS: 1000, PayloadJSON: `{}`,
	})
}

func seedWorktree(tx *Tx, wtID, repoID, kind, path string) error {
	var p *string
	if path != "" {
		p = &path
	}
	return tx.UpsertWorktree(Worktree{
		WorktreeID: wtID, WorktreeRevision: 1, IsCurrent: true, RepositoryID: repoID,
		Kind: kind, Lifecycle: "active", CurrentPath: p, RecordedAtUS: 1000, PayloadJSON: `{}`,
	})
}

func seedTask(tx *Tx, revID, taskID, goal, payload string) error {
	if payload == "" {
		payload = `{}`
	}
	return tx.UpsertTask(Task{
		RevisionID: revID, TaskID: taskID, IsCurrent: true, Lifecycle: "active",
		CanonicalGoal: goal, CreatedAtUS: 1000, OccurredAtUS: 1000, IngestedAtUS: 1000, PayloadJSON: payload,
	})
}

func seedAtom(tx *Tx, revID, atomID, scopeKind string, repoID, taskID *string, text string) error {
	return tx.UpsertAtom(Atom{
		RevisionID: revID, AtomID: atomID, IsCurrent: true, Kind: "fact",
		ScopeKind: scopeKind, RepositoryID: repoID, TaskID: taskID,
		LifecycleStatus: "active", EpistemicStatus: "supported", Authority: "user_explicit",
		Subject: "s", Predicate: "p", Text: text,
		CreatedAtUS: 1000, OccurredAtUS: 1000, IngestedAtUS: 1000, PayloadJSON: `{}`,
	})
}

func seedProcedure(tx *Tx, revID, procID, scopeKind string, repoID *string, pubState, title string) error {
	return tx.UpsertProcedure(Procedure{
		RevisionID: revID, ProcedureID: procID, IsCurrent: true, ScopeKind: scopeKind,
		RepositoryID: repoID, PublicationState: pubState, Title: title, Summary: "sum",
		CreatedAtUS: 1000, OccurredAtUS: 1000, IngestedAtUS: 1000, PayloadJSON: `{}`,
	})
}

func seedProposal(tx *Tx, revID, propID, targetKind, status string, repoID *string) error {
	return tx.UpsertProposal(Proposal{
		ProposalRevisionID: revID, ProposalID: propID, IsCurrent: true,
		TargetKind: targetKind, Operation: "create", Status: status, CreatedBy: "agent",
		RepositoryID: repoID, CreatedAtUS: 1000, OccurredAtUS: 1000, IngestedAtUS: 1000, PayloadJSON: `{}`,
	})
}

func seedObjDoc(tx *Tx, docID, candID, srcRef, objKind string, repoID, wtID, taskID *string, text string) error {
	_, err := tx.UpsertSearchDoc(SearchDoc{
		DocID: docID, RowVariant: "object", CandidateID: strPtr(candID), SourceRef: strPtr(srcRef),
		ObjectKind: strPtr(objKind), Currentness: strPtr("current"), Lifecycle: strPtr("active"),
		InstructionAuthority: "none", RepositoryID: repoID, WorktreeID: wtID, TaskID: taskID, Text: text,
	})
	return err
}

func seedSourceRec(tx *Tx, obsID, recID, instID, sessRef string, seq int64, repoID, wtID, taskID, suppHash *string) error {
	return tx.UpsertSourceRecord(SourceRecord{
		SourceObservationID: obsID, SourceReceiptID: recID, SourceInstanceID: instID, SourceRevision: "r1",
		SourceRecordIdentity: obsID, SourceSessionRef: sessRef, SourceKind: "codex", ObservationRole: "message",
		ArchiveMode: "external_indexed", SourceSequence: seq, CasRef: "cas:" + obsID,
		EventTimeUS: 100 + seq, RecordedAtUS: 100 + seq,
		RepositoryID: repoID, WorktreeID: wtID, TaskID: taskID, SuppressionRefHash: suppHash,
		ReceiptJSON: `{}`, ObservationJSON: `{}`,
	})
}
