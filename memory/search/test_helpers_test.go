package search

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"

	"evertrace/core/codec"
	"evertrace/core/model"
	"evertrace/core/security"
	"evertrace/storage/store"
	"evertrace/storage/vector"
	"evertrace/tests/memtest"
)

func openTestStore(t *testing.T) (*store.Store, *vector.SQ8Index) {
	t.Helper()
	idx := vector.NewIndex()
	st := memtest.OpenStore(t, filepath.Join(t.TempDir(), "data"), store.WithVectorIndex(idx))
	return st, idx
}

func mustTestDeviceKey(t *testing.T, seed byte) *security.DeviceKey {
	t.Helper()
	var raw [security.DeviceKeyLength]byte
	raw[0] = seed
	key, err := security.DeviceKeyFromBytes(uint64(seed), raw)
	if err != nil {
		t.Fatalf("DeviceKeyFromBytes: %v", err)
	}
	return key
}

func makeSearchDoc(id, kind, text string, repoID, taskID *string) store.SearchDoc {
	return store.SearchDoc{
		DocID:                 "search:object:" + id,
		RowVariant:            "object",
		CandidateID:           memtest.StrPtr(id),
		SourceRef:             memtest.StrPtr(id),
		SourceKind:            memtest.StrPtr("object_projection"),
		ObjectKind:            memtest.StrPtr(kind),
		Currentness:           memtest.StrPtr("current"),
		Lifecycle:             memtest.StrPtr("active"),
		InstructionAuthority:  "none",
		TaskID:                taskID,
		RepositoryID:          repoID,
		EventTimeUS:           1_000,
		RecordedAtUS:          1_000,
		SourceSequence:        1,
		TimeDomain:            "recorded",
		RetrievalCompleteness: "complete",
		Text:                  text,
	}
}

func seedRepo(t *testing.T, st *store.Store, id model.RepositoryID, disabled, revoked bool) {
	t.Helper()
	if err := st.WithWriteTx(context.Background(), func(tx *store.Tx) error {
		return tx.UpsertRepository(store.Repository{
			RepositoryID: id.String(), RepositoryRevision: 1, ObjectFormat: "sha1",
			CurrentPath: "/tmp/" + id.String(), UserDisabled: disabled, TrustRevoked: revoked,
			RecordedAtUS: 1_000, PayloadJSON: `{}`,
		})
	}); err != nil {
		t.Fatalf("seedRepo: %v", err)
	}
}

func seedWorktreeRow(t *testing.T, st *store.Store, wtID model.WorktreeID, repoID model.RepositoryID, lifecycle string) {
	t.Helper()
	if err := st.WithWriteTx(context.Background(), func(tx *store.Tx) error {
		return tx.UpsertWorktree(store.Worktree{
			WorktreeID: wtID.String(), WorktreeRevision: 1, IsCurrent: true,
			RepositoryID: repoID.String(), Kind: "main", Lifecycle: lifecycle,
			RecordedAtUS: 1_000, PayloadJSON: `{}`,
		})
	}); err != nil {
		t.Fatalf("seedWorktreeRow: %v", err)
	}
}

func seedScopePurge(tx *store.Tx, repoID model.RepositoryID, jobID string) error {
	stmt, _, err := tx.Conn().Prepare(`
		INSERT INTO scope_purges (
			repository_id, repository_revision, stage, confirmation_frontier,
			deletion_generation, next_ordinal, purge_job_id, recorded_at_us, updated_seq, payload_json
		) VALUES (?, 1, 'purged', 1, 1, 0, ?, 2000, 1, '{}')`)
	if err != nil {
		return err
	}
	defer stmt.Close()
	stmt.BindText(1, repoID.String())
	stmt.BindText(2, jobID)
	return stmt.Exec()
}

type scopeWorld struct {
	repo0, repo1, repoDisabled, repoRevoked, repoPurged model.RepositoryID
	wt0a, wt0b, wt1, wtDisabled, wtRevoked, wtPurged    model.WorktreeID
	wtRemoved, wtMissing                                model.WorktreeID
}

func newScopeWorld(t *testing.T, st *store.Store) scopeWorld {
	t.Helper()
	w := scopeWorld{
		repo0: model.NewRepositoryID(), repo1: model.NewRepositoryID(),
		repoDisabled: model.NewRepositoryID(), repoRevoked: model.NewRepositoryID(),
		repoPurged: model.NewRepositoryID(),
		wt0a: model.NewWorktreeID(), wt0b: model.NewWorktreeID(), wt1: model.NewWorktreeID(),
		wtDisabled: model.NewWorktreeID(), wtRevoked: model.NewWorktreeID(), wtPurged: model.NewWorktreeID(),
		wtRemoved: model.NewWorktreeID(), wtMissing: model.NewWorktreeID(),
	}
	for _, r := range []struct {
		id                model.RepositoryID
		disabled, revoked bool
	}{
		{w.repo0, false, false},
		{w.repo1, false, false},
		{w.repoDisabled, true, false},
		{w.repoRevoked, false, true},
		{w.repoPurged, false, false},
	} {
		seedRepo(t, st, r.id, r.disabled, r.revoked)
	}
	for _, wt := range []struct {
		id   model.WorktreeID
		repo model.RepositoryID
		life string
	}{
		{w.wt0a, w.repo0, "active"},
		{w.wt0b, w.repo0, "active"},
		{w.wtRemoved, w.repo0, "removed"},
		{w.wt1, w.repo1, "active"},
		{w.wtDisabled, w.repoDisabled, "active"},
		{w.wtRevoked, w.repoRevoked, "active"},
		{w.wtPurged, w.repoPurged, "active"},
	} {
		seedWorktreeRow(t, st, wt.id, wt.repo, wt.life)
	}
	if err := st.WithWriteTx(context.Background(), func(tx *store.Tx) error {
		return seedScopePurge(tx, w.repoPurged, "job:test-scope-purge")
	}); err != nil {
		t.Fatalf("seedScopePurge: %v", err)
	}
	return w
}

func seedAtomRow(
	tx *store.Tx, atomID, revID, scopeKind string,
	repoID, wtID, taskID *string, subject, text string,
) error {
	payload, _ := json.Marshal(map[string]string{"text": text})
	return tx.UpsertAtom(store.Atom{
		RevisionID: revID, AtomID: atomID, IsCurrent: true, Kind: "fact", ScopeKind: scopeKind,
		RepositoryID: repoID, WorktreeID: wtID, TaskID: taskID,
		LifecycleStatus: "active", EpistemicStatus: "supported", Authority: "user_explicit",
		Subject: subject, Predicate: "val", Text: text,
		CreatedAtUS: 100, OccurredAtUS: 100, IngestedAtUS: 100, PayloadJSON: string(payload),
	})
}

func seedSourceTurn(
	tx *store.Tx, obsID model.SourceObservationID, recID model.SourceReceiptID, casRef string,
	inst, rev, ident, sess, role string, seq, tsUS int64, repoStr, surf string,
) error {
	return tx.UpsertSourceRecord(store.SourceRecord{
		SourceObservationID: obsID.String(), SourceReceiptID: recID.String(),
		SourceInstanceID: inst, SourceRevision: rev, SourceRecordIdentity: ident, SourceSessionRef: sess,
		SourceKind: "codex_session_jsonl", ObservationRole: role, ArchiveMode: "exact", SourceSequence: seq,
		CasRef: casRef, ProtectedLength: int64(len(surf)), OriginalLength: int64(len(surf)),
		EventTimeUS: tsUS, RecordedAtUS: tsUS, RepositoryID: &repoStr, SurfaceText: &surf,
		ReceiptJSON: `{}`, ObservationJSON: `{}`,
	})
}

func seedEditSurfaceRow(
	t *testing.T, st *store.Store, repoID model.RepositoryID, wtID model.WorktreeID, seq int64, surface string,
) model.SourceObservationID {
	t.Helper()
	var d [32]byte
	d[0], d[31] = 0x71, byte(seq)
	obsID := model.SourceObservationIDFromDigest(d)
	srcID := model.SourceReceiptIDFromDigest(d)
	repoStr, wtStr := repoID.String(), wtID.String()
	if err := st.WithWriteTx(context.Background(), func(tx *store.Tx) error {
		return tx.UpsertSourceRecord(store.SourceRecord{
			SourceObservationID: obsID.String(), SourceReceiptID: srcID.String(),
			SourceInstanceID: "srcinst:get-scope", SourceRevision: "rev-1",
			SourceRecordIdentity: obsID.String(), SourceSessionRef: "sess-get-scope",
			SourceKind: "codex", ObservationRole: "tool", ArchiveMode: "full",
			SourceSequence: seq, CasRef: "cas:" + hex.EncodeToString(d[:]),
			ProtectedLength: int64(len(surface)), OriginalLength: int64(len(surface)),
			EventTimeUS: seq * 1_000, RecordedAtUS: seq * 1_000,
			RepositoryID: &repoStr, WorktreeID: &wtStr, SurfaceText: &surface,
			ReceiptJSON: `{}`, ObservationJSON: `{}`,
		})
	}); err != nil {
		t.Fatalf("seedEditSurfaceRow: %v", err)
	}
	return obsID
}

func makeTestProcDraft(repoID model.RepositoryID, title, summary string, stages, evRefs []string) model.ProcedureDraft {
	return model.ProcedureDraft{
		Scope: model.RepositoryScope(repoID), Title: title, Summary: summary, Kind: model.ProcedureKindWorkflow,
		When: model.ProcedureWhen{Stage: "implement"}, ConditionIRVersion: 1,
		ApplicabilityExpr: model.ConstraintEq(model.FieldRevisionActive, model.BoolValue(true)),
		AvoidExpr:         model.ConstraintEq(model.FieldRevisionActive, model.BoolValue(false)),
		CompletionExpr:    model.ConstraintEq(model.FieldRevisionActive, model.BoolValue(false)),
		Actions:           model.ProcedureActions{Stages: codec.NonNilSlice[string](stages)},
		Done: model.ProcedureDone{
			Success: codec.NonNilSlice[string]{"ok"}, Abort: codec.NonNilSlice[string]{"abort"}, Verify: codec.NonNilSlice[string]{"verify"},
		},
		EvidenceRefs: codec.NonNilSlice[string](evRefs),
	}
}

type staticVitality struct {
	mu       sync.Mutex
	weakHits []string
	strong   []string
}

func (v *staticVitality) RecordWeakHits(_ context.Context, kind string, ids []string, _ int64) error {
	v.mu.Lock()
	defer v.mu.Unlock()
	for _, id := range ids {
		v.weakHits = append(v.weakHits, kind+":"+id)
	}
	return nil
}

func (v *staticVitality) RecordStrongUse(_ context.Context, kind, id string, _ bool, _ int64) error {
	v.mu.Lock()
	defer v.mu.Unlock()
	v.strong = append(v.strong, kind+":"+id)
	return nil
}

type stubProcedureRouter struct {
	mu             sync.Mutex
	bridged        []string
	lastBridgeRefs map[string]struct{}
	untracked      []model.ProcedureRevision
	bridgeN        atomic.Int32
	untrackN       atomic.Int32
}

func (r *stubProcedureRouter) BridgeFromDigests(
	_ context.Context, _ *store.ReadTx, _, digestRefs map[string]struct{}, limit int,
) ([]string, error) {
	r.bridgeN.Add(1)
	r.mu.Lock()
	r.lastBridgeRefs = make(map[string]struct{}, len(digestRefs))
	for k := range digestRefs {
		r.lastBridgeRefs[k] = struct{}{}
	}
	r.mu.Unlock()
	if len(r.bridged) > limit {
		return r.bridged[:limit], nil
	}
	return r.bridged, nil
}

func (r *stubProcedureRouter) MatchUntracked(_ context.Context, _ UntrackedMatchRequest) ([]model.ProcedureRevision, error) {
	r.untrackN.Add(1)
	return r.untracked, nil
}
