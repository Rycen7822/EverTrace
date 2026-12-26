package search_test

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"slices"
	"sync/atomic"
	"testing"

	"evertrace/core/config"
	"evertrace/core/model"
	"evertrace/core/security"
	"evertrace/memory/forgetting"
	"evertrace/memory/llm"
	"evertrace/memory/search"
	"evertrace/storage/store"
)

type realForgettingVitality struct{ eng *forgetting.Engine }

func (v *realForgettingVitality) RecordWeakHits(ctx context.Context, kind string, ids []string, nowUS int64) error {
	return v.eng.RecordWeakHits(ctx, kind, ids, nowUS)
}
func (v *realForgettingVitality) RecordStrongUse(ctx context.Context, kind, id string, wakeDormant bool, nowUS int64) error {
	return v.eng.RecordStrongUse(ctx, kind, id, wakeDormant, nowUS)
}

func openCursorTestStore(t *testing.T) *store.Store {
	t.Helper()
	st, err := store.Open(filepath.Join(t.TempDir(), "evertrace.sqlite"))
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })
	return st
}

func newRealVitality(t *testing.T, st *store.Store) *realForgettingVitality {
	t.Helper()
	eng, err := forgetting.New(st)
	if err != nil {
		t.Fatalf("forgetting.New: %v", err)
	}
	return &realForgettingVitality{eng: eng}
}

func upsertCursorRepo(t *testing.T, tx *store.Tx, repoStr string, rev int64, disabled bool, atUS int64) {
	t.Helper()
	if err := tx.UpsertRepository(store.Repository{
		RepositoryID: repoStr, RepositoryRevision: rev, ObjectFormat: "sha1",
		CurrentPath: "/tmp/" + repoStr, UserDisabled: disabled, RecordedAtUS: atUS, PayloadJSON: `{}`,
	}); err != nil {
		t.Fatalf("UpsertRepository: %v", err)
	}
}

func markVitalityDormant(ctx context.Context, st *store.Store, kind, id string, atUS int64) error {
	reason := "idle_expired"
	return st.WithWriteTx(ctx, func(tx *store.Tx) error {
		return tx.UpsertMemoryVitality(store.MemoryVitality{
			ObjectKind: kind, ObjectID: id, State: "dormant",
			DormantAtUS: &atUS, DormantReason: &reason, FadeMultiplierBPS: 10_000, UpdatedAtUS: atUS,
		})
	})
}

func forgetCursorAtom(ctx context.Context, st *store.Store, atomID, revID, text, repoStr string, atUS int64) error {
	guards, err := model.DeriveObjectDeletionGuards(
		model.ObjectDeletionTarget{Kind: model.ProposalTargetAtom, AtomID: model.AtomID(atomID)},
		"claim", []string{text}, repoStr, nil,
	)
	if err != nil {
		return err
	}
	_, err = st.ForgetObject(ctx, store.ForgetObjectRequest{
		TargetKind: "atom", TargetID: atomID, Guards: guards, ExactRevisionIDs: []string{revID}, RecordedAtUS: atUS,
	})
	return err
}

func readMetaSeq(t *testing.T, st *store.Store) int64 {
	t.Helper()
	var seq int64
	if err := st.WithReadTx(context.Background(), func(rx *store.ReadTx) error {
		meta, err := rx.GetStoreMeta()
		if err != nil {
			return err
		}
		seq = meta.SeqCounter
		return nil
	}); err != nil {
		t.Fatalf("readMetaSeq: %v", err)
	}
	return seq
}

func seedCursorTestAtom(t *testing.T, tx *store.Tx, repoStr, subject, text string, ts int64) (atomID, revID string) {
	t.Helper()
	revID, atomID = model.NewRevisionID().String(), model.NewAtomID().String()
	currentness, lifecycle, trust, completeness := "current", "active", string(model.ContentTrustUserStatement), "complete"
	authority, kind := string(model.AuthorityUserExplicit), "atom_revision"

	if err := tx.UpsertAtom(store.Atom{
		RevisionID: revID, AtomID: atomID, IsCurrent: true, Kind: string(model.AtomKindClaim),
		ScopeKind: string(model.ScopeRepository), RepositoryID: &repoStr, LifecycleStatus: string(model.AtomLifecycleActive),
		EpistemicStatus: string(model.EpistemicUnverified), Authority: authority, Subject: subject, Predicate: "notes",
		Text: text, CreatedAtUS: ts, OccurredAtUS: ts, IngestedAtUS: ts, PayloadJSON: `{}`,
	}); err != nil {
		t.Fatalf("UpsertAtom: %v", err)
	}
	if _, err := tx.UpsertSearchDoc(store.SearchDoc{
		DocID: revID, RowVariant: "object", CandidateID: &revID, ObjectKind: &kind, Currentness: &currentness,
		SourceRef: &atomID, RepositoryID: &repoStr, ContentTrust: &trust, CaptureCompleteness: &completeness,
		Authority: &authority, Lifecycle: &lifecycle, InstructionAuthority: string(model.InstructionAuthorityNone),
		Text: text, EventTimeUS: ts, RecordedAtUS: ts,
	}); err != nil {
		t.Fatalf("UpsertSearchDoc: %v", err)
	}
	return atomID, revID
}

func seedCursorTestProc(
	t *testing.T, tx *store.Tx, repoStr, procID, procRevID string, pub model.ProcedurePublicationState, title, text string, ts int64,
) {
	t.Helper()
	if err := tx.UpsertProcedure(store.Procedure{
		RevisionID: procRevID, ProcedureID: procID, IsCurrent: true, ScopeKind: string(model.ScopeRepository),
		RepositoryID: &repoStr, PublicationState: string(pub), Title: title, Summary: text,
		CreatedAtUS: ts, OccurredAtUS: ts, IngestedAtUS: ts, PayloadJSON: `{}`,
	}); err != nil {
		t.Fatalf("UpsertProcedure: %v", err)
	}
	currentness, lifecycle, trust, completeness := "current", "active", string(model.ContentTrustUserStatement), "complete"
	procKind, procAuth := "procedure_revision", "none"
	if _, err := tx.UpsertSearchDoc(store.SearchDoc{
		DocID: procRevID, RowVariant: "object", CandidateID: &procRevID, ObjectKind: &procKind, Currentness: &currentness,
		SourceRef: &procID, RepositoryID: &repoStr, ContentTrust: &trust, CaptureCompleteness: &completeness,
		Authority: &procAuth, Lifecycle: &lifecycle, InstructionAuthority: string(model.InstructionAuthorityNone),
		Text: text, EventTimeUS: ts, RecordedAtUS: ts,
	}); err != nil {
		t.Fatalf("UpsertSearchDoc(proc): %v", err)
	}
}

func startHookRerankServer(t *testing.T, onFirstCall func() error) (*llm.HTTPRerankClient, config.RerankConfig, *atomic.Int32) {
	t.Helper()
	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			Documents []string `json:"documents"`
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		if calls.Add(1) == 1 && onFirstCall != nil {
			errCh := make(chan error, 1)
			go func() { errCh <- onFirstCall() }()
			if err := <-errCh; err != nil {
				http.Error(w, err.Error(), http.StatusInternalServerError)
				return
			}
		}
		type result struct {
			Index          int     `json:"index"`
			RelevanceScore float32 `json:"relevance_score"`
		}
		results := make([]result, len(body.Documents))
		for i := range body.Documents {
			results[i] = result{Index: i, RelevanceScore: float32(len(body.Documents) - i)}
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"results": results})
	}))
	t.Cleanup(srv.Close)

	baseURL, err := config.ParseBaseURL(srv.URL)
	if err != nil {
		t.Fatalf("ParseBaseURL: %v", err)
	}
	timeout, err := config.ParseDuration("2s")
	if err != nil {
		t.Fatalf("ParseDuration: %v", err)
	}
	rcfg := config.RerankConfig{Enabled: true, BaseURL: baseURL, Model: "test-rerank", TopN: 8, Timeout: timeout}
	client, err := llm.NewRerankClient(rcfg)
	if err != nil {
		t.Fatalf("NewRerankClient: %v", err)
	}
	return client, rcfg, &calls
}

func TestSearchPaginationStaysValidWithRealForgettingRecordWeakHits(t *testing.T) {
	ctx, st := context.Background(), openCursorTestStore(t)
	var rawKey [security.DeviceKeyLength]byte
	rawKey[0] = 9
	key, err := security.DeviceKeyFromBytes(1, rawKey)
	if err != nil {
		t.Fatalf("DeviceKeyFromBytes: %v", err)
	}

	repoStr := model.NewRepositoryID().String()
	if err := st.WithWriteTx(ctx, func(tx *store.Tx) error {
		upsertCursorRepo(t, tx, repoStr, 1, false, 1_000)
		for i := range 5 {
			seedCursorTestAtom(t, tx, repoStr, fmt.Sprintf("canary-%d", i+1),
				fmt.Sprintf("cursor pagination canary atom item %d", i+1), int64(10_000+i))
		}
		seedCursorTestProc(t, tx, repoStr, model.NewProcedureID().String(), model.NewRevisionID().String(),
			model.ProcedureActiveProbationary, "canary procedure", "cursor pagination canary procedure workflow step", 20_000)
		return nil
	}); err != nil {
		t.Fatalf("seed docs: %v", err)
	}

	cfg := config.DefaultConfig()
	cfg.Search.FastCandidateLimit = 10
	svc := &search.Service{Store: st, Config: &cfg, DeviceKey: key, VitalityRecorder: newRealVitality(t, st)}

	seqBeforeP1 := readMetaSeq(t, st)
	p1, err := svc.Search(ctx, search.SearchRequest{
		RequestID: model.NewRequestID().String(), Workspace: repoStr, Input: "cursor pagination canary", PageSize: 2,
	})
	seqAfterP1 := readMetaSeq(t, st)
	if err != nil || seqAfterP1 <= seqBeforeP1 || p1.Status != search.StatusOk || len(p1.Items) != 2 ||
		len(p1.NextCursor) != 56 || !p1.Truncated || p1.Frontier != seqAfterP1 {
		t.Fatalf("page 1 invalid: p1=%+v seqBefore=%d seqAfter=%d err=%v", p1, seqBeforeP1, seqAfterP1, err)
	}

	p2, err := svc.Search(ctx, search.SearchRequest{
		RequestID: model.NewRequestID().String(), Workspace: repoStr, Input: "cursor pagination canary", PageSize: 2, Cursor: p1.NextCursor,
	})
	seqAfterP2 := readMetaSeq(t, st)
	if err != nil || p2.Status != search.StatusOk || len(p2.Items) != 2 || len(p2.NextCursor) != 56 ||
		!p2.Truncated || p2.Frontier != seqAfterP2 {
		t.Fatalf("page 2 invalid: p2=%+v seqAfter=%d err=%v", p2, seqAfterP2, err)
	}

	p3, err := svc.Search(ctx, search.SearchRequest{
		RequestID: model.NewRequestID().String(), Workspace: repoStr, Input: "cursor pagination canary", PageSize: 2, Cursor: p2.NextCursor,
	})
	if err != nil || p3.Status != search.StatusOk || len(p3.Items) != 2 || p3.NextCursor != "" || p3.Truncated {
		t.Fatalf("page 3 invalid: p3=%+v err=%v", p3, err)
	}

	seen := make(map[string]struct{}, 6)
	for _, it := range append(append(p1.Items, p2.Items...), p3.Items...) {
		if _, dup := seen[it.ObjectRevisionRef]; dup {
			t.Fatalf("duplicate item across pages: %s", it.ObjectRevisionRef)
		}
		seen[it.ObjectRevisionRef] = struct{}{}
	}
	if len(seen) != 6 {
		t.Fatalf("expected 6 unique items across 3 pages, got %d", len(seen))
	}

	pFresh, err := svc.Search(ctx, search.SearchRequest{
		RequestID: model.NewRequestID().String(), Workspace: repoStr, Input: "cursor pagination canary", PageSize: 2,
	})
	if err != nil || pFresh.Status != search.StatusOk || len(pFresh.NextCursor) != 56 {
		t.Fatalf("fresh page 1 failed: %+v err=%v", pFresh, err)
	}
	if err := st.WithWriteTx(ctx, func(tx *store.Tx) error {
		upsertCursorRepo(t, tx, model.NewRepositoryID().String(), 1, false, 30_000)
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if staleRes, err := svc.Search(ctx, search.SearchRequest{
		RequestID: model.NewRequestID().String(), Workspace: repoStr, Input: "cursor pagination canary", PageSize: 2, Cursor: pFresh.NextCursor,
	}); err != nil || staleRes.Status != search.StatusInvalidInput || !slices.Contains(staleRes.Warnings, "invalid_search_cursor") {
		t.Fatalf("expected stale cursor rejection after external write, got %+v err=%v", staleRes, err)
	}
}

func TestSearchCursorRejectsTamperedFiltersRefsAndPageSize(t *testing.T) {
	ctx, st := context.Background(), openCursorTestStore(t)
	repoStr, wtStr := model.NewRepositoryID().String(), model.NewWorktreeID().String()
	obsRef := model.SourceObservationIDFromDigest([32]byte{0x42}).String()

	if err := st.WithWriteTx(ctx, func(tx *store.Tx) error {
		upsertCursorRepo(t, tx, repoStr, 1, false, 1_000)
		if err := tx.UpsertWorktree(store.Worktree{
			WorktreeID: wtStr, WorktreeRevision: 1, IsCurrent: true, RepositoryID: repoStr,
			Kind: "main", Lifecycle: "active", RecordedAtUS: 1_000, PayloadJSON: `{}`,
		}); err != nil {
			return err
		}
		currentness, lifecycle, kind := "current", "active", "atom_revision"
		trust := string(model.ContentTrustUserStatement)
		completeness, authority := string(model.CaptureCompletenessComplete), string(model.AuthorityUserExplicit)
		for i := range 3 {
			revID, atomID := model.NewRevisionID().String(), model.NewAtomID().String()
			ts := int64(1_700_000_000_000_000 + int64(i)*1_000_000)
			if _, err := tx.UpsertSearchDoc(store.SearchDoc{
				DocID: revID, RowVariant: "object", CandidateID: &revID, ObjectKind: &kind, Currentness: &currentness,
				SourceRef: &atomID, RepositoryID: &repoStr, WorktreeID: &wtStr, ContentTrust: &trust,
				CaptureCompleteness: &completeness, Authority: &authority, Lifecycle: &lifecycle,
				InstructionAuthority: string(model.InstructionAuthorityNone), TimeDomain: "event_time",
				EventTimeUS: ts, RecordedAtUS: ts, Text: fmt.Sprintf("r2_cursor_canary entry %d", i+1),
			}); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		t.Fatalf("seed cursor tamper fixture: %v", err)
	}

	svc := &search.Service{Store: st}
	baseInput := "r2_cursor_canary; filter source=user"
	p1, err := svc.Search(ctx, search.SearchRequest{
		RequestID: model.NewRequestID().String(), Workspace: repoStr, Input: baseInput, PageSize: 1,
	})
	if err != nil || p1.Status != search.StatusOk || len(p1.Items) != 1 || len(p1.NextCursor) != 56 {
		t.Fatalf("expected valid page 1 with cursor, got %+v err=%v", p1, err)
	}

	for _, tc := range []struct {
		name     string
		input    string
		refs     []string
		pageSize int
	}{
		{"filter_lifecycle_any", "r2_cursor_canary; filter lifecycle=any", nil, 1},
		{"filter_add_lifecycle_any", "r2_cursor_canary; filter source=user lifecycle=any", nil, 1},
		{"filter_add_lifecycle_terminal", "r2_cursor_canary; filter source=user lifecycle=terminal", nil, 1},
		{"filter_remove_source", "r2_cursor_canary", nil, 1},
		{"filter_change_mode", "r2_cursor_canary; filter source=user mode=deep", nil, 1},
		{"filter_add_capture", "r2_cursor_canary; filter source=user capture=complete", nil, 1},
		{"filter_add_statement", "r2_cursor_canary; filter source=user statement=observed_symptom", nil, 1},
		{"filter_add_scope_wt", "r2_cursor_canary; filter source=user scope=" + wtStr, nil, 1},
		{"temporal_qualifier", "r2_cursor_canary before 2025-01-01; filter source=user", nil, 1},
		{"tamper_refs", baseInput, []string{obsRef}, 1},
		{"tamper_page_size", baseInput, nil, 3},
	} {
		t.Run("reject/"+tc.name, func(t *testing.T) {
			res, err := svc.Search(ctx, search.SearchRequest{
				RequestID: model.NewRequestID().String(), Workspace: repoStr, Input: tc.input,
				Refs: tc.refs, PageSize: tc.pageSize, Cursor: p1.NextCursor,
			})
			if err != nil || res.Status != search.StatusInvalidInput || len(res.Items) != 0 ||
				!slices.Contains(res.Warnings, "invalid_search_cursor") {
				t.Fatalf("expected invalid_search_cursor rejection for %s, got %+v err=%v", tc.name, res, err)
			}
		})
	}

	if p2, err := svc.Search(ctx, search.SearchRequest{
		RequestID: model.NewRequestID().String(), Workspace: repoStr, Input: baseInput, PageSize: 1, Cursor: p1.NextCursor,
	}); err != nil || p2.Status != search.StatusOk || len(p2.Items) != 1 || p2.Items[0].ObjectRevisionRef == p1.Items[0].ObjectRevisionRef {
		t.Fatalf("expected clean page 2 advancement, got p1=%+v p2=%+v err=%v", p1.Items, p2, err)
	}
}

func TestSearchPhase8CursorGuardsConcurrentContentWrite(t *testing.T) {
	ctx, st := context.Background(), openCursorTestStore(t)
	repoStr := model.NewRepositoryID().String()
	if err := st.WithWriteTx(ctx, func(tx *store.Tx) error {
		upsertCursorRepo(t, tx, repoStr, 1, false, 1_000)
		seedCursorTestAtom(t, tx, repoStr, "torn-1", "r2_torn_page_canary alpha", 10_000)
		seedCursorTestAtom(t, tx, repoStr, "torn-2", "r2_torn_page_canary beta", 10_001)
		return nil
	}); err != nil {
		t.Fatal(err)
	}

	rrClient, rcfg, rrCalls := startHookRerankServer(t, func() error {
		return st.WithWriteTx(ctx, func(tx *store.Tx) error {
			seedCursorTestAtom(t, tx, repoStr, "torn-top",
				"r2_torn_page_canary r2_torn_page_canary r2_torn_page_canary priority", 10_002)
			return nil
		})
	})

	cfg := config.DefaultConfig()
	cfg.Search.FastCandidateLimit, cfg.Rerank = 10, rcfg
	svc := &search.Service{Store: st, Config: &cfg, RerankClient: rrClient, VitalityRecorder: newRealVitality(t, st)}

	seqBeforeP1 := readMetaSeq(t, st)
	p1, err := svc.Search(ctx, search.SearchRequest{
		RequestID: model.NewRequestID().String(), Workspace: repoStr, Input: "r2_torn_page_canary", PageSize: 1,
	})
	seqAfterP1 := readMetaSeq(t, st)
	cFrontier, _, _, ok := search.DecodeSearchCursor(p1.NextCursor)
	if err != nil || rrCalls.Load() != 1 || seqAfterP1 < seqBeforeP1+2 || p1.Status != search.StatusOk ||
		len(p1.Items) != 1 || len(p1.NextCursor) != 56 || p1.Frontier != seqBeforeP1 || !ok || int64(cFrontier) != seqBeforeP1 {
		t.Fatalf("page 1 torn guard mismatch: p1=%+v before=%d after=%d calls=%d err=%v", p1, seqBeforeP1, seqAfterP1, rrCalls.Load(), err)
	}

	if p2, err := svc.Search(ctx, search.SearchRequest{
		RequestID: model.NewRequestID().String(), Workspace: repoStr, Input: "r2_torn_page_canary", PageSize: 1, Cursor: p1.NextCursor,
	}); err != nil || p2.Status != search.StatusInvalidInput || len(p2.Items) != 0 ||
		!slices.Contains(p2.Warnings, "invalid_search_cursor") {
		t.Fatalf("expected stale cursor rejection on page 2, got %+v err=%v", p2, err)
	}
}

func TestSearchPhase8CursorGuardsConcurrentForgetDisableAndDormant(t *testing.T) {
	for _, kind := range []string{"forget_object", "repo_disable", "dormant_toggle"} {
		t.Run(kind, func(t *testing.T) {
			ctx, st := context.Background(), openCursorTestStore(t)
			repoA, repoB := model.NewRepositoryID().String(), model.NewRepositoryID().String()
			var atom2ID, rev2ID string
			if err := st.WithWriteTx(ctx, func(tx *store.Tx) error {
				upsertCursorRepo(t, tx, repoA, 1, false, 1_000)
				upsertCursorRepo(t, tx, repoB, 1, false, 1_000)
				seedCursorTestAtom(t, tx, repoA, "guard-1", "r2_guard_canary first item", 10_000)
				atom2ID, rev2ID = seedCursorTestAtom(t, tx, repoB, "guard-2", "r2_guard_canary second item", 10_001)
				return nil
			}); err != nil {
				t.Fatal(err)
			}

			rrClient, rcfg, rrCalls := startHookRerankServer(t, func() error {
				switch kind {
				case "forget_object":
					return forgetCursorAtom(ctx, st, atom2ID, rev2ID, "r2_guard_canary second item", repoB, 20_000)
				case "repo_disable":
					return st.WithWriteTx(ctx, func(tx *store.Tx) error {
						upsertCursorRepo(t, tx, repoB, 2, true, 20_000)
						return nil
					})
				case "dormant_toggle":
					return markVitalityDormant(ctx, st, "atom", atom2ID, 20_000)
				default:
					return fmt.Errorf("unexpected case %s", kind)
				}
			})

			cfg := config.DefaultConfig()
			cfg.Search.FastCandidateLimit, cfg.Rerank = 10, rcfg
			svc := &search.Service{Store: st, Config: &cfg, RerankClient: rrClient, VitalityRecorder: newRealVitality(t, st)}

			seqBeforeP1 := readMetaSeq(t, st)
			p1, err := svc.Search(ctx, search.SearchRequest{
				RequestID: model.NewRequestID().String(), Workspace: "@active", Input: "r2_guard_canary", PageSize: 1,
			})
			seqAfterP1 := readMetaSeq(t, st)
			if err != nil || rrCalls.Load() != 1 || seqAfterP1 < seqBeforeP1+2 || p1.Status != search.StatusOk ||
				len(p1.Items) != 1 || len(p1.NextCursor) != 56 || p1.Frontier != seqBeforeP1 {
				t.Fatalf("%s page 1 mismatch: p1=%+v before=%d after=%d calls=%d err=%v",
					kind, p1, seqBeforeP1, seqAfterP1, rrCalls.Load(), err)
			}
			if p2, err := svc.Search(ctx, search.SearchRequest{
				RequestID: model.NewRequestID().String(), Workspace: "@active", Input: "r2_guard_canary", PageSize: 1, Cursor: p1.NextCursor,
			}); err != nil || p2.Status != search.StatusInvalidInput || len(p2.Items) != 0 ||
				!slices.Contains(p2.Warnings, "invalid_search_cursor") {
				t.Fatalf("%s: expected invalid_search_cursor on page 2, got %+v err=%v", kind, p2, err)
			}
		})
	}
}

type stubUntrackedProcedureRouter struct {
	procID model.ProcedureID
	revID  model.RevisionID
	repoID model.RepositoryID
}

func (r *stubUntrackedProcedureRouter) BridgeFromDigests(_ context.Context, _ *store.ReadTx, _, _ map[string]struct{}, _ int) ([]string, error) {
	return nil, nil
}
func (r *stubUntrackedProcedureRouter) MatchUntracked(_ context.Context, _ search.UntrackedMatchRequest) ([]model.ProcedureRevision, error) {
	return []model.ProcedureRevision{{
		ProcedureID: r.procID, RevisionID: r.revID, CreatedAtUS: 30_000,
		Draft: model.ProcedureDraft{
			Scope: model.RepositoryScope(r.repoID), Title: "matched procedure",
			Summary: "r2_self_write_canary matched procedure summary", Kind: model.ProcedureKindWorkflow,
		},
	}}, nil
}

func TestSearchPhase8CursorAdvancesOnSelfWritesRecordWeakHits(t *testing.T) {
	ctx, st := context.Background(), openCursorTestStore(t)
	repoID, taskID, wsID := model.NewRepositoryID(), model.NewTaskID(), model.NewWorkstreamID()
	epRevID, procID, procRevID := model.NewRevisionID(), model.NewProcedureID(), model.NewRevisionID()
	repoStr := repoID.String()

	if err := st.WithWriteTx(ctx, func(tx *store.Tx) error {
		upsertCursorRepo(t, tx, repoStr, 1, false, 1_000)
		fadingAtomID, _ := seedCursorTestAtom(t, tx, repoStr, "self-1", "r2_self_write_canary atom alpha", 10_000)
		if err := tx.UpsertMemoryVitality(store.MemoryVitality{
			ObjectKind: "atom", ObjectID: fadingAtomID, State: "fading", FadeMultiplierBPS: 6_500, UpdatedAtUS: 10_000,
		}); err != nil {
			return err
		}
		seedCursorTestProc(t, tx, repoStr, procID.String(), procRevID.String(),
			model.ProcedureActiveStable, "matched procedure", "r2_self_write_canary matched procedure summary", 10_001)
		return nil
	}); err != nil {
		t.Fatal(err)
	}

	router := &stubUntrackedProcedureRouter{procID: procID, revID: procRevID, repoID: repoID}
	cfg := config.DefaultConfig()
	cfg.Search.FastCandidateLimit = 10
	svc := &search.Service{Store: st, Config: &cfg, VitalityRecorder: newRealVitality(t, st), ProcedureRouter: router}
	anchor := search.QueryAnchor{RepositoryID: &repoID, TaskID: &taskID, WorkstreamID: &wsID, EpisodeRevisionID: &epRevID}

	seqBeforeP1 := readMetaSeq(t, st)
	p1, err := svc.Search(ctx, search.SearchRequest{
		RequestID: model.NewRequestID().String(), Workspace: "@active", Anchor: anchor, Input: "r2_self_write_canary", PageSize: 1,
	})
	seqAfterP1 := readMetaSeq(t, st)
	if err != nil || seqAfterP1 < seqBeforeP1+1 || p1.Status != search.StatusOk || len(p1.Items) != 1 ||
		len(p1.NextCursor) != 56 || p1.Frontier != seqAfterP1 {
		t.Fatalf("self-write page 1 mismatch: p1=%+v before=%d after=%d err=%v", p1, seqBeforeP1, seqAfterP1, err)
	}
	if p2, err := svc.Search(ctx, search.SearchRequest{
		RequestID: model.NewRequestID().String(), Workspace: "@active", Anchor: anchor, Input: "r2_self_write_canary", PageSize: 1, Cursor: p1.NextCursor,
	}); err != nil || p2.Status != search.StatusOk || len(p2.Items) != 1 || p2.Items[0].ObjectRevisionRef == p1.Items[0].ObjectRevisionRef {
		t.Fatalf("self-write page 2 mismatch: p2=%+v err=%v", p2, err)
	}

	rrClient, rcfg, _ := startHookRerankServer(t, func() error {
		return st.WithWriteTx(ctx, func(tx *store.Tx) error {
			seedCursorTestAtom(t, tx, repoStr, "ext-route", "r2_self_write_canary r2_self_write_canary external concurrent insert", 20_000)
			return nil
		})
	})
	cfg2 := config.DefaultConfig()
	cfg2.Search.FastCandidateLimit, cfg2.Rerank = 10, rcfg
	svcRouteOnly := &search.Service{Store: st, Config: &cfg2, RerankClient: rrClient, ProcedureRouter: router}

	seqBeforeExt := readMetaSeq(t, st)
	pExt1, err := svcRouteOnly.Search(ctx, search.SearchRequest{
		RequestID: model.NewRequestID().String(), Workspace: "@active", Anchor: anchor, Input: "r2_self_write_canary", PageSize: 1,
	})
	seqAfterExt := readMetaSeq(t, st)
	if err != nil || seqAfterExt < seqBeforeExt+1 || pExt1.Frontier != seqBeforeExt {
		t.Fatalf("route-only concurrent page 1 mismatch: p1=%+v before=%d after=%d err=%v", pExt1, seqBeforeExt, seqAfterExt, err)
	}
	if pExt2, err := svcRouteOnly.Search(ctx, search.SearchRequest{
		RequestID: model.NewRequestID().String(), Workspace: "@active", Anchor: anchor,
		Input: "r2_self_write_canary", PageSize: 1, Cursor: pExt1.NextCursor,
	}); err != nil || pExt2.Status != search.StatusInvalidInput || len(pExt2.Items) != 0 ||
		!slices.Contains(pExt2.Warnings, "invalid_search_cursor") {
		t.Fatalf("expected invalid_search_cursor on route-only concurrent page 2, got %+v err=%v", pExt2, err)
	}
}

type hookVitalityRecorder struct {
	inner     search.VitalityRecorder
	onWeakHit func(ctx context.Context) error
}

func (h *hookVitalityRecorder) RecordWeakHits(ctx context.Context, kind string, ids []string, nowUS int64) error {
	if h.onWeakHit != nil {
		if err := h.onWeakHit(ctx); err != nil {
			return err
		}
	}
	if h.inner != nil {
		return h.inner.RecordWeakHits(ctx, kind, ids, nowUS)
	}
	return nil
}

func (h *hookVitalityRecorder) RecordStrongUse(ctx context.Context, kind, id string, wakeDormant bool, nowUS int64) error {
	if h.inner != nil {
		return h.inner.RecordStrongUse(ctx, kind, id, wakeDormant, nowUS)
	}
	return nil
}

func TestSearchPhase8CursorGuardsConcurrentWriteDuringWeakHits(t *testing.T) {
	for _, tc := range []struct {
		name      string
		withInner bool
	}{{"real_weak_hit_plus_external", true}, {"noop_weak_hit_plus_external", false}} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, st := context.Background(), openCursorTestStore(t)
			repoStr := model.NewRepositoryID().String()
			if err := st.WithWriteTx(ctx, func(tx *store.Tx) error {
				upsertCursorRepo(t, tx, repoStr, 1, false, 1_000)
				seedCursorTestAtom(t, tx, repoStr, "wh-1", "r3_weakhit_race_canary alpha", 10_000)
				seedCursorTestAtom(t, tx, repoStr, "wh-2", "r3_weakhit_race_canary beta", 10_001)
				return nil
			}); err != nil {
				t.Fatal(err)
			}

			var inner search.VitalityRecorder
			if tc.withInner {
				inner = newRealVitality(t, st)
			}
			var injected atomic.Bool
			vit := &hookVitalityRecorder{
				inner: inner,
				onWeakHit: func(callCtx context.Context) error {
					if !injected.CompareAndSwap(false, true) {
						return nil
					}
					return st.WithWriteTx(callCtx, func(tx *store.Tx) error {
						seedCursorTestAtom(t, tx, repoStr, "wh-race", "r3_weakhit_race_canary r3_weakhit_race_canary injected", 20_000)
						return nil
					})
				},
			}

			cfg := config.DefaultConfig()
			cfg.Search.FastCandidateLimit = 10
			svc := &search.Service{Store: st, Config: &cfg, VitalityRecorder: vit}

			seqBefore := readMetaSeq(t, st)
			p1, err := svc.Search(ctx, search.SearchRequest{
				RequestID: model.NewRequestID().String(), Workspace: repoStr, Input: "r3_weakhit_race_canary", PageSize: 1,
			})
			if err != nil || !injected.Load() || p1.Frontier != seqBefore {
				t.Fatalf("page 1 weak-hit race mismatch: p1=%+v injected=%v before=%d err=%v", p1, injected.Load(), seqBefore, err)
			}
			if p2, err := svc.Search(ctx, search.SearchRequest{
				RequestID: model.NewRequestID().String(), Workspace: repoStr, Input: "r3_weakhit_race_canary", PageSize: 1, Cursor: p1.NextCursor,
			}); err != nil || p2.Status != search.StatusInvalidInput || len(p2.Items) != 0 ||
				!slices.Contains(p2.Warnings, "invalid_search_cursor") {
				t.Fatalf("expected invalid_search_cursor on page 2, got %+v err=%v", p2, err)
			}
		})
	}
}
