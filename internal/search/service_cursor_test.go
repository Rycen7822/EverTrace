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

	"evertrace/internal/config"
	"evertrace/internal/forgetting"
	"evertrace/internal/llm"
	"evertrace/internal/model"
	"evertrace/internal/search"
	"evertrace/internal/security"
	"evertrace/internal/store"
)

type realForgettingVitality struct {
	eng *forgetting.Engine
}

func (v *realForgettingVitality) OverlaySnapshot() search.VitalityOverlaySnapshot {
	snap := v.eng.OverlaySnapshot()
	return search.VitalityOverlaySnapshot{
		DormantIDs: snap.DormantIDs,
		FadeBps:    snap.FadeBps,
	}
}

func (v *realForgettingVitality) RecordWeakHits(ctx context.Context, kind string, ids []string, nowUS int64) error {
	return v.eng.RecordWeakHits(ctx, kind, ids, nowUS)
}

func (v *realForgettingVitality) RecordStrongUse(
	ctx context.Context,
	kind, id string,
	wakeDormant bool,
	nowUS int64,
) error {
	return v.eng.RecordStrongUse(ctx, kind, id, wakeDormant, nowUS)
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

// TestSearchPaginationStaysValidWithRealForgettingRecordWeakHits verifies BUG-053:
// wiring real forgetting.Engine.RecordWeakHits (which commits SQLite WithWriteTx
// and bumps store_meta.seq_counter by +1/+2) MUST NOT invalidate Page 1's NextCursor
// on Page 2 or Page 3, while external store writes still invalidate stale cursors.
func TestSearchPaginationStaysValidWithRealForgettingRecordWeakHits(t *testing.T) {
	ctx := context.Background()
	st, err := store.Open(filepath.Join(t.TempDir(), "evertrace.sqlite"))
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })

	var rawKey [security.DeviceKeyLength]byte
	rawKey[0] = 9
	key, err := security.DeviceKeyFromBytes(1, rawKey)
	if err != nil {
		t.Fatalf("DeviceKeyFromBytes: %v", err)
	}

	repoID := model.NewRepositoryID()
	repoStr := repoID.String()
	currentness := "current"
	lifecycle := "active"
	trust := string(model.ContentTrustUserStatement)
	completeness := "complete"
	authority := string(model.AuthorityUserExplicit)

	if err := st.WithWriteTx(ctx, func(tx *store.Tx) error {
		if err := tx.UpsertRepository(store.Repository{
			RepositoryID:       repoStr,
			RepositoryRevision: 1,
			ObjectFormat:       "sha1",
			CurrentPath:        "/tmp/" + repoStr,
			RecordedAtUS:       1_000,
			PayloadJSON:        `{}`,
		}); err != nil {
			return err
		}
		// Seed 5 active atom_revision rows + 1 active procedure_revision row (plus backing
		// live atoms/procedures rows) so Top-3 exercises real RecordWeakHits writes (+2 seq bump).
		for i := range 5 {
			revID := model.NewRevisionID().String()
			atomID := model.NewAtomID().String()
			text := fmt.Sprintf("cursor pagination canary atom item %d", i+1)
			ts := int64(10_000 + i)
			if err := tx.UpsertAtom(store.Atom{
				RevisionID:      revID,
				AtomID:          atomID,
				IsCurrent:       true,
				Kind:            string(model.AtomKindClaim),
				ScopeKind:       string(model.ScopeRepository),
				RepositoryID:    &repoStr,
				LifecycleStatus: string(model.AtomLifecycleActive),
				EpistemicStatus: string(model.EpistemicUnverified),
				Authority:       authority,
				Subject:         fmt.Sprintf("canary-%d", i+1),
				Predicate:       "notes",
				Text:            text,
				CreatedAtUS:     ts,
				OccurredAtUS:    ts,
				IngestedAtUS:    ts,
				PayloadJSON:     `{}`,
			}); err != nil {
				return err
			}
			kind := "atom_revision"
			if _, err := tx.UpsertSearchDoc(store.SearchDoc{
				DocID:                revID,
				RowVariant:           "object",
				CandidateID:          &revID,
				ObjectKind:           &kind,
				Currentness:          &currentness,
				SourceRef:            &atomID,
				RepositoryID:         &repoStr,
				ContentTrust:         &trust,
				CaptureCompleteness:  &completeness,
				Authority:            &authority,
				Lifecycle:            &lifecycle,
				InstructionAuthority: string(model.InstructionAuthorityNone),
				Text:                 text,
				EventTimeUS:          ts,
				RecordedAtUS:         ts,
			}); err != nil {
				return err
			}
		}
		procRevID := model.NewRevisionID().String()
		procID := model.NewProcedureID().String()
		procText := "cursor pagination canary procedure workflow step"
		if err := tx.UpsertProcedure(store.Procedure{
			RevisionID:       procRevID,
			ProcedureID:      procID,
			IsCurrent:        true,
			ScopeKind:        string(model.ScopeRepository),
			RepositoryID:     &repoStr,
			PublicationState: string(model.ProcedureActiveProbationary),
			Title:            "canary procedure",
			Summary:          procText,
			CreatedAtUS:      20_000,
			OccurredAtUS:     20_000,
			IngestedAtUS:     20_000,
			PayloadJSON:      `{}`,
		}); err != nil {
			return err
		}
		procKind := "procedure_revision"
		procAuth := "none"
		if _, err := tx.UpsertSearchDoc(store.SearchDoc{
			DocID:                procRevID,
			RowVariant:           "object",
			CandidateID:          &procRevID,
			ObjectKind:           &procKind,
			Currentness:          &currentness,
			SourceRef:            &procID,
			RepositoryID:         &repoStr,
			ContentTrust:         &trust,
			CaptureCompleteness:  &completeness,
			Authority:            &procAuth,
			Lifecycle:            &lifecycle,
			InstructionAuthority: string(model.InstructionAuthorityNone),
			Text:                 procText,
			EventTimeUS:          20_000,
			RecordedAtUS:         20_000,
		}); err != nil {
			return err
		}
		return nil
	}); err != nil {
		t.Fatalf("seed docs: %v", err)
	}

	eng, err := forgetting.New(st)
	if err != nil {
		t.Fatalf("forgetting.New: %v", err)
	}
	vit := &realForgettingVitality{eng: eng}
	cfg := config.DefaultConfig()
	cfg.Search.FastCandidateLimit = 10

	svc := &search.Service{
		Store:            st,
		Config:           &cfg,
		DeviceKey:        key,
		Vitality:         vit,
		VitalityRecorder: vit,
	}

	// Page 1: real RecordWeakHits bumps store_meta.seq_counter, yet NextCursor & Frontier reflect post-write seq.
	seqBeforeP1 := readMetaSeq(t, st)
	p1, err := svc.Search(ctx, search.SearchRequest{
		RequestID: model.NewRequestID().String(),
		Workspace: repoStr,
		Input:     "cursor pagination canary",
		PageSize:  2,
	})
	if err != nil {
		t.Fatalf("page 1 err: %v", err)
	}
	seqAfterP1 := readMetaSeq(t, st)
	if seqAfterP1 <= seqBeforeP1 {
		t.Fatalf("expected real RecordWeakHits to advance seq_counter: before=%d after=%d", seqBeforeP1, seqAfterP1)
	}
	if p1.Status != search.StatusOk || len(p1.Items) != 2 || len(p1.NextCursor) != 56 || !p1.Truncated {
		t.Fatalf("page 1 invalid: status=%s items=%d cursorLen=%d truncated=%v warnings=%v",
			p1.Status, len(p1.Items), len(p1.NextCursor), p1.Truncated, p1.Warnings)
	}
	if p1.Frontier != seqAfterP1 {
		t.Fatalf("page 1 frontier=%d, want post-RecordWeakHits seq=%d", p1.Frontier, seqAfterP1)
	}

	// Page 2 with p1.NextCursor MUST succeed cleanly!
	p2, err := svc.Search(ctx, search.SearchRequest{
		RequestID: model.NewRequestID().String(),
		Workspace: repoStr,
		Input:     "cursor pagination canary",
		PageSize:  2,
		Cursor:    p1.NextCursor,
	})
	if err != nil {
		t.Fatalf("page 2 err: %v", err)
	}
	seqAfterP2 := readMetaSeq(t, st)
	if p2.Status != search.StatusOk || len(p2.Items) != 2 || len(p2.NextCursor) != 56 || !p2.Truncated {
		t.Fatalf("page 2 failed with fresh cursor: status=%s items=%d cursorLen=%d truncated=%v warnings=%v",
			p2.Status, len(p2.Items), len(p2.NextCursor), p2.Truncated, p2.Warnings)
	}
	if p2.Frontier != seqAfterP2 {
		t.Fatalf("page 2 frontier=%d, want post-RecordWeakHits seq=%d", p2.Frontier, seqAfterP2)
	}

	// Page 3 with p2.NextCursor returns the final 2 items with empty NextCursor and Truncated=false.
	p3, err := svc.Search(ctx, search.SearchRequest{
		RequestID: model.NewRequestID().String(),
		Workspace: repoStr,
		Input:     "cursor pagination canary",
		PageSize:  2,
		Cursor:    p2.NextCursor,
	})
	if err != nil {
		t.Fatalf("page 3 err: %v", err)
	}
	if p3.Status != search.StatusOk || len(p3.Items) != 2 || p3.NextCursor != "" || p3.Truncated {
		t.Fatalf("page 3 failed: status=%s items=%d cursor=%q truncated=%v warnings=%v",
			p3.Status, len(p3.Items), p3.NextCursor, p3.Truncated, p3.Warnings)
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

	// External store mutation AFTER Page 1 MUST still invalidate the cursor fail-closed.
	pFresh, err := svc.Search(ctx, search.SearchRequest{
		RequestID: model.NewRequestID().String(),
		Workspace: repoStr,
		Input:     "cursor pagination canary",
		PageSize:  2,
	})
	if err != nil || pFresh.Status != search.StatusOk || len(pFresh.NextCursor) != 56 {
		t.Fatalf("fresh page 1 failed: %+v err=%v", pFresh, err)
	}
	if err := st.WithWriteTx(ctx, func(tx *store.Tx) error {
		return tx.UpsertRepository(store.Repository{
			RepositoryID:       model.NewRepositoryID().String(),
			RepositoryRevision: 1,
			ObjectFormat:       "sha1",
			CurrentPath:        "/tmp/external-bump",
			RecordedAtUS:       30_000,
			PayloadJSON:        `{}`,
		})
	}); err != nil {
		t.Fatalf("external write tx: %v", err)
	}
	staleRes, err := svc.Search(ctx, search.SearchRequest{
		RequestID: model.NewRequestID().String(),
		Workspace: repoStr,
		Input:     "cursor pagination canary",
		PageSize:  2,
		Cursor:    pFresh.NextCursor,
	})
	if err != nil {
		t.Fatalf("stale cursor search err: %v", err)
	}
	if staleRes.Status != search.StatusInvalidInput || !slices.Contains(staleRes.Warnings, "invalid_search_cursor") {
		t.Fatalf("expected stale cursor rejection after external write, got %+v", staleRes)
	}
}

// TestSearchCursorRejectsTamperedFiltersRefsAndPageSize verifies R2-BUG-055 (#1000):
// reusing a NextCursor after changing explicit DSL filters (source, lifecycle,
// statement, capture, mode, scope, temporal qualifier), Refs, or PageSize MUST
// fail closed with StatusInvalidInput ("invalid_search_cursor"), while an
// identical Page 2 request advances cleanly.
func TestSearchCursorRejectsTamperedFiltersRefsAndPageSize(t *testing.T) {
	ctx := context.Background()
	st, err := store.Open(filepath.Join(t.TempDir(), "evertrace.sqlite"))
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })

	repoID := model.NewRepositoryID()
	wtID := model.NewWorktreeID()
	repoStr, wtStr := repoID.String(), wtID.String()
	currentness := "current"
	lifecycle := "active"
	trust := string(model.ContentTrustUserStatement)
	completeness := string(model.CaptureCompletenessComplete)
	authority := string(model.AuthorityUserExplicit)
	kind := "atom_revision"

	var obsDigest [32]byte
	obsDigest[0] = 0x42
	obsRef := model.SourceObservationIDFromDigest(obsDigest).String()

	if err := st.WithWriteTx(ctx, func(tx *store.Tx) error {
		if err := tx.UpsertRepository(store.Repository{
			RepositoryID:       repoStr,
			RepositoryRevision: 1,
			ObjectFormat:       "sha1",
			CurrentPath:        "/tmp/" + repoStr,
			RecordedAtUS:       1_000,
			PayloadJSON:        `{}`,
		}); err != nil {
			return err
		}
		if err := tx.UpsertWorktree(store.Worktree{
			WorktreeID:       wtStr,
			WorktreeRevision: 1,
			IsCurrent:        true,
			RepositoryID:     repoStr,
			Kind:             "main",
			Lifecycle:        "active",
			RecordedAtUS:     1_000,
			PayloadJSON:      `{}`,
		}); err != nil {
			return err
		}
		for i := range 3 {
			revID := model.NewRevisionID().String()
			atomID := model.NewAtomID().String()
			ts := int64(1_700_000_000_000_000 + int64(i)*1_000_000)
			if _, err := tx.UpsertSearchDoc(store.SearchDoc{
				DocID:                revID,
				RowVariant:           "object",
				CandidateID:          &revID,
				ObjectKind:           &kind,
				Currentness:          &currentness,
				SourceRef:            &atomID,
				RepositoryID:         &repoStr,
				WorktreeID:           &wtStr,
				ContentTrust:         &trust,
				CaptureCompleteness:  &completeness,
				Authority:            &authority,
				Lifecycle:            &lifecycle,
				InstructionAuthority: string(model.InstructionAuthorityNone),
				TimeDomain:           "event_time",
				EventTimeUS:          ts,
				RecordedAtUS:         ts,
				Text:                 fmt.Sprintf("r2_cursor_canary entry %d", i+1),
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
		RequestID: model.NewRequestID().String(),
		Workspace: repoStr,
		Input:     baseInput,
		PageSize:  1,
	})
	if err != nil {
		t.Fatalf("page 1 err: %v", err)
	}
	if p1.Status != search.StatusOk || len(p1.Items) != 1 || len(p1.NextCursor) != 56 {
		t.Fatalf("expected valid page 1 with cursor, got %+v", p1)
	}

	tamperCases := []struct {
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
	}
	for _, tc := range tamperCases {
		t.Run("reject/"+tc.name, func(t *testing.T) {
			res, err := svc.Search(ctx, search.SearchRequest{
				RequestID: model.NewRequestID().String(),
				Workspace: repoStr,
				Input:     tc.input,
				Refs:      tc.refs,
				PageSize:  tc.pageSize,
				Cursor:    p1.NextCursor,
			})
			if err != nil {
				t.Fatalf("Search(%s) err: %v", tc.name, err)
			}
			if res.Status != search.StatusInvalidInput || len(res.Items) != 0 ||
				!slices.Contains(res.Warnings, "invalid_search_cursor") {
				t.Fatalf("expected invalid_search_cursor rejection for %s, got %+v", tc.name, res)
			}
		})
	}

	// Identical Page 2 request MUST still advance cleanly.
	p2, err := svc.Search(ctx, search.SearchRequest{
		RequestID: model.NewRequestID().String(),
		Workspace: repoStr,
		Input:     baseInput,
		PageSize:  1,
		Cursor:    p1.NextCursor,
	})
	if err != nil {
		t.Fatalf("identical page 2 err: %v", err)
	}
	if p2.Status != search.StatusOk || len(p2.Items) != 1 ||
		p2.Items[0].ObjectRevisionRef == p1.Items[0].ObjectRevisionRef {
		t.Fatalf("expected clean page 2 advancement, got p1=%+v p2=%+v", p1.Items, p2)
	}
}

func seedCursorTestAtom(
	t *testing.T,
	tx *store.Tx,
	repoStr, subject, text string,
	ts int64,
) (atomID, revID string) {
	t.Helper()
	revID = model.NewRevisionID().String()
	atomID = model.NewAtomID().String()
	currentness := "current"
	lifecycle := "active"
	trust := string(model.ContentTrustUserStatement)
	completeness := "complete"
	authority := string(model.AuthorityUserExplicit)
	kind := "atom_revision"

	if err := tx.UpsertAtom(store.Atom{
		RevisionID:      revID,
		AtomID:          atomID,
		IsCurrent:       true,
		Kind:            string(model.AtomKindClaim),
		ScopeKind:       string(model.ScopeRepository),
		RepositoryID:    &repoStr,
		LifecycleStatus: string(model.AtomLifecycleActive),
		EpistemicStatus: string(model.EpistemicUnverified),
		Authority:       authority,
		Subject:         subject,
		Predicate:       "notes",
		Text:            text,
		CreatedAtUS:     ts,
		OccurredAtUS:    ts,
		IngestedAtUS:    ts,
		PayloadJSON:     `{}`,
	}); err != nil {
		t.Fatalf("UpsertAtom: %v", err)
	}
	if _, err := tx.UpsertSearchDoc(store.SearchDoc{
		DocID:                revID,
		RowVariant:           "object",
		CandidateID:          &revID,
		ObjectKind:           &kind,
		Currentness:          &currentness,
		SourceRef:            &atomID,
		RepositoryID:         &repoStr,
		ContentTrust:         &trust,
		CaptureCompleteness:  &completeness,
		Authority:            &authority,
		Lifecycle:            &lifecycle,
		InstructionAuthority: string(model.InstructionAuthorityNone),
		Text:                 text,
		EventTimeUS:          ts,
		RecordedAtUS:         ts,
	}); err != nil {
		t.Fatalf("UpsertSearchDoc: %v", err)
	}
	return atomID, revID
}

func startHookRerankServer(
	t *testing.T,
	onFirstCall func() error,
) (*llm.HTTPRerankClient, config.RerankConfig, *atomic.Int32) {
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
	rcfg := config.RerankConfig{
		Enabled: true,
		BaseURL: baseURL,
		Model:   "test-rerank",
		TopN:    8,
		Timeout: timeout,
	}
	client, err := llm.NewRerankClient(rcfg)
	if err != nil {
		t.Fatalf("NewRerankClient: %v", err)
	}
	return client, rcfg, &calls
}

// TestSearchPhase8CursorGuardsConcurrentContentWrite verifies R2-BUG-058 (#1015):
// when a concurrent content write (UpsertAtom + UpsertSearchDoc) commits during
// Phase 5 rerank (strictly AFTER Phase 3's read snapshot and BEFORE Phase 8's
// RecordWeakHits), Phase 8 MUST keep Page 1's Frontier and NextCursor at Phase 3's
// pre-write snapshot so Page 2 fails closed with invalid_search_cursor rather than
// accepting a forged post-write cursor and returning torn/duplicate items.
func TestSearchPhase8CursorGuardsConcurrentContentWrite(t *testing.T) {
	ctx := context.Background()
	st, err := store.Open(filepath.Join(t.TempDir(), "evertrace.sqlite"))
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })

	repoStr := model.NewRepositoryID().String()
	if err := st.WithWriteTx(ctx, func(tx *store.Tx) error {
		if err := tx.UpsertRepository(store.Repository{
			RepositoryID:       repoStr,
			RepositoryRevision: 1,
			ObjectFormat:       "sha1",
			CurrentPath:        "/tmp/" + repoStr,
			RecordedAtUS:       1_000,
			PayloadJSON:        `{}`,
		}); err != nil {
			return err
		}
		seedCursorTestAtom(t, tx, repoStr, "torn-1", "r2_torn_page_canary alpha", 10_000)
		seedCursorTestAtom(t, tx, repoStr, "torn-2", "r2_torn_page_canary beta", 10_001)
		return nil
	}); err != nil {
		t.Fatalf("seed torn fixture: %v", err)
	}

	rrClient, rcfg, rrCalls := startHookRerankServer(t, func() error {
		return st.WithWriteTx(ctx, func(tx *store.Tx) error {
			seedCursorTestAtom(
				t, tx, repoStr, "torn-top",
				"r2_torn_page_canary r2_torn_page_canary r2_torn_page_canary priority",
				10_002,
			)
			return nil
		})
	})

	eng, err := forgetting.New(st)
	if err != nil {
		t.Fatalf("forgetting.New: %v", err)
	}
	vit := &realForgettingVitality{eng: eng}
	cfg := config.DefaultConfig()
	cfg.Search.FastCandidateLimit = 10
	cfg.Rerank = rcfg

	svc := &search.Service{
		Store:            st,
		Config:           &cfg,
		RerankClient:     rrClient,
		Vitality:         vit,
		VitalityRecorder: vit,
	}

	seqBeforeP1 := readMetaSeq(t, st)
	p1, err := svc.Search(ctx, search.SearchRequest{
		RequestID: model.NewRequestID().String(),
		Workspace: repoStr,
		Input:     "r2_torn_page_canary",
		PageSize:  1,
	})
	if err != nil {
		t.Fatalf("page 1 err: %v", err)
	}
	seqAfterP1 := readMetaSeq(t, st)
	if rrCalls.Load() != 1 {
		t.Fatalf("expected 1 rerank call during page 1, got %d", rrCalls.Load())
	}
	if seqAfterP1 < seqBeforeP1+2 {
		t.Fatalf("expected concurrent write + RecordWeakHits seq bumps: before=%d after=%d",
			seqBeforeP1, seqAfterP1)
	}
	if p1.Status != search.StatusOk || len(p1.Items) != 1 || len(p1.NextCursor) != 56 {
		t.Fatalf("page 1 invalid: %+v", p1)
	}
	if p1.Frontier != seqBeforeP1 {
		t.Fatalf("page 1 frontier=%d, want pre-write Phase 3 snapshot=%d (post=%d)",
			p1.Frontier, seqBeforeP1, seqAfterP1)
	}
	cFrontier, _, _, ok := search.DecodeSearchCursor(p1.NextCursor)
	if !ok || int64(cFrontier) != seqBeforeP1 {
		t.Fatalf("decoded cursor frontier=%d ok=%v, want %d", cFrontier, ok, seqBeforeP1)
	}

	p2, err := svc.Search(ctx, search.SearchRequest{
		RequestID: model.NewRequestID().String(),
		Workspace: repoStr,
		Input:     "r2_torn_page_canary",
		PageSize:  1,
		Cursor:    p1.NextCursor,
	})
	if err != nil {
		t.Fatalf("page 2 err: %v", err)
	}
	if p2.Status != search.StatusInvalidInput || len(p2.Items) != 0 ||
		!slices.Contains(p2.Warnings, "invalid_search_cursor") {
		t.Fatalf("expected stale cursor rejection on page 2, got status=%s items=%+v warnings=%v",
			p2.Status, p2.Items, p2.Warnings)
	}
}

// TestSearchPhase8CursorGuardsConcurrentForgetDisableAndDormant verifies that
// concurrent ForgetObject, repository disable, and dormancy toggle mutations
// between Phase 3 read and Phase 8 RecordWeakHits all keep Page 1's cursor at
// Phase 3's snapshot frontier so Page 2 rejects the stale cursor fail-closed.
func TestSearchPhase8CursorGuardsConcurrentForgetDisableAndDormant(t *testing.T) {
	cases := []string{"forget_object", "repo_disable", "dormant_toggle"}
	for _, kind := range cases {
		t.Run(kind, func(t *testing.T) {
			ctx := context.Background()
			st, err := store.Open(filepath.Join(t.TempDir(), "evertrace.sqlite"))
			if err != nil {
				t.Fatalf("store.Open: %v", err)
			}
			t.Cleanup(func() { _ = st.Close() })

			repoA := model.NewRepositoryID().String()
			repoB := model.NewRepositoryID().String()
			var atom2ID, rev2ID string
			if err := st.WithWriteTx(ctx, func(tx *store.Tx) error {
				for _, rID := range []string{repoA, repoB} {
					if err := tx.UpsertRepository(store.Repository{
						RepositoryID:       rID,
						RepositoryRevision: 1,
						ObjectFormat:       "sha1",
						CurrentPath:        "/tmp/" + rID,
						RecordedAtUS:       1_000,
						PayloadJSON:        `{}`,
					}); err != nil {
						return err
					}
				}
				seedCursorTestAtom(t, tx, repoA, "guard-1", "r2_guard_canary first item", 10_000)
				atom2ID, rev2ID = seedCursorTestAtom(
					t, tx, repoB, "guard-2", "r2_guard_canary second item", 10_001,
				)
				return nil
			}); err != nil {
				t.Fatalf("seed %s fixture: %v", kind, err)
			}

			rrClient, rcfg, rrCalls := startHookRerankServer(t, func() error {
				switch kind {
				case "forget_object":
					guards, gErr := model.DeriveObjectDeletionGuards(
						model.ObjectDeletionTarget{
							Kind:   model.ProposalTargetAtom,
							AtomID: model.AtomID(atom2ID),
						},
						"claim",
						[]string{"r2_guard_canary second item"},
						repoB,
						nil,
					)
					if gErr != nil {
						return gErr
					}
					_, fErr := st.ForgetObject(ctx, store.ForgetObjectRequest{
						TargetKind:       "atom",
						TargetID:         atom2ID,
						Guards:           guards,
						ExactRevisionIDs: []string{rev2ID},
						RecordedAtUS:     20_000,
					})
					return fErr
				case "repo_disable":
					return st.WithWriteTx(ctx, func(tx *store.Tx) error {
						return tx.UpsertRepository(store.Repository{
							RepositoryID:       repoB,
							RepositoryRevision: 2,
							ObjectFormat:       "sha1",
							CurrentPath:        "/tmp/" + repoB,
							UserDisabled:       true,
							RecordedAtUS:       20_000,
							PayloadJSON:        `{}`,
						})
					})
				case "dormant_toggle":
					dormAt := int64(20_000)
					reason := "idle_expired"
					return st.WithWriteTx(ctx, func(tx *store.Tx) error {
						return tx.UpsertMemoryVitality(store.MemoryVitality{
							ObjectKind:        "atom",
							ObjectID:          atom2ID,
							State:             "dormant",
							DormantAtUS:       &dormAt,
							DormantReason:     &reason,
							FadeMultiplierBPS: 10_000,
							UpdatedAtUS:       20_000,
						})
					})
				default:
					return fmt.Errorf("unexpected case %s", kind)
				}
			})

			eng, err := forgetting.New(st)
			if err != nil {
				t.Fatalf("forgetting.New: %v", err)
			}
			vit := &realForgettingVitality{eng: eng}
			cfg := config.DefaultConfig()
			cfg.Search.FastCandidateLimit = 10
			cfg.Rerank = rcfg

			svc := &search.Service{
				Store:            st,
				Config:           &cfg,
				RerankClient:     rrClient,
				Vitality:         vit,
				VitalityRecorder: vit,
			}

			seqBeforeP1 := readMetaSeq(t, st)
			p1, err := svc.Search(ctx, search.SearchRequest{
				RequestID: model.NewRequestID().String(),
				Workspace: "@active",
				Input:     "r2_guard_canary",
				PageSize:  1,
			})
			if err != nil {
				t.Fatalf("page 1 (%s) err: %v", kind, err)
			}
			seqAfterP1 := readMetaSeq(t, st)
			if rrCalls.Load() != 1 {
				t.Fatalf("expected 1 rerank call for %s, got %d", kind, rrCalls.Load())
			}
			if seqAfterP1 < seqBeforeP1+2 {
				t.Fatalf("%s: expected mutation + RecordWeakHits seq bumps: before=%d after=%d",
					kind, seqBeforeP1, seqAfterP1)
			}
			if p1.Status != search.StatusOk || len(p1.Items) != 1 || len(p1.NextCursor) != 56 {
				t.Fatalf("%s page 1 invalid: %+v", kind, p1)
			}
			if p1.Frontier != seqBeforeP1 {
				t.Fatalf("%s page 1 frontier=%d, want Phase 3 snapshot=%d (post=%d)",
					kind, p1.Frontier, seqBeforeP1, seqAfterP1)
			}

			p2, err := svc.Search(ctx, search.SearchRequest{
				RequestID: model.NewRequestID().String(),
				Workspace: "@active",
				Input:     "r2_guard_canary",
				PageSize:  1,
				Cursor:    p1.NextCursor,
			})
			if err != nil {
				t.Fatalf("page 2 (%s) err: %v", kind, err)
			}
			if p2.Status != search.StatusInvalidInput || len(p2.Items) != 0 ||
				!slices.Contains(p2.Warnings, "invalid_search_cursor") {
				t.Fatalf("%s: expected invalid_search_cursor on page 2, got %+v", kind, p2)
			}
		})
	}
}

type trackedWriteProcedureRouter struct {
	st     *store.Store
	procID model.ProcedureID
	revID  model.RevisionID
	repoID model.RepositoryID
	taskID model.TaskID
	wsID   model.WorkstreamID
	writes atomic.Int32
}

func (r *trackedWriteProcedureRouter) BridgeFromDigests(
	_ context.Context, _ *store.ReadTx, _, _ map[string]struct{}, _ int,
) ([]string, error) {
	return nil, nil
}

func (r *trackedWriteProcedureRouter) MatchUntracked(
	_ context.Context, _ search.UntrackedMatchRequest,
) ([]model.ProcedureRevision, error) {
	return nil, nil
}

func (r *trackedWriteProcedureRouter) RouteTracked(
	ctx context.Context, req search.TrackedRouteRequest,
) ([]search.RoutedProcedureItem, error) {
	n := r.writes.Add(1)
	repoStr := r.repoID.String()
	if err := r.st.WithWriteTx(ctx, func(tx *store.Tx) error {
		if err := tx.UpsertProcedureUsage(store.ProcedureUsage{
			UsageRevisionID:     model.NewRevisionID().String(),
			ProcedureUsageID:    model.NewProcedureUsageID().String(),
			ProcedureRevisionID: r.revID.String(),
			IsCurrent:           true,
			TaskID:              r.taskID.String(),
			WorkstreamID:        r.wsID.String(),
			RepositoryID:        &repoStr,
			OutcomeSupported:    "unknown",
			PayloadJSON:         `{}`,
		}); err != nil {
			return err
		}
		_, err := tx.InsertGovernanceAuditEvent(store.GovernanceAuditEvent{
			AuditID:      model.NewRevisionID().String(),
			RequestID:    fmt.Sprintf("proc-route-test-%d-%s", n, req.RequestID),
			Actor:        "mcp_client",
			Action:       "procedure_route",
			TargetKind:   "procedure",
			TargetID:     r.revID.String(),
			OccurredAtUS: 30_000 + int64(n),
			PayloadJSON:  `{}`,
		})
		return err
	}); err != nil {
		return nil, err
	}
	return []search.RoutedProcedureItem{{
		ProcedureID:  r.procID,
		RevisionID:   r.revID,
		Decision:     "APPLY",
		Reason:       "matched",
		UsageTracked: true,
		UpdatedAtUS:  30_000,
		Draft: &model.ProcedureDraft{
			Title:   "tracked procedure",
			Summary: "r2_self_write_canary tracked procedure summary",
			Kind:    model.ProcedureKindWorkflow,
		},
	}}, nil
}

// TestSearchPhase8CursorAdvancesOnSelfWritesRecordWeakHitsAndRouteTracked verifies
// that self-inflicted read-side writes (RecordWeakHits on active & fading rows plus
// RouteTracked writing procedure_usages & governance_audit_events) do NOT trigger
// false staleness so Page 2 advances cleanly, while a concurrent external write
// alongside RouteTracked still fails closed.
func TestSearchPhase8CursorAdvancesOnSelfWritesRecordWeakHitsAndRouteTracked(t *testing.T) {
	ctx := context.Background()
	st, err := store.Open(filepath.Join(t.TempDir(), "evertrace.sqlite"))
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })

	repoID := model.NewRepositoryID()
	taskID := model.NewTaskID()
	wsID := model.NewWorkstreamID()
	epRevID := model.NewRevisionID()
	procID := model.NewProcedureID()
	procRevID := model.NewRevisionID()
	repoStr := repoID.String()

	if err := st.WithWriteTx(ctx, func(tx *store.Tx) error {
		if err := tx.UpsertRepository(store.Repository{
			RepositoryID:       repoStr,
			RepositoryRevision: 1,
			ObjectFormat:       "sha1",
			CurrentPath:        "/tmp/" + repoStr,
			RecordedAtUS:       1_000,
			PayloadJSON:        `{}`,
		}); err != nil {
			return err
		}
		fadingAtomID, _ := seedCursorTestAtom(
			t, tx, repoStr, "self-1", "r2_self_write_canary atom alpha", 10_000,
		)
		if err := tx.UpsertMemoryVitality(store.MemoryVitality{
			ObjectKind:        "atom",
			ObjectID:          fadingAtomID,
			State:             "fading",
			FadeMultiplierBPS: 6_500,
			UpdatedAtUS:       10_000,
		}); err != nil {
			return err
		}
		if err := tx.UpsertProcedure(store.Procedure{
			RevisionID:       procRevID.String(),
			ProcedureID:      procID.String(),
			IsCurrent:        true,
			ScopeKind:        string(model.ScopeRepository),
			RepositoryID:     &repoStr,
			PublicationState: string(model.ProcedureActiveStable),
			Title:            "tracked procedure",
			Summary:          "r2_self_write_canary tracked procedure summary",
			CreatedAtUS:      10_001,
			OccurredAtUS:     10_001,
			IngestedAtUS:     10_001,
			PayloadJSON:      `{}`,
		}); err != nil {
			return err
		}
		currentness := "current"
		lifecycle := "active"
		trust := string(model.ContentTrustUserStatement)
		completeness := "complete"
		procKind := "procedure_revision"
		procAuth := "none"
		pRevStr := procRevID.String()
		pIDStr := procID.String()
		if _, err := tx.UpsertSearchDoc(store.SearchDoc{
			DocID:                pRevStr,
			RowVariant:           "object",
			CandidateID:          &pRevStr,
			ObjectKind:           &procKind,
			Currentness:          &currentness,
			SourceRef:            &pIDStr,
			RepositoryID:         &repoStr,
			ContentTrust:         &trust,
			CaptureCompleteness:  &completeness,
			Authority:            &procAuth,
			Lifecycle:            &lifecycle,
			InstructionAuthority: string(model.InstructionAuthorityNone),
			Text:                 "r2_self_write_canary tracked procedure summary",
			EventTimeUS:          10_001,
			RecordedAtUS:         10_001,
		}); err != nil {
			return err
		}
		return nil
	}); err != nil {
		t.Fatalf("seed self-write fixture: %v", err)
	}

	eng, err := forgetting.New(st)
	if err != nil {
		t.Fatalf("forgetting.New: %v", err)
	}
	vit := &realForgettingVitality{eng: eng}
	router := &trackedWriteProcedureRouter{
		st:     st,
		procID: procID,
		revID:  procRevID,
		repoID: repoID,
		taskID: taskID,
		wsID:   wsID,
	}
	cfg := config.DefaultConfig()
	cfg.Search.FastCandidateLimit = 10

	svc := &search.Service{
		Store:            st,
		Config:           &cfg,
		Vitality:         vit,
		VitalityRecorder: vit,
		ProcedureRouter:  router,
	}
	anchor := search.QueryAnchor{
		RepositoryID:      &repoID,
		TaskID:            &taskID,
		WorkstreamID:      &wsID,
		EpisodeRevisionID: &epRevID,
	}

	// 1. Without external writes, BOTH RouteTracked and RecordWeakHits (including a fading row)
	// advance Page 1's frontier cleanly so Page 2 succeeds with the second distinct item.
	seqBeforeP1 := readMetaSeq(t, st)
	p1, err := svc.Search(ctx, search.SearchRequest{
		RequestID: model.NewRequestID().String(),
		Workspace: "@active",
		Anchor:    anchor,
		Input:     "r2_self_write_canary",
		PageSize:  1,
	})
	if err != nil {
		t.Fatalf("self-write page 1 err: %v", err)
	}
	seqAfterP1 := readMetaSeq(t, st)
	if router.writes.Load() != 1 || seqAfterP1 < seqBeforeP1+2 {
		t.Fatalf("expected RouteTracked + RecordWeakHits writes: routes=%d before=%d after=%d",
			router.writes.Load(), seqBeforeP1, seqAfterP1)
	}
	if p1.Status != search.StatusOk || len(p1.Items) != 1 || len(p1.NextCursor) != 56 {
		t.Fatalf("self-write page 1 invalid: %+v", p1)
	}
	if p1.Frontier != seqAfterP1 {
		t.Fatalf("self-write page 1 frontier=%d, want post-self-write seq=%d",
			p1.Frontier, seqAfterP1)
	}

	p2, err := svc.Search(ctx, search.SearchRequest{
		RequestID: model.NewRequestID().String(),
		Workspace: "@active",
		Anchor:    anchor,
		Input:     "r2_self_write_canary",
		PageSize:  1,
		Cursor:    p1.NextCursor,
	})
	if err != nil {
		t.Fatalf("self-write page 2 err: %v", err)
	}
	if p2.Status != search.StatusOk || len(p2.Items) != 1 ||
		p2.Items[0].ObjectRevisionRef == p1.Items[0].ObjectRevisionRef {
		t.Fatalf("expected clean page 2 after self-writes, got p1=%+v p2=%+v", p1.Items, p2)
	}

	// 2. With RouteTracked ONLY (VitalityRecorder=nil), a concurrent external write during
	// Phase 5 rerank MUST still prevent Phase 8 from forging a post-write cursor.
	rrClient, rcfg, _ := startHookRerankServer(t, func() error {
		return st.WithWriteTx(ctx, func(tx *store.Tx) error {
			seedCursorTestAtom(
				t, tx, repoStr, "ext-route",
				"r2_self_write_canary r2_self_write_canary external concurrent insert",
				20_000,
			)
			return nil
		})
	})
	cfg2 := config.DefaultConfig()
	cfg2.Search.FastCandidateLimit = 10
	cfg2.Rerank = rcfg
	svcRouteOnly := &search.Service{
		Store:           st,
		Config:          &cfg2,
		RerankClient:    rrClient,
		ProcedureRouter: router,
	}

	seqBeforeExt := readMetaSeq(t, st)
	pExt1, err := svcRouteOnly.Search(ctx, search.SearchRequest{
		RequestID: model.NewRequestID().String(),
		Workspace: "@active",
		Anchor:    anchor,
		Input:     "r2_self_write_canary",
		PageSize:  1,
	})
	if err != nil {
		t.Fatalf("route-only concurrent page 1 err: %v", err)
	}
	seqAfterExt := readMetaSeq(t, st)
	if seqAfterExt < seqBeforeExt+2 {
		t.Fatalf("expected external write + RouteTracked seq bumps: before=%d after=%d",
			seqBeforeExt, seqAfterExt)
	}
	if pExt1.Frontier != seqBeforeExt {
		t.Fatalf("route-only concurrent page 1 frontier=%d, want Phase 3 snapshot=%d (post=%d)",
			pExt1.Frontier, seqBeforeExt, seqAfterExt)
	}

	pExt2, err := svcRouteOnly.Search(ctx, search.SearchRequest{
		RequestID: model.NewRequestID().String(),
		Workspace: "@active",
		Anchor:    anchor,
		Input:     "r2_self_write_canary",
		PageSize:  1,
		Cursor:    pExt1.NextCursor,
	})
	if err != nil {
		t.Fatalf("route-only concurrent page 2 err: %v", err)
	}
	if pExt2.Status != search.StatusInvalidInput || len(pExt2.Items) != 0 ||
		!slices.Contains(pExt2.Warnings, "invalid_search_cursor") {
		t.Fatalf("expected invalid_search_cursor on route-only concurrent page 2, got %+v", pExt2)
	}
}
