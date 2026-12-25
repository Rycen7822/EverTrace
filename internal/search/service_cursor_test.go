package search_test

import (
	"context"
	"fmt"
	"path/filepath"
	"slices"
	"testing"

	"evertrace/internal/config"
	"evertrace/internal/forgetting"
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
