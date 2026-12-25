//go:build linux

package ingest_and_import_test

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"evertrace/internal/adapter"
	"evertrace/internal/importer"
	"evertrace/internal/model"
	"evertrace/internal/repo"
	"evertrace/internal/store"
	"evertrace/internal/testkit"
)

func encodeJSONBytes(v any) ([]byte, error) {
	return json.Marshal(v)
}

func TestReversibleSourceMissingDeletionSyncPreservesL1L2L3Memories(t *testing.T) {
	repo.ResetTrustCaches()
	h := newImportHarness(t)
	ctx := context.Background()

	ws := filepath.Join(h.env.Root, "ws-reversible-missing")
	testkit.Mkdir700(t, ws)

	rollout := h.codexFx.WriteRollout(t, testkit.CodexRolloutSpec{
		Cwd:       ws,
		Timestamp: h.clock.Now(),
		Records: []testkit.CodexRecord{
			testkit.CodexUserMessage(h.clock.Now(), "Remember critical L1/L2/L3 facts"),
		},
	})
	origBytes, err := os.ReadFile(rollout.AbsPath)
	if err != nil {
		t.Fatalf("read rollout bytes: %v", err)
	}

	obs, err := h.catalog.ObserveSource(ctx, importer.ObserveSourceReq{
		HostKind:       adapter.HostCodex,
		SessionID:      rollout.ThreadID,
		TranscriptPath: rollout.AbsPath,
		Cwd:            ws,
	})
	if err != nil || obs.Status != importer.ObserveTracked {
		t.Fatalf("ObserveSource: (%+v, %v)", obs, err)
	}
	if _, err := h.worker.ProcessQueuedOnce(ctx, 4); err != nil {
		t.Fatalf("ProcessQueuedOnce: %v", err)
	}

	// Seed L1 (WorkEpisode + SemanticDigest), L2 (Atom), and L3 (Procedure) memories!
	epID := model.NewWorkEpisodeID().String()
	epRev := model.NewRevisionID().String()
	digID := model.NewSemanticDigestID().String()
	atomID := model.NewAtomID().String()
	atomRev := model.NewRevisionID().String()
	procID := model.NewProcedureID().String()
	procRev := model.NewRevisionID().String()
	nowUS := h.clock.UnixMicro()

	if err := h.st.WithWriteTx(ctx, func(tx *store.Tx) error {
		if err := tx.UpsertWorkEpisode(store.WorkEpisode{
			RevisionID: epRev, EpisodeID: epID, IsCurrent: true,
			TaskID: model.NewTaskID().String(), WorkstreamID: model.NewWorkstreamID().String(),
			LifecycleStatus: "closed", BoundaryStatus: "confirmed", SourceWatermark: 100,
			OccurredAtUS: nowUS, IngestedAtUS: nowUS, PayloadJSON: `{"l1":"preserved"}`,
		}, rollout.ThreadID); err != nil {
			return err
		}
		if err := tx.UpsertSemanticDigest(store.SemanticDigest{
			SemanticDigestID: digID, EpisodeID: &epID, SourceInstanceID: &obs.SourceKey,
			Status: "llm_enriched", TriggerKind: "episode_finalization",
			FromWatermark: 0, ToWatermark: 100, CreatedAtUS: nowUS, OccurredAtUS: nowUS, IngestedAtUS: nowUS,
			PayloadJSON: `{"l1_digest":"preserved"}`,
		}); err != nil {
			return err
		}
		if err := tx.UpsertAtom(store.Atom{
			RevisionID: atomRev, AtomID: atomID, IsCurrent: true,
			Kind: "decision", ScopeKind: "global", LifecycleStatus: "active",
			EpistemicStatus: "supported", Authority: "user_explicit",
			Subject: "L2", Predicate: "survives", Text: "L2 atom survives source_missing",
			CreatedAtUS: nowUS, OccurredAtUS: nowUS, IngestedAtUS: nowUS, PayloadJSON: `{}`,
		}); err != nil {
			return err
		}
		return tx.UpsertProcedure(store.Procedure{
			RevisionID: procRev, ProcedureID: procID, IsCurrent: true,
			ScopeKind: "global", PublicationState: "active_stable",
			Title: "L3 Procedure", Summary: "L3 procedure survives source_missing",
			CreatedAtUS: nowUS, OccurredAtUS: nowUS, IngestedAtUS: nowUS, PayloadJSON: `{}`,
		})
	}); err != nil {
		t.Fatalf("seed L1/L2/L3 memories: %v", err)
	}

	assertL1L2L3Intact := func(stage string) {
		t.Helper()
		if err := h.st.WithReadTx(ctx, func(rx *store.ReadTx) error {
			epPage, err := rx.ListSessionEpisodes(store.SessionEpisodesQuery{SessionID: rollout.ThreadID, Limit: 10})
			if err != nil || len(epPage.Items) != 1 || len(epPage.Items[0].Digests) != 1 {
				t.Fatalf("[%s] L1 episode/digest lost: page=%+v err=%v", stage, epPage, err)
			}
			if _, err := rx.GetCurrentAtom(atomID); err != nil {
				t.Fatalf("[%s] L2 atom lost: %v", stage, err)
			}
			if _, err := rx.GetCurrentProcedure(procID); err != nil {
				t.Fatalf("[%s] L3 procedure lost: %v", stage, err)
			}
			return nil
		}); err != nil {
			t.Fatalf("[%s] assertL1L2L3Intact: %v", stage, err)
		}
	}

	// 1. Delete rollout file while Codex root is temporarily NOT ready -> root_kind_fully_ready guard
	//    MUST prevent falsely marking source_missing!
	if err := os.Remove(rollout.AbsPath); err != nil {
		t.Fatalf("remove rollout: %v", err)
	}
	h.setRoots([]importer.CatalogRoot{
		{HostKind: adapter.HostCodex, RootPath: h.codexFx.SessionsDir, State: importer.RootStateUnavailable},
	})
	if _, err := h.catalog.Refresh(ctx); err != nil {
		t.Fatalf("Refresh while root unavailable: %v", err)
	}
	if err := h.st.WithReadTx(ctx, func(rx *store.ReadTx) error {
		s, err := rx.GetSession(obs.SourceKey, true)
		if err != nil {
			return err
		}
		if s.SourceMissing {
			t.Fatalf("root_kind_fully_ready guard violated: session marked source_missing while root unavailable")
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}

	// 2. Restore Codex root to RootStateReady -> Refresh marks source_missing=true,
	//    hides session from default catalog, and preserves ALL L1/L2/L3 memories!
	h.setRoots([]importer.CatalogRoot{
		{HostKind: adapter.HostCodex, RootPath: h.codexFx.SessionsDir, State: importer.RootStateReady},
	})
	refDel, err := h.catalog.Refresh(ctx)
	if err != nil || refDel.MarkedMissing != 1 {
		t.Fatalf("Refresh mark missing: stats=%+v err=%v want MarkedMissing=1", refDel, err)
	}
	if err := h.st.WithReadTx(ctx, func(rx *store.ReadTx) error {
		s, err := rx.GetSession(obs.SourceKey, true)
		if err != nil || !s.SourceMissing {
			t.Fatalf("expected source_missing=true, got %+v err=%v", s, err)
		}
		page, err := rx.ListSourceCatalog(store.SourceCatalogQuery{Limit: 32})
		if err != nil {
			return err
		}
		for _, item := range page.Items {
			if item.SourceKey == obs.SourceKey {
				t.Fatalf("source_missing session leaked into IncludeMissing=false catalog")
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	assertL1L2L3Intact("while_source_missing")

	// 3. Reappearance of deleted transcript file reverses source_missing back to false AND keeps L1/L2/L3 intact!
	testkit.WriteFile600(t, rollout.AbsPath, origBytes)
	refRestore, err := h.catalog.Refresh(ctx)
	if err != nil || refRestore.RestoredMissing != 1 {
		t.Fatalf("Refresh restore missing: stats=%+v err=%v want RestoredMissing=1", refRestore, err)
	}
	if err := h.st.WithReadTx(ctx, func(rx *store.ReadTx) error {
		s, err := rx.GetSession(obs.SourceKey, false)
		if err != nil || s.SourceMissing {
			t.Fatalf("expected source_missing=false after file reappearance, got %+v err=%v", s, err)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	assertL1L2L3Intact("after_reappearance")
}

func TestOversizedScanTrackerAntiStarvationFairnessAndCompletion(t *testing.T) {
	repo.ResetTrustCaches()
	h := newImportHarness(t)
	ctx := context.Background()

	ws := filepath.Join(h.env.Root, "ws-oversized")
	testkit.Mkdir700(t, ws)

	// 1. Park 8 incomplete-at-EOF oversized sessions -> all 8 park in waiting_eof,
	//    and HasRunnableJob returns false (zero idle CPU spin!).
	for i := 0; i < 8; i++ {
		r := h.codexFx.WriteRollout(t, testkit.CodexRolloutSpec{
			Cwd:       ws,
			Timestamp: h.clock.Now().Add(time.Duration(i) * time.Second),
		})
		obs, err := h.catalog.ObserveSource(ctx, importer.ObserveSourceReq{
			HostKind:       adapter.HostCodex,
			SessionID:      r.ThreadID,
			TranscriptPath: r.AbsPath,
			Cwd:            ws,
		})
		if err != nil {
			t.Fatalf("observe eof[%d]: %v", i, err)
		}
		if _, err := h.worker.ProcessQueuedOnce(ctx, 4); err != nil {
			t.Fatalf("import hdr eof[%d]: %v", i, err)
		}
		// Append an 80 KiB newline-less partial record and re-queue via RefreshActive/Admin.
		f, err := os.OpenFile(r.AbsPath, os.O_WRONLY|os.O_APPEND, 0o600)
		if err != nil {
			t.Fatalf("append eof[%d]: %v", i, err)
		}
		_, _ = f.WriteString(`{"type":"event_msg","payload":{"type":"user_message","message":"` + strings.Repeat("Z", 80*1024))
		_ = f.Close()
		fi, _ := os.Stat(r.AbsPath)
		if err := h.st.WithWriteTx(ctx, func(tx *store.Tx) error {
			s, err := tx.GetSession(obs.SourceKey, false)
			if err != nil {
				return err
			}
			s.BodyState = importer.BodyStateQueued
			if err := tx.UpsertSession(*s); err != nil {
				return err
			}
			return tx.UpsertJob(store.Job{
				JobID:             model.NewJobID().String(),
				IdempotencyKey:    "session_import:" + s.SourceKey,
				Kind:              importer.JobKindSessionImport,
				TargetRevision:    s.SourceRevision,
				TargetWatermark:   fi.Size(),
				TargetGeneration:  1,
				AlgorithmRevision: importer.SessionImportAlgoRev,
				Priority:          20,
				State:             "queued",
				Attempt:           1,
				ConfigHash:        h.deps.ConfigHash,
				BudgetJSON:        `{}`,
				OccurredAtUS:      h.clock.UnixMicro(),
			})
		}); err != nil {
			t.Fatalf("requeue eof[%d]: %v", i, err)
		}
	}

	if _, err := h.worker.ProcessQueuedOnce(ctx, 8); err != nil {
		t.Fatalf("process 8 waiting_eof: %v", err)
	}
	if got := h.worker.OversizedTracker().WaitingEOFCount(); got != 8 {
		t.Fatalf("WaitingEOFCount = %d, want 8", got)
	}
	if runnable, err := h.worker.HasRunnableJob(ctx); err != nil || runnable {
		t.Fatalf("expected HasRunnableJob=false while all 8 are unchanged waiting_eof: (%v, %v)", runnable, err)
	}

	// 2. Create a 600 KiB multi-checkpoint active oversized session (256 KiB budget/turn)
	//    PLUS an ordinary quick session! Active oversized cap = limit-1 guarantees the
	//    ordinary session completes immediately with zero starvation!
	bigLine := testkit.CodexRawLine(`{"type":"event_msg","payload":{"type":"user_message","message":"` + strings.Repeat("B", 600*1024) + `"}}`)
	tailMsg := testkit.CodexUserMessage(h.clock.Now().Add(20*time.Second), "trailing message after 600KiB line")
	rBig := h.codexFx.WriteRollout(t, testkit.CodexRolloutSpec{
		Cwd:       ws,
		Timestamp: h.clock.Now().Add(15 * time.Second),
		Records:   []testkit.CodexRecord{bigLine, tailMsg},
	})
	obsBig, err := h.catalog.ObserveSource(ctx, importer.ObserveSourceReq{
		HostKind:       adapter.HostCodex,
		SessionID:      rBig.ThreadID,
		TranscriptPath: rBig.AbsPath,
		Cwd:            ws,
	})
	if err != nil {
		t.Fatalf("observe big: %v", err)
	}

	h.worker.CheckpointMaxBytes = 256 * 1024
	if _, err := h.worker.ProcessQueuedOnce(ctx, 2); err != nil {
		t.Fatalf("big turn 1: %v", err)
	}
	if _, err := h.worker.ProcessQueuedOnce(ctx, 2); err != nil {
		t.Fatalf("big turn 2: %v", err)
	}
	if !h.worker.OversizedTracker().IsSessionActive(obsBig.SourceKey) {
		t.Fatalf("expected 600 KiB session parked mid-scan in active tracker")
	}

	// Enqueue an ordinary quick session and run ProcessQueuedOnce(ctx, 2):
	// slot 1 advances big session, slot 2 MUST finish the ordinary session immediately!
	rOrd := h.codexFx.WriteRollout(t, testkit.CodexRolloutSpec{
		Cwd:       ws,
		Timestamp: h.clock.Now().Add(25 * time.Second),
		Records:   []testkit.CodexRecord{testkit.CodexUserMessage(h.clock.Now(), "ordinary session must never starve")},
	})
	obsOrd, err := h.catalog.ObserveSource(ctx, importer.ObserveSourceReq{
		HostKind:       adapter.HostCodex,
		SessionID:      rOrd.ThreadID,
		TranscriptPath: rOrd.AbsPath,
		Cwd:            ws,
	})
	if err != nil {
		t.Fatalf("observe ordinary: %v", err)
	}
	if _, err := h.worker.ProcessQueuedOnce(ctx, 2); err != nil {
		t.Fatalf("fairness turn: %v", err)
	}

	if err := h.st.WithReadTx(ctx, func(rx *store.ReadTx) error {
		sOrd, err := rx.GetSession(obsOrd.SourceKey, false)
		if err != nil {
			return err
		}
		if sOrd.BodyState != importer.BodyStateImported {
			t.Fatalf("ordinary session was starved by oversized sessions: body_state=%q", sOrd.BodyState)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}

	// Finish scanning the remaining checkpoints of the 600 KiB session -> trailing message imports cleanly!
	for turn := 0; turn < 6; turn++ {
		if _, err := h.worker.ProcessQueuedOnce(ctx, 2); err != nil {
			t.Fatalf("finish big turn %d: %v", turn, err)
		}
		var done bool
		_ = h.st.WithReadTx(ctx, func(rx *store.ReadTx) error {
			if s, err := rx.GetSession(obsBig.SourceKey, false); err == nil && s.BodyState == importer.BodyStateImported {
				done = true
			}
			return nil
		})
		if done {
			break
		}
	}
	if err := h.st.WithReadTx(ctx, func(rx *store.ReadTx) error {
		sBig, err := rx.GetSession(obsBig.SourceKey, false)
		if err != nil {
			return err
		}
		if sBig.BodyState != importer.BodyStateImported {
			t.Fatalf("600 KiB oversized session failed to converge to imported: %s", sBig.BodyState)
		}
		recs, _, err := rx.ListSourceArchiveRecords(store.SourceArchiveRecordsQuery{
			SourceInstanceID: *sBig.SourceInstanceID,
			SourceRevision:   sBig.SourceRevision,
			Limit:            32,
		})
		if err != nil {
			return err
		}
		sawTail := false
		for _, r := range recs {
			if r.SurfaceText != nil && strings.Contains(*r.SurfaceText, "trailing message after 600KiB line") {
				sawTail = true
			}
		}
		if !sawTail {
			t.Fatalf("trailing message after 600 KiB line was not imported (count=%d)", len(recs))
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	_ = fmt.Sprintf("")
}
