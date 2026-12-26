package importer

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"evertrace/core/model"
	"evertrace/core/security"
	"evertrace/hosts/adapter"
	"evertrace/hosts/repo"
	"evertrace/storage/store"
)

func TestSessionImporterRewriteGuardsAndTailAnchor(t *testing.T) {
	h := newTestHarness(t)
	ctx := context.Background()

	ws := filepath.Join(h.homeDir, "ws-rw")
	if err := os.MkdirAll(ws, 0o700); err != nil {
		t.Fatalf("mkdir ws: %v", err)
	}

	t1 := "90000000-0000-4000-8000-000000000001"
	line1 := `{"timestamp":"2026-06-01T10:00:01Z","type":"event_msg","payload":{"type":"user_message","message":"first line"}}`
	p1 := writeCodexRollout(t, h.codexRoot, "2026/06/01", t1, ws, nil, line1)
	obs1, err := h.catalog.ObserveSource(ctx, ObserveSourceReq{
		HostKind:       adapter.HostCodex,
		SessionID:      t1,
		TranscriptPath: p1,
		Cwd:            ws,
	})
	if err != nil {
		t.Fatalf("observe t1: %v", err)
	}
	if _, err := h.worker.ProcessQueuedOnce(ctx, 4); err != nil {
		t.Fatalf("import t1: %v", err)
	}

	origBytes, err := os.ReadFile(p1)
	if err != nil {
		t.Fatalf("read p1: %v", err)
	}
	mutated := append([]byte(nil), origBytes...)
	mutated[len(mutated)-1] = ' '
	mutated = append(mutated, []byte(`{"timestamp":"2026-06-01T10:00:02Z","type":"event_msg","payload":{"type":"user_message","message":"appended"}}`+"\n")...)
	f, err := os.OpenFile(p1, os.O_WRONLY, 0o600)
	if err != nil {
		t.Fatalf("open p1 in-place: %v", err)
	}
	if _, err := f.WriteAt(mutated, 0); err != nil {
		t.Fatalf("writeAt p1: %v", err)
	}
	_ = f.Close()

	if _, err := h.catalog.RefreshActive(ctx); err != nil {
		t.Fatalf("RefreshActive t1: %v", err)
	}
	if _, err := h.worker.ProcessQueuedOnce(ctx, 4); err != nil {
		t.Fatalf("ProcessQueuedOnce rewrite: %v", err)
	}
	if err := h.store.WithReadTx(ctx, func(rx *store.ReadTx) error {
		s, err := rx.GetSession(obs1.SourceKey, false)
		if err != nil {
			return err
		}
		if s.BodyState != BodyStateSourceReplaced {
			t.Fatalf("expected BodyStateSourceReplaced from O(1) offset-1 != '\\n' check, got %s", s.BodyState)
		}
		return nil
	}); err != nil {
		t.Fatalf("verify O(1) rewrite detection: %v", err)
	}

	t2 := "90000000-0000-4000-8000-000000000002"
	p2 := writeCodexRollout(t, h.codexRoot, "2026/06/01", t2, ws, nil)
	obs2, err := h.catalog.ObserveSource(ctx, ObserveSourceReq{
		HostKind:       adapter.HostCodex,
		SessionID:      t2,
		TranscriptPath: p2,
		Cwd:            ws,
	})
	if err != nil {
		t.Fatalf("observe t2: %v", err)
	}
	if _, err := h.worker.ProcessQueuedOnce(ctx, 4); err != nil {
		t.Fatalf("import t2 header: %v", err)
	}
	hdrBytes, _ := os.ReadFile(p2)

	oversizedPrefix := `{"type":"event_msg","payload":{"type":"user_message","message":"` + strings.Repeat("A", 90*1024)
	f2, err := os.OpenFile(p2, os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		t.Fatalf("open p2: %v", err)
	}
	if _, err := f2.WriteString(oversizedPrefix); err != nil {
		t.Fatalf("append oversized prefix: %v", err)
	}
	_ = f2.Close()

	if err := h.store.WithWriteTx(ctx, func(tx *store.Tx) error {
		s, err := tx.GetSession(obs2.SourceKey, false)
		if err != nil {
			return err
		}
		fi, _ := os.Stat(p2)
		s.BodyState = BodyStateQueued
		if err := tx.UpsertSession(*s); err != nil {
			return err
		}
		_, err = enqueueSessionImportJob(tx, s.SourceKey, s.SourceRevision, fi.Size(), h.deps.ConfigHash, h.now.UnixMicro())
		return err
	}); err != nil {
		t.Fatalf("queue t2: %v", err)
	}

	if _, err := h.worker.ProcessQueuedOnce(ctx, 4); err != nil {
		t.Fatalf("park t2 in waiting_eof: %v", err)
	}
	if !h.worker.OversizedTracker().IsSessionWaitingAtEOF(obs2.SourceKey) {
		t.Fatalf("expected t2 parked in waiting_eof")
	}
	runnable, err := h.worker.HasRunnableJob(ctx)
	if err != nil || runnable {
		t.Fatalf("expected HasRunnableJob=false while parked at EOF, got (%v, %v)", runnable, err)
	}

	corrupted := append(append([]byte(nil), hdrBytes...), []byte(oversizedPrefix)...)
	corrupted[len(corrupted)-10] = 'Z'
	corrupted = append(corrupted, []byte(`"}}`+"\n")...)
	f2w, err := os.OpenFile(p2, os.O_WRONLY, 0o600)
	if err != nil {
		t.Fatalf("open p2 write: %v", err)
	}
	if _, err := f2w.WriteAt(corrupted, 0); err != nil {
		t.Fatalf("writeAt p2: %v", err)
	}
	_ = f2w.Close()

	runnable, err = h.worker.HasRunnableJob(ctx)
	if err != nil || !runnable {
		t.Fatalf("expected HasRunnableJob=true after file grew, got (%v, %v)", runnable, err)
	}
	if _, err := h.worker.ProcessQueuedOnce(ctx, 4); err != nil {
		t.Fatalf("ProcessQueuedOnce tail_anchor check: %v", err)
	}
	if err := h.store.WithReadTx(ctx, func(rx *store.ReadTx) error {
		s, err := rx.GetSession(obs2.SourceKey, false)
		if err != nil {
			return err
		}
		if s.BodyState != BodyStateSourceReplaced {
			t.Fatalf("expected BodyStateSourceReplaced from 64B tail_anchor mismatch, got %s", s.BodyState)
		}
		return nil
	}); err != nil {
		t.Fatalf("verify tail_anchor rewrite detection: %v", err)
	}
}

func TestOversizedScanTrackerAntiStarvationAndPi16MiBCap(t *testing.T) {
	h := newTestHarness(t)
	ctx := context.Background()

	ws := filepath.Join(h.homeDir, "ws-starve")
	if err := os.MkdirAll(ws, 0o700); err != nil {
		t.Fatalf("mkdir ws: %v", err)
	}

	eofKeys := make([]string, 0, 8)
	for i := 0; i < 8; i++ {
		tid := fmt.Sprintf("a0000000-0000-4000-8000-%012d", i)
		p := writeCodexRollout(t, h.codexRoot, "2026/06/01", tid, ws, nil)
		obs, err := h.catalog.ObserveSource(ctx, ObserveSourceReq{
			HostKind:       adapter.HostCodex,
			SessionID:      tid,
			TranscriptPath: p,
			Cwd:            ws,
		})
		if err != nil {
			t.Fatalf("observe eof[%d]: %v", i, err)
		}
		if _, err := h.worker.ProcessQueuedOnce(ctx, 4); err != nil {
			t.Fatalf("import hdr eof[%d]: %v", i, err)
		}
		f, _ := os.OpenFile(p, os.O_WRONLY|os.O_APPEND, 0o600)
		_, _ = f.WriteString(`{"type":"event_msg","payload":{"type":"user_message","message":"` + strings.Repeat("X", 80*1024))
		_ = f.Close()
		_ = h.store.WithWriteTx(ctx, func(tx *store.Tx) error {
			s, _ := tx.GetSession(obs.SourceKey, false)
			fi, _ := os.Stat(p)
			s.BodyState = BodyStateQueued
			_ = tx.UpsertSession(*s)
			_, err := enqueueSessionImportJob(tx, s.SourceKey, s.SourceRevision, fi.Size(), h.deps.ConfigHash, h.now.UnixMicro())
			return err
		})
		eofKeys = append(eofKeys, obs.SourceKey)
	}

	if _, err := h.worker.ProcessQueuedOnce(ctx, 8); err != nil {
		t.Fatalf("park 8 eof: %v", err)
	}
	if got := h.worker.OversizedTracker().WaitingEOFCount(); got != 8 {
		t.Fatalf("expected 8 sessions in waiting_eof, got %d", got)
	}
	runnable, err := h.worker.HasRunnableJob(ctx)
	if err != nil || runnable {
		t.Fatalf("expected HasRunnableJob=false when only 8 waiting_eof exist, got (%v, %v)", runnable, err)
	}

	bigID := "a0000000-0000-4000-8000-000000000100"
	bigLine := `{"type":"event_msg","payload":{"type":"user_message","message":"` + strings.Repeat("B", 600*1024) + `"}}`
	tailMsg := `{"timestamp":"2026-06-01T10:00:05Z","type":"event_msg","payload":{"type":"user_message","message":"after big line"}}`
	pBig := writeCodexRollout(t, h.codexRoot, "2026/06/01", bigID, ws, nil, bigLine, tailMsg)
	obsBig, err := h.catalog.ObserveSource(ctx, ObserveSourceReq{
		HostKind:       adapter.HostCodex,
		SessionID:      bigID,
		TranscriptPath: pBig,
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
		t.Fatalf("expected 600 KiB session parked in active tracker mid-scan")
	}

	ordID := "a0000000-0000-4000-8000-000000000200"
	pOrd := writeCodexRollout(t, h.codexRoot, "2026/06/01", ordID, ws, nil,
		`{"timestamp":"2026-06-01T10:00:02Z","type":"event_msg","payload":{"type":"user_message","message":"ordinary quick session"}}`,
	)
	obsOrd, err := h.catalog.ObserveSource(ctx, ObserveSourceReq{
		HostKind:       adapter.HostCodex,
		SessionID:      ordID,
		TranscriptPath: pOrd,
		Cwd:            ws,
	})
	if err != nil {
		t.Fatalf("observe ord: %v", err)
	}

	if _, err := h.worker.ProcessQueuedOnce(ctx, 2); err != nil {
		t.Fatalf("fairness turn: %v", err)
	}
	if err := h.store.WithReadTx(ctx, func(rx *store.ReadTx) error {
		s, err := rx.GetSession(obsOrd.SourceKey, false)
		if err != nil {
			return err
		}
		if s.BodyState != BodyStateImported {
			t.Fatalf("ordinary session was starved! body_state=%s", s.BodyState)
		}
		return nil
	}); err != nil {
		t.Fatalf("verify ordinary session: %v", err)
	}

	for step := 0; step < 5; step++ {
		if _, err := h.worker.ProcessQueuedOnce(ctx, 2); err != nil {
			t.Fatalf("finish big step %d: %v", step, err)
		}
	}
	if err := h.store.WithReadTx(ctx, func(rx *store.ReadTx) error {
		s, err := rx.GetSession(obsBig.SourceKey, false)
		if err != nil {
			return err
		}
		if s.BodyState != BodyStateImported {
			t.Fatalf("expected 600 KiB session to finish Imported, got %s", s.BodyState)
		}
		recs, _, err := rx.ListSourceArchiveRecords(store.SourceArchiveRecordsQuery{
			SourceInstanceID: obsBig.SourceKey,
			SourceRevision:   s.SourceRevision,
			Limit:            10,
		})
		if err != nil {
			return err
		}
		foundOversized := false
		foundTail := false
		for _, r := range recs {
			if r.HasUnsupportedClass && strings.Contains(r.ReceiptJSON, "oversized_record") {
				foundOversized = true
			}
			if r.SurfaceText != nil && strings.Contains(*r.SurfaceText, "after big line") {
				foundTail = true
			}
		}
		if !foundOversized || !foundTail {
			t.Fatalf("expected oversized_record gap + trailing message, got oversized=%v tail=%v (recs=%d)", foundOversized, foundTail, len(recs))
		}
		return nil
	}); err != nil {
		t.Fatalf("verify 600 KiB completion: %v", err)
	}

	piHugeLine := `{"type":"message","id":"huge","timestamp":"2026-06-01T10:00:01Z","message":{"role":"user","content":"` + strings.Repeat("P", int(MaxOversizedPiRecordBytes)+1024) + `"}}`
	pPiHuge := writePiTranscript(t, h.piRoot, "--ws-starve--", "pi-huge-1", ws, "", piHugeLine)
	obsPiHuge, err := h.catalog.ObserveSource(ctx, ObserveSourceReq{
		HostKind:       adapter.HostPi,
		SessionID:      "pi-huge-1",
		TranscriptPath: pPiHuge,
		Cwd:            ws,
	})
	if err != nil {
		t.Fatalf("observe pi huge: %v", err)
	}
	h.worker.CheckpointMaxBytes = 4 * 1024 * 1024
	h.worker.CheckpointMaxWall = 5 * time.Second
	for step := 0; step < 10; step++ {
		if _, err := h.worker.ProcessQueuedOnce(ctx, 2); err != nil {
			t.Fatalf("pi huge step %d: %v", step, err)
		}
		var state string
		_ = h.store.WithReadTx(ctx, func(rx *store.ReadTx) error {
			if s, err := rx.GetSession(obsPiHuge.SourceKey, false); err == nil {
				state = s.BodyState
			}
			return nil
		})
		if state == BodyStateFailed {
			break
		}
	}
	if err := h.store.WithReadTx(ctx, func(rx *store.ReadTx) error {
		s, err := rx.GetSession(obsPiHuge.SourceKey, false)
		if err != nil {
			return err
		}
		if s.BodyState != BodyStateFailed {
			t.Fatalf("expected Pi >16 MiB line to fail closed (BodyStateFailed), got %s", s.BodyState)
		}
		return nil
	}); err != nil {
		t.Fatalf("verify pi 16 MiB cap: %v", err)
	}
	_ = eofKeys
}

func TestPiForkPrefixDedupAndNoiseCoalescing(t *testing.T) {
	h := newTestHarness(t)
	ctx := context.Background()

	ws := filepath.Join(h.homeDir, "ws-fork")
	if err := os.MkdirAll(ws, 0o700); err != nil {
		t.Fatalf("mkdir ws: %v", err)
	}

	parentLines := []string{
		`{"type":"model_change","id":"e1","timestamp":"2026-06-01T10:00:01Z","model":"claude"}`,
		`{"type":"message","id":"e2","timestamp":"2026-06-01T10:00:02Z","message":{"role":"user","content":"parent prompt"}}`,
		`{"type":"message","id":"e3","timestamp":"2026-06-01T10:00:03Z","message":{"role":"toolResult","content":[{"type":"text","text":"tool output 1"}]}}`,
		`{"type":"message","id":"e4","timestamp":"2026-06-01T10:00:04Z","message":{"role":"toolResult","content":[{"type":"text","text":"tool output 2"}]}}`,
	}
	parentPath := writePiTranscript(t, h.piRoot, "--ws-fork--", "pi-p1", ws, "", parentLines...)
	obsParent, err := h.catalog.ObserveSource(ctx, ObserveSourceReq{
		HostKind:       adapter.HostPi,
		SessionID:      "pi-p1",
		TranscriptPath: parentPath,
		Cwd:            ws,
	})
	if err != nil {
		t.Fatalf("observe parent: %v", err)
	}
	if _, err := h.worker.ProcessQueuedOnce(ctx, 4); err != nil {
		t.Fatalf("import parent: %v", err)
	}

	if err := h.store.WithReadTx(ctx, func(rx *store.ReadTx) error {
		s, err := rx.GetSession(obsParent.SourceKey, false)
		if err != nil {
			return err
		}
		recs, _, err := rx.ListSourceArchiveRecords(store.SourceArchiveRecordsQuery{
			SourceInstanceID: obsParent.SourceKey,
			SourceRevision:   s.SourceRevision,
			Limit:            20,
		})
		if err != nil {
			return err
		}
		foundNoise := false
		for _, r := range recs {
			txt := receiptPresentationText(r.ReceiptJSON)
			if strings.Contains(txt, `"type":"indexed_noise_span"`) && strings.Contains(txt, `"skipped_entries":2`) {
				foundNoise = true
			}
		}
		if !foundNoise {
			t.Fatalf("expected 2 contiguous Pi toolResult lines coalesced into indexed_noise_span, got %d recs", len(recs))
		}
		return nil
	}); err != nil {
		t.Fatalf("verify parent noise coalescing: %v", err)
	}

	childLines := append(append([]string(nil), parentLines...),
		`{"type":"message","id":"c5","timestamp":"2026-06-01T10:00:05Z","message":{"role":"user","content":"child unique prompt"}}`,
		`{"type":"usage","id":"c6","timestamp":"2026-06-01T10:00:06Z"}`,
		`{"type":"label","id":"c7","timestamp":"2026-06-01T10:00:07Z"}`,
	)
	childPath := writePiTranscript(t, h.piRoot, "--ws-fork--", "pi-c1", ws, parentPath, childLines...)
	obsChild, err := h.catalog.ObserveSource(ctx, ObserveSourceReq{
		HostKind:       adapter.HostPi,
		SessionID:      "pi-c1",
		TranscriptPath: childPath,
		Cwd:            ws,
	})
	if err != nil || obsChild.Status != ObserveTracked {
		t.Fatalf("observe child fork: (%+v, %v)", obsChild, err)
	}
	if _, err := h.worker.ProcessQueuedOnce(ctx, 4); err != nil {
		t.Fatalf("import child fork: %v", err)
	}

	if err := h.store.WithReadTx(ctx, func(rx *store.ReadTx) error {
		s, err := rx.GetSession(obsChild.SourceKey, false)
		if err != nil {
			return err
		}
		recs, _, err := rx.ListSourceArchiveRecords(store.SourceArchiveRecordsQuery{
			SourceInstanceID: obsChild.SourceKey,
			SourceRevision:   s.SourceRevision,
			Limit:            20,
		})
		if err != nil {
			return err
		}
		foundDedup := false
		foundChildMsg := false
		foundChildNoise := false
		for _, r := range recs {
			txt := receiptPresentationText(r.ReceiptJSON)
			if strings.Contains(txt, `"type":"fork_prefix_dedup"`) && strings.Contains(txt, `"skipped_entries":4`) {
				foundDedup = true
			}
			if r.SurfaceText != nil && strings.Contains(*r.SurfaceText, "child unique prompt") {
				foundChildMsg = true
			}
			if strings.Contains(txt, `"type":"indexed_noise_span"`) && strings.Contains(txt, `"skipped_entries":2`) {
				foundChildNoise = true
			}
		}
		if !foundDedup || !foundChildMsg || !foundChildNoise {
			t.Fatalf("expected fork_prefix_dedup(4) + child msg + indexed_noise_span(2), got dedup=%v msg=%v noise=%v (recs=%d)",
				foundDedup, foundChildMsg, foundChildNoise, len(recs))
		}
		return nil
	}); err != nil {
		t.Fatalf("verify Pi fork dedup: %v", err)
	}
	if h.worker.piForkCache.parentScanCount != 1 {
		t.Fatalf("expected 1 parent scan cached, got %d", h.worker.piForkCache.parentScanCount)
	}

	agyID := "b0000000-0000-4000-8000-000000000001"
	agyPath := writeAgyTranscript(t, h.agyRoot, agyID,
		`{"type":"CHECKPOINT","step_index":0,"created_at":"2026-06-01T10:00:00Z"}`,
		`{"type":"SYSTEM_MESSAGE","step_index":1,"created_at":"2026-06-01T10:00:01Z"}`,
		`{"type":"PLANNER_RESPONSE","step_index":2,"created_at":"2026-06-01T10:00:02Z","tool_calls":[{"id":"tc1","name":"run_command","args":{"CommandLine":"ls"}}]}`,
		`{"type":"GENERIC","step_index":3,"created_at":"2026-06-01T10:00:03Z","content":"tool stdout preserved"}`,
	)
	obsAgy, err := h.catalog.ObserveSource(ctx, ObserveSourceReq{
		HostKind:       adapter.HostAgy,
		SessionID:      agyID,
		TranscriptPath: agyPath,
		Cwd:            ws,
	})
	if err != nil {
		t.Fatalf("observe agy: %v", err)
	}
	if _, err := h.worker.ProcessQueuedOnce(ctx, 4); err != nil {
		t.Fatalf("import agy: %v", err)
	}
	if err := h.store.WithReadTx(ctx, func(rx *store.ReadTx) error {
		s, err := rx.GetSession(obsAgy.SourceKey, false)
		if err != nil {
			return err
		}
		recs, _, err := rx.ListSourceArchiveRecords(store.SourceArchiveRecordsQuery{
			SourceInstanceID: obsAgy.SourceKey,
			SourceRevision:   s.SourceRevision,
			Limit:            20,
		})
		if err != nil {
			return err
		}
		if len(recs) != 3 {
			t.Fatalf("expected 3 AGY records (1 noise span + 2 surface-eligible tool records), got %d", len(recs))
		}
		if recs[1].SurfaceText == nil || recs[2].SurfaceText == nil {
			t.Fatalf("AGY surface_eligible tool call / output MUST retain surface_text!")
		}
		return nil
	}); err != nil {
		t.Fatalf("verify AGY coalescing boundary: %v", err)
	}
}

func TestAdminServiceIdempotentQueueAndRevoke(t *testing.T) {
	h := newTestHarness(t)
	ctx := context.Background()

	ws := filepath.Join(h.homeDir, "ws-admin")
	if err := os.MkdirAll(ws, 0o700); err != nil {
		t.Fatalf("mkdir ws: %v", err)
	}

	h.deps.Policy.AutoTrackActive = false
	keys := make([]string, 0, 18)
	for i := 0; i < 18; i++ {
		tid := fmt.Sprintf("c0000000-0000-4000-8000-%012d", i)
		writeCodexRollout(t, h.codexRoot, "2026/06/01", tid, ws, nil,
			`{"timestamp":"2026-06-01T10:00:01Z","type":"event_msg","payload":{"type":"user_message","message":"admin test"}}`,
		)
		keys = append(keys, fmt.Sprintf("session-rollout:%s:%s", tid, tid))
	}
	if _, err := h.catalog.Refresh(ctx); err != nil {
		t.Fatalf("Refresh: %v", err)
	}

	res1, err := h.admin.QueueImport(ctx, "req-queue-1", keys)
	if err != nil {
		t.Fatalf("QueueImport 18: %v", err)
	}
	if res1.Status != AdminStatusPartial || len(res1.Changed) != 16 || len(res1.Remaining) != 2 {
		t.Fatalf("unexpected QueueImport batch cap result: %+v", res1)
	}

	resReplay, err := h.admin.QueueImport(ctx, "req-queue-1", keys)
	if err != nil || !resReplay.Replayed || len(resReplay.Changed) != 16 {
		t.Fatalf("expected idempotent replay, got (%+v, %v)", resReplay, err)
	}

	if _, err := h.admin.RevokeAccess(ctx, "req-queue-1", keys); !errors.Is(err, ErrConflict) {
		t.Fatalf("expected ErrConflict on mismatched action for same requestID, got %v", err)
	}

	revRes, err := h.admin.RevokeAccess(ctx, "req-revoke-1", []string{keys[0]})
	if err != nil || revRes.Status != AdminStatusRevoked || len(revRes.Changed) != 1 {
		t.Fatalf("RevokeAccess failed: (%+v, %v)", revRes, err)
	}
	if err := h.store.WithReadTx(ctx, func(rx *store.ReadTx) error {
		s, err := rx.GetSession(keys[0], false)
		if err != nil {
			return err
		}
		if s.BodyState != BodyStateBlockedUnapproved || derefStr(s.AccessDecision) != AccessDecisionRevoked {
			t.Fatalf("expected blocked_unapproved + revoked, got body=%s dec=%v", s.BodyState, s.AccessDecision)
		}
		j, err := rx.LatestJobByIdempotencyKey(JobKindSessionImport, sessionImportIdempotencyKey(keys[0]))
		if err != nil {
			return err
		}
		if j.State != "failed" || !strings.Contains(derefStr(j.TerminalJSON), "revoked") {
			t.Fatalf("expected active job failed with reason revoked, got state=%s term=%v", j.State, j.TerminalJSON)
		}
		return nil
	}); err != nil {
		t.Fatalf("verify revoke: %v", err)
	}
}

func TestInventoryScannerRedactionBeforeParseAndGitDevInoProof(t *testing.T) {
	h := newTestHarness(t)
	ctx := context.Background()

	repoDir := filepath.Join(h.homeDir, "inv-repo")
	if err := os.MkdirAll(repoDir, 0o700); err != nil {
		t.Fatalf("mkdir repoDir: %v", err)
	}
	runGitCmd(t, repoDir, "init")
	if err := os.WriteFile(filepath.Join(repoDir, "README.md"), []byte("hello\n"), 0o600); err != nil {
		t.Fatalf("write README: %v", err)
	}
	runGitCmd(t, repoDir, "add", "README.md")
	runGitCmd(t, repoDir, "commit", "-m", "initial")

	skillDir := filepath.Join(repoDir, ".agents", "skills", "deploy-helper")
	if err := os.MkdirAll(skillDir, 0o700); err != nil {
		t.Fatalf("mkdir skillDir: %v", err)
	}
	secret := "sk_prod_inventory_secret_555666777"
	skillPath := filepath.Join(skillDir, "SKILL.md")
	skillContent := "---\nname: deploy-helper\ndescription: \"Deploy using api_key=" + secret + " safely\"\n---\nBody instructions.\n"
	if err := os.WriteFile(skillPath, []byte(skillContent), 0o600); err != nil {
		t.Fatalf("write SKILL.md: %v", err)
	}

	repoID := model.NewRepositoryID().String()
	wtID := model.NewWorktreeID().String()
	scanRes, err := h.inventory.ScanQuantum(ctx, InventoryScanReq{
		HostKind:      adapter.HostCodex,
		RepositoryID:  repoID,
		WorktreeID:    wtID,
		WorktreeRoot:  repoDir,
		Cwd:           repoDir,
		HomeDir:       h.homeDir,
		HostConfigDir: h.codexHome,
		TrustEvidence: model.TrustEvidence{State: model.TrustTrusted},
	})
	if err != nil {
		t.Fatalf("ScanQuantum failed: %v", err)
	}

	var foundSkill *CapabilitySignature
	for i := range scanRes.Signatures {
		if scanRes.Signatures[i].AssetKind == adapter.AssetKindSkill {
			foundSkill = &scanRes.Signatures[i]
			break
		}
	}
	if foundSkill == nil {
		t.Fatalf("expected scanned skill signature in %+v", scanRes.Signatures)
	}
	if strings.Contains(foundSkill.AuthoredDescription, secret) {
		t.Fatalf("RAW SECRET LEAKED into AuthoredDescription: %q", foundSkill.AuthoredDescription)
	}
	if !strings.Contains(foundSkill.AuthoredDescription, "[REDACTED]") || foundSkill.RedactedSpans == 0 {
		t.Fatalf("expected [REDACTED] in AuthoredDescription (redaction before parse), got %+v", foundSkill)
	}

	if err := h.store.WithReadTx(ctx, func(rx *store.ReadTx) error {
		inv, err := rx.GetCapabilityInventory(scanRes.SnapshotID)
		if err != nil {
			return err
		}
		if strings.Contains(inv.PayloadJSON, secret) {
			t.Fatalf("RAW SECRET LEAKED into SQLite capability_inventories.payload_json!")
		}
		return nil
	}); err != nil {
		t.Fatalf("check SQLite inventory payload: %v", err)
	}

	cur, err := h.inventory.IsSnapshotCurrent(ctx, scanRes.SnapshotID)
	if err != nil || !cur {
		t.Fatalf("expected IsSnapshotCurrent=true immediately after scan, got (%v, %v)", cur, err)
	}

	if err := os.WriteFile(filepath.Join(repoDir, "README.md"), []byte("updated\n"), 0o600); err != nil {
		t.Fatalf("update README: %v", err)
	}
	runGitCmd(t, repoDir, "add", "README.md")
	runGitCmd(t, repoDir, "commit", "-m", "second commit mutating .git mtime")
	future := time.Now().Add(2 * time.Minute)
	_ = os.Chtimes(filepath.Join(repoDir, ".git"), future, future)

	curAfterGitCommit, err := h.inventory.IsSnapshotCurrent(ctx, scanRes.SnapshotID)
	if err != nil || !curAfterGitCommit {
		t.Fatalf("expected IsSnapshotCurrent=true after .git mtime/commit churn ((dev,ino) unchanged!), got (%v, %v)", curAfterGitCommit, err)
	}

	if err := os.WriteFile(skillPath, []byte(skillContent+"\nextra\n"), 0o600); err != nil {
		t.Fatalf("modify SKILL.md: %v", err)
	}
	curAfterEdit, err := h.inventory.IsSnapshotCurrent(ctx, scanRes.SnapshotID)
	if err != nil || curAfterEdit {
		t.Fatalf("expected IsSnapshotCurrent=false after SKILL.md edit, got (%v, %v)", curAfterEdit, err)
	}

	scanRes2, err := h.inventory.ScanQuantum(ctx, InventoryScanReq{
		HostKind:      adapter.HostCodex,
		RepositoryID:  repoID,
		WorktreeID:    wtID,
		WorktreeRoot:  repoDir,
		Cwd:           repoDir,
		HomeDir:       h.homeDir,
		HostConfigDir: h.codexHome,
		TrustEvidence: model.TrustEvidence{State: model.TrustTrusted},
	})
	if err != nil {
		t.Fatalf("ScanQuantum 2: %v", err)
	}
	if cur, _ := h.inventory.IsSnapshotCurrent(ctx, scanRes2.SnapshotID); !cur {
		t.Fatalf("expected scanRes2 current")
	}
	if err := os.Rename(filepath.Join(repoDir, ".git"), filepath.Join(repoDir, ".git.old")); err != nil {
		t.Fatalf("rename .git: %v", err)
	}
	runGitCmd(t, repoDir, "init")
	if cur, _ := h.inventory.IsSnapshotCurrent(ctx, scanRes2.SnapshotID); cur {
		t.Fatalf("expected IsSnapshotCurrent=false after .git replaced with new inode")
	}
}

func TestCorruptLineGapsPiVsCodexAndCleanOversizedResume(t *testing.T) {
	h := newTestHarness(t)
	ctx := context.Background()

	ws := filepath.Join(h.homeDir, "ws-gaps")
	if err := os.MkdirAll(ws, 0o700); err != nil {
		t.Fatalf("mkdir ws: %v", err)
	}

	piPath := writePiTranscript(t, h.piRoot, "--ws-gaps--", "pi-corrupt-1", ws, "",
		`{not valid json at all`,
		`{"type":"message","id":"ok1","timestamp":"2026-06-01T10:00:02Z","message":{"role":"user","content":"survived corrupt line"}}`,
	)
	obsPi, err := h.catalog.ObserveSource(ctx, ObserveSourceReq{
		HostKind:       adapter.HostPi,
		SessionID:      "pi-corrupt-1",
		TranscriptPath: piPath,
		Cwd:            ws,
	})
	if err != nil {
		t.Fatalf("observe pi corrupt: %v", err)
	}
	if _, err := h.worker.ProcessQueuedOnce(ctx, 4); err != nil {
		t.Fatalf("import pi corrupt: %v", err)
	}
	if err := h.store.WithReadTx(ctx, func(rx *store.ReadTx) error {
		s, err := rx.GetSession(obsPi.SourceKey, false)
		if err != nil {
			return err
		}
		if s.BodyState != BodyStateImported {
			t.Fatalf("expected Pi session to survive corrupt line -> Imported, got %s", s.BodyState)
		}
		recs, _, err := rx.ListSourceArchiveRecords(store.SourceArchiveRecordsQuery{
			SourceInstanceID: obsPi.SourceKey,
			SourceRevision:   s.SourceRevision,
			Limit:            10,
		})
		if err != nil {
			return err
		}
		foundCorrupt, foundSurvivor := false, false
		for _, r := range recs {
			if strings.Contains(receiptPresentationText(r.ReceiptJSON), `"type":"corrupt_record"`) {
				foundCorrupt = true
			}
			if r.SurfaceText != nil && strings.Contains(*r.SurfaceText, "survived corrupt line") {
				foundSurvivor = true
			}
		}
		if !foundCorrupt || !foundSurvivor {
			t.Fatalf("expected corrupt_record + surviving message, got corrupt=%v survivor=%v", foundCorrupt, foundSurvivor)
		}
		return nil
	}); err != nil {
		t.Fatalf("verify Pi corrupt gap: %v", err)
	}

	codexID := "d0000000-0000-4000-8000-000000000001"
	codexPath := writeCodexRollout(t, h.codexRoot, "2026/06/01", codexID, ws, nil, `{corrupt codex line`)
	obsCodex, err := h.catalog.ObserveSource(ctx, ObserveSourceReq{
		HostKind:       adapter.HostCodex,
		SessionID:      codexID,
		TranscriptPath: codexPath,
		Cwd:            ws,
	})
	if err != nil {
		t.Fatalf("observe codex corrupt: %v", err)
	}
	if _, err := h.worker.ProcessQueuedOnce(ctx, 4); err != nil {
		t.Fatalf("import codex corrupt: %v", err)
	}
	if err := h.store.WithReadTx(ctx, func(rx *store.ReadTx) error {
		s, err := rx.GetSession(obsCodex.SourceKey, false)
		if err != nil {
			return err
		}
		if s.BodyState != BodyStateFailed {
			t.Fatalf("expected Codex to fail closed on corrupt line (BodyStateFailed), got %s", s.BodyState)
		}
		return nil
	}); err != nil {
		t.Fatalf("verify Codex fail-closed: %v", err)
	}

	resumeID := "d0000000-0000-4000-8000-000000000002"
	pRes := writeCodexRollout(t, h.codexRoot, "2026/06/01", resumeID, ws, nil)
	obsRes, err := h.catalog.ObserveSource(ctx, ObserveSourceReq{
		HostKind:       adapter.HostCodex,
		SessionID:      resumeID,
		TranscriptPath: pRes,
		Cwd:            ws,
	})
	if err != nil {
		t.Fatalf("observe resume: %v", err)
	}
	if _, err := h.worker.ProcessQueuedOnce(ctx, 4); err != nil {
		t.Fatalf("import resume hdr: %v", err)
	}
	f, _ := os.OpenFile(pRes, os.O_WRONLY|os.O_APPEND, 0o600)
	_, _ = f.WriteString(`{"type":"event_msg","payload":{"type":"user_message","message":"` + strings.Repeat("R", 80*1024))
	_ = f.Close()
	_ = h.store.WithWriteTx(ctx, func(tx *store.Tx) error {
		s, _ := tx.GetSession(obsRes.SourceKey, false)
		fi, _ := os.Stat(pRes)
		s.BodyState = BodyStateQueued
		_ = tx.UpsertSession(*s)
		_, err := enqueueSessionImportJob(tx, s.SourceKey, s.SourceRevision, fi.Size(), h.deps.ConfigHash, h.now.UnixMicro())
		return err
	})
	if _, err := h.worker.ProcessQueuedOnce(ctx, 4); err != nil {
		t.Fatalf("park resume: %v", err)
	}
	f, _ = os.OpenFile(pRes, os.O_WRONLY|os.O_APPEND, 0o600)
	_, _ = f.WriteString(`"}}` + "\n" + `{"timestamp":"2026-06-01T10:00:05Z","type":"event_msg","payload":{"type":"user_message","message":"clean resume tail"}}` + "\n")
	_ = f.Close()
	if _, err := h.worker.ProcessQueuedOnce(ctx, 4); err != nil {
		t.Fatalf("finish clean resume: %v", err)
	}
	if err := h.store.WithReadTx(ctx, func(rx *store.ReadTx) error {
		s, err := rx.GetSession(obsRes.SourceKey, false)
		if err != nil {
			return err
		}
		if s.BodyState != BodyStateImported {
			t.Fatalf("expected clean oversized resume to finish Imported, got %s", s.BodyState)
		}
		recs, _, err := rx.ListSourceArchiveRecords(store.SourceArchiveRecordsQuery{
			SourceInstanceID: obsRes.SourceKey,
			SourceRevision:   s.SourceRevision,
			Limit:            10,
		})
		if err != nil {
			return err
		}
		foundTail := false
		for _, r := range recs {
			if r.SurfaceText != nil && strings.Contains(*r.SurfaceText, "clean resume tail") {
				foundTail = true
			}
		}
		if !foundTail {
			t.Fatalf("expected trailing message after clean oversized resume")
		}
		return nil
	}); err != nil {
		t.Fatalf("verify clean oversized resume: %v", err)
	}
}

func TestFmtInventoryErrMapsBudgetAcrossAdapters(t *testing.T) {
	cases := []struct {
		name string
		err  error
		want error
	}{
		{"adapter_budget", fmt.Errorf("pi: %w", adapter.ErrInventoryBudget), ErrBudget},
		{"security_limit", fmt.Errorf("codex: %w", security.ErrLimitExceeded), ErrBudget},
		{"security_deadline", security.ErrDeadline, ErrBudget},
		{"ctx_deadline", context.DeadlineExceeded, ErrBudget},
		{"invalid_asset", fmt.Errorf("agy: %w", adapter.ErrInventoryInvalid), ErrUnavailable},
		{"unsupported_asset", fmt.Errorf("codex: %w", adapter.ErrInventoryUnsupported), ErrUnavailable},
	}
	for _, tc := range cases {
		if got := fmtInventoryErr(tc.err); !errors.Is(got, tc.want) {
			t.Errorf("%s: fmtInventoryErr(%v) = %v, want %v", tc.name, tc.err, got, tc.want)
		}
	}
}

func TestStoreGateAdapterMarkTrustRevokedAndUnbornContinuity(t *testing.T) {
	h := newTestHarness(t)
	ctx := context.Background()

	repoID := model.NewRepositoryID()
	initialPayload, err := json.Marshal(repo.RepositoryInstance{
		RepositoryID:       repoID,
		RepositoryRevision: 1,
		ObjectFormat:       repo.ObjectFormatSHA1,
		CurrentPath:        "/tmp/gate-repo",
		RecordedAtUs:       h.now.UnixMicro(),
	})
	if err != nil {
		t.Fatalf("marshal repo: %v", err)
	}
	if err := h.store.WithWriteTx(ctx, func(tx *store.Tx) error {
		return tx.UpsertRepository(store.Repository{
			RepositoryID:       repoID.String(),
			RepositoryRevision: 1,
			ObjectFormat:       "sha1",
			CommonDirDev:       7,
			CommonDirIno:       99,
			CurrentPath:        "/tmp/gate-repo",
			RecordedAtUS:       h.now.UnixMicro(),
			UpdatedSeq:         tx.Seq(),
			PayloadJSON:        string(initialPayload),
		})
	}); err != nil {
		t.Fatalf("UpsertRepository: %v", err)
	}

	gate := storeGateAdapter{store: h.store}
	revokedAt := h.now.Add(time.Minute).UnixMicro()
	if err := gate.MarkTrustRevoked(ctx, repoID, revokedAt); err != nil {
		t.Fatalf("MarkTrustRevoked: %v", err)
	}

	states, err := gate.LoadRepositoryGateState(ctx, []model.RepositoryID{repoID})
	if err != nil {
		t.Fatalf("LoadRepositoryGateState: %v", err)
	}
	st, ok := states[repoID]
	if !ok {
		t.Fatalf("expected gate state for %s", repoID)
	}
	if st.Repository.RepositoryRevision != 2 ||
		st.Repository.PredecessorRevision == nil || *st.Repository.PredecessorRevision != 1 ||
		st.Repository.CapabilityState == nil || !st.Repository.CapabilityState.TrustRevoked {
		t.Fatalf("expected rev=2 pred=1 trust_revoked=true, got %+v", st.Repository)
	}

	fs := repo.FilesystemIdentity{Device: 11, Inode: 22}
	otherRepoID := model.NewRepositoryID()
	unbornRepoID := model.NewRepositoryID()
	otherWTID := model.NewWorktreeID()
	unbornWTID := model.NewWorktreeID()
	otherSnapID := model.NewWorktreeSnapshotID()
	unbornSnapID := model.NewWorktreeSnapshotID()
	oldHead := "1111111111111111111111111111111111111111"
	firstCommit, err := repo.ParseGitOid("2222222222222222222222222222222222222222")
	if err != nil {
		t.Fatalf("ParseGitOid: %v", err)
	}
	view := repo.NewRepositoryCurrentView()
	view.Repositories[otherRepoID] = repo.RepositoryInstance{
		RepositoryID:        otherRepoID,
		RepositoryRevision:  1,
		CommonDirFilesystem: &fs,
		CurrentPath:         "/tmp/unborn-ws",
	}
	view.Repositories[unbornRepoID] = repo.RepositoryInstance{
		RepositoryID:        unbornRepoID,
		RepositoryRevision:  1,
		CommonDirFilesystem: &fs,
		CurrentPath:         "/tmp/unborn-ws",
	}
	view.Worktrees[otherWTID] = repo.WorktreeInstance{
		WorktreeInstanceID:   otherWTID,
		RepositoryInstanceID: otherRepoID,
		CurrentSnapshotID:    &otherSnapID,
		Lifecycle:            repo.LifecycleActive,
	}
	view.Worktrees[unbornWTID] = repo.WorktreeInstance{
		WorktreeInstanceID:   unbornWTID,
		RepositoryInstanceID: unbornRepoID,
		CurrentSnapshotID:    &unbornSnapID,
		Lifecycle:            repo.LifecycleActive,
	}
	view.Snapshots[otherSnapID] = repo.WorktreeSnapshot{
		WorktreeSnapshotID: otherSnapID,
		WorktreeInstanceID: otherWTID,
		HeadOid:            &oldHead,
	}
	view.Snapshots[unbornSnapID] = repo.WorktreeSnapshot{
		WorktreeSnapshotID: unbornSnapID,
		WorktreeInstanceID: unbornWTID,
		HeadOid:            nil,
	}

	loc := &repo.WorkspaceGitLocation{WorktreePath: "/tmp/unborn-ws", CommonDirFilesystem: fs}
	ev := &repo.GitProbeEvidence{HeadOid: &firstCommit}
	gotRepo, _, _ := extractDiscoveryIDs(repo.RepositoryResolution{}, view, loc, ev)
	if gotRepo != unbornRepoID.String() {
		t.Fatalf("expected unborn repo %s on first commit, got %q", unbornRepoID, gotRepo)
	}
}

func receiptPresentationText(receiptJSON string) string {
	var doc struct {
		ProtectedPresentation *struct {
			Text string `json:"text"`
		} `json:"protected_presentation"`
	}
	if err := json.Unmarshal([]byte(receiptJSON), &doc); err != nil || doc.ProtectedPresentation == nil {
		return ""
	}
	return doc.ProtectedPresentation.Text
}
