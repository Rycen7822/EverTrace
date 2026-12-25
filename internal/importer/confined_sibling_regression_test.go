package importer

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"evertrace/internal/adapter"
	"evertrace/internal/security"
	"evertrace/internal/store"
)

type readHeaderHookAdapter struct {
	adapter.HostAdapter
	onReadHeader     func(root *security.ConfinedRoot, rootPath, relPath string, id security.FileIdentity) (adapter.SessionCandidate, error)
	onClassifyRecord func(line []byte)
}

func (a *readHeaderHookAdapter) ReadHeader(
	root *security.ConfinedRoot,
	rootPath string,
	relPath string,
	id security.FileIdentity,
) (adapter.SessionCandidate, error) {
	if a.onReadHeader != nil {
		return a.onReadHeader(root, rootPath, relPath, id)
	}
	return a.HostAdapter.ReadHeader(root, rootPath, relPath, id)
}

func (a *readHeaderHookAdapter) ClassifyRecord(line []byte) (adapter.ClassifiedRecord, error) {
	if a.onClassifyRecord != nil {
		a.onClassifyRecord(line)
	}
	return a.HostAdapter.ClassifyRecord(line)
}

func mutateSiblingAndBumpDirTime(t *testing.T, dir, prefix string, step int) {
	t.Helper()
	sib := filepath.Join(dir, fmt.Sprintf("%s-%d.tmp", prefix, step))
	sibRenamed := filepath.Join(dir, fmt.Sprintf("%s-%d-ren.tmp", prefix, step))
	if err := os.WriteFile(sib, []byte("sibling-transcript\n"), 0o600); err != nil {
		t.Errorf("write sibling %s: %v", sib, err)
		return
	}
	if err := os.Rename(sib, sibRenamed); err != nil {
		t.Errorf("rename sibling %s: %v", sib, err)
		return
	}
	if err := os.Remove(sibRenamed); err != nil {
		t.Errorf("remove sibling %s: %v", sibRenamed, err)
		return
	}
	future := time.Now().Add(time.Duration(step+5) * time.Second)
	if err := os.Chtimes(dir, future, future); err != nil {
		t.Errorf("chtimes %s: %v", dir, err)
	}
}

func TestImportWorkerAndObserveSourceSurviveSiblingTranscriptCreation(t *testing.T) {
	h := newTestHarness(t)
	ctx := context.Background()
	h.deps.AgyRootCheck = func(context.Context, string, string) AgyRootCheckOutcome {
		return AgyCheckRoot
	}

	ws := filepath.Join(h.homeDir, "plain-sibling-ws")
	if err := os.MkdirAll(ws, 0o700); err != nil {
		t.Fatalf("mkdir ws: %v", err)
	}

	// 1. Codex same-date directory (2026/06/03): sibling creation during ObserveSource & processOneJob.
	codexID := "91000000-0000-4000-8000-000000000001"
	codexDateDir := filepath.Join(h.codexRoot, "2026", "06", "03")
	codexPath := writeCodexRollout(t, h.codexRoot, "2026/06/03", codexID, ws, nil,
		`{"timestamp":"2026-06-01T10:00:01Z","type":"event_msg","payload":{"type":"user_message","message":"codex untouched"}}`,
	)

	var codexHookCalls atomic.Int32
	h.deps.Adapters[adapter.HostCodex] = &readHeaderHookAdapter{
		HostAdapter: h.codexAd,
		onReadHeader: func(root *security.ConfinedRoot, rootPath, relPath string, id security.FileIdentity) (adapter.SessionCandidate, error) {
			// Create a real sibling Codex rollout in the exact same date dir before ReadHeader finishes.
			sibID := "91000000-0000-4000-8000-000000000002"
			_ = writeCodexRollout(t, h.codexRoot, "2026/06/03", sibID, ws, nil,
				`{"timestamp":"2026-06-01T10:00:02Z","type":"event_msg","payload":{"type":"user_message","message":"sibling"}}`,
			)
			mutateSiblingAndBumpDirTime(t, codexDateDir, "codex-obs", 1)
			return h.codexAd.ReadHeader(root, rootPath, relPath, id)
		},
		onClassifyRecord: func(_ []byte) {
			if codexHookCalls.Add(1) == 1 {
				// Fires while ImportWorker holds ConfinedRangeReader open, right before reader.Revalidate(ctx)!
				mutateSiblingAndBumpDirTime(t, codexDateDir, "codex-imp", 2)
			}
		},
	}

	obsCodex, err := h.catalog.ObserveSource(ctx, ObserveSourceReq{
		HostKind:       adapter.HostCodex,
		SessionID:      codexID,
		TranscriptPath: codexPath,
		Cwd:            ws,
	})
	if err != nil {
		t.Fatalf("Codex ObserveSource with sibling creation: got err=%v (want nil, never ErrUnsupported)", err)
	}
	if obsCodex.Status != ObserveTracked || !obsCodex.Queued {
		t.Fatalf("Codex ObserveSource unexpected result: %+v", obsCodex)
	}

	// 2. Pi same-workspace slug directory (--ws-sibling--): sibling /fork creation during ObserveSource & processOneJob.
	piSlug := "--ws-sibling--"
	piDir := filepath.Join(h.piRoot, piSlug)
	piID := "pi-untouched-1"
	piPath := writePiTranscript(t, h.piRoot, piSlug, piID, ws, "",
		`{"type":"message","id":"m1","timestamp":"2026-06-01T10:00:01Z","message":{"role":"user","content":"pi untouched"}}`,
	)

	var piHookCalls atomic.Int32
	h.deps.Adapters[adapter.HostPi] = &readHeaderHookAdapter{
		HostAdapter: h.piAd,
		onReadHeader: func(root *security.ConfinedRoot, rootPath, relPath string, id security.FileIdentity) (adapter.SessionCandidate, error) {
			_ = writePiTranscript(t, h.piRoot, piSlug, "pi-sibling-fork", ws, piPath,
				`{"type":"message","id":"m2","timestamp":"2026-06-01T10:00:02Z","message":{"role":"user","content":"fork"}}`,
			)
			mutateSiblingAndBumpDirTime(t, piDir, "pi-obs", 3)
			return h.piAd.ReadHeader(root, rootPath, relPath, id)
		},
		onClassifyRecord: func(_ []byte) {
			if piHookCalls.Add(1) == 1 {
				mutateSiblingAndBumpDirTime(t, piDir, "pi-imp", 4)
			}
		},
	}

	obsPi, err := h.catalog.ObserveSource(ctx, ObserveSourceReq{
		HostKind:       adapter.HostPi,
		SessionID:      piID,
		TranscriptPath: piPath,
		Cwd:            ws,
	})
	if err != nil {
		t.Fatalf("Pi ObserveSource with sibling creation: got err=%v (want nil, never ErrUnsupported)", err)
	}
	if obsPi.Status != ObserveTracked || !obsPi.Queued {
		t.Fatalf("Pi ObserveSource unexpected result: %+v", obsPi)
	}

	// 3. AGY logs directory (<uuid>/.system_generated/logs): sibling transcript_full.jsonl write during processOneJob.
	agyID := "92000000-0000-4000-8000-000000000001"
	agyLogsDir := filepath.Join(h.agyRoot, agyID, ".system_generated", "logs")
	agyPath := writeAgyTranscript(t, h.agyRoot, agyID,
		`{"type":"USER_INPUT","step_index":0,"created_at":"2026-06-01T10:00:00Z","content":"agy untouched"}`,
	)
	var agyHookCalls atomic.Int32
	h.deps.Adapters[adapter.HostAgy] = &readHeaderHookAdapter{
		HostAdapter: h.agyAd,
		onClassifyRecord: func(_ []byte) {
			if agyHookCalls.Add(1) == 1 {
				fullPath := filepath.Join(agyLogsDir, "transcript_full.jsonl")
				_ = os.WriteFile(fullPath, []byte(`{"full":true}`+"\n"), 0o600)
				mutateSiblingAndBumpDirTime(t, agyLogsDir, "agy-imp", 5)
			}
		},
	}

	obsAgy, err := h.catalog.ObserveSource(ctx, ObserveSourceReq{
		HostKind:       adapter.HostAgy,
		SessionID:      agyID,
		TranscriptPath: agyPath,
		Cwd:            ws,
	})
	if err != nil {
		t.Fatalf("AGY ObserveSource: got err=%v", err)
	}
	if obsAgy.Status != ObserveTracked || !obsAgy.Queued {
		t.Fatalf("AGY ObserveSource unexpected result: %+v", obsAgy)
	}

	// Process all 3 queued jobs while our hooks mutate sibling files in each session's subdirectory.
	n, err := h.worker.ProcessQueuedOnce(ctx, 8)
	if err != nil || n != 3 {
		t.Fatalf("ProcessQueuedOnce got (%d, %v), want (3, nil)", n, err)
	}
	if codexHookCalls.Load() == 0 || piHookCalls.Load() == 0 || agyHookCalls.Load() == 0 {
		t.Fatalf("expected all classify hooks to fire: codex=%d pi=%d agy=%d",
			codexHookCalls.Load(), piHookCalls.Load(), agyHookCalls.Load())
	}

	// Verify NONE of the untouched sessions became BodyStateSourceReplaced and all 3 imported cleanly.
	for _, key := range []string{obsCodex.SourceKey, obsPi.SourceKey, obsAgy.SourceKey} {
		if err := h.store.WithReadTx(ctx, func(rx *store.ReadTx) error {
			s, err := rx.GetSession(key, false)
			if err != nil {
				return err
			}
			if s.BodyState != BodyStateImported {
				return fmt.Errorf("session %s body_state=%s, want %s (must never be %s)",
					key, s.BodyState, BodyStateImported, BodyStateSourceReplaced)
			}
			recs, _, err := rx.ListSourceArchiveRecords(store.SourceArchiveRecordsQuery{
				SourceInstanceID: key,
				SourceRevision:   s.SourceRevision,
				Limit:            10,
			})
			if err != nil {
				return err
			}
			if len(recs) == 0 {
				return fmt.Errorf("session %s committed zero source_records", key)
			}
			return nil
		}); err != nil {
			t.Fatalf("verify imported session %s: %v", key, err)
		}
	}

	// 4. Concurrent sibling creation storm under -race while calling ObserveSource repeatedly on untouched file.
	h.deps.Adapters[adapter.HostCodex] = h.codexAd
	stop := make(chan struct{})
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		for i := 0; ; i++ {
			select {
			case <-stop:
				return
			default:
				sib := filepath.Join(codexDateDir, fmt.Sprintf("race-sib-%d.tmp", i))
				_ = os.WriteFile(sib, []byte("x\n"), 0o600)
				_ = os.Remove(sib)
			}
		}
	}()
	for i := 0; i < 20; i++ {
		if _, err := h.catalog.ObserveSource(ctx, ObserveSourceReq{
			HostKind:       adapter.HostCodex,
			SessionID:      codexID,
			TranscriptPath: codexPath,
			Cwd:            ws,
		}); err != nil {
			close(stop)
			wg.Wait()
			t.Fatalf("concurrent ObserveSource[%d] failed under sibling storm: %v", i, err)
		}
	}
	close(stop)
	wg.Wait()
}

func TestObserveSourcePropagatesConfinedReadHeaderErrorsAndPreservesErrUnsupported(t *testing.T) {
	h := newTestHarness(t)
	ctx := context.Background()
	ws := filepath.Join(h.homeDir, "err-prop-ws")
	if err := os.MkdirAll(ws, 0o700); err != nil {
		t.Fatalf("mkdir ws: %v", err)
	}

	threadID := "93000000-0000-4000-8000-000000000001"
	rollout := writeCodexRollout(t, h.codexRoot, "2026/06/03", threadID, ws, nil)

	// 1. Confined/context/IO errors from hostAdapter.ReadHeader MUST map via mapConfinedErr, never ErrUnsupported.
	cases := []struct {
		name      string
		injectErr error
		wantErr   error
	}{
		{"security.ErrChanged", security.ErrChanged, ErrChanged},
		{"wrapped security.ErrChanged", fmt.Errorf("reval: %w", security.ErrChanged), ErrChanged},
		{"security.ErrDeadline", security.ErrDeadline, ErrBudget},
		{"context.DeadlineExceeded", context.DeadlineExceeded, ErrBudget},
		{"security.ErrLimitExceeded", security.ErrLimitExceeded, ErrBudget},
		{"security.ErrIO", security.ErrIO, ErrUnavailable},
		{"security.ErrInvalidPath", security.ErrInvalidPath, ErrUnavailable},
		{"security.ErrUnsupportedType", security.ErrUnsupportedType, ErrUnavailable},
		{"security.ErrClosed", security.ErrClosed, ErrUnavailable},
		{"context.Canceled", context.Canceled, ErrUnavailable},
		{"os.PathError EACCES", &os.PathError{Op: "open", Path: rollout, Err: syscall.EACCES}, ErrUnavailable},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			h.deps.Adapters[adapter.HostCodex] = &readHeaderHookAdapter{
				HostAdapter: h.codexAd,
				onReadHeader: func(*security.ConfinedRoot, string, string, security.FileIdentity) (adapter.SessionCandidate, error) {
					return adapter.SessionCandidate{}, tc.injectErr
				},
			}
			_, err := h.catalog.ObserveSource(ctx, ObserveSourceReq{
				HostKind:       adapter.HostCodex,
				SessionID:      threadID,
				TranscriptPath: rollout,
				Cwd:            ws,
			})
			if !errors.Is(err, tc.wantErr) {
				t.Fatalf("ObserveSource(%s): got err=%v, want %v", tc.name, err, tc.wantErr)
			}
			if errors.Is(err, ErrUnsupported) {
				t.Fatalf("ObserveSource(%s) must NOT swallow confined/IO error into ErrUnsupported", tc.name)
			}
		})
	}

	// 2. Genuine unsupported/malformed transcript headers MUST STILL return ErrUnsupported across real adapters.
	h.deps.Adapters[adapter.HostCodex] = h.codexAd
	h.deps.Adapters[adapter.HostPi] = h.piAd
	h.deps.Adapters[adapter.HostAgy] = h.agyAd

	badCodexID := "93000000-0000-4000-8000-000000000002"
	badCodexDir := filepath.Join(h.codexRoot, "2026", "06", "03")
	badCodexPath := filepath.Join(badCodexDir, fmt.Sprintf("rollout-2026-06-03T10-00-00-%s.jsonl", badCodexID))
	if err := os.WriteFile(badCodexPath, []byte(`{"timestamp":"2026-06-03T10:00:00Z","type":"not_session_meta","payload":{}}`+"\n"), 0o600); err != nil {
		t.Fatalf("write bad codex: %v", err)
	}
	if _, err := h.catalog.ObserveSource(ctx, ObserveSourceReq{
		HostKind:       adapter.HostCodex,
		SessionID:      badCodexID,
		TranscriptPath: badCodexPath,
		Cwd:            ws,
	}); !errors.Is(err, ErrUnsupported) {
		t.Fatalf("bad Codex header: got err=%v, want ErrUnsupported", err)
	}

	badPiDir := filepath.Join(h.piRoot, "--ws-bad-hdr--")
	if err := os.MkdirAll(badPiDir, 0o700); err != nil {
		t.Fatalf("mkdir badPiDir: %v", err)
	}
	badPiPath := filepath.Join(badPiDir, "2026-06-03T10-00-00-000Z_badpi1.jsonl")
	if err := os.WriteFile(badPiPath, []byte(`{"type":"not_session","id":"badpi1"}`+"\n"), 0o600); err != nil {
		t.Fatalf("write bad pi: %v", err)
	}
	if _, err := h.catalog.ObserveSource(ctx, ObserveSourceReq{
		HostKind:       adapter.HostPi,
		SessionID:      "badpi1",
		TranscriptPath: badPiPath,
		Cwd:            ws,
	}); !errors.Is(err, ErrUnsupported) {
		t.Fatalf("bad Pi header: got err=%v, want ErrUnsupported", err)
	}

	badAgyID := "93000000-0000-4000-8000-000000000003"
	badAgyPath := writeAgyTranscript(t, h.agyRoot, badAgyID, `{"type":"USER_INPUT","content":"missing created_at"}`)
	if _, err := h.catalog.ObserveSource(ctx, ObserveSourceReq{
		HostKind:       adapter.HostAgy,
		SessionID:      badAgyID,
		TranscriptPath: badAgyPath,
		Cwd:            ws,
	}); !errors.Is(err, ErrUnsupported) {
		t.Fatalf("bad AGY header: got err=%v, want ErrUnsupported", err)
	}
}
