package importer

import (
	"context"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"testing"

	"evertrace/internal/adapter"
	"evertrace/internal/config"
	"evertrace/internal/store"
)

func TestDependenciesLiveConfigHotReloadAndIsolation(t *testing.T) {
	h := newTestHarness(t)
	ctx := context.Background()

	// 1. Backward compatibility: without UpdateLiveConfig, live helpers fall back
	// to direct Dependencies.Policy and Dependencies.ConfigHash fields.
	startupHash := [32]byte{0x11, 0x22}
	h.deps.ConfigHash = startupHash
	if got := h.deps.LiveConfigHash(); got != startupHash {
		t.Fatalf("fallback LiveConfigHash = %x, want %x", got, startupHash)
	}
	if !h.deps.LivePolicy().AutoTrackActive {
		t.Fatalf("expected fallback LivePolicy.AutoTrackActive=true")
	}

	wsExcl := filepath.Join(h.homeDir, "ws-excl")
	wsAllow := filepath.Join(h.homeDir, "ws-allow")
	for _, dir := range []string{wsExcl, wsAllow} {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatalf("mkdir %s: %v", dir, err)
		}
	}

	// 2. Slice deep-copy isolation on UpdateLiveConfig and LivePolicy.
	exclSlice := []string{wsExcl}
	incSlice := []string{wsAllow}
	hashExcl := [32]byte{0xaa}
	h.deps.UpdateLiveConfig(config.SessionImportConfig{
		HistoricalMetadataBackfill: true,
		MaxBodyImportMiBPerRun:     64,
		AutoTrackActive:            false,
		OptInOnly:                  true,
		IncludePaths:               incSlice,
		ExcludePaths:               exclSlice,
	}, hashExcl)
	exclSlice[0] = "/mutated/caller"
	incSlice[0] = "/mutated/caller"

	snap := h.deps.LivePolicy()
	if !slices.Equal(snap.ExcludePaths, []string{wsExcl}) || !slices.Equal(snap.IncludePaths, []string{wsAllow}) {
		t.Fatalf("slice aliasing detected: snap=%+v", snap)
	}
	snap.ExcludePaths[0] = "/mutated/reader"
	if !slices.Equal(h.deps.LivePolicy().ExcludePaths, []string{wsExcl}) {
		t.Fatalf("reader mutated live snapshot: %+v", h.deps.LivePolicy())
	}

	// 3. ObserveSource blocks excluded workspace (both absent pending & present file).
	absentID := "11111111-1111-4111-8111-000000000001"
	absentPath := filepath.Join(
		h.codexRoot, "2026/06/01",
		"rollout-2026-06-01T10-00-00-"+absentID+".jsonl",
	)
	pendRes, err := h.catalog.ObserveSource(ctx, ObserveSourceReq{
		HostKind:       adapter.HostCodex,
		SessionID:      absentID,
		TranscriptPath: absentPath,
		Cwd:            wsExcl,
		AllowPending:   true,
	})
	if err != nil || pendRes.Status != ObservePassive {
		t.Fatalf("excluded AllowPending = (%+v, %v), want ObservePassive", pendRes, err)
	}

	sid := "11111111-1111-4111-8111-000000000002"
	rollout := writeCodexRollout(
		t, h.codexRoot, "2026/06/01", sid, wsExcl, nil,
		`{"timestamp":"2026-06-01T10:00:01Z","type":"event_msg","payload":{"type":"user_message","message":"hi"}}`,
	)
	obsExcl, err := h.catalog.ObserveSource(ctx, ObserveSourceReq{
		HostKind:       adapter.HostCodex,
		SessionID:      sid,
		TranscriptPath: rollout,
		Cwd:            wsExcl,
	})
	if err != nil || obsExcl.Status != ObservePassive || obsExcl.Queued {
		t.Fatalf("excluded ObserveSource = (%+v, %v), want passive/unqueued", obsExcl, err)
	}

	// Admin.QueueImport must also reject the excluded workspace under live policy.
	admBlocked, err := h.admin.QueueImport(ctx, "req-excl-1", []string{obsExcl.SourceKey})
	if err != nil {
		t.Fatalf("Admin.QueueImport(excluded): %v", err)
	}
	if admBlocked.Status != AdminStatusPartial || !slices.Equal(admBlocked.Unavailable, []string{obsExcl.SourceKey}) {
		t.Fatalf("expected excluded session unavailable, got %+v", admBlocked)
	}

	// 4. Reverse toggle (exclude -> allow) takes effect immediately and stamps new ConfigHash.
	hashAllow := [32]byte{0xbb}
	h.deps.UpdateLiveConfig(config.SessionImportConfig{
		HistoricalMetadataBackfill: true,
		MaxBodyImportMiBPerRun:     128,
		AutoTrackActive:            true,
		OptInOnly:                  false,
	}, hashAllow)

	obsAllow, err := h.catalog.ObserveSource(ctx, ObserveSourceReq{
		HostKind:       adapter.HostCodex,
		SessionID:      sid,
		TranscriptPath: rollout,
		Cwd:            wsExcl,
	})
	if err != nil || obsAllow.Status != ObserveTracked || !obsAllow.Queued {
		t.Fatalf("re-allowed ObserveSource = (%+v, %v), want tracked+queued", obsAllow, err)
	}

	var jobHash [32]byte
	if err := h.store.WithReadTx(ctx, func(rx *store.ReadTx) error {
		j, err := rx.LatestJobByIdempotencyKey(JobKindSessionImport, sessionImportIdempotencyKey(obsAllow.SourceKey))
		if err != nil {
			return err
		}
		jobHash = j.ConfigHash
		return nil
	}); err != nil {
		t.Fatalf("lookup job: %v", err)
	}
	if jobHash != hashAllow {
		t.Fatalf("enqueued job ConfigHash = %x, want %x", jobHash, hashAllow)
	}

	// 5. Hot-reload back to excluded BEFORE ImportWorker runs must block import.
	h.deps.UpdateLiveConfig(config.SessionImportConfig{
		HistoricalMetadataBackfill: true,
		MaxBodyImportMiBPerRun:     64,
		AutoTrackActive:            true,
		OptInOnly:                  false,
		ExcludePaths:               []string{wsExcl},
	}, hashExcl)
	if _, err := h.worker.ProcessQueuedOnce(ctx, 4); err != nil {
		t.Fatalf("ProcessQueuedOnce(excluded): %v", err)
	}
	var sessState string
	if err := h.store.WithReadTx(ctx, func(rx *store.ReadTx) error {
		s, err := loadSessionByKey(rx.Conn(), obsAllow.SourceKey)
		if err != nil {
			return err
		}
		sessState = s.BodyState
		return nil
	}); err != nil {
		t.Fatalf("loadSessionByKey: %v", err)
	}
	if sessState != BodyStateBlockedUntrusted {
		t.Fatalf("worker imported newly excluded session: body_state=%s, want %s", sessState, BodyStateBlockedUntrusted)
	}

	// 6. Concurrent UpdateLiveConfig + ObserveSource + LivePolicy must be -race clean.
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		for i := 0; i < 40; i++ {
			pol := config.SessionImportConfig{
				AutoTrackActive:        i%2 == 0,
				OptInOnly:              i%2 == 1,
				MaxBodyImportMiBPerRun: uint32(64 + i),
				ExcludePaths:           []string{wsExcl},
			}
			if i%2 == 0 {
				pol.ExcludePaths = nil
			}
			h.deps.UpdateLiveConfig(pol, [32]byte{byte(i)})
		}
	}()
	go func() {
		defer wg.Done()
		for i := 0; i < 25; i++ {
			_, _ = h.catalog.ObserveSource(ctx, ObserveSourceReq{
				HostKind:       adapter.HostCodex,
				SessionID:      sid,
				TranscriptPath: rollout,
				Cwd:            wsExcl,
			})
			_ = h.deps.LivePolicy()
			_ = h.deps.LiveConfigHash()
		}
	}()
	wg.Wait()
}
