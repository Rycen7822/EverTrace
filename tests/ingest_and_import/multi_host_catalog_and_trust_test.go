//go:build linux

package ingest_and_import_test

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"evertrace/internal/adapter"
	"evertrace/internal/adapter/agy"
	"evertrace/internal/adapter/codex"
	"evertrace/internal/adapter/pi"
	"evertrace/internal/config"
	"evertrace/internal/importer"
	"evertrace/internal/ingest"
	"evertrace/internal/model"
	"evertrace/internal/repo"
	"evertrace/internal/security"
	"evertrace/internal/store"
	"evertrace/internal/testkit"
)

func strPtr(s string) *string { return &s }
func boolPtr(b bool) *bool    { return &b }

type importHarness struct {
	env       *testkit.TestEnv
	codexFx   *testkit.CodexFixtureRoot
	piFx      *testkit.PiFixtureRoot
	agyFx     *testkit.AgyFixtureRoot
	st        *store.Store
	key       *security.DeviceKey
	ingestSvc *ingest.Service
	deps      *importer.Dependencies
	catalog   *importer.CatalogService
	worker    *importer.ImportWorker
	admin     *importer.Admin
	inventory *importer.InventoryService
	clock     *testkit.FakeClock
	codexAd   *codex.Adapter
	piAd      *pi.Adapter
	agyAd     *agy.Adapter

	rootsMu sync.Mutex
	roots   []importer.CatalogRoot
}

func newImportHarness(t *testing.T) *importHarness {
	t.Helper()
	env := testkit.NewEnv(t)
	codexFx := testkit.NewCodexFixtureRoot(t, env.HomeDir)
	piFx := testkit.NewPiFixtureRoot(t, env.HomeDir)
	agyFx := testkit.NewAgyFixtureRoot(t, env.HomeDir)

	key, err := security.LoadOrCreateDeviceKey(env.KeysDir)
	if err != nil {
		t.Fatalf("LoadOrCreateDeviceKey: %v", err)
	}
	st, err := store.OpenWriter(env.DataDir)
	if err != nil {
		t.Fatalf("store.OpenWriter: %v", err)
	}

	codexAd := codex.New()
	piAd := pi.New()
	agyAd := agy.New()
	t.Cleanup(func() {
		_ = codexAd.Close()
		_ = agyAd.Close()
		_ = st.Close()
	})

	clk := testkit.NewFakeClock(time.Date(2026, 10, 18, 12, 0, 0, 0, time.UTC))
	h := &importHarness{
		env:     env,
		codexFx: codexFx,
		piFx:    piFx,
		agyFx:   agyFx,
		st:      st,
		key:     key,
		clock:   clk,
		codexAd: codexAd,
		piAd:    piAd,
		agyAd:   agyAd,
		roots: []importer.CatalogRoot{
			{HostKind: adapter.HostCodex, RootPath: codexFx.SessionsDir, State: importer.RootStateReady},
			{HostKind: adapter.HostPi, RootPath: piFx.SessionsDir, State: importer.RootStateReady},
			{HostKind: adapter.HostAgy, RootPath: agyFx.BrainDir, State: importer.RootStateReady},
		},
	}

	h.ingestSvc = ingest.NewService(st, key, ingest.WithClock(clk.Now))
	auth := repo.NewCurrentConfigAuthority(codexFx.CodexHome, piFx.AgentDir, agyFx.ConfigDir)
	h.deps = &importer.Dependencies{
		Store:     st,
		DeviceKey: key,
		Ingest:    h.ingestSvc,
		Authority: auth,
		GitProbe:  repo.DefaultGitProbe{},
		Policy:    config.DefaultConfig().SessionImport,
		Adapters: map[adapter.HostKind]adapter.HostAdapter{
			adapter.HostCodex: codexAd,
			adapter.HostPi:    piAd,
			adapter.HostAgy:   agyAd,
		},
		RootsProvider: func() []importer.CatalogRoot {
			h.rootsMu.Lock()
			defer h.rootsMu.Unlock()
			out := make([]importer.CatalogRoot, len(h.roots))
			copy(out, h.roots)
			return out
		},
		Clock:   clk.Now,
		HomeDir: env.HomeDir,
	}

	h.catalog = importer.NewCatalogService(h.deps)
	t.Cleanup(func() { _ = h.catalog.Close() })
	h.worker = importer.NewImportWorker(h.deps)
	h.admin = importer.NewAdmin(h.deps)
	h.inventory = importer.NewInventoryService(h.deps)
	return h
}

func (h *importHarness) setRoots(roots []importer.CatalogRoot) {
	h.rootsMu.Lock()
	h.roots = roots
	h.rootsMu.Unlock()
}

func decodeMeta(raw string) importer.SessionMetadataBlob {
	var b importer.SessionMetadataBlob
	if raw != "" {
		_ = json.Unmarshal([]byte(raw), &b)
	}
	return b
}

func TestMultiHostCatalogSyncImportAndExplicitUntrustedVsDefaultTrustUnlisted(t *testing.T) {
	// Uses repo.ResetTrustCaches(), so keep non-parallel against tests that mutate trust cache.
	repo.ResetTrustCaches()
	h := newImportHarness(t)
	ctx := context.Background()

	// 1. Two real Git repos:
	//    - unlistedRepo: NOT mentioned in Codex config.toml -> default-trust unlisted (admitted!).
	//    - untrustedRepo: explicit `trust_level = "untrusted"` -> fail-closed admission!
	unlistedRepo := testkit.InitGitRepo(t, filepath.Join(h.env.Root, "unlisted-repo"))
	unlistedSHA := unlistedRepo.CommitFile(t, "main.go", []byte("package main\n"), "init")

	untrustedRepo := testkit.InitGitRepo(t, filepath.Join(h.env.Root, "untrusted-repo"))
	untrustedRepo.CommitFile(t, "secret.txt", []byte("do not import\n"), "init")

	codexCfg := fmt.Sprintf("[projects.%q]\ntrust_level = \"untrusted\"\n", untrustedRepo.Dir)
	testkit.WriteFile600(t, filepath.Join(h.codexFx.CodexHome, "config.toml"), []byte(codexCfg))
	// Pi trust.json explicitly trusts unlistedRepo so Pi can also resolve it cleanly.
	h.piFx.WriteTrustJSON(t, map[string]*bool{unlistedRepo.Dir: testkit.BoolPtr(true)})

	// Seed 3 hosts: Codex (unlisted + untrusted + state_5.sqlite subagent), Pi (unlistedRepo), AGY (unlistedRepo).
	codexTrusted := h.codexFx.WriteRollout(t, testkit.CodexRolloutSpec{
		Cwd:       unlistedRepo.Dir,
		Timestamp: h.clock.Now(),
		Git:       &testkit.CodexGitMeta{CommitHash: unlistedSHA, Branch: "main"},
		Records: []testkit.CodexRecord{
			testkit.CodexUserMessage(h.clock.Now(), "Implement Codex feature"),
			testkit.CodexAgentMessage(h.clock.Now().Add(time.Second), "Codex feature ready"),
		},
	})
	codexUntrusted := h.codexFx.WriteRollout(t, testkit.CodexRolloutSpec{
		Cwd:       untrustedRepo.Dir,
		Timestamp: h.clock.Now().Add(2 * time.Second),
		Records:   []testkit.CodexRecord{testkit.CodexUserMessage(h.clock.Now(), "Must never be imported")},
	})
	codexSubagent := h.codexFx.WriteRollout(t, testkit.CodexRolloutSpec{
		Cwd:       unlistedRepo.Dir,
		Timestamp: h.clock.Now().Add(3 * time.Second),
		Records:   []testkit.CodexRecord{testkit.CodexUserMessage(h.clock.Now(), "Subagent thread")},
	})
	h.codexFx.WriteStateDB(t, []testkit.CodexStateThreadRow{
		{ID: codexSubagent.ThreadID, Title: "Helper", AgentNickname: "helper", AgentRole: "worker", ThreadSource: "subagent"},
	})

	piSess := h.piFx.WriteSession(t, testkit.PiSessionSpec{
		Cwd:       unlistedRepo.Dir,
		Timestamp: h.clock.Now().Add(4 * time.Second),
		Records: []testkit.PiRecord{
			testkit.PiUserMessage("pi-1", h.clock.Now().Add(4*time.Second), "Implement Pi feature"),
			testkit.PiAssistantMessage("pi-2", h.clock.Now().Add(5*time.Second), "Pi feature ready"),
		},
	})

	agySess := h.agyFx.WriteTranscript(t, testkit.AgyTranscriptSpec{
		CreatedAt: h.clock.Now().Add(6 * time.Second),
		Records: []testkit.AgyRecord{
			testkit.AgyUserInput(0, h.clock.Now().Add(6*time.Second), "Implement AGY feature"),
			testkit.AgyRawLine(`{"step_index":1,"type":"PLANNER_RESPONSE","created_at":"2026-10-18T12:00:07Z","content":"AGY feature ready"}`),
		},
	})
	h.agyFx.WriteSummariesDB(t, []testkit.AgySummaryRow{
		{ConversationID: agySess.ConversationID, WorkspaceURIs: []string{"file://" + unlistedRepo.Dir}, Title: "AGY Root"},
	}, true)

	// 2. Refresh catalog across all 3 hosts.
	stats, err := h.catalog.Refresh(ctx)
	if err != nil {
		t.Fatalf("CatalogService.Refresh: %v", err)
	}
	if stats.Scanned < 5 {
		t.Fatalf("expected >=5 scanned sessions across 3 hosts, got %+v", stats)
	}

	// Inspect catalog: default IncludeSubagents=false hides codexSubagent; explicit untrusted is blocked_untrusted.
	var trustedCodexKey, untrustedCodexKey, piKey, agyKey string
	if err := h.st.WithReadTx(ctx, func(rx *store.ReadTx) error {
		page, err := rx.ListSourceCatalog(store.SourceCatalogQuery{IncludeSubagents: false, Limit: 32})
		if err != nil {
			return err
		}
		for _, s := range page.Items {
			if s.SessionID == codexSubagent.ThreadID {
				t.Fatalf("Codex state_5.sqlite subagent leaked into default catalog (IncludeSubagents=false)")
			}
			switch s.SessionID {
			case codexTrusted.ThreadID:
				trustedCodexKey = s.SourceKey
				if s.WorkspaceResolutionKind != importer.WorkspaceResolutionRepository || s.ResolvedRepositoryID == nil {
					t.Fatalf("unlisted default-trust Codex repo not resolved: %+v", s)
				}
			case codexUntrusted.ThreadID:
				untrustedCodexKey = s.SourceKey
				if s.BodyState != importer.BodyStateBlockedUntrusted {
					t.Fatalf("explicit untrusted repo body_state=%q want blocked_untrusted", s.BodyState)
				}
			case piSess.SessionID:
				piKey = s.SourceKey
			case agySess.ConversationID:
				agyKey = s.SourceKey
			}
		}

		// With IncludeSubagents=true, codexSubagent IS visible and marked IsSubagent=true.
		allPage, err := rx.ListSourceCatalog(store.SourceCatalogQuery{IncludeSubagents: true, Limit: 32})
		if err != nil {
			return err
		}
		foundSub := false
		for _, s := range allPage.Items {
			if s.SessionID == codexSubagent.ThreadID && s.IsSubagent {
				foundSub = true
			}
		}
		if !foundSub {
			t.Fatalf("Codex subagent not marked IsSubagent=true in catalog")
		}
		return nil
	}); err != nil {
		t.Fatalf("verify catalog: %v", err)
	}
	if trustedCodexKey == "" || untrustedCodexKey == "" || piKey == "" || agyKey == "" {
		t.Fatalf("missing expected catalog keys: codex=%q untrusted=%q pi=%q agy=%q",
			trustedCodexKey, untrustedCodexKey, piKey, agyKey)
	}

	// 3. Queue all 3 trusted hosts via Admin.QueueImport (with replay idempotency!), and reject untrusted!
	reqID := model.NewRequestID().String()
	qRes, err := h.admin.QueueImport(ctx, reqID, []string{trustedCodexKey, piKey, agyKey, untrustedCodexKey})
	if err != nil {
		t.Fatalf("Admin.QueueImport: %v", err)
	}
	if len(qRes.Changed) != 3 || len(qRes.Unavailable) != 1 || qRes.Unavailable[0] != untrustedCodexKey {
		t.Fatalf("Admin.QueueImport mismatch: %+v", qRes)
	}
	// Exact request_id replay returns Replayed=true with identical result.
	qReplay, err := h.admin.QueueImport(ctx, reqID, []string{trustedCodexKey, piKey, agyKey, untrustedCodexKey})
	if err != nil || !qReplay.Replayed || len(qReplay.Changed) != 3 {
		t.Fatalf("Admin.QueueImport replay mismatch: %+v err=%v", qReplay, err)
	}

	// Process queued jobs across all 3 hosts.
	if _, err := h.worker.ProcessQueuedOnce(ctx, 8); err != nil {
		t.Fatalf("ProcessQueuedOnce: %v", err)
	}

	// Verify all 3 trusted sessions imported with records in source_records, ZERO CAS blobs (ExternalIndexed),
	// and ZERO records imported for untrustedRepo!
	if err := h.st.WithReadTx(ctx, func(rx *store.ReadTx) error {
		for _, key := range []string{trustedCodexKey, piKey, agyKey} {
			s, err := rx.GetSession(key, false)
			if err != nil {
				return err
			}
			if s.BodyState != importer.BodyStateImported {
				t.Fatalf("session %s body_state=%q want imported", key, s.BodyState)
			}
			recs, _, err := rx.ListSourceArchiveRecords(store.SourceArchiveRecordsQuery{
				SourceInstanceID: *s.SourceInstanceID,
				SourceRevision:   s.SourceRevision,
				Limit:            32,
			})
			if err != nil || len(recs) == 0 {
				t.Fatalf("expected imported source_records for %s: len=%d err=%v", key, len(recs), err)
			}
		}
		// Untrusted session must remain blocked_untrusted with 0 records.
		su, err := rx.GetSession(untrustedCodexKey, false)
		if err != nil || su.BodyState != importer.BodyStateBlockedUntrusted {
			t.Fatalf("untrusted session state=%+v err=%v", su, err)
		}
		return nil
	}); err != nil {
		t.Fatalf("verify post-import records: %v", err)
	}

	// Zero CAS files created under env.CasDir in ExternalIndexed mode (T-24).
	if entries, err := os.ReadDir(h.env.CasDir); err == nil && len(entries) != 0 {
		t.Fatalf("ExternalIndexed mode must write 0 CAS files, found %d", len(entries))
	}

	// 4. Re-trusting untrustedRepo allows clean recovery on Refresh!
	testkit.WriteFile600(t, filepath.Join(h.codexFx.CodexHome, "config.toml"),
		[]byte(fmt.Sprintf("[projects.%q]\ntrust_level = \"trusted\"\n", untrustedRepo.Dir)))
	repo.ResetTrustCaches()
	if _, err := h.catalog.Refresh(ctx); err != nil {
		t.Fatalf("Refresh after re-trust: %v", err)
	}
	if err := h.st.WithReadTx(ctx, func(rx *store.ReadTx) error {
		su, err := rx.GetSession(untrustedCodexKey, false)
		if err != nil {
			return err
		}
		if su.BodyState == importer.BodyStateBlockedUntrusted {
			t.Fatalf("re-trusted session stayed blocked_untrusted: %+v", su)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}

func TestRetroactiveAndNearestDotGitReadRestrictions(t *testing.T) {
	repo.ResetTrustCaches()
	h := newImportHarness(t)
	ctx := context.Background()

	// Case A: Non-Git dir imported as NonRepository -> later `git init` + untrusted closes reads immediately
	// WITHOUT overwriting resolved_repository_id (T-28, session_import.rs:1686).
	plainWS := filepath.Join(h.env.Root, "retro-non-git")
	testkit.Mkdir700(t, plainWS)
	rPlain := h.codexFx.WriteRollout(t, testkit.CodexRolloutSpec{
		Cwd:       plainWS,
		Timestamp: h.clock.Now(),
		Records:   []testkit.CodexRecord{testkit.CodexUserMessage(h.clock.Now(), "notes before git init")},
	})
	obsPlain, err := h.catalog.ObserveSource(ctx, importer.ObserveSourceReq{
		HostKind:       adapter.HostCodex,
		SessionID:      rPlain.ThreadID,
		TranscriptPath: rPlain.AbsPath,
		Cwd:            plainWS,
	})
	if err != nil || obsPlain.WorkspaceKind != importer.WorkspaceResolutionNonRepository {
		t.Fatalf("ObserveSource plainWS: %+v err=%v", obsPlain, err)
	}
	if _, err := h.worker.ProcessQueuedOnce(ctx, 4); err != nil {
		t.Fatalf("ProcessQueuedOnce plainWS: %v", err)
	}

	var sPlain *store.Session
	_ = h.st.WithReadTx(ctx, func(rx *store.ReadTx) error {
		sPlain, _ = rx.GetSession(obsPlain.SourceKey, false)
		return nil
	})
	allowedBefore, err := importer.CheckSessionReadAllowed(ctx, h.st, *sPlain, decodeMeta(sPlain.MetadataJSON), h.deps.Authority, h.deps.GitProbe)
	if err != nil || !allowedBefore {
		t.Fatalf("plainWS read should be allowed before git init: (%v, %v)", allowedBefore, err)
	}

	// Retroactively initialize `.git` in plainWS and mark it untrusted!
	_ = testkit.InitGitRepo(t, plainWS)
	testkit.WriteFile600(t, filepath.Join(h.codexFx.CodexHome, "config.toml"),
		[]byte(fmt.Sprintf("[projects.%q]\ntrust_level = \"untrusted\"\n", plainWS)))
	repo.ResetTrustCaches()

	if _, err := h.catalog.Refresh(ctx); err != nil {
		t.Fatalf("Refresh after retroactive git init: %v", err)
	}
	_ = h.st.WithReadTx(ctx, func(rx *store.ReadTx) error {
		sPlain, _ = rx.GetSession(obsPlain.SourceKey, false)
		return nil
	})
	if sPlain.WorkspaceResolutionKind != importer.WorkspaceResolutionNonRepository || sPlain.ResolvedRepositoryID != nil {
		t.Fatalf("retroactive .git MUST NOT overwrite NonRepository resolved_repository_id: %+v", sPlain)
	}
	allowedAfter, err := importer.CheckSessionReadAllowed(ctx, h.st, *sPlain, decodeMeta(sPlain.MetadataJSON), h.deps.Authority, h.deps.GitProbe)
	if err != nil || allowedAfter {
		t.Fatalf("retroactive untrusted .git MUST immediately block reads: (%v, %v)", allowedAfter, err)
	}

	// Case B: Nested `.git` initialized inside a trusted parent repo's subdir and marked untrusted
	// MUST restrict reads on the subdir session immediately via nearest-`.git` (session_import.rs:2168)!
	parentRepo := testkit.InitGitRepo(t, filepath.Join(h.env.Root, "parent-trusted"))
	parentRepo.CommitFile(t, "root.txt", []byte("parent\n"), "init parent")
	nestedSub := filepath.Join(parentRepo.Dir, "nested-sub")
	testkit.Mkdir700(t, nestedSub)

	rNested := h.codexFx.WriteRollout(t, testkit.CodexRolloutSpec{
		Cwd:       nestedSub,
		Timestamp: h.clock.Now().Add(time.Second),
		Records:   []testkit.CodexRecord{testkit.CodexUserMessage(h.clock.Now(), "work inside subdir of trusted parent")},
	})
	obsNested, err := h.catalog.ObserveSource(ctx, importer.ObserveSourceReq{
		HostKind:       adapter.HostCodex,
		SessionID:      rNested.ThreadID,
		TranscriptPath: rNested.AbsPath,
		Cwd:            nestedSub,
	})
	if err != nil || obsNested.WorkspaceKind != importer.WorkspaceResolutionRepository {
		t.Fatalf("ObserveSource nestedSub: %+v err=%v", obsNested, err)
	}
	if _, err := h.worker.ProcessQueuedOnce(ctx, 4); err != nil {
		t.Fatalf("ProcessQueuedOnce nestedSub: %v", err)
	}

	var sNested *store.Session
	_ = h.st.WithReadTx(ctx, func(rx *store.ReadTx) error {
		sNested, _ = rx.GetSession(obsNested.SourceKey, false)
		return nil
	})
	origParentRepoID := *sNested.ResolvedRepositoryID
	if ok, err := importer.CheckSessionReadAllowed(ctx, h.st, *sNested, decodeMeta(sNested.MetadataJSON), h.deps.Authority, h.deps.GitProbe); err != nil || !ok {
		t.Fatalf("nested subdir read should be allowed before nested git init: (%v, %v)", ok, err)
	}

	// Initialize nested `.git` in nestedSub and mark nestedSub untrusted while parentRepo remains trusted!
	_ = testkit.InitGitRepo(t, nestedSub)
	cfgBoth := fmt.Sprintf("[projects.%q]\ntrust_level = \"untrusted\"\n\n[projects.%q]\ntrust_level = \"trusted\"\n\n[projects.%q]\ntrust_level = \"untrusted\"\n",
		plainWS, parentRepo.Dir, nestedSub)
	testkit.WriteFile600(t, filepath.Join(h.codexFx.CodexHome, "config.toml"), []byte(cfgBoth))
	repo.ResetTrustCaches()

	// Nearest-.git lookup immediately denies reads on nestedSub session while preserving original ResolvedRepositoryID!
	allowedNested, err := importer.CheckSessionReadAllowed(ctx, h.st, *sNested, decodeMeta(sNested.MetadataJSON), h.deps.Authority, h.deps.GitProbe)
	if err != nil || allowedNested {
		t.Fatalf("nearest nested untrusted .git MUST immediately block reads: (%v, %v)", allowedNested, err)
	}
	if sNested.ResolvedRepositoryID == nil || *sNested.ResolvedRepositoryID != origParentRepoID {
		t.Fatalf("original ResolvedRepositoryID should remain intact: %+v", sNested)
	}
}

func TestCrossDayDuplicateCollisionRecoveryAndTruncationSourceReplaced(t *testing.T) {
	repo.ResetTrustCaches()
	h := newImportHarness(t)
	ctx := context.Background()

	ws := filepath.Join(h.env.Root, "ws-dup-trunc")
	testkit.Mkdir700(t, ws)
	dupID := testkit.NewLowerUUIDv7(t)

	// 1. Place two Codex rollouts with the SAME thread_id across two date directories -> collision locks Unavailable/Partial!
	rDay1 := h.codexFx.WriteRollout(t, testkit.CodexRolloutSpec{
		ThreadID:  dupID,
		Cwd:       ws,
		Timestamp: time.Date(2026, 10, 18, 10, 0, 0, 0, time.UTC),
		Records:   []testkit.CodexRecord{testkit.CodexUserMessage(h.clock.Now(), "day 1 copy")},
	})
	rDay2 := h.codexFx.WriteRollout(t, testkit.CodexRolloutSpec{
		ThreadID:  dupID,
		Cwd:       ws,
		Timestamp: time.Date(2026, 10, 19, 10, 0, 0, 0, time.UTC),
		Records:   []testkit.CodexRecord{testkit.CodexUserMessage(h.clock.Now(), "day 2 duplicate copy")},
	})

	ref1, err := h.catalog.Refresh(ctx)
	if err != nil {
		t.Fatalf("Refresh collision: %v", err)
	}
	if ref1.Conflicts == 0 {
		t.Fatalf("expected duplicate collision conflict recorded, got %+v", ref1)
	}
	dupKey := fmt.Sprintf("session-rollout:%s:%s", dupID, dupID)
	if err := h.st.WithReadTx(ctx, func(rx *store.ReadTx) error {
		s, err := rx.GetSession(dupKey, false)
		if err != nil {
			return err
		}
		if s.WorkspaceResolutionKind != importer.WorkspaceResolutionUnavailable || s.MetadataState != importer.MetadataStatePartial {
			t.Fatalf("colliding session must lock Unavailable/Partial, got kind=%s meta=%s", s.WorkspaceResolutionKind, s.MetadataState)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}

	// Remove duplicate file -> clean Refresh round recovers cleanly!
	if err := os.Remove(rDay2.AbsPath); err != nil {
		t.Fatalf("remove day2 duplicate: %v", err)
	}
	if _, err := h.catalog.Refresh(ctx); err != nil {
		t.Fatalf("Refresh recovery: %v", err)
	}
	if err := h.st.WithReadTx(ctx, func(rx *store.ReadTx) error {
		s, err := rx.GetSession(dupKey, false)
		if err != nil {
			return err
		}
		if s.WorkspaceResolutionKind == importer.WorkspaceResolutionUnavailable || s.MetadataState != importer.MetadataStateIndexed {
			t.Fatalf("clean Refresh failed to recover colliding session: kind=%s meta=%s", s.WorkspaceResolutionKind, s.MetadataState)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}

	// 2. Import rDay1, then truncate/replace it with a smaller file -> rotates source_revision and marks source_replaced!
	obs, err := h.catalog.ObserveSource(ctx, importer.ObserveSourceReq{
		HostKind:       adapter.HostCodex,
		SessionID:      dupID,
		TranscriptPath: rDay1.AbsPath,
		Cwd:            ws,
	})
	if err != nil {
		t.Fatalf("ObserveSource rDay1: %v", err)
	}
	if _, err := h.worker.ProcessQueuedOnce(ctx, 4); err != nil {
		t.Fatalf("ProcessQueuedOnce rDay1: %v", err)
	}
	var oldRev string
	_ = h.st.WithReadTx(ctx, func(rx *store.ReadTx) error {
		if s, err := rx.GetSession(obs.SourceKey, false); err == nil {
			oldRev = s.SourceRevision
		}
		return nil
	})

	// Replace with a smaller file (header only, truncated body).
	_ = h.codexFx.WriteRollout(t, testkit.CodexRolloutSpec{
		ThreadID:  dupID,
		Cwd:       ws,
		Timestamp: time.Date(2026, 10, 18, 10, 0, 0, 0, time.UTC),
		Records:   nil,
	})
	if _, err := h.catalog.Refresh(ctx); err != nil {
		t.Fatalf("Refresh after truncation: %v", err)
	}
	if err := h.st.WithReadTx(ctx, func(rx *store.ReadTx) error {
		s, err := rx.GetSession(obs.SourceKey, false)
		if err != nil {
			return err
		}
		if s.SourceRevision == oldRev || s.BodyState != importer.BodyStateSourceReplaced {
			t.Fatalf("truncated transcript must rotate source_revision and mark source_replaced: oldRev=%q newRev=%q body=%q",
				oldRev, s.SourceRevision, s.BodyState)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}
