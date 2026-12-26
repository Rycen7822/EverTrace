//go:build linux

package ingest_test

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"

	"evertrace/core/config"
	"evertrace/core/model"
	"evertrace/core/security"
	"evertrace/hosts/adapter"
	"evertrace/hosts/adapter/agy"
	"evertrace/hosts/adapter/codex"
	"evertrace/hosts/adapter/pi"
	"evertrace/hosts/importer"
	"evertrace/hosts/ingest"
	"evertrace/hosts/repo"
	"evertrace/storage/store"
	"evertrace/tests/memtest"
	"evertrace/tests/testkit"
)

func TestMultiHostCatalogSyncImportAndExplicitUntrustedVsDefaultTrustUnlisted(t *testing.T) {
	repo.ResetTrustCaches()
	env := testkit.NewEnv(t)
	codexFx := testkit.NewCodexFixtureRoot(t, env.HomeDir)
	piFx := testkit.NewPiFixtureRoot(t, env.HomeDir)
	agyFx := testkit.NewAgyFixtureRoot(t, env.HomeDir)

	key, err := security.LoadOrCreateDeviceKey(env.KeysDir)
	if err != nil {
		t.Fatalf("LoadOrCreateDeviceKey: %v", err)
	}
	st := memtest.OpenWriter(t, env.DataDir)
	codexAd, piAd, agyAd := codex.New(), pi.New(), agy.New()
	t.Cleanup(func() {
		_ = codexAd.Close()
		_ = agyAd.Close()
	})

	clk := testkit.NewFakeClock(time.Date(2026, 10, 18, 12, 0, 0, 0, time.UTC))
	deps := &importer.Dependencies{
		Store:     st,
		DeviceKey: key,
		Ingest:    ingest.NewService(st, key, ingest.WithClock(clk.Now)),
		Authority: repo.NewCurrentConfigAuthority(codexFx.CodexHome, piFx.AgentDir, agyFx.ConfigDir),
		GitProbe:  repo.DefaultGitProbe{},
		Policy:    config.DefaultConfig().SessionImport,
		Adapters: map[adapter.HostKind]adapter.HostAdapter{
			adapter.HostCodex: codexAd,
			adapter.HostPi:    piAd,
			adapter.HostAgy:   agyAd,
		},
		RootsProvider: func() []importer.CatalogRoot {
			return []importer.CatalogRoot{
				{HostKind: adapter.HostCodex, RootPath: codexFx.SessionsDir, State: importer.RootStateReady},
				{HostKind: adapter.HostPi, RootPath: piFx.SessionsDir, State: importer.RootStateReady},
				{HostKind: adapter.HostAgy, RootPath: agyFx.BrainDir, State: importer.RootStateReady},
			}
		},
		Clock:   clk.Now,
		HomeDir: env.HomeDir,
	}
	catalog := importer.NewCatalogService(deps)
	worker := importer.NewImportWorker(deps)
	admin := importer.NewAdmin(deps)
	ctx := context.Background()

	unlistedRepo := testkit.InitGitRepo(t, filepath.Join(env.Root, "unlisted-repo"))
	unlistedSHA := unlistedRepo.CommitFile(t, "main.go", []byte("package main\n"), "init")
	untrustedRepo := testkit.InitGitRepo(t, filepath.Join(env.Root, "untrusted-repo"))
	untrustedRepo.CommitFile(t, "secret.txt", []byte("do not import\n"), "init")

	memtest.WriteCodexTrustConfig(t, codexFx.CodexHome, map[string]string{untrustedRepo.Dir: "untrusted"})
	piFx.WriteTrustJSON(t, map[string]*bool{unlistedRepo.Dir: testkit.BoolPtr(true)})

	codexTrusted := codexFx.WriteRollout(t, testkit.CodexRolloutSpec{
		Cwd:       unlistedRepo.Dir,
		Timestamp: clk.Now(),
		Git:       &testkit.CodexGitMeta{CommitHash: unlistedSHA, Branch: "main"},
		Records: []testkit.CodexRecord{
			testkit.CodexUserMessage(clk.Now(), "Implement Codex feature"),
			testkit.CodexAgentMessage(clk.Now().Add(time.Second), "Codex feature ready"),
		},
	})
	codexUntrusted := codexFx.WriteRollout(t, testkit.CodexRolloutSpec{
		Cwd:       untrustedRepo.Dir,
		Timestamp: clk.Now().Add(2 * time.Second),
		Records:   []testkit.CodexRecord{testkit.CodexUserMessage(clk.Now(), "Must never be imported")},
	})
	codexSubagent := codexFx.WriteRollout(t, testkit.CodexRolloutSpec{
		Cwd:       unlistedRepo.Dir,
		Timestamp: clk.Now().Add(3 * time.Second),
		Records:   []testkit.CodexRecord{testkit.CodexUserMessage(clk.Now(), "Subagent thread")},
	})
	codexFx.WriteStateDB(t, []testkit.CodexStateThreadRow{
		{ID: codexSubagent.ThreadID, Title: "Helper", AgentNickname: "helper", AgentRole: "worker", ThreadSource: "subagent"},
	})

	piSess := piFx.WriteSession(t, testkit.PiSessionSpec{
		Cwd:       unlistedRepo.Dir,
		Timestamp: clk.Now().Add(4 * time.Second),
		Records: []testkit.PiRecord{
			testkit.PiUserMessage("pi-1", clk.Now().Add(4*time.Second), "Implement Pi feature"),
			testkit.PiAssistantMessage("pi-2", clk.Now().Add(5*time.Second), "Pi feature ready"),
		},
	})

	agySess := agyFx.WriteTranscript(t, testkit.AgyTranscriptSpec{
		CreatedAt: clk.Now().Add(6 * time.Second),
		Records: []testkit.AgyRecord{
			testkit.AgyUserInput(0, clk.Now().Add(6*time.Second), "Implement AGY feature"),
			testkit.AgyRawLine(`{"step_index":1,"type":"PLANNER_RESPONSE","created_at":"2026-10-18T12:00:07Z","content":"AGY feature ready"}`),
		},
	})
	agyFx.WriteSummariesDB(t, []testkit.AgySummaryRow{
		{ConversationID: agySess.ConversationID, WorkspaceURIs: []string{"file://" + unlistedRepo.Dir}, Title: "AGY Root"},
	}, true)

	stats, err := catalog.Refresh(ctx)
	if err != nil {
		t.Fatalf("CatalogService.Refresh: %v", err)
	}
	if stats.Scanned < 5 {
		t.Fatalf("expected >=5 scanned sessions across 3 hosts, got %+v", stats)
	}

	var trustedCodexKey, untrustedCodexKey, piKey, agyKey string
	if err := st.WithReadTx(ctx, func(rx *store.ReadTx) error {
		page, err := rx.ListSourceCatalog(store.SourceCatalogQuery{IncludeSubagents: false, Limit: 32})
		if err != nil {
			return err
		}
		for _, s := range page.Items {
			if s.SessionID == codexSubagent.ThreadID {
				t.Fatalf("Codex state_5.sqlite subagent leaked into default catalog")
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
		t.Fatalf("missing catalog keys: codex=%q untrusted=%q pi=%q agy=%q",
			trustedCodexKey, untrustedCodexKey, piKey, agyKey)
	}

	reqID := model.NewRequestID().String()
	qRes, err := admin.QueueImport(ctx, reqID, []string{trustedCodexKey, piKey, agyKey, untrustedCodexKey})
	if err != nil {
		t.Fatalf("Admin.QueueImport: %v", err)
	}
	if len(qRes.Changed) != 3 || len(qRes.Unavailable) != 1 || qRes.Unavailable[0] != untrustedCodexKey {
		t.Fatalf("Admin.QueueImport mismatch: %+v", qRes)
	}
	qReplay, err := admin.QueueImport(ctx, reqID, []string{trustedCodexKey, piKey, agyKey, untrustedCodexKey})
	if err != nil || !qReplay.Replayed || len(qReplay.Changed) != 3 {
		t.Fatalf("Admin.QueueImport replay mismatch: %+v err=%v", qReplay, err)
	}

	if _, err := worker.ProcessQueuedOnce(ctx, 8); err != nil {
		t.Fatalf("ProcessQueuedOnce: %v", err)
	}

	if err := st.WithReadTx(ctx, func(rx *store.ReadTx) error {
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
		su, err := rx.GetSession(untrustedCodexKey, false)
		if err != nil || su.BodyState != importer.BodyStateBlockedUntrusted {
			t.Fatalf("untrusted session state=%+v err=%v", su, err)
		}
		return nil
	}); err != nil {
		t.Fatalf("verify post-import records: %v", err)
	}

	if entries, err := os.ReadDir(env.CasDir); err == nil && len(entries) != 0 {
		t.Fatalf("ExternalIndexed mode must write 0 CAS files, found %d", len(entries))
	}

	memtest.WriteCodexTrustConfig(t, codexFx.CodexHome, map[string]string{untrustedRepo.Dir: "trusted"})
	if _, err := catalog.Refresh(ctx); err != nil {
		t.Fatalf("Refresh after re-trust: %v", err)
	}
	if err := st.WithReadTx(ctx, func(rx *store.ReadTx) error {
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
