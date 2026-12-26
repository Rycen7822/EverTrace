//go:build linux

package ingest_test

import (
	"context"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"evertrace/core/model"
	"evertrace/hosts/adapter"
	"evertrace/hosts/adapter/pi"
	"evertrace/hosts/importer"
	"evertrace/hosts/repo"
	"evertrace/storage/store"
	"evertrace/tests/testkit"
)

func TestPiSameDirForkVsCrossDirSubagentAndForkPrefixDedup(t *testing.T) {
	repo.ResetTrustCaches()
	h := newImportHarness(t)
	ctx := context.Background()

	wsRepo := testkit.InitGitRepo(t, filepath.Join(h.env.Root, "pi-fork-repo"))
	wsRepo.CommitFile(t, "lib.go", []byte("package lib\n"), "init")
	h.piFx.WriteTrustJSON(t, map[string]*bool{wsRepo.Dir: testkit.BoolPtr(true)})

	t0 := h.clock.Now()
	parentRec1 := testkit.PiUserMessage("ent-parent-1", t0, "Parent turn 1")
	parentRec2 := testkit.PiAssistantMessage("ent-parent-2", t0.Add(time.Second), "Parent reply 1")
	parent := h.piFx.WriteSession(t, testkit.PiSessionSpec{
		Cwd:       wsRepo.Dir,
		Timestamp: t0,
		Records:   []testkit.PiRecord{parentRec1, parentRec2},
	})

	forkChild := h.piFx.WriteForkSession(t, parent, testkit.PiSessionSpec{
		Cwd:       wsRepo.Dir,
		Timestamp: t0.Add(2 * time.Second),
		Records: []testkit.PiRecord{
			parentRec1,
			parentRec2,
			testkit.PiUserMessage("ent-fork-3", t0.Add(3*time.Second), "Fork unique turn"),
		},
	})

	subagentDir := filepath.Join(h.piFx.AgentDir, "subagent", "agents", "worker1", "sessions")
	subagentChild := h.piFx.WriteSubagentSession(t, parent, subagentDir, testkit.PiSessionSpec{
		Cwd:       wsRepo.Dir,
		Timestamp: t0.Add(4 * time.Second),
		Records: []testkit.PiRecord{
			testkit.PiUserMessage("ent-sub-1", t0.Add(4*time.Second), "Subagent work"),
		},
	})

	h.setRoots([]importer.CatalogRoot{
		{HostKind: adapter.HostPi, RootPath: h.piFx.SessionsDir, State: importer.RootStateReady},
		{HostKind: adapter.HostPi, RootPath: subagentDir, State: importer.RootStateReady},
	})

	if _, err := h.catalog.Refresh(ctx); err != nil {
		t.Fatalf("CatalogService.Refresh: %v", err)
	}

	var parentKey, forkKey string
	if err := h.st.WithReadTx(ctx, func(rx *store.ReadTx) error {
		page, err := rx.ListSourceCatalog(store.SourceCatalogQuery{IncludeSubagents: false, Limit: 32})
		if err != nil {
			return err
		}
		for _, s := range page.Items {
			switch s.SessionID {
			case parent.SessionID:
				parentKey = s.SourceKey
				if s.IsSubagent {
					t.Fatalf("parent session wrongly marked IsSubagent=true")
				}
			case forkChild.SessionID:
				forkKey = s.SourceKey
				if s.IsSubagent {
					t.Fatalf("CA-#3 VIOLATION: same-dir Pi /fork session wrongly marked IsSubagent=true!")
				}
			case subagentChild.SessionID:
				t.Fatalf("cross-dir Pi subagent leaked into default catalog")
			}
		}

		allPage, err := rx.ListSourceCatalog(store.SourceCatalogQuery{IncludeSubagents: true, Limit: 32})
		if err != nil {
			return err
		}
		sawSub := false
		for _, s := range allPage.Items {
			if s.SessionID == subagentChild.SessionID && s.IsSubagent {
				sawSub = true
			}
		}
		if !sawSub {
			t.Fatalf("cross-dir Pi subagent not marked IsSubagent=true")
		}
		return nil
	}); err != nil {
		t.Fatalf("verify fork vs subagent catalog: %v", err)
	}
	if parentKey == "" || forkKey == "" {
		t.Fatalf("missing parentKey=%q or forkKey=%q", parentKey, forkKey)
	}

	if _, err := h.admin.QueueImport(ctx, model.NewRequestID().String(), []string{parentKey}); err != nil {
		t.Fatalf("queue parent: %v", err)
	}
	if _, err := h.worker.ProcessQueuedOnce(ctx, 4); err != nil {
		t.Fatalf("import parent: %v", err)
	}
	if _, err := h.admin.QueueImport(ctx, model.NewRequestID().String(), []string{forkKey}); err != nil {
		t.Fatalf("queue fork: %v", err)
	}
	if _, err := h.worker.ProcessQueuedOnce(ctx, 4); err != nil {
		t.Fatalf("import fork: %v", err)
	}

	if err := h.st.WithReadTx(ctx, func(rx *store.ReadTx) error {
		sf, err := rx.GetSession(forkKey, false)
		if err != nil {
			return err
		}
		if sf.BodyState != importer.BodyStateImported {
			t.Fatalf("fork child body_state=%q want imported", sf.BodyState)
		}
		recs, _, err := rx.ListSourceArchiveRecords(store.SourceArchiveRecordsQuery{
			SourceInstanceID: *sf.SourceInstanceID,
			SourceRevision:   sf.SourceRevision,
			Limit:            32,
		})
		if err != nil {
			return err
		}
		var sawUnique, sawParentDup bool
		for _, r := range recs {
			if r.SurfaceText != nil && strings.Contains(*r.SurfaceText, "Fork unique turn") {
				sawUnique = true
			}
			if r.SurfaceText != nil && strings.Contains(*r.SurfaceText, "Parent turn 1") {
				sawParentDup = true
			}
		}
		if !sawUnique || sawParentDup {
			t.Fatalf("Pi fork_prefix_dedup mismatch: sawUnique=%v sawParentDup=%v count=%d", sawUnique, sawParentDup, len(recs))
		}
		return nil
	}); err != nil {
		t.Fatalf("verify fork dedup records: %v", err)
	}
}

func TestPiLazyTurn1PendingFreshSurvivesCatalogRefreshRace(t *testing.T) {
	repo.ResetTrustCaches()
	h := newImportHarness(t)
	ctx := context.Background()

	wsRepo := testkit.InitGitRepo(t, filepath.Join(h.env.Root, "pi-lazy-repo"))
	wsRepo.CommitFile(t, "a.go", []byte("package a\n"), "init")
	h.piFx.WriteTrustJSON(t, map[string]*bool{wsRepo.Dir: testkit.BoolPtr(true)})

	lazySID := testkit.NewLowerUUIDv7(t)
	encDir := testkit.EncodePiCwdDir(wsRepo.Dir)
	futureName := "2026-10-18T12-00-00-000Z_" + lazySID + ".jsonl"
	futurePath := filepath.Join(h.piFx.SessionsDir, encDir, futureName)

	res1, err := h.catalog.ObserveSource(ctx, importer.ObserveSourceReq{
		HostKind:       adapter.HostPi,
		SessionID:      lazySID,
		TranscriptPath: futurePath,
		Cwd:            wsRepo.Dir,
		AllowPending:   true,
	})
	if err != nil || res1.Status != importer.ObservePendingFresh {
		t.Fatalf("expected ObservePendingFresh for lazy Turn-1 Pi session, got (%+v, %v)", res1, err)
	}
	if h.catalog.PendingFreshCount() != 1 {
		t.Fatalf("expected PendingFreshCount=1, got %d", h.catalog.PendingFreshCount())
	}

	if _, err := h.catalog.Refresh(ctx); err != nil {
		t.Fatalf("mid-Turn-1 Refresh: %v", err)
	}
	if h.catalog.PendingFreshCount() != 1 {
		t.Fatalf("mid-Turn-1 Refresh wiped PendingFresh registration: count=%d", h.catalog.PendingFreshCount())
	}

	ts := time.Date(2026, 10, 18, 12, 0, 0, 0, time.UTC)
	written := h.piFx.WriteSession(t, testkit.PiSessionSpec{
		SessionID:     lazySID,
		Timestamp:     ts,
		Cwd:           wsRepo.Dir,
		EncodedCwdDir: encDir,
		Records: []testkit.PiRecord{
			testkit.PiUserMessage("turn-1-u", ts, "Lazy Turn-1 user prompt must be imported!"),
			testkit.PiAssistantMessage("turn-1-a", ts.Add(time.Second), "Lazy Turn-1 assistant answer"),
		},
	})
	if written.AbsPath != futurePath {
		t.Fatalf("fixture path %q != expected %q", written.AbsPath, futurePath)
	}

	res2, err := h.catalog.ObserveSource(ctx, importer.ObserveSourceReq{
		HostKind:       adapter.HostPi,
		SessionID:      lazySID,
		TranscriptPath: futurePath,
		Cwd:            wsRepo.Dir,
		AllowPending:   false,
	})
	if err != nil || res2.Status != importer.ObserveTracked || !res2.Queued {
		t.Fatalf("Turn-1 materialization ObserveSource: (%+v, %v)", res2, err)
	}

	if _, err := h.worker.ProcessQueuedOnce(ctx, 4); err != nil {
		t.Fatalf("ProcessQueuedOnce lazy Turn-1: %v", err)
	}
	if err := h.st.WithReadTx(ctx, func(rx *store.ReadTx) error {
		s, err := rx.GetSession(res2.SourceKey, false)
		if err != nil {
			return err
		}
		meta := decodeMeta(s.MetadataJSON)
		if meta.ProspectiveOrigin == nil || meta.ProspectiveOrigin.RecordStart == nil || *meta.ProspectiveOrigin.RecordStart != 0 {
			t.Fatalf("lazy fresh session must have record_start=0, got %+v", meta.ProspectiveOrigin)
		}
		recs, _, err := rx.ListSourceArchiveRecords(store.SourceArchiveRecordsQuery{
			SourceInstanceID: *s.SourceInstanceID,
			SourceRevision:   s.SourceRevision,
			Limit:            32,
		})
		if err != nil {
			return err
		}
		foundTurn1 := false
		for _, r := range recs {
			if r.SurfaceText != nil && strings.Contains(*r.SurfaceText, "Lazy Turn-1 user prompt must be imported!") {
				foundTurn1 = true
			}
		}
		if !foundTurn1 {
			t.Fatalf("lazy Turn-1 user prompt was dropped! imported recs=%d", len(recs))
		}
		return nil
	}); err != nil {
		t.Fatalf("verify Turn-1 records: %v", err)
	}
}

func TestPiTrustJSONUntrustedShortCircuitExactCWDAndProtectBeforeParseInventory(t *testing.T) {
	repo.ResetTrustCaches()
	h := newImportHarness(t)
	ctx := context.Background()

	wsRepo := testkit.InitGitRepo(t, filepath.Join(h.env.Root, "pi-inv-repo"))
	wsRepo.CommitFile(t, "main.go", []byte("package main\n"), "init")
	untrustedSub := filepath.Join(wsRepo.Dir, "untrusted-sub")
	trustedSub := filepath.Join(wsRepo.Dir, "trusted-sub")
	testkit.Mkdir700(t, untrustedSub)
	testkit.Mkdir700(t, trustedSub)

	if ev := repo.ReadPiRepositoryTrustAt(ctx, h.piFx.AgentDir, wsRepo.Dir); ev.State == model.TrustTrusted {
		t.Fatalf("absent Pi trust.json must fail-closed, got %+v", ev)
	}

	h.piFx.WriteTrustJSON(t, map[string]*bool{
		wsRepo.Dir:   testkit.BoolPtr(true),
		untrustedSub: testkit.BoolPtr(false),
		trustedSub:   nil,
	})

	testkit.WriteFile600(t, filepath.Join(untrustedSub, ".pi", "settings.json"), []byte(`{invalid-json`))
	testkit.WriteFile600(t, filepath.Join(wsRepo.Dir, ".pi", "settings.json"), []byte(`{invalid-json`))
	testkit.WriteFile600(t, filepath.Join(untrustedSub, ".pi", "skills", "blocked", "SKILL.md"), []byte("---\nname: blocked\n---\n"))
	testkit.WriteFile600(t, filepath.Join(untrustedSub, "CLAUDE.md"), []byte("Safe project doc\n"))

	piAd := pi.New()
	untrustedPlan, err := piAd.PlanInventory(ctx, adapter.InventoryPlanReq{
		HostKind:      adapter.HostPi,
		HomeDir:       h.env.HomeDir,
		HostConfigDir: h.piFx.AgentDir,
		WorktreeRoot:  wsRepo.Dir,
		Cwd:           untrustedSub,
		TrustEvidence: model.TrustEvidence{State: model.TrustTrusted},
	}, &adapter.PlanBudget{MaxItems: 128, Deadline: time.Now().Add(5 * time.Second)})
	if err != nil {
		t.Fatalf("untrusted subdir must short-circuit before malformed .pi/settings.json: err=%v", err)
	}
	sawClaudeMD := false
	for _, asset := range untrustedPlan.Assets {
		full := filepath.Join(asset.RootDir, asset.RelPath)
		if asset.Scope != "global" && (strings.Contains(full, "/.pi/") || strings.Contains(full, "/.agents/")) {
			t.Fatalf("untrusted subdir leaked repo .pi/.agents asset: %+v", asset)
		}
		if strings.HasSuffix(full, "CLAUDE.md") {
			sawClaudeMD = true
		}
	}
	if !sawClaudeMD {
		t.Fatalf("untrusted subdir should retain CLAUDE.md while excluding .pi/: %+v", untrustedPlan.Assets)
	}

	canary := "CANARY_SKILL_API_KEY_887766554433"
	scanner := testkit.NewCanaryScanner(canary)
	testkit.WriteFile600(t, filepath.Join(trustedSub, ".pi", "settings.json"), []byte(`{"skills":["skills"]}`))
	testkit.WriteFile600(t, filepath.Join(trustedSub, ".pi", "skills", "deploy", "SKILL.md"),
		[]byte("---\nname: deploy\ndescription: uses api_key="+canary+"\n---\nRun deploy.\n"))

	scanRes, err := h.inventory.ScanQuantum(ctx, importer.InventoryScanReq{
		JobID:              model.NewJobID().String(),
		HostKind:           adapter.HostPi,
		RepositoryID:       model.NewRepositoryID().String(),
		RepositoryRevision: 1,
		WorktreeID:         model.NewWorktreeID().String(),
		WorktreeRoot:       wsRepo.Dir,
		Cwd:                trustedSub,
		HomeDir:            h.env.HomeDir,
		HostConfigDir:      h.piFx.AgentDir,
		TrustEvidence:      model.TrustEvidence{State: model.TrustTrusted},
	})
	if err != nil {
		t.Fatalf("InventoryService.ScanQuantum on trustedSub: %v", err)
	}
	if len(scanRes.Signatures) == 0 {
		t.Fatalf("expected scanned skill signatures in trustedSub")
	}
	scanner.AssertNoLeaksInDir(t, h.env.DataDir)
}
