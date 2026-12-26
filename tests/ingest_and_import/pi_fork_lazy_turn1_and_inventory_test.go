//go:build linux

package ingest_and_import_test

import (
	"context"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"evertrace/internal/adapter"
	"evertrace/internal/adapter/pi"
	"evertrace/internal/importer"
	"evertrace/internal/model"
	"evertrace/internal/repo"
	"evertrace/internal/store"
	"evertrace/internal/testkit"
)

func TestPiSameDirForkVsCrossDirSubagentAndForkPrefixDedup(t *testing.T) {
	repo.ResetTrustCaches()
	h := newImportHarness(t)
	ctx := context.Background()

	wsRepo := testkit.InitGitRepo(t, filepath.Join(h.env.Root, "pi-fork-repo"))
	wsRepo.CommitFile(t, "lib.go", []byte("package lib\n"), "init")
	h.piFx.WriteTrustJSON(t, map[string]*bool{wsRepo.Dir: testkit.BoolPtr(true)})

	// 1. Write parent Pi session with 2 entries.
	t0 := h.clock.Now()
	parentRec1 := testkit.PiUserMessage("ent-parent-1", t0, "Parent turn 1")
	parentRec2 := testkit.PiAssistantMessage("ent-parent-2", t0.Add(time.Second), "Parent reply 1")
	parent := h.piFx.WriteSession(t, testkit.PiSessionSpec{
		Cwd:       wsRepo.Dir,
		Timestamp: t0,
		Records:   []testkit.PiRecord{parentRec1, parentRec2},
	})

	// 2. Write same-dir `/fork` session (`is_subagent=false`) inheriting parentRec1+parentRec2 + adding fork-only entry!
	forkChild := h.piFx.WriteForkSession(t, parent, testkit.PiSessionSpec{
		Cwd:       wsRepo.Dir,
		Timestamp: t0.Add(2 * time.Second),
		Records: []testkit.PiRecord{
			parentRec1,
			parentRec2,
			testkit.PiUserMessage("ent-fork-3", t0.Add(3*time.Second), "Fork unique turn"),
		},
	})

	// 3. Write cross-dir subagent session (`is_subagent=true`) in a separate subagent root.
	subagentDir := filepath.Join(h.piFx.AgentDir, "subagent", "agents", "worker1", "sessions")
	subagentChild := h.piFx.WriteSubagentSession(t, parent, subagentDir, testkit.PiSessionSpec{
		Cwd:       wsRepo.Dir,
		Timestamp: t0.Add(4 * time.Second),
		Records: []testkit.PiRecord{
			testkit.PiUserMessage("ent-sub-1", t0.Add(4*time.Second), "Subagent work"),
		},
	})

	// Register subagentDir alongside standard Pi sessions dir.
	h.setRoots([]importer.CatalogRoot{
		{HostKind: adapter.HostPi, RootPath: h.piFx.SessionsDir, State: importer.RootStateReady},
		{HostKind: adapter.HostPi, RootPath: subagentDir, State: importer.RootStateReady},
	})

	if _, err := h.catalog.Refresh(ctx); err != nil {
		t.Fatalf("CatalogService.Refresh: %v", err)
	}

	var parentKey, forkKey string
	if err := h.st.WithReadTx(ctx, func(rx *store.ReadTx) error {
		// Default catalog (`IncludeSubagents: false`) MUST show parent AND same-dir `/fork`,
		// and MUST hide cross-dir subagent!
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

		// With IncludeSubagents=true, cross-dir subagent IS marked IsSubagent=true!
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

	// Import parent first, then forkChild -> fork_prefix_dedup skips already-imported parent entries!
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
		// Should contain ONLY the fork-unique turn (header + parentRec1 + parentRec2 deduplicated via PiForkPrefixCache)!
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

	// Compute the future Pi JSONL path BEFORE the file exists on disk (Pi SessionStart fires lazily!).
	lazySID := testkit.NewLowerUUIDv7(t)
	encDir := testkit.EncodePiCwdDir(wsRepo.Dir)
	futureName := "2026-10-18T12-00-00-000Z_" + lazySID + ".jsonl"
	futurePath := filepath.Join(h.piFx.SessionsDir, encDir, futureName)

	// 1. SessionStart hook calls ObserveSource(AllowPending=true) BEFORE file exists on disk.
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

	// 2. Mid-Turn-1 catalog Refresh race occurs BEFORE file lands -> MUST NOT erase pending fresh registration!
	if _, err := h.catalog.Refresh(ctx); err != nil {
		t.Fatalf("mid-Turn-1 Refresh: %v", err)
	}
	if h.catalog.PendingFreshCount() != 1 {
		t.Fatalf("mid-Turn-1 Refresh wiped PendingFresh registration: count=%d", h.catalog.PendingFreshCount())
	}

	// 3. Turn 1 now materializes the JSONL file on disk, and message_start invokes ObserveSource.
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

	// Verify prospective_origin.record_start == 0 (imported Turn 1 from byte 0, NOT skipped at observed_end!).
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

	// 1. Absent trust.json MUST fail-closed (TrustUnknown / not trusted).
	if ev := repo.ReadPiRepositoryTrustAt(ctx, h.piFx.AgentDir, wsRepo.Dir); ev.State == model.TrustTrusted {
		t.Fatalf("absent Pi trust.json must fail-closed, got %+v", ev)
	}

	// 2. Write trust.json: repo=true, untrusted-sub=false, trusted-sub=null (inherits repo=true).
	h.piFx.WriteTrustJSON(t, map[string]*bool{
		wsRepo.Dir:   testkit.BoolPtr(true),
		untrustedSub: testkit.BoolPtr(false),
		trustedSub:   nil,
	})

	// Plant DELIBERATELY MALFORMED `.pi/settings.json` in BOTH untrusted-sub AND ancestor repo!
	testkit.WriteFile600(t, filepath.Join(untrustedSub, ".pi", "settings.json"), []byte(`{invalid-json`))
	testkit.WriteFile600(t, filepath.Join(wsRepo.Dir, ".pi", "settings.json"), []byte(`{invalid-json`))
	testkit.WriteFile600(t, filepath.Join(untrustedSub, ".pi", "skills", "blocked", "SKILL.md"), []byte("---\nname: blocked\n---\n"))
	testkit.WriteFile600(t, filepath.Join(untrustedSub, "CLAUDE.md"), []byte("Safe project doc\n"))

	// Untrusted subdir PlanInventory MUST short-circuit BEFORE parsing malformed `.pi/settings.json`,
	// omit `.pi/` and `.agents/`, and preserve `CLAUDE.md`!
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

	// 3. Trusted subdir (inherits `null` -> repo=true) scans ONLY exact `<cwd>/.pi/` (ignores malformed ancestor `<repo>/.pi/`),
	//    and InventoryService redacts secret canary BEFORE frontmatter parsing!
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
	// Protect-before-parse invariant: ZERO raw canary bytes anywhere in env.DataDir (SQLite DB)!
	scanner.AssertNoLeaksInDir(t, h.env.DataDir)
}
