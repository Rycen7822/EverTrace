package importer

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"evertrace/internal/adapter"
	"evertrace/internal/adapter/agy"
	"evertrace/internal/adapter/codex"
	"evertrace/internal/adapter/pi"
	"evertrace/internal/config"
	"evertrace/internal/ingest"
	"evertrace/internal/model"
	"evertrace/internal/repo"
	"evertrace/internal/security"
	"evertrace/internal/store"

	"github.com/ncruces/go-sqlite3"
)

type testHarness struct {
	baseDir     string
	homeDir     string
	dataDir     string
	codexHome   string
	codexRoot   string
	piAgentDir  string
	piRoot      string
	agyAppDir   string
	agyRoot     string
	store       *store.Store
	key         *security.DeviceKey
	ingestSvc   *ingest.Service
	deps        *Dependencies
	catalog     *CatalogService
	worker      *ImportWorker
	admin       *Admin
	inventory   *InventoryService
	clockMu     sync.Mutex
	now         time.Time
	rootsMu     sync.Mutex
	roots       []CatalogRoot
	codexAd     *codex.Adapter
	piAd        *pi.Adapter
	agyAd       *agy.Adapter
}

func newTestHarness(t *testing.T) *testHarness {
	t.Helper()
	base := t.TempDir()
	if err := os.Chmod(base, 0o700); err != nil {
		t.Fatalf("chmod base: %v", err)
	}
	home := filepath.Join(base, "home")
	dataDir := filepath.Join(base, "data")
	codexHome := filepath.Join(home, ".codex")
	codexRoot := filepath.Join(codexHome, "sessions")
	piAgent := filepath.Join(home, ".pi", "agent")
	piRoot := filepath.Join(piAgent, "sessions")
	agyApp := filepath.Join(home, ".gemini", "antigravity")
	agyRoot := filepath.Join(agyApp, "brain")

	for _, dir := range []string{home, dataDir, codexHome, codexRoot, piAgent, piRoot, agyApp, agyRoot, filepath.Join(home, ".gemini", "config")} {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatalf("mkdir %s: %v", dir, err)
		}
	}

	key, err := security.LoadOrCreateDeviceKey(filepath.Join(dataDir, "keys"))
	if err != nil {
		t.Fatalf("LoadOrCreateDeviceKey: %v", err)
	}
	st, err := store.Open(dataDir)
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}

	codexAd := codex.New()
	piAd := pi.New()
	agyAd := agy.New()
	t.Cleanup(func() {
		_ = codexAd.Close()
		_ = agyAd.Close()
		_ = st.Close()
	})

	h := &testHarness{
		baseDir:    base,
		homeDir:    home,
		dataDir:    dataDir,
		codexHome:  codexHome,
		codexRoot:  codexRoot,
		piAgentDir: piAgent,
		piRoot:     piRoot,
		agyAppDir:  agyApp,
		agyRoot:    agyRoot,
		store:      st,
		key:        key,
		codexAd:    codexAd,
		piAd:       piAd,
		agyAd:      agyAd,
		now:        time.Date(2026, 6, 1, 10, 0, 0, 0, time.UTC),
		roots: []CatalogRoot{
			{HostKind: adapter.HostCodex, RootPath: codexRoot, State: RootStateReady},
			{HostKind: adapter.HostPi, RootPath: piRoot, State: RootStateReady},
			{HostKind: adapter.HostAgy, RootPath: agyRoot, State: RootStateReady},
		},
	}

	clockFn := func() time.Time {
		h.clockMu.Lock()
		defer h.clockMu.Unlock()
		return h.now
	}

	h.ingestSvc = ingest.NewService(st, key, ingest.WithClock(clockFn))
	pol := config.DefaultConfig().SessionImport
	auth := repo.NewCurrentConfigAuthority(codexHome, piAgent, filepath.Join(home, ".gemini", "config"))

	h.deps = &Dependencies{
		Store:     st,
		DeviceKey: key,
		Ingest:    h.ingestSvc,
		Authority: auth,
		GitProbe:  repo.DefaultGitProbe{},
		Policy:    pol,
		Adapters: map[adapter.HostKind]adapter.HostAdapter{
			adapter.HostCodex: codexAd,
			adapter.HostPi:    piAd,
			adapter.HostAgy:   agyAd,
		},
		RootsProvider: func() []CatalogRoot {
			h.rootsMu.Lock()
			defer h.rootsMu.Unlock()
			out := make([]CatalogRoot, len(h.roots))
			copy(out, h.roots)
			return out
		},
		Clock:   clockFn,
		HomeDir: home,
	}

	h.catalog = NewCatalogService(h.deps)
	t.Cleanup(func() { _ = h.catalog.Close() })
	h.worker = NewImportWorker(h.deps)
	h.admin = NewAdmin(h.deps)
	h.inventory = NewInventoryService(h.deps)
	return h
}

func (h *testHarness) advanceClock(d time.Duration) {
	h.clockMu.Lock()
	h.now = h.now.Add(d)
	h.clockMu.Unlock()
}

func (h *testHarness) setRoots(roots []CatalogRoot) {
	h.rootsMu.Lock()
	h.roots = roots
	h.rootsMu.Unlock()
}

func writeCodexRollout(t *testing.T, sessionsRoot, dateDir, threadUUID, cwd string, extraPayload map[string]any, bodyLines ...string) string {
	t.Helper()
	dir := filepath.Join(sessionsRoot, dateDir)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatalf("mkdir %s: %v", dir, err)
	}
	payload := map[string]any{
		"id":  threadUUID,
		"cwd": cwd,
	}
	for k, v := range extraPayload {
		payload[k] = v
	}
	hdr := map[string]any{
		"timestamp": "2026-06-01T10:00:00Z",
		"type":      "session_meta",
		"payload":   payload,
	}
	hb, err := json.Marshal(hdr)
	if err != nil {
		t.Fatalf("marshal header: %v", err)
	}
	var sb strings.Builder
	sb.Write(hb)
	sb.WriteByte('\n')
	for _, l := range bodyLines {
		sb.WriteString(l)
		if !strings.HasSuffix(l, "\n") {
			sb.WriteByte('\n')
		}
	}
	fileName := fmt.Sprintf("rollout-2026-06-01T10-00-00-%s.jsonl", threadUUID)
	full := filepath.Join(dir, fileName)
	if err := os.WriteFile(full, []byte(sb.String()), 0o600); err != nil {
		t.Fatalf("write rollout: %v", err)
	}
	return full
}

func writePiTranscript(t *testing.T, piRoot, cwdDirName, sessionID, cwd, parentSession string, bodyLines ...string) string {
	t.Helper()
	dir := filepath.Join(piRoot, cwdDirName)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatalf("mkdir %s: %v", dir, err)
	}
	hdr := map[string]any{
		"type":      "session",
		"version":   3,
		"id":        sessionID,
		"timestamp": "2026-06-01T10:00:00Z",
		"cwd":       cwd,
	}
	if parentSession != "" {
		hdr["parentSession"] = parentSession
	}
	hb, err := json.Marshal(hdr)
	if err != nil {
		t.Fatalf("marshal pi header: %v", err)
	}
	var sb strings.Builder
	sb.Write(hb)
	sb.WriteByte('\n')
	for _, l := range bodyLines {
		sb.WriteString(l)
		if !strings.HasSuffix(l, "\n") {
			sb.WriteByte('\n')
		}
	}
	fileName := fmt.Sprintf("2026-06-01T10-00-00-000Z_%s.jsonl", sessionID)
	full := filepath.Join(dir, fileName)
	if err := os.WriteFile(full, []byte(sb.String()), 0o600); err != nil {
		t.Fatalf("write pi transcript: %v", err)
	}
	return full
}

func writeAgyTranscript(t *testing.T, brainRoot, convUUID string, lines ...string) string {
	t.Helper()
	dir := filepath.Join(brainRoot, convUUID, ".system_generated", "logs")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatalf("mkdir agy logs: %v", err)
	}
	var sb strings.Builder
	if len(lines) == 0 {
		sb.WriteString(`{"type":"USER_INPUT","step_index":0,"created_at":"2026-06-01T10:00:00Z","content":"hello agy"}` + "\n")
	} else {
		for _, l := range lines {
			sb.WriteString(l)
			if !strings.HasSuffix(l, "\n") {
				sb.WriteByte('\n')
			}
		}
	}
	full := filepath.Join(dir, "transcript.jsonl")
	if err := os.WriteFile(full, []byte(sb.String()), 0o600); err != nil {
		t.Fatalf("write agy transcript: %v", err)
	}
	return full
}

func runGitCmd(t *testing.T, dir string, args ...string) {
	t.Helper()
	cmd := exec.Command("git", args...)
	cmd.Dir = dir
	cmd.Env = []string{
		"HOME=" + dir,
		"GIT_AUTHOR_NAME=Test",
		"GIT_AUTHOR_EMAIL=test@example.com",
		"GIT_COMMITTER_NAME=Test",
		"GIT_COMMITTER_EMAIL=test@example.com",
		"PATH=/usr/bin:/bin",
	}
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("git %v failed: %v\n%s", args, err, string(out))
	}
}

func TestAutoTrackNonRepositoryAndPendingFreshSession(t *testing.T) {
	h := newTestHarness(t)
	ctx := context.Background()

	// 1. PendingFreshSession: file doesn't exist yet, sticky has_parent_session, 600s TTL, cap 64!
	wsNonGit := filepath.Join(h.homeDir, "plain-workspace")
	if err := os.MkdirAll(wsNonGit, 0o700); err != nil {
		t.Fatalf("mkdir ws: %v", err)
	}

	// Register 66 absent sessions to test cap=64 LRU eviction.
	for i := 0; i < 66; i++ {
		sid := fmt.Sprintf("10000000-0000-4000-8000-%012d", i)
		p := filepath.Join(h.agyRoot, sid, ".system_generated", "logs", "transcript.jsonl")
		res, err := h.catalog.ObserveSource(ctx, ObserveSourceReq{
			HostKind:       adapter.HostAgy,
			SessionID:      sid,
			TranscriptPath: p,
			Cwd:            wsNonGit,
			AllowPending:   true,
		})
		if err != nil || res.Status != ObservePendingFresh {
			t.Fatalf("pending[%d] got (%+v, %v)", i, res, err)
		}
		h.advanceClock(1 * time.Second)
	}
	if cnt := h.catalog.PendingFreshCount(); cnt != MaxPendingFreshSessions {
		t.Fatalf("expected pending cap %d, got %d", MaxPendingFreshSessions, cnt)
	}

	// Sticky has_parent_session: true followed by false MUST stay true!
	stickyID := "20000000-0000-4000-8000-000000000001"
	stickyPath := filepath.Join(h.agyRoot, stickyID, ".system_generated", "logs", "transcript.jsonl")
	if _, err := h.catalog.ObserveSource(ctx, ObserveSourceReq{
		HostKind:         adapter.HostAgy,
		SessionID:        stickyID,
		TranscriptPath:   stickyPath,
		Cwd:              wsNonGit,
		HasParentSession: true,
		AllowPending:     true,
	}); err != nil {
		t.Fatalf("sticky 1: %v", err)
	}
	if _, err := h.catalog.ObserveSource(ctx, ObserveSourceReq{
		HostKind:         adapter.HostAgy,
		SessionID:        stickyID,
		TranscriptPath:   stickyPath,
		Cwd:              wsNonGit,
		HasParentSession: false, // later hook omits parent
		AllowPending:     true,
	}); err != nil {
		t.Fatalf("sticky 2: %v", err)
	}
	ent, ok := h.catalog.LookupPendingFresh(adapter.HostAgy, stickyID, stickyPath)
	if !ok || !ent.HasParentSession {
		t.Fatalf("expected sticky HasParentSession=true, got ok=%v ent=%+v", ok, ent)
	}

	// Now create the AGY file on disk and observe with HasParentSession=false -> MUST still be suppressed!
	writeAgyTranscript(t, h.agyRoot, stickyID)
	resSticky, err := h.catalog.ObserveSource(ctx, ObserveSourceReq{
		HostKind:         adapter.HostAgy,
		SessionID:        stickyID,
		TranscriptPath:   stickyPath,
		Cwd:              wsNonGit,
		HasParentSession: false,
	})
	if err != nil {
		t.Fatalf("observe sticky materialized: %v", err)
	}
	if resSticky.Status != ObservePassive || !resSticky.ObservedPassive {
		t.Fatalf("expected sticky child session to be suppressed passively, got %+v", resSticky)
	}

	// TTL expiry test: advance past 600s -> all remaining pending entries expire.
	h.advanceClock(PendingFreshTTL + time.Second)
	if cnt := h.catalog.PendingFreshCount(); cnt != 0 {
		t.Fatalf("expected 0 pending entries after 600s TTL, got %d", cnt)
	}

	// 2. Non-Git NonRepository auto-tracking from byte 0!
	threadID := "30000000-0000-4000-8000-000000000001"
	rollout := writeCodexRollout(t, h.codexRoot, "2026/06/01", threadID, wsNonGit, nil,
		`{"timestamp":"2026-06-01T10:00:01Z","type":"event_msg","payload":{"type":"user_message","message":"hello non-git workspace"}}`,
	)
	obsRes, err := h.catalog.ObserveSource(ctx, ObserveSourceReq{
		HostKind:       adapter.HostCodex,
		SessionID:      threadID,
		TranscriptPath: rollout,
		Cwd:            wsNonGit,
	})
	if err != nil {
		t.Fatalf("ObserveSource NonRepository failed: %v", err)
	}
	if obsRes.Status != ObserveTracked || obsRes.WorkspaceKind != WorkspaceResolutionNonRepository || !obsRes.Queued {
		t.Fatalf("expected tracked NonRepository + queued, got %+v", obsRes)
	}

	// Import it via ImportWorker and verify source_records + imported state!
	n, err := h.worker.ProcessQueuedOnce(ctx, 4)
	if err != nil || n != 1 {
		t.Fatalf("ProcessQueuedOnce got (%d, %v)", n, err)
	}
	if err := h.store.WithReadTx(ctx, func(rx *store.ReadTx) error {
		s, err := rx.GetSession(obsRes.SourceKey, false)
		if err != nil {
			return err
		}
		if s.BodyState != BodyStateImported || s.WorkspaceResolutionKind != WorkspaceResolutionNonRepository {
			t.Fatalf("unexpected session state: body=%s ws=%s", s.BodyState, s.WorkspaceResolutionKind)
		}
		recs, _, err := rx.ListSourceArchiveRecords(store.SourceArchiveRecordsQuery{
			SourceInstanceID: obsRes.SourceKey,
			SourceRevision:   s.SourceRevision,
			Limit:            10,
		})
		if err != nil {
			return err
		}
		if len(recs) == 0 {
			t.Fatalf("expected imported source_records for NonRepository session")
		}
		return nil
	}); err != nil {
		t.Fatalf("verify NonRepository import: %v", err)
	}
}

func TestSourceMissingReversibleDeletionAndRootKindFullyReadyGuard(t *testing.T) {
	h := newTestHarness(t)
	ctx := context.Background()

	ws := filepath.Join(h.homeDir, "ws-del")
	if err := os.MkdirAll(ws, 0o700); err != nil {
		t.Fatalf("mkdir ws: %v", err)
	}

	threadID := "40000000-0000-4000-8000-000000000001"
	msgLine := `{"timestamp":"2026-06-01T10:00:01Z","type":"event_msg","payload":{"type":"user_message","message":"remember this important memory"}}`
	rolloutPath := writeCodexRollout(t, h.codexRoot, "2026/06/01", threadID, ws, nil, msgLine)

	obsRes, err := h.catalog.ObserveSource(ctx, ObserveSourceReq{
		HostKind:       adapter.HostCodex,
		SessionID:      threadID,
		TranscriptPath: rolloutPath,
		Cwd:            ws,
	})
	if err != nil || obsRes.Status != ObserveTracked {
		t.Fatalf("ObserveSource: (%+v, %v)", obsRes, err)
	}
	if _, err := h.worker.ProcessQueuedOnce(ctx, 4); err != nil {
		t.Fatalf("ProcessQueuedOnce: %v", err)
	}

	// Seed L1 episode + semantic digest, L2 atom, and L3 procedure so we verify
	// source_missing preserves ALL extracted memories!
	epID := model.NewWorkEpisodeID().String()
	epRev := model.NewRevisionID().String()
	digID := model.NewSemanticDigestID().String()
	atomID := model.NewAtomID().String()
	atomRev := model.NewRevisionID().String()
	procID := model.NewProcedureID().String()
	procRev := model.NewRevisionID().String()
	nowUS := h.now.UnixMicro()
	if err := h.store.WithWriteTx(ctx, func(tx *store.Tx) error {
		if err := tx.UpsertWorkEpisode(store.WorkEpisode{
			RevisionID:      epRev,
			EpisodeID:       epID,
			IsCurrent:       true,
			TaskID:          model.NewTaskID().String(),
			WorkstreamID:    model.NewWorkstreamID().String(),
			LifecycleStatus: "closed",
			BoundaryStatus:  "complete",
			SourceWatermark: 100,
			OccurredAtUS:    nowUS,
			IngestedAtUS:    nowUS,
			PayloadJSON:     `{"summary":"preserved L1 episode"}`,
		}, threadID); err != nil {
			return err
		}
		if err := tx.UpsertSemanticDigest(store.SemanticDigest{
			SemanticDigestID: digID,
			EpisodeID:        &epID,
			SourceInstanceID: &obsRes.SourceKey,
			Status:           "complete",
			TriggerKind:      "episode_close",
			FromWatermark:    0,
			ToWatermark:      100,
			CreatedAtUS:      nowUS,
			OccurredAtUS:     nowUS,
			IngestedAtUS:     nowUS,
			PayloadJSON:      `{"text":"preserved L1 digest"}`,
		}); err != nil {
			return err
		}
		if err := tx.UpsertAtom(store.Atom{
			RevisionID:      atomRev,
			AtomID:          atomID,
			IsCurrent:       true,
			Kind:            "fact",
			ScopeKind:       "global",
			LifecycleStatus: "active",
			EpistemicStatus: "observed",
			Authority:       "user_explicit",
			Subject:         "policy",
			Predicate:       "keeps",
			Text:            "preserved L2 memory",
			CreatedAtUS:     nowUS,
			OccurredAtUS:    nowUS,
			IngestedAtUS:    nowUS,
			PayloadJSON:     "{}",
		}); err != nil {
			return err
		}
		return tx.UpsertProcedure(store.Procedure{
			RevisionID:       procRev,
			ProcedureID:      procID,
			IsCurrent:        true,
			ScopeKind:        "global",
			PublicationState: "active_stable",
			Title:            "preserved L3 procedure",
			Summary:          "must survive source_missing",
			CreatedAtUS:      nowUS,
			OccurredAtUS:     nowUS,
			IngestedAtUS:     nowUS,
			PayloadJSON:      "{}",
		})
	}); err != nil {
		t.Fatalf("seed L1/L2/L3 memories: %v", err)
	}

	// Delete the host transcript file from disk!
	if err := os.Remove(rolloutPath); err != nil {
		t.Fatalf("remove rollout: %v", err)
	}

	// 1. Anti-false-positive guard: add a second Codex root in RootStateUnavailable!
	//    rootKindFullyReady MUST return false -> ZERO sessions marked source_missing!
	unmountedRoot := filepath.Join(h.homeDir, ".codex-secondary", "sessions")
	h.setRoots([]CatalogRoot{
		{HostKind: adapter.HostCodex, RootPath: h.codexRoot, State: RootStateReady},
		{HostKind: adapter.HostCodex, RootPath: unmountedRoot, State: RootStateUnavailable},
	})
	stGuard, err := h.catalog.Refresh(ctx)
	if err != nil {
		t.Fatalf("Refresh with unavailable sibling root: %v", err)
	}
	if stGuard.MarkedMissing != 0 {
		t.Fatalf("rootKindFullyReady guard violated: marked %d missing while a root was unavailable", stGuard.MarkedMissing)
	}
	stActiveGuard, err := h.catalog.RefreshActive(ctx)
	if err != nil {
		t.Fatalf("RefreshActive with unavailable sibling root: %v", err)
	}
	if stActiveGuard.MarkedMissing != 0 {
		t.Fatalf("RefreshActive violated rootKindFullyReady guard: marked %d missing", stActiveGuard.MarkedMissing)
	}

	// 2. Restore single Ready root -> Refresh MUST mark source_missing=true!
	h.setRoots([]CatalogRoot{
		{HostKind: adapter.HostCodex, RootPath: h.codexRoot, State: RootStateReady},
	})
	stDel, err := h.catalog.Refresh(ctx)
	if err != nil {
		t.Fatalf("Refresh after file deletion: %v", err)
	}
	if stDel.MarkedMissing != 1 {
		t.Fatalf("expected MarkedMissing=1, got %+v", stDel)
	}

	// Verify session is hidden from catalog UI query (ListSourceCatalog) AND ALL L1/L2/L3 memories remain intact!
	if err := h.store.WithReadTx(ctx, func(rx *store.ReadTx) error {
		page, err := rx.ListSourceCatalog(store.SourceCatalogQuery{Limit: 10})
		if err != nil {
			return err
		}
		if len(page.Items) != 0 {
			t.Fatalf("expected deleted session hidden from ListSourceCatalog, got %d items", len(page.Items))
		}
		hidden, err := rx.GetSession(obsRes.SourceKey, true)
		if err != nil || !hidden.SourceMissing {
			t.Fatalf("expected source_missing=true in DB, got (%+v, %v)", hidden, err)
		}
		// Verify L1, L2, L3 memories survived 100%!
		epPage, err := rx.ListSessionEpisodes(store.SessionEpisodesQuery{SessionID: threadID, Limit: 10})
		if err != nil || len(epPage.Items) != 1 || len(epPage.Items[0].Digests) != 1 {
			t.Fatalf("L1 episode/digest lost on source_missing! (%+v, %v)", epPage, err)
		}
		if atom, err := rx.GetCurrentAtom(atomID); err != nil || atom.Text != "preserved L2 memory" {
			t.Fatalf("L2 atom lost on source_missing! (%+v, %v)", atom, err)
		}
		if proc, err := rx.GetCurrentProcedure(procID); err != nil || proc.Title != "preserved L3 procedure" {
			t.Fatalf("L3 procedure lost on source_missing! (%+v, %v)", proc, err)
		}
		return nil
	}); err != nil {
		t.Fatalf("verify deletion & memory preservation: %v", err)
	}

	// 3. File reappears on disk -> next Refresh automatically restores source_missing=false!
	writeCodexRollout(t, h.codexRoot, "2026/06/01", threadID, ws, nil, msgLine)
	stRestore, err := h.catalog.Refresh(ctx)
	if err != nil {
		t.Fatalf("Refresh after file reappearance: %v", err)
	}
	if stRestore.RestoredMissing != 1 {
		t.Fatalf("expected RestoredMissing=1, got %+v", stRestore)
	}
	if err := h.store.WithReadTx(ctx, func(rx *store.ReadTx) error {
		page, err := rx.ListSourceCatalog(store.SourceCatalogQuery{Limit: 10})
		if err != nil {
			return err
		}
		if len(page.Items) != 1 || page.Items[0].SourceMissing {
			t.Fatalf("expected restored session visible in catalog, got %+v", page.Items)
		}
		return nil
	}); err != nil {
		t.Fatalf("verify reappearance restore: %v", err)
	}

	// 4. Also verify RefreshActive deletion propagation when an active session vanishes!
	if err := os.Remove(rolloutPath); err != nil {
		t.Fatalf("remove rollout again: %v", err)
	}
	stActiveDel, err := h.catalog.RefreshActive(ctx)
	if err != nil {
		t.Fatalf("RefreshActive deletion: %v", err)
	}
	if stActiveDel.MarkedMissing != 1 {
		t.Fatalf("expected RefreshActive MarkedMissing=1, got %+v", stActiveDel)
	}
}

func TestCrossAdapterSubagentSuppression(t *testing.T) {
	h := newTestHarness(t)
	ctx := context.Background()

	ws := filepath.Join(h.homeDir, "ws-sub")
	if err := os.MkdirAll(ws, 0o700); err != nil {
		t.Fatalf("mkdir ws: %v", err)
	}

	// --- 1. Codex subagent via header AND via state_5.sqlite ---
	codexHdrSub := "50000000-0000-4000-8000-000000000001"
	pHdrSub := writeCodexRollout(t, h.codexRoot, "2026/06/01", codexHdrSub, ws, map[string]any{
		"parent_thread_id": "50000000-0000-4000-8000-000000000000",
	})
	res1, err := h.catalog.ObserveSource(ctx, ObserveSourceReq{
		HostKind:       adapter.HostCodex,
		SessionID:      codexHdrSub,
		TranscriptPath: pHdrSub,
		Cwd:            ws,
	})
	if err != nil || res1.Status != ObservePassive {
		t.Fatalf("expected Codex header subagent suppressed, got (%+v, %v)", res1, err)
	}

	// Create Codex state_5.sqlite marking second thread as subagent (header has NO subagent field!).
	codexDBSub := "50000000-0000-4000-8000-000000000002"
	stateDBPath := filepath.Join(h.codexHome, "state_5.sqlite")
	conn, err := sqlite3.Open(stateDBPath)
	if err != nil {
		t.Fatalf("open state_5.sqlite: %v", err)
	}
	if err := conn.Exec(`
		CREATE TABLE threads (id TEXT PRIMARY KEY, name TEXT, title TEXT, first_user_message TEXT, thread_source TEXT, source TEXT);
		INSERT INTO threads (id, name, title, first_user_message, thread_source, source)
		VALUES ('50000000-0000-4000-8000-000000000002', 'worker', 'subtask', 'hi', 'subagent', '{"subagent":true}');
	`); err != nil {
		t.Fatalf("seed state_5.sqlite: %v", err)
	}
	_ = conn.Close()
	_ = os.Chmod(stateDBPath, 0o600)

	pDBSub := writeCodexRollout(t, h.codexRoot, "2026/06/01", codexDBSub, ws, nil)
	res2, err := h.catalog.ObserveSource(ctx, ObserveSourceReq{
		HostKind:       adapter.HostCodex,
		SessionID:      codexDBSub,
		TranscriptPath: pDBSub,
		Cwd:            ws,
	})
	if err != nil || res2.Status != ObservePassive {
		t.Fatalf("expected Codex state_5.sqlite subagent suppressed, got (%+v, %v)", res2, err)
	}

	// --- 2. Pi: cross-directory parentSession (subagent) vs same-directory /fork (NOT subagent!) ---
	piParent := writePiTranscript(t, h.piRoot, "--ws-sub--", "pi-parent-1", ws, "",
		`{"type":"message","id":"m1","timestamp":"2026-06-01T10:00:01Z","message":{"role":"user","content":"root msg"}}`,
	)
	piFork := writePiTranscript(t, h.piRoot, "--ws-sub--", "pi-fork-1", ws, piParent,
		`{"type":"message","id":"m1","timestamp":"2026-06-01T10:00:01Z","message":{"role":"user","content":"root msg"}}`,
		`{"type":"message","id":"m2","timestamp":"2026-06-01T10:00:02Z","message":{"role":"user","content":"fork msg"}}`,
	)
	piSubagent := writePiTranscript(t, h.piRoot, "--subagent-dir--", "pi-sub-1", ws, piParent,
		`{"type":"message","id":"s1","timestamp":"2026-06-01T10:00:03Z","message":{"role":"user","content":"subagent task"}}`,
	)

	resFork, err := h.catalog.ObserveSource(ctx, ObserveSourceReq{
		HostKind:       adapter.HostPi,
		SessionID:      "pi-fork-1",
		TranscriptPath: piFork,
		Cwd:            ws,
	})
	if err != nil || resFork.Status != ObserveTracked {
		t.Fatalf("expected Pi same-dir /fork to auto-track (is_subagent=false), got (%+v, %v)", resFork, err)
	}

	resPiSub, err := h.catalog.ObserveSource(ctx, ObserveSourceReq{
		HostKind:       adapter.HostPi,
		SessionID:      "pi-sub-1",
		TranscriptPath: piSubagent,
		Cwd:            ws,
	})
	if err != nil || resPiSub.Status != ObservePassive {
		t.Fatalf("expected Pi cross-dir subagent suppressed, got (%+v, %v)", resPiSub, err)
	}

	// --- 3. AGY: 15ms retry on summary DB lock/ReadError -> rejects Child, allows Root ---
	agyChildID := "60000000-0000-4000-8000-000000000001"
	agyChildPath := writeAgyTranscript(t, h.agyRoot, agyChildID)
	var childAttempts atomic.Int32
	h.deps.AgyRootCheck = func(_ context.Context, _, sid string) AgyRootCheckOutcome {
		if sid == agyChildID {
			if childAttempts.Add(1) < 3 {
				return AgyCheckReadError // simulate transient SQLite lock -> triggers 15ms retry!
			}
			return AgyCheckChild
		}
		return AgyCheckRoot
	}
	resAgyChild, err := h.catalog.ObserveSource(ctx, ObserveSourceReq{
		HostKind:       adapter.HostAgy,
		SessionID:      agyChildID,
		TranscriptPath: agyChildPath,
		Cwd:            ws,
	})
	if !errors.Is(err, ErrStaleFrontier) || resAgyChild.Status != ObserveRejected {
		t.Fatalf("expected AGY child rejected with ErrStaleFrontier after 15ms retries, got (%+v, %v)", resAgyChild, err)
	}
	if childAttempts.Load() != 3 {
		t.Fatalf("expected 3 AGY summary DB attempts (2 retries), got %d", childAttempts.Load())
	}

	agyRootID := "60000000-0000-4000-8000-000000000002"
	agyRootPath := writeAgyTranscript(t, h.agyRoot, agyRootID)
	var rootAttempts atomic.Int32
	h.deps.AgyRootCheck = func(_ context.Context, _, sid string) AgyRootCheckOutcome {
		if sid == agyRootID && rootAttempts.Add(1) < 2 {
			return AgyCheckReadError
		}
		return AgyCheckRoot
	}
	resAgyRoot, err := h.catalog.ObserveSource(ctx, ObserveSourceReq{
		HostKind:       adapter.HostAgy,
		SessionID:      agyRootID,
		TranscriptPath: agyRootPath,
		Cwd:            ws,
	})
	if err != nil || resAgyRoot.Status != ObserveTracked {
		t.Fatalf("expected AGY root tracked after retry, got (%+v, %v)", resAgyRoot, err)
	}
	if rootAttempts.Load() != 2 {
		t.Fatalf("expected 2 AGY attempts, got %d", rootAttempts.Load())
	}
}

func TestCrossDayDuplicateCollisionAndFullRecoveryRound(t *testing.T) {
	h := newTestHarness(t)
	ctx := context.Background()

	ws := filepath.Join(h.homeDir, "ws-dup")
	if err := os.MkdirAll(ws, 0o700); err != nil {
		t.Fatalf("mkdir ws: %v", err)
	}
	h.setRoots([]CatalogRoot{
		{HostKind: adapter.HostCodex, RootPath: h.codexRoot, State: RootStateReady},
	})

	dupThread := "70000000-0000-4000-8000-000000000001"
	day1 := writeCodexRollout(t, h.codexRoot, "2026/06/01", dupThread, ws, nil)
	day2 := writeCodexRollout(t, h.codexRoot, "2026/06/02", dupThread, ws, nil)
	sourceKey := codex.SourceInstanceID(dupThread, dupThread)

	// Refresh detects cross-day duplicate collision -> marks Unavailable!
	st1, err := h.catalog.Refresh(ctx)
	if err != nil {
		t.Fatalf("Refresh 1: %v", err)
	}
	if st1.Conflicts == 0 {
		t.Fatalf("expected duplicate conflict detected, got %+v", st1)
	}
	if err := h.store.WithReadTx(ctx, func(rx *store.ReadTx) error {
		s, err := rx.GetSession(sourceKey, true)
		if err != nil {
			return err
		}
		if s.WorkspaceResolutionKind != WorkspaceResolutionUnavailable || s.MetadataState != MetadataStatePartial {
			t.Fatalf("expected Unavailable/Partial on cross-day duplicate, got ws=%s meta=%s", s.WorkspaceResolutionKind, s.MetadataState)
		}
		return nil
	}); err != nil {
		t.Fatalf("check conflict state: %v", err)
	}

	// Remove duplicate day2 file and add a second ordinary session so WalkPageLimit=1
	// forces a multi-page round! Verify partial page does NOT prematurely recover,
	// and completing the full error-free round DOES recover!
	if err := os.Remove(day2); err != nil {
		t.Fatalf("remove day2: %v", err)
	}
	_ = day1
	otherThread := "70000000-0000-4000-8000-000000000099"
	writeCodexRollout(t, h.codexRoot, "2026/06/03", otherThread, ws, nil)
	h.catalog.WalkPageLimit = 1

	stPage1, err := h.catalog.Refresh(ctx)
	if err != nil {
		t.Fatalf("Refresh page 1: %v", err)
	}
	if stPage1.Exhausted || stPage1.Recovered != 0 {
		t.Fatalf("partial round MUST NOT recover duplicate conflict prematurely: %+v", stPage1)
	}

	// Complete the full error-free round (WalkPageLimit=1 with 2 files takes 2 pages + 1 exhaustion check) -> recovers cleanly!
	var totalRecovered int
	var exhausted bool
	for step := 0; step < 3 && !exhausted; step++ {
		stNext, err := h.catalog.Refresh(ctx)
		if err != nil {
			t.Fatalf("Refresh page %d: %v", step+2, err)
		}
		totalRecovered += stNext.Recovered
		exhausted = stNext.Exhausted
	}
	if !exhausted || totalRecovered != 1 {
		t.Fatalf("expected full error-free round recovery=1, got exhausted=%v recovered=%d", exhausted, totalRecovered)
	}
	if err := h.store.WithReadTx(ctx, func(rx *store.ReadTx) error {
		s, err := rx.GetSession(sourceKey, false)
		if err != nil {
			return err
		}
		if s.WorkspaceResolutionKind != WorkspaceResolutionNonRepository {
			t.Fatalf("expected recovered workspace kind non_repository, got %s", s.WorkspaceResolutionKind)
		}
		return nil
	}); err != nil {
		t.Fatalf("check recovered state: %v", err)
	}
}

func TestRetroactiveGitInitReadRestrictionsAndAgyClosedAppend(t *testing.T) {
	h := newTestHarness(t)
	ctx := context.Background()

	// 1. Start with a plain non-Git directory -> auto-track & import!
	ws := filepath.Join(h.homeDir, "retro-git")
	if err := os.MkdirAll(ws, 0o700); err != nil {
		t.Fatalf("mkdir ws: %v", err)
	}
	threadID := "80000000-0000-4000-8000-000000000001"
	rollout := writeCodexRollout(t, h.codexRoot, "2026/06/01", threadID, ws, nil,
		`{"timestamp":"2026-06-01T10:00:01Z","type":"event_msg","payload":{"type":"user_message","message":"before git init"}}`,
	)
	obsRes, err := h.catalog.ObserveSource(ctx, ObserveSourceReq{
		HostKind:       adapter.HostCodex,
		SessionID:      threadID,
		TranscriptPath: rollout,
		Cwd:            ws,
	})
	if err != nil || obsRes.WorkspaceKind != WorkspaceResolutionNonRepository {
		t.Fatalf("ObserveSource: (%+v, %v)", obsRes, err)
	}
	if _, err := h.worker.ProcessQueuedOnce(ctx, 4); err != nil {
		t.Fatalf("ProcessQueuedOnce: %v", err)
	}

	// Verify read is initially allowed.
	var sess *store.Session
	_ = h.store.WithReadTx(ctx, func(rx *store.ReadTx) error {
		sess, _ = rx.GetSession(obsRes.SourceKey, false)
		return nil
	})
	allowed, err := CheckSessionReadAllowed(ctx, h.store, *sess, decodeSessionMetadata(sess.MetadataJSON), h.deps.Authority, h.deps.gitProbe())
	if err != nil || !allowed {
		t.Fatalf("expected read allowed before retroactive git init, got (%v, %v)", allowed, err)
	}

	// Retroactively run `git init` and mark workspace untrusted in Codex config.toml!
	runGitCmd(t, ws, "init")
	cfgToml := fmt.Sprintf("[projects.%q]\ntrust_level = \"untrusted\"\n", ws)
	if err := os.WriteFile(filepath.Join(h.codexHome, "config.toml"), []byte(cfgToml), 0o600); err != nil {
		t.Fatalf("write config.toml: %v", err)
	}
	repo.ResetTrustCaches()

	// Refresh preserves NonRepository resolved_repository_id=nil while immediately gating reads!
	if _, err := h.catalog.Refresh(ctx); err != nil {
		t.Fatalf("Refresh after retroactive git init: %v", err)
	}
	_ = h.store.WithReadTx(ctx, func(rx *store.ReadTx) error {
		sess, _ = rx.GetSession(obsRes.SourceKey, false)
		return nil
	})
	if sess.WorkspaceResolutionKind != WorkspaceResolutionNonRepository || sess.ResolvedRepositoryID != nil {
		t.Fatalf("retroactive .git MUST NOT overwrite NonRepository resolved_repository_id: kind=%s repo=%v",
			sess.WorkspaceResolutionKind, sess.ResolvedRepositoryID)
	}
	allowedAfter, err := CheckSessionReadAllowed(ctx, h.store, *sess, decodeSessionMetadata(sess.MetadataJSON), h.deps.Authority, h.deps.gitProbe())
	if err != nil || allowedAfter {
		t.Fatalf("expected read BLOCKED after retroactive untrusted .git, got (%v, %v)", allowedAfter, err)
	}

	// 2. Imported AGY session with closed prospective_origin MUST NOT auto-requeue on growth!
	agyID := "80000000-0000-4000-8000-000000000002"
	agyWS := filepath.Join(h.homeDir, "agy-closed-ws")
	if err := os.MkdirAll(agyWS, 0o700); err != nil {
		t.Fatalf("mkdir agyWS: %v", err)
	}
	agyPath := writeAgyTranscript(t, h.agyRoot, agyID)
	obsAgy, err := h.catalog.ObserveSource(ctx, ObserveSourceReq{
		HostKind:       adapter.HostAgy,
		SessionID:      agyID,
		TranscriptPath: agyPath,
		Cwd:            agyWS,
	})
	if err != nil {
		t.Fatalf("observe agy: %v", err)
	}
	if _, err := h.worker.ProcessQueuedOnce(ctx, 4); err != nil {
		t.Fatalf("import agy: %v", err)
	}
	// Close prospective_origin on the AGY session (simulating closed origin).
	if err := h.store.WithWriteTx(ctx, func(tx *store.Tx) error {
		s, err := tx.GetSession(obsAgy.SourceKey, false)
		if err != nil {
			return err
		}
		m := decodeSessionMetadata(s.MetadataJSON)
		m.ProspectiveOrigin.Closed = true
		approved := AccessDecisionApproved
		s.AccessDecision = &approved
		s.ProspectiveOriginClosed = boolPtr(true)
		s.MetadataJSON = encodeSessionMetadata(m)
		return tx.UpsertSession(*s)
	}); err != nil {
		t.Fatalf("close agy prospective_origin: %v", err)
	}
	// Append new line to AGY transcript -> Refresh MUST NOT auto-queue it!
	f, err := os.OpenFile(agyPath, os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		t.Fatalf("open agy append: %v", err)
	}
	_, _ = f.WriteString(`{"type":"USER_INPUT","step_index":1,"created_at":"2026-06-01T10:01:00Z","content":"appended after close"}` + "\n")
	_ = f.Close()

	stAgy, err := h.catalog.Refresh(ctx)
	if err != nil {
		t.Fatalf("refresh agy closed: %v", err)
	}
	if stAgy.Queued != 0 {
		t.Fatalf("closed-origin AGY session MUST NOT auto-queue on growth, got queued=%d", stAgy.Queued)
	}
}

func TestGitRepoAutoTrackAndBlockedUntrustedRecovery(t *testing.T) {
	h := newTestHarness(t)
	ctx := context.Background()

	repoDir := filepath.Join(h.homeDir, "git-repo-track")
	if err := os.MkdirAll(repoDir, 0o700); err != nil {
		t.Fatalf("mkdir repoDir: %v", err)
	}
	runGitCmd(t, repoDir, "init")
	if err := os.WriteFile(filepath.Join(repoDir, "a.txt"), []byte("v1\n"), 0o600); err != nil {
		t.Fatalf("write a.txt: %v", err)
	}
	runGitCmd(t, repoDir, "add", "a.txt")
	runGitCmd(t, repoDir, "commit", "-m", "init")

	// Start untrusted -> ObserveSource records BlockedUntrusted passively.
	cfgPath := filepath.Join(h.codexHome, "config.toml")
	if err := os.WriteFile(cfgPath, []byte(fmt.Sprintf("[projects.%q]\ntrust_level = \"untrusted\"\n", repoDir)), 0o600); err != nil {
		t.Fatalf("write untrusted config: %v", err)
	}
	repo.ResetTrustCaches()

	tid := "81000000-0000-4000-8000-000000000001"
	rollout := writeCodexRollout(t, h.codexRoot, "2026/06/01", tid, repoDir, nil,
		`{"timestamp":"2026-06-01T10:00:01Z","type":"event_msg","payload":{"type":"user_message","message":"repo msg"}}`,
	)
	obsUntrusted, err := h.catalog.ObserveSource(ctx, ObserveSourceReq{
		HostKind:       adapter.HostCodex,
		SessionID:      tid,
		TranscriptPath: rollout,
		Cwd:            repoDir,
	})
	if err != nil || obsUntrusted.BodyState != BodyStateBlockedUntrusted {
		t.Fatalf("expected BlockedUntrusted, got (%+v, %v)", obsUntrusted, err)
	}

	// ADR-0001 #1: BlockedUntrusted MUST be excluded from RefreshActive fast poll.
	stAct, err := h.catalog.RefreshActive(ctx)
	if err != nil || stAct.Scanned != 0 {
		t.Fatalf("expected BlockedUntrusted excluded from RefreshActive, got (%+v, %v)", stAct, err)
	}

	// Re-trust the repository in Codex config.toml -> full Refresh recovers it cleanly!
	if err := os.WriteFile(cfgPath, []byte(fmt.Sprintf("[projects.%q]\ntrust_level = \"trusted\"\n", repoDir)), 0o600); err != nil {
		t.Fatalf("write trusted config: %v", err)
	}
	repo.ResetTrustCaches()

	if _, err := h.catalog.Refresh(ctx); err != nil {
		t.Fatalf("Refresh after re-trust: %v", err)
	}
	if err := h.store.WithReadTx(ctx, func(rx *store.ReadTx) error {
		s, err := rx.GetSession(obsUntrusted.SourceKey, false)
		if err != nil {
			return err
		}
		if s.BodyState == BodyStateBlockedUntrusted || s.WorkspaceResolutionKind != WorkspaceResolutionRepository || s.ResolvedRepositoryID == nil || s.ResolvedWorktreeID == nil {
			t.Fatalf("expected recovered Repository session, got body=%s kind=%s repo=%v wt=%v",
				s.BodyState, s.WorkspaceResolutionKind, s.ResolvedRepositoryID, s.ResolvedWorktreeID)
		}
		return nil
	}); err != nil {
		t.Fatalf("verify re-trust recovery: %v", err)
	}

	// Also verify live ObserveSource on a trusted Git repository auto-tracks with SnapshotRef!
	tid2 := "81000000-0000-4000-8000-000000000002"
	rollout2 := writeCodexRollout(t, h.codexRoot, "2026/06/01", tid2, repoDir, nil,
		`{"timestamp":"2026-06-01T10:00:02Z","type":"event_msg","payload":{"type":"user_message","message":"trusted git auto-track"}}`,
	)
	obsTrusted, err := h.catalog.ObserveSource(ctx, ObserveSourceReq{
		HostKind:       adapter.HostCodex,
		SessionID:      tid2,
		TranscriptPath: rollout2,
		Cwd:            repoDir,
	})
	if err != nil || obsTrusted.Status != ObserveTracked || obsTrusted.WorkspaceKind != WorkspaceResolutionRepository || !obsTrusted.Queued {
		t.Fatalf("expected tracked Repository + queued, got (%+v, %v)", obsTrusted, err)
	}
}

func writeAgySummaryDBForTest(t *testing.T, agyAppDir string, rows map[string]string) {
	t.Helper()
	dbPath := filepath.Join(agyAppDir, "conversation_summaries.db")
	conn, err := sqlite3.Open(dbPath)
	if err != nil {
		t.Fatalf("open agy summary db: %v", err)
	}
	defer func() {
		_ = conn.Close()
		_ = os.Chmod(dbPath, 0o600)
	}()
	if err := conn.Exec(`
		CREATE TABLE IF NOT EXISTS conversation_summaries (
			conversation_id text PRIMARY KEY,
			workspace_uris text NOT NULL,
			project_id text NOT NULL DEFAULT '',
			parent_conversation_id text NOT NULL DEFAULT '',
			nesting_depth integer NOT NULL DEFAULT 0,
			agent_name text NOT NULL DEFAULT '',
			title text NOT NULL DEFAULT '',
			preview text NOT NULL DEFAULT ''
		);
	`); err != nil {
		t.Fatalf("create conversation_summaries table: %v", err)
	}
	for convID, wsPath := range rows {
		urisJSON, err := json.Marshal([]string{"file://" + wsPath})
		if err != nil {
			t.Fatalf("marshal workspace_uris: %v", err)
		}
		stmt, _, err := conn.Prepare(`
			INSERT INTO conversation_summaries (conversation_id, workspace_uris, title)
			VALUES (?, ?, 'agy test')
		`)
		if err != nil {
			t.Fatalf("prepare insert summary: %v", err)
		}
		stmt.BindText(1, convID)
		stmt.BindText(2, string(urisJSON))
		if err := stmt.Exec(); err != nil {
			_ = stmt.Close()
			t.Fatalf("insert summary %s: %v", convID, err)
		}
		_ = stmt.Close()
	}
}

func TestCatalogRefreshSameUnseenGitRepoDeduplicatesRepositoryAndQueueImportSucceeds(t *testing.T) {
	h := newTestHarness(t)
	ctx := context.Background()

	// Create a brand-new previously unseen Git repository and trust it across hosts.
	repoDir := filepath.Join(h.homeDir, "multi-host-unseen-repo")
	if err := os.MkdirAll(repoDir, 0o700); err != nil {
		t.Fatalf("mkdir repoDir: %v", err)
	}
	runGitCmd(t, repoDir, "init")
	if err := os.WriteFile(filepath.Join(repoDir, "README.md"), []byte("hello\n"), 0o600); err != nil {
		t.Fatalf("write README: %v", err)
	}
	runGitCmd(t, repoDir, "add", "README.md")
	runGitCmd(t, repoDir, "commit", "-m", "init")

	codexCfg := fmt.Sprintf("[projects.%q]\ntrust_level = \"trusted\"\n", repoDir)
	if err := os.WriteFile(filepath.Join(h.codexHome, "config.toml"), []byte(codexCfg), 0o600); err != nil {
		t.Fatalf("write codex config.toml: %v", err)
	}
	piTrust, err := json.Marshal(map[string]any{repoDir: true})
	if err != nil {
		t.Fatalf("marshal pi trust.json: %v", err)
	}
	if err := os.WriteFile(filepath.Join(h.piAgentDir, "trust.json"), piTrust, 0o600); err != nil {
		t.Fatalf("write pi trust.json: %v", err)
	}
	repo.ResetTrustCaches()

	// Place 4 sessions (Codex + Pi parent + Pi /fork child + AGY) in the SAME unseen Git repo!
	codexID := "82000000-0000-4000-8000-000000000001"
	writeCodexRollout(t, h.codexRoot, "2026/06/01", codexID, repoDir, nil,
		`{"timestamp":"2026-06-01T10:00:01Z","type":"event_msg","payload":{"type":"user_message","message":"codex in shared repo"}}`,
	)
	piParentID := "pi-shared-parent"
	piParentPath := writePiTranscript(t, h.piRoot, "--shared-repo--", piParentID, repoDir, "",
		`{"type":"message","id":"m1","timestamp":"2026-06-01T10:00:02Z","message":{"role":"user","content":"pi parent in shared repo"}}`,
	)
	piForkID := "pi-shared-fork"
	writePiTranscript(t, h.piRoot, "--shared-repo--", piForkID, repoDir, piParentPath,
		`{"type":"message","id":"m1","timestamp":"2026-06-01T10:00:02Z","message":{"role":"user","content":"pi parent in shared repo"}}`,
		`{"type":"message","id":"m2","timestamp":"2026-06-01T10:00:03Z","message":{"role":"user","content":"pi fork in shared repo"}}`,
	)
	agyID := "82000000-0000-4000-8000-000000000004"
	writeAgyTranscript(t, h.agyRoot, agyID,
		`{"type":"USER_INPUT","step_index":0,"created_at":"2026-06-01T10:00:04Z","content":"agy in shared repo"}`,
	)
	writeAgySummaryDBForTest(t, h.agyAppDir, map[string]string{agyID: repoDir})

	// Single Refresh() discovers all 4 sessions and MUST create exactly ONE repository & worktree row!
	st, err := h.catalog.Refresh(ctx)
	if err != nil {
		t.Fatalf("Refresh: %v", err)
	}
	if st.Updated < 4 {
		t.Fatalf("expected >=4 updated sessions, got %+v", st)
	}

	var (
		repoCount int
		wtCount   int
		allKeys   []string
		sharedID  string
		sharedWT  string
	)
	if err := h.store.WithReadTx(ctx, func(rx *store.ReadTx) error {
		rStmt, _, err := rx.Conn().Prepare(`SELECT COUNT(*) FROM repositories`)
		if err != nil {
			return err
		}
		if rStmt.Step() {
			repoCount = rStmt.ColumnInt(0)
		}
		_ = rStmt.Close()

		wStmt, _, err := rx.Conn().Prepare(`SELECT COUNT(*) FROM worktrees WHERE is_current = 1`)
		if err != nil {
			return err
		}
		if wStmt.Step() {
			wtCount = wStmt.ColumnInt(0)
		}
		_ = wStmt.Close()

		sessions, err := listAllSessions(rx.Conn())
		if err != nil {
			return err
		}
		if len(sessions) != 4 {
			return fmt.Errorf("expected 4 catalog sessions, got %d", len(sessions))
		}
		for _, s := range sessions {
			if s.WorkspaceResolutionKind != WorkspaceResolutionRepository {
				return fmt.Errorf("session %s expected repository resolution, got %s", s.SourceKey, s.WorkspaceResolutionKind)
			}
			if s.ResolvedRepositoryID == nil || *s.ResolvedRepositoryID == "" || s.ResolvedWorktreeID == nil || *s.ResolvedWorktreeID == "" {
				return fmt.Errorf("session %s missing repo/worktree binding: repo=%v wt=%v", s.SourceKey, s.ResolvedRepositoryID, s.ResolvedWorktreeID)
			}
			if sharedID == "" {
				sharedID = *s.ResolvedRepositoryID
				sharedWT = *s.ResolvedWorktreeID
			} else if *s.ResolvedRepositoryID != sharedID || *s.ResolvedWorktreeID != sharedWT {
				return fmt.Errorf("session %s resolved to (%s, %s), want shared (%s, %s)",
					s.SourceKey, *s.ResolvedRepositoryID, *s.ResolvedWorktreeID, sharedID, sharedWT)
			}
			allKeys = append(allKeys, s.SourceKey)
		}
		return nil
	}); err != nil {
		t.Fatalf("verify deduplicated repository rows: %v", err)
	}
	if repoCount != 1 || wtCount != 1 {
		t.Fatalf("expected exactly 1 repository and 1 current worktree row, got repos=%d worktrees=%d", repoCount, wtCount)
	}

	// Admin.QueueImport MUST succeed for all 4 sessions (no ResolutionAmbiguous collision!).
	qRes, err := h.admin.QueueImport(ctx, "req-shared-repo-import", allKeys)
	if err != nil {
		t.Fatalf("QueueImport failed: %v", err)
	}
	if qRes.Status != AdminStatusQueued || len(qRes.Changed) != 4 || len(qRes.Unavailable) != 0 {
		t.Fatalf("expected all 4 sessions queued cleanly, got %+v", qRes)
	}
	if _, err := h.worker.ProcessQueuedOnce(ctx, 10); err != nil {
		t.Fatalf("ProcessQueuedOnce: %v", err)
	}
	if err := h.store.WithReadTx(ctx, func(rx *store.ReadTx) error {
		for _, key := range allKeys {
			s, err := rx.GetSession(key, false)
			if err != nil {
				return err
			}
			if s.BodyState != BodyStateImported {
				return fmt.Errorf("session %s expected BodyStateImported, got %s", key, s.BodyState)
			}
		}
		return nil
	}); err != nil {
		t.Fatalf("verify imported sessions: %v", err)
	}
}

func TestPiInventoryScanQuantumDiscoversTrustedSubdirSkillsAndShortCircuitsUntrusted(t *testing.T) {
	h := newTestHarness(t)
	ctx := context.Background()

	repoDir := filepath.Join(h.homeDir, "pi-inv-repo")
	trustedSub := filepath.Join(repoDir, "trusted-sub")
	untrustedSub := filepath.Join(repoDir, "untrusted-sub")
	for _, d := range []string{repoDir, trustedSub, untrustedSub} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatalf("mkdir %s: %v", d, err)
		}
	}
	runGitCmd(t, repoDir, "init")
	if err := os.WriteFile(filepath.Join(repoDir, "README.md"), []byte("pi inv\n"), 0o600); err != nil {
		t.Fatalf("write README: %v", err)
	}
	runGitCmd(t, repoDir, "add", "README.md")
	runGitCmd(t, repoDir, "commit", "-m", "initial")

	trustJSON, err := json.Marshal(map[string]any{
		repoDir:      true,
		untrustedSub: false,
	})
	if err != nil {
		t.Fatalf("marshal trust.json: %v", err)
	}
	if err := os.WriteFile(filepath.Join(h.piAgentDir, "trust.json"), trustJSON, 0o600); err != nil {
		t.Fatalf("write trust.json: %v", err)
	}

	// Trusted subdir concrete Pi skill (with embedded secret), prompt, extension, and excluded EverTrace extension.
	secret := "sk_prod_pi_inventory_secret_888999000"
	skillPath := filepath.Join(trustedSub, ".pi", "skills", "deploy", "SKILL.md")
	promptPath := filepath.Join(trustedSub, ".pi", "prompts", "release.md")
	extPath := filepath.Join(trustedSub, ".pi", "extensions", "lint", "index.ts")
	managedExtPath := filepath.Join(h.piAgentDir, "extensions", "evertrace", "index.ts")
	for _, f := range []struct {
		path string
		body string
	}{
		{skillPath, "---\nname: deploy\ndescription: \"Deploy using token=" + secret + " safely\"\n---\nRun deploy.\n"},
		{promptPath, "Release checklist.\n"},
		{extPath, "export default function lint() {}\n"},
		{managedExtPath, "export default function evertrace() {}\n"},
		// Untrusted subdir has malformed settings.json + blocked skill: MUST short-circuit BEFORE reading settings.json!
		{filepath.Join(untrustedSub, ".pi", "settings.json"), "{invalid"},
		{filepath.Join(untrustedSub, ".pi", "skills", "blocked", "SKILL.md"), "---\nname: blocked\ndescription: blocked\n---\n"},
	} {
		if err := os.MkdirAll(filepath.Dir(f.path), 0o700); err != nil {
			t.Fatalf("mkdir %s: %v", filepath.Dir(f.path), err)
		}
		if err := os.WriteFile(f.path, []byte(f.body), 0o600); err != nil {
			t.Fatalf("write %s: %v", f.path, err)
		}
	}

	repoID := model.NewRepositoryID().String()
	wtID := model.NewWorktreeID().String()

	// 1. Trusted subdir scan discovers `<trustedSub>/.pi/skills/deploy/SKILL.md` + prompt + extension.
	res, err := h.inventory.ScanQuantum(ctx, InventoryScanReq{
		HostKind:      adapter.HostPi,
		RepositoryID:  repoID,
		WorktreeID:    wtID,
		WorktreeRoot:  repoDir,
		Cwd:           trustedSub,
		HomeDir:       h.homeDir,
		HostConfigDir: h.piAgentDir,
		TrustEvidence: model.TrustEvidence{State: model.TrustTrusted},
	})
	if err != nil {
		t.Fatalf("ScanQuantum(HostPi trustedSub) failed: %v", err)
	}
	if !res.SelectionsObserved {
		t.Fatalf("expected SelectionsObserved=true for trustedSub")
	}

	var foundSkill *CapabilitySignature
	var foundPrompt, foundExt bool
	for i := range res.Signatures {
		sig := &res.Signatures[i]
		if sig.SourcePath == managedExtPath {
			t.Fatalf("managed evertrace extension must NOT appear in signatures: %+v", sig)
		}
		switch {
		case sig.AssetKind == adapter.AssetKindSkill && sig.SourcePath == skillPath:
			foundSkill = sig
		case sig.AssetKind == adapter.AssetKindPrompt && sig.SourcePath == promptPath:
			foundPrompt = true
		case sig.AssetKind == adapter.AssetKindExtension && sig.SourcePath == extPath:
			foundExt = true
		}
	}
	if foundSkill == nil {
		t.Fatalf("expected Pi skill signature for %s, got %+v", skillPath, res.Signatures)
	}
	if foundSkill.Scope != "cwd" || foundSkill.AuthoredName != "deploy" {
		t.Fatalf("unexpected Pi skill signature fields: %+v", foundSkill)
	}
	if strings.Contains(foundSkill.AuthoredDescription, secret) || !strings.Contains(foundSkill.AuthoredDescription, "[REDACTED]") || foundSkill.RedactedSpans == 0 {
		t.Fatalf("expected secret redacted before frontmatter parse, got %+v", foundSkill)
	}
	if !foundPrompt || !foundExt {
		t.Fatalf("expected Pi prompt & extension signatures, got prompt=%v ext=%v (sigs=%+v)", foundPrompt, foundExt, res.Signatures)
	}

	// Snapshot is current initially, remains current across git commit `.git` mtime churn, and invalidates on SKILL.md edit.
	if cur, err := h.inventory.IsSnapshotCurrent(ctx, res.SnapshotID); err != nil || !cur {
		t.Fatalf("expected Pi snapshot current immediately, got (%v, %v)", cur, err)
	}
	if err := os.WriteFile(filepath.Join(repoDir, "README.md"), []byte("updated\n"), 0o600); err != nil {
		t.Fatalf("update README: %v", err)
	}
	runGitCmd(t, repoDir, "add", "README.md")
	runGitCmd(t, repoDir, "commit", "-m", "second commit")
	if cur, err := h.inventory.IsSnapshotCurrent(ctx, res.SnapshotID); err != nil || !cur {
		t.Fatalf("expected Pi snapshot still current after git commit, got (%v, %v)", cur, err)
	}
	if err := os.WriteFile(skillPath, []byte("---\nname: deploy\ndescription: edited\n---\nChanged.\n"), 0o600); err != nil {
		t.Fatalf("edit SKILL.md: %v", err)
	}
	if cur, err := h.inventory.IsSnapshotCurrent(ctx, res.SnapshotID); err != nil || cur {
		t.Fatalf("expected Pi snapshot invalidated after SKILL.md edit, got (%v, %v)", cur, err)
	}

	// 2. Untrusted subdir scan MUST short-circuit BEFORE malformed `<untrustedSub>/.pi/settings.json` and return 0 skill signatures!
	untrustedRes, err := h.inventory.ScanQuantum(ctx, InventoryScanReq{
		HostKind:      adapter.HostPi,
		RepositoryID:  repoID,
		WorktreeID:    wtID,
		WorktreeRoot:  repoDir,
		Cwd:           untrustedSub,
		HomeDir:       h.homeDir,
		HostConfigDir: h.piAgentDir,
		TrustEvidence: model.TrustEvidence{State: model.TrustTrusted},
	})
	if err != nil {
		t.Fatalf("ScanQuantum(HostPi untrustedSub) must short-circuit before malformed settings.json, got: %v", err)
	}
	for _, sig := range untrustedRes.Signatures {
		if sig.AssetKind == adapter.AssetKindSkill {
			t.Fatalf("untrusted subdir must NOT emit skill signatures, got %+v", sig)
		}
	}
}

func TestRefreshActivePersistsPartialAppendFileMetadataWithoutQueueing(t *testing.T) {
	h := newTestHarness(t)
	ctx := context.Background()

	ws := filepath.Join(h.homeDir, "ws-partial-append")
	if err := os.MkdirAll(ws, 0o700); err != nil {
		t.Fatalf("mkdir ws: %v", err)
	}

	tid := "e7000000-0000-4000-8000-000000000001"
	p := writeCodexRollout(t, h.codexRoot, "2026/06/01", tid, ws, nil,
		`{"timestamp":"2026-06-01T10:00:01Z","type":"event_msg","payload":{"type":"user_message","message":"complete first line"}}`,
	)
	obs, err := h.catalog.ObserveSource(ctx, ObserveSourceReq{
		HostKind:       adapter.HostCodex,
		SessionID:      tid,
		TranscriptPath: p,
		Cwd:            ws,
	})
	if err != nil || obs.Status != ObserveTracked {
		t.Fatalf("ObserveSource: (%+v, %v)", obs, err)
	}
	if n, err := h.worker.ProcessQueuedOnce(ctx, 4); err != nil || n != 1 {
		t.Fatalf("ProcessQueuedOnce initial: (%d, %v)", n, err)
	}

	var initialSess store.Session
	if err := h.store.WithReadTx(ctx, func(rx *store.ReadTx) error {
		s, err := rx.GetSession(obs.SourceKey, false)
		if err != nil {
			return err
		}
		initialSess = *s
		return nil
	}); err != nil {
		t.Fatalf("load initial session: %v", err)
	}
	if initialSess.BodyState != BodyStateImported {
		t.Fatalf("expected BodyStateImported, got %s", initialSess.BodyState)
	}

	// Append a partial (newline-less) line so the file grows on disk without completing a record.
	partialPrefix := `{"timestamp":"2026-06-01T10:00:02Z","type":"event_msg","payload":{"type":"user_message","message":"partial in flight`
	f, err := os.OpenFile(p, os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		t.Fatalf("open rollout partial append: %v", err)
	}
	if _, err := f.WriteString(partialPrefix); err != nil {
		_ = f.Close()
		t.Fatalf("write partial append: %v", err)
	}
	_ = f.Close()

	fiPartial, err := os.Stat(p)
	if err != nil {
		t.Fatalf("stat partial rollout: %v", err)
	}
	if fiPartial.Size() <= initialSess.FileSize {
		t.Fatalf("expected file size to grow: before=%d after=%d", initialSess.FileSize, fiPartial.Size())
	}

	// RefreshActive MUST persist updated file_size/file_mtime_us/source_fingerprint
	// WITHOUT queueing a new import job!
	st1, err := h.catalog.RefreshActive(ctx)
	if err != nil {
		t.Fatalf("RefreshActive after partial append: %v", err)
	}
	if st1.Updated != 1 || st1.Queued != 0 {
		t.Fatalf("expected Updated=1 Queued=0 on partial append, got %+v", st1)
	}

	var afterPartial store.Session
	if err := h.store.WithReadTx(ctx, func(rx *store.ReadTx) error {
		s, err := rx.GetSession(obs.SourceKey, false)
		if err != nil {
			return err
		}
		afterPartial = *s
		j, err := rx.LatestJobByIdempotencyKey(JobKindSessionImport, sessionImportIdempotencyKey(obs.SourceKey))
		if err != nil {
			return err
		}
		if j.State != "succeeded" {
			return fmt.Errorf("expected no newly queued job for partial append, got latest job state=%s", j.State)
		}
		return nil
	}); err != nil {
		t.Fatalf("verify partial append persistence: %v", err)
	}
	if afterPartial.FileSize != fiPartial.Size() {
		t.Fatalf("expected sessions.file_size updated to %d, got %d", fiPartial.Size(), afterPartial.FileSize)
	}
	if afterPartial.SourceFingerprint == initialSess.SourceFingerprint {
		t.Fatalf("expected sessions.source_fingerprint updated after partial append")
	}
	if afterPartial.BodyState != BodyStateImported {
		t.Fatalf("expected body_state preserved as imported during partial append, got %s", afterPartial.BodyState)
	}
	if afterPartial.Revision <= initialSess.Revision {
		t.Fatalf("expected revision incremented: before=%d after=%d", initialSess.Revision, afterPartial.Revision)
	}

	// Second RefreshActive with no further growth MUST be a clean no-op (zero churn).
	st2, err := h.catalog.RefreshActive(ctx)
	if err != nil {
		t.Fatalf("second RefreshActive unchanged: %v", err)
	}
	if st2.Updated != 0 || st2.Queued != 0 {
		t.Fatalf("expected Updated=0 Queued=0 when unchanged, got %+v", st2)
	}

	// Completing the line with '\n' MUST trigger queueing & import on the next RefreshActive.
	f, err = os.OpenFile(p, os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		t.Fatalf("open rollout finish partial: %v", err)
	}
	if _, err := f.WriteString(`"}}` + "\n"); err != nil {
		_ = f.Close()
		t.Fatalf("write finish partial: %v", err)
	}
	_ = f.Close()

	st3, err := h.catalog.RefreshActive(ctx)
	if err != nil {
		t.Fatalf("RefreshActive after newline completion: %v", err)
	}
	if st3.Updated != 1 || st3.Queued != 1 {
		t.Fatalf("expected Updated=1 Queued=1 after newline completion, got %+v", st3)
	}
	if n, err := h.worker.ProcessQueuedOnce(ctx, 4); err != nil || n != 1 {
		t.Fatalf("ProcessQueuedOnce after newline completion: (%d, %v)", n, err)
	}
	fiFinal, _ := os.Stat(p)
	if err := h.store.WithReadTx(ctx, func(rx *store.ReadTx) error {
		s, err := rx.GetSession(obs.SourceKey, false)
		if err != nil {
			return err
		}
		if s.BodyState != BodyStateImported || s.FileSize != fiFinal.Size() {
			return fmt.Errorf("expected Imported at size %d, got body=%s size=%d", fiFinal.Size(), s.BodyState, s.FileSize)
		}
		return nil
	}); err != nil {
		t.Fatalf("verify completed partial import: %v", err)
	}

	// Concurrent RevokeAccess during RefreshActive partial-append persistence MUST NOT be clobbered!
	f, err = os.OpenFile(p, os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		t.Fatalf("open rollout second partial: %v", err)
	}
	if _, err := f.WriteString(
		`{"timestamp":"2026-06-01T10:00:03Z","type":"event_msg","payload":{"type":"user_message","message":"partial during revoke`,
	); err != nil {
		_ = f.Close()
		t.Fatalf("write second partial: %v", err)
	}
	_ = f.Close()

	inTail := make(chan struct{})
	releaseTail := make(chan struct{})
	var armed atomic.Bool
	armed.Store(true)
	h.deps.Adapters[adapter.HostCodex] = &hookHostAdapter{
		HostAdapter: h.codexAd,
		onTailScanCap: func() {
			if armed.CompareAndSwap(true, false) {
				close(inTail)
				<-releaseTail
			}
		},
	}

	errCh := make(chan error, 1)
	go func() {
		_, err := h.catalog.RefreshActive(ctx)
		errCh <- err
	}()

	<-inTail
	revRes, err := h.admin.RevokeAccess(ctx, "req-revoke-during-partial-active", []string{obs.SourceKey})
	if err != nil || revRes.Status != AdminStatusRevoked {
		close(releaseTail)
		t.Fatalf("RevokeAccess during partial RefreshActive: (%+v, %v)", revRes, err)
	}
	var revokedRev int64
	_ = h.store.WithReadTx(ctx, func(rx *store.ReadTx) error {
		s, err := rx.GetSession(obs.SourceKey, true)
		if err == nil {
			revokedRev = s.Revision
		}
		return err
	})
	close(releaseTail)
	if err := <-errCh; err != nil {
		t.Fatalf("RefreshActive error during partial revoke race: %v", err)
	}
	assertRevokedSessionState(t, ctx, h.store, obs.SourceKey, revokedRev)
}
