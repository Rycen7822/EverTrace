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

	"evertrace/core/config"
	"evertrace/core/model"
	"evertrace/core/security"
	"evertrace/hosts/adapter"
	"evertrace/hosts/adapter/agy"
	"evertrace/hosts/adapter/codex"
	"evertrace/hosts/adapter/pi"
	"evertrace/hosts/ingest"
	"evertrace/hosts/repo"
	"evertrace/storage/store"

	"github.com/ncruces/go-sqlite3"
)

type rootVerifierAdapter struct {
	adapter.HostAdapter
	verify func(ctx context.Context, brainRoot, sessionID string) adapter.RootSessionCheckOutcome
}

func (a *rootVerifierAdapter) VerifyRootSession(
	ctx context.Context,
	brainRoot, sessionID string,
) adapter.RootSessionCheckOutcome {
	return a.verify(ctx, brainRoot, sessionID)
}

type testHarness struct {
	baseDir    string
	homeDir    string
	dataDir    string
	codexHome  string
	codexRoot  string
	piAgentDir string
	piRoot     string
	agyAppDir  string
	agyRoot    string
	store      *store.Store
	key        *security.DeviceKey
	ingestSvc  *ingest.Service
	deps       *Dependencies
	catalog    *CatalogService
	worker     *ImportWorker
	admin      *Admin
	clockMu    sync.Mutex
	now        time.Time
	rootsMu    sync.Mutex
	roots      []CatalogRoot
	codexAd    *codex.Adapter
	piAd       *pi.Adapter
	agyAd      *agy.Adapter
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

	key, err := security.NewDeviceKeyStore(filepath.Join(dataDir, "keys")).LoadOrCreate()
	if err != nil {
		t.Fatalf("LoadOrCreate: %v", err)
	}
	st, err := store.Open(dataDir)
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}

	codexAd, piAd, agyAd := codex.New(), pi.New(), agy.New()
	t.Cleanup(func() {
		_ = codexAd.Close()
		_ = agyAd.Close()
		_ = st.Close()
	})

	h := &testHarness{
		baseDir: base, homeDir: home, dataDir: dataDir,
		codexHome: codexHome, codexRoot: codexRoot,
		piAgentDir: piAgent, piRoot: piRoot,
		agyAppDir: agyApp, agyRoot: agyRoot,
		store: st, key: key,
		codexAd: codexAd, piAd: piAd, agyAd: agyAd,
		now: time.Date(2026, 6, 1, 10, 0, 0, 0, time.UTC),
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
	h.deps = &Dependencies{
		Store: st, DeviceKey: key, Ingest: h.ingestSvc,
		Authority: repo.NewCurrentConfigAuthority(codexHome, piAgent, filepath.Join(home, ".gemini", "config")),
		GitProbe:  repo.DefaultGitProbe{},
		Policy:    config.DefaultConfig().SessionImport,
		Adapters: map[adapter.HostKind]adapter.HostAdapter{
			adapter.HostCodex: codexAd, adapter.HostPi: piAd, adapter.HostAgy: agyAd,
		},
		RootsProvider: func() []CatalogRoot {
			h.rootsMu.Lock()
			defer h.rootsMu.Unlock()
			out := make([]CatalogRoot, len(h.roots))
			copy(out, h.roots)
			return out
		},
		Clock: clockFn, HomeDir: home,
	}
	h.catalog, h.worker, h.admin = NewCatalogService(h.deps), NewImportWorker(h.deps), NewAdmin(h.deps)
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

func (h *testHarness) mkdir(t *testing.T, rel string) string {
	t.Helper()
	p := filepath.Join(h.homeDir, rel)
	if err := os.MkdirAll(p, 0o700); err != nil {
		t.Fatalf("mkdir %s: %v", p, err)
	}
	return p
}

func (h *testHarness) appendFile(t *testing.T, path, content string) {
	t.Helper()
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		t.Fatalf("open append %s: %v", path, err)
	}
	if _, err := f.WriteString(content); err != nil {
		_ = f.Close()
		t.Fatalf("append %s: %v", path, err)
	}
	_ = f.Close()
}

func (h *testHarness) mustObserve(t *testing.T, req ObserveSourceReq) ObserveSourceResult {
	t.Helper()
	res, err := h.catalog.ObserveSource(context.Background(), req)
	if err != nil {
		t.Fatalf("ObserveSource(%s): %v", req.SessionID, err)
	}
	return res
}

func (h *testHarness) getSession(t *testing.T, sourceKey string, includeMissing bool) store.Session {
	t.Helper()
	var sess store.Session
	if err := h.store.WithReadTx(context.Background(), func(rx *store.ReadTx) error {
		s, err := rx.GetSession(sourceKey, includeMissing)
		if err != nil {
			return err
		}
		sess = *s
		return nil
	}); err != nil {
		t.Fatalf("getSession(%s): %v", sourceKey, err)
	}
	return sess
}

func (h *testHarness) listRecords(t *testing.T, sourceKey string) []store.SourceRecord {
	t.Helper()
	var recs []store.SourceRecord
	if err := h.store.WithReadTx(context.Background(), func(rx *store.ReadTx) error {
		s, err := rx.GetSession(sourceKey, true)
		if err != nil {
			return err
		}
		recs, _, err = rx.ListSourceArchiveRecords(store.SourceArchiveRecordsQuery{
			SourceInstanceID: sourceKey, SourceRevision: s.SourceRevision, Limit: 20,
		})
		return err
	}); err != nil {
		t.Fatalf("listRecords(%s): %v", sourceKey, err)
	}
	return recs
}

func writeCodexRollout(t *testing.T, sessionsRoot, dateDir, threadUUID, cwd string, extraPayload map[string]any, bodyLines ...string) string {
	t.Helper()
	dir := filepath.Join(sessionsRoot, dateDir)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatalf("mkdir %s: %v", dir, err)
	}
	payload := map[string]any{"id": threadUUID, "cwd": cwd}
	for k, v := range extraPayload {
		payload[k] = v
	}
	hb, err := json.Marshal(map[string]any{"timestamp": "2026-06-01T10:00:00Z", "type": "session_meta", "payload": payload})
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
	full := filepath.Join(dir, fmt.Sprintf("rollout-2026-06-01T10-00-00-%s.jsonl", threadUUID))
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
	hdr := map[string]any{"type": "session", "version": 3, "id": sessionID, "timestamp": "2026-06-01T10:00:00Z", "cwd": cwd}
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
	full := filepath.Join(dir, fmt.Sprintf("2026-06-01T10-00-00-000Z_%s.jsonl", sessionID))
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
		"HOME=" + dir, "GIT_AUTHOR_NAME=Test", "GIT_AUTHOR_EMAIL=test@example.com",
		"GIT_COMMITTER_NAME=Test", "GIT_COMMITTER_EMAIL=test@example.com", "PATH=/usr/bin:/bin",
	}
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("git %v failed: %v\n%s", args, err, string(out))
	}
}

func TestAutoTrackNonRepositoryAndPendingFreshSession(t *testing.T) {
	h := newTestHarness(t)
	ctx := context.Background()
	wsNonGit := h.mkdir(t, "plain-workspace")

	for i := 0; i < 66; i++ {
		sid := fmt.Sprintf("10000000-0000-4000-8000-%012d", i)
		p := filepath.Join(h.agyRoot, sid, ".system_generated", "logs", "transcript.jsonl")
		res := h.mustObserve(t, ObserveSourceReq{HostKind: adapter.HostAgy, SessionID: sid, TranscriptPath: p, Cwd: wsNonGit, AllowPending: true})
		if res.Status != ObservePendingFresh {
			t.Fatalf("pending[%d] got %+v", i, res)
		}
		h.advanceClock(time.Second)
	}
	if cnt := h.catalog.PendingFreshCount(); cnt != MaxPendingFreshSessions {
		t.Fatalf("expected pending cap %d, got %d", MaxPendingFreshSessions, cnt)
	}

	stickyID := "20000000-0000-4000-8000-000000000001"
	stickyPath := filepath.Join(h.agyRoot, stickyID, ".system_generated", "logs", "transcript.jsonl")
	h.mustObserve(t, ObserveSourceReq{
		HostKind: adapter.HostAgy, SessionID: stickyID, TranscriptPath: stickyPath,
		Cwd: wsNonGit, HasParentSession: true, AllowPending: true,
	})
	h.mustObserve(t, ObserveSourceReq{
		HostKind: adapter.HostAgy, SessionID: stickyID, TranscriptPath: stickyPath,
		Cwd: wsNonGit, AllowPending: true,
	})
	if ent, ok := h.catalog.LookupPendingFresh(adapter.HostAgy, stickyID, stickyPath); !ok || !ent.HasParentSession {
		t.Fatalf("expected sticky HasParentSession=true, got ok=%v ent=%+v", ok, ent)
	}
	writeAgyTranscript(t, h.agyRoot, stickyID)
	resSticky := h.mustObserve(t, ObserveSourceReq{
		HostKind: adapter.HostAgy, SessionID: stickyID, TranscriptPath: stickyPath, Cwd: wsNonGit,
	})
	if resSticky.Status != ObservePassive || !resSticky.ObservedPassive {
		t.Fatalf("expected sticky child suppressed passively, got %+v", resSticky)
	}

	h.advanceClock(PendingFreshTTL + time.Second)
	if cnt := h.catalog.PendingFreshCount(); cnt != 0 {
		t.Fatalf("expected 0 pending after TTL, got %d", cnt)
	}

	threadID := "30000000-0000-4000-8000-000000000001"
	rollout := writeCodexRollout(t, h.codexRoot, "2026/06/01", threadID, wsNonGit, nil,
		`{"timestamp":"2026-06-01T10:00:01Z","type":"event_msg","payload":{"type":"user_message","message":"hello non-git workspace"}}`,
	)
	obsRes := h.mustObserve(t, ObserveSourceReq{HostKind: adapter.HostCodex, SessionID: threadID, TranscriptPath: rollout, Cwd: wsNonGit})
	if obsRes.Status != ObserveTracked || obsRes.WorkspaceKind != WorkspaceResolutionNonRepository || !obsRes.Queued {
		t.Fatalf("expected tracked NonRepository + queued, got %+v", obsRes)
	}
	if n, err := h.worker.ProcessQueuedOnce(ctx, 4); err != nil || n != 1 {
		t.Fatalf("ProcessQueuedOnce got (%d, %v)", n, err)
	}
	if s := h.getSession(t, obsRes.SourceKey, false); s.BodyState != BodyStateImported || s.WorkspaceResolutionKind != WorkspaceResolutionNonRepository {
		t.Fatalf("unexpected session state: body=%s ws=%s", s.BodyState, s.WorkspaceResolutionKind)
	}
	if len(h.listRecords(t, obsRes.SourceKey)) == 0 {
		t.Fatalf("expected imported source_records for NonRepository session")
	}
}

func TestSourceMissingReversibleDeletionAndRootKindFullyReadyGuard(t *testing.T) {
	h := newTestHarness(t)
	ctx := context.Background()
	ws := h.mkdir(t, "ws-del")

	threadID := "40000000-0000-4000-8000-000000000001"
	msgLine := `{"timestamp":"2026-06-01T10:00:01Z","type":"event_msg","payload":{"type":"user_message","message":"remember this important memory"}}`
	rolloutPath := writeCodexRollout(t, h.codexRoot, "2026/06/01", threadID, ws, nil, msgLine)
	obsRes := h.mustObserve(t, ObserveSourceReq{HostKind: adapter.HostCodex, SessionID: threadID, TranscriptPath: rolloutPath, Cwd: ws})
	if _, err := h.worker.ProcessQueuedOnce(ctx, 4); err != nil {
		t.Fatalf("ProcessQueuedOnce: %v", err)
	}

	epID, digID := model.NewWorkEpisodeID().String(), model.NewSemanticDigestID().String()
	atomID, procID := model.NewAtomID().String(), model.NewProcedureID().String()
	nowUS := h.now.UnixMicro()
	if err := h.store.WithWriteTx(ctx, func(tx *store.Tx) error {
		if err := tx.UpsertWorkEpisode(store.WorkEpisode{
			RevisionID: model.NewRevisionID().String(), EpisodeID: epID, IsCurrent: true,
			TaskID: model.NewTaskID().String(), WorkstreamID: model.NewWorkstreamID().String(),
			LifecycleStatus: "closed", BoundaryStatus: "complete", SourceWatermark: 100,
			OccurredAtUS: nowUS, IngestedAtUS: nowUS, PayloadJSON: `{"summary":"preserved L1 episode"}`,
		}, threadID); err != nil {
			return err
		}
		if err := tx.UpsertSemanticDigest(store.SemanticDigest{
			SemanticDigestID: digID, EpisodeID: &epID, SourceInstanceID: &obsRes.SourceKey,
			Status: "complete", TriggerKind: "episode_close", ToWatermark: 100,
			CreatedAtUS: nowUS, OccurredAtUS: nowUS, IngestedAtUS: nowUS, PayloadJSON: `{"text":"preserved L1 digest"}`,
		}); err != nil {
			return err
		}
		if err := tx.UpsertAtom(store.Atom{
			RevisionID: model.NewRevisionID().String(), AtomID: atomID, IsCurrent: true,
			Kind: "fact", ScopeKind: "global", LifecycleStatus: "active", EpistemicStatus: "observed", Authority: "user_explicit",
			Subject: "policy", Predicate: "keeps", Text: "preserved L2 memory",
			CreatedAtUS: nowUS, OccurredAtUS: nowUS, IngestedAtUS: nowUS, PayloadJSON: "{}",
		}); err != nil {
			return err
		}
		return tx.UpsertProcedure(store.Procedure{
			RevisionID: model.NewRevisionID().String(), ProcedureID: procID, IsCurrent: true,
			ScopeKind: "global", PublicationState: "active_stable", Title: "preserved L3 procedure", Summary: "must survive",
			CreatedAtUS: nowUS, OccurredAtUS: nowUS, IngestedAtUS: nowUS, PayloadJSON: "{}",
		})
	}); err != nil {
		t.Fatalf("seed L1/L2/L3: %v", err)
	}

	if err := os.Remove(rolloutPath); err != nil {
		t.Fatalf("remove rollout: %v", err)
	}
	h.setRoots([]CatalogRoot{
		{HostKind: adapter.HostCodex, RootPath: h.codexRoot, State: RootStateReady},
		{HostKind: adapter.HostCodex, RootPath: filepath.Join(h.homeDir, ".codex-secondary", "sessions"), State: RootStateUnavailable},
	})
	if st, err := h.catalog.Refresh(ctx); err != nil || st.MarkedMissing != 0 {
		t.Fatalf("rootKindFullyReady guard violated in Refresh: (%+v, %v)", st, err)
	}
	if st, err := h.catalog.RefreshActive(ctx); err != nil || st.MarkedMissing != 0 {
		t.Fatalf("rootKindFullyReady guard violated in RefreshActive: (%+v, %v)", st, err)
	}

	h.setRoots([]CatalogRoot{{HostKind: adapter.HostCodex, RootPath: h.codexRoot, State: RootStateReady}})
	if st, err := h.catalog.Refresh(ctx); err != nil || st.MarkedMissing != 1 {
		t.Fatalf("expected MarkedMissing=1, got (%+v, %v)", st, err)
	}
	if err := h.store.WithReadTx(ctx, func(rx *store.ReadTx) error {
		if page, err := rx.ListSourceCatalog(store.SourceCatalogQuery{Limit: 10}); err != nil || len(page.Items) != 0 {
			return fmt.Errorf("expected hidden from catalog: (%+v, %v)", page, err)
		}
		if s, err := rx.GetSession(obsRes.SourceKey, true); err != nil || !s.SourceMissing {
			return fmt.Errorf("expected source_missing=true: (%+v, %v)", s, err)
		}
		if ep, err := rx.ListSessionEpisodes(store.SessionEpisodesQuery{SessionID: threadID, Limit: 10}); err != nil ||
			len(ep.Items) != 1 || len(ep.Items[0].Digests) != 1 {
			return fmt.Errorf("L1 lost: (%+v, %v)", ep, err)
		}
		if a, err := rx.GetCurrentAtom(atomID); err != nil || a.Text != "preserved L2 memory" {
			return fmt.Errorf("L2 lost: (%+v, %v)", a, err)
		}
		if p, err := rx.GetCurrentProcedure(procID); err != nil || p.Title != "preserved L3 procedure" {
			return fmt.Errorf("L3 lost: (%+v, %v)", p, err)
		}
		return nil
	}); err != nil {
		t.Fatalf("verify deletion & preservation: %v", err)
	}

	writeCodexRollout(t, h.codexRoot, "2026/06/01", threadID, ws, nil, msgLine)
	if st, err := h.catalog.Refresh(ctx); err != nil || st.RestoredMissing != 1 {
		t.Fatalf("expected RestoredMissing=1, got (%+v, %v)", st, err)
	}
	if s := h.getSession(t, obsRes.SourceKey, false); s.SourceMissing {
		t.Fatalf("expected restored session visible")
	}

	if err := os.Remove(rolloutPath); err != nil {
		t.Fatalf("remove rollout again: %v", err)
	}
	if st, err := h.catalog.RefreshActive(ctx); err != nil || st.MarkedMissing != 1 {
		t.Fatalf("expected RefreshActive MarkedMissing=1, got (%+v, %v)", st, err)
	}
}

func TestCrossAdapterSubagentSuppression(t *testing.T) {
	h := newTestHarness(t)
	ctx := context.Background()
	ws := h.mkdir(t, "ws-sub")

	codexHdrSub := "50000000-0000-4000-8000-000000000001"
	pHdrSub := writeCodexRollout(t, h.codexRoot, "2026/06/01", codexHdrSub, ws, map[string]any{
		"parent_thread_id": "50000000-0000-4000-8000-000000000000",
	})
	if res := h.mustObserve(t, ObserveSourceReq{
		HostKind: adapter.HostCodex, SessionID: codexHdrSub, TranscriptPath: pHdrSub, Cwd: ws,
	}); res.Status != ObservePassive {
		t.Fatalf("expected Codex header subagent suppressed, got %+v", res)
	}

	codexDBSub := "50000000-0000-4000-8000-000000000002"
	stateDBPath := filepath.Join(h.codexHome, "state_5.sqlite")
	conn, err := sqlite3.Open(stateDBPath)
	if err != nil {
		t.Fatalf("open state_5.sqlite: %v", err)
	}
	if err := conn.Exec(`
		CREATE TABLE threads (id TEXT PRIMARY KEY, name TEXT, title TEXT, first_user_message TEXT, thread_source TEXT, source TEXT);
		INSERT INTO threads VALUES ('50000000-0000-4000-8000-000000000002', 'worker', 'subtask', 'hi', 'subagent', '{"subagent":true}');
	`); err != nil {
		t.Fatalf("seed state_5.sqlite: %v", err)
	}
	_ = conn.Close()
	_ = os.Chmod(stateDBPath, 0o600)

	pDBSub := writeCodexRollout(t, h.codexRoot, "2026/06/01", codexDBSub, ws, nil)
	if res := h.mustObserve(t, ObserveSourceReq{
		HostKind: adapter.HostCodex, SessionID: codexDBSub, TranscriptPath: pDBSub, Cwd: ws,
	}); res.Status != ObservePassive {
		t.Fatalf("expected Codex DB subagent suppressed, got %+v", res)
	}

	piParent := writePiTranscript(t, h.piRoot, "--ws-sub--", "pi-parent-1", ws, "",
		`{"type":"message","id":"m1","timestamp":"2026-06-01T10:00:01Z","message":{"role":"user","content":"root msg"}}`,
	)
	piFork := writePiTranscript(t, h.piRoot, "--ws-sub--", "pi-fork-1", ws, piParent,
		`{"type":"message","id":"m1","timestamp":"2026-06-01T10:00:01Z","message":{"role":"user","content":"root msg"}}`,
		`{"type":"message","id":"m2","timestamp":"2026-06-01T10:00:02Z","message":{"role":"user","content":"fork msg"}}`,
	)
	piSub := writePiTranscript(t, h.piRoot, "--subagent-dir--", "pi-sub-1", ws, piParent,
		`{"type":"message","id":"s1","timestamp":"2026-06-01T10:00:03Z","message":{"role":"user","content":"subagent task"}}`,
	)
	if res := h.mustObserve(t, ObserveSourceReq{
		HostKind: adapter.HostPi, SessionID: "pi-fork-1", TranscriptPath: piFork, Cwd: ws,
	}); res.Status != ObserveTracked {
		t.Fatalf("expected Pi same-dir /fork tracked, got %+v", res)
	}
	if res := h.mustObserve(t, ObserveSourceReq{
		HostKind: adapter.HostPi, SessionID: "pi-sub-1", TranscriptPath: piSub, Cwd: ws,
	}); res.Status != ObservePassive {
		t.Fatalf("expected Pi cross-dir subagent suppressed, got %+v", res)
	}

	agyChildID := "60000000-0000-4000-8000-000000000001"
	agyChildPath := writeAgyTranscript(t, h.agyRoot, agyChildID)
	var childAttempts atomic.Int32
	h.deps.Adapters[adapter.HostAgy] = &rootVerifierAdapter{
		HostAdapter: h.agyAd,
		verify: func(_ context.Context, _, sid string) adapter.RootSessionCheckOutcome {
			if sid == agyChildID && childAttempts.Add(1) < 3 {
				return adapter.RootSessionReadError
			}
			if sid == agyChildID {
				return adapter.RootSessionChild
			}
			return adapter.RootSessionRoot
		},
	}
	if res, err := h.catalog.ObserveSource(ctx, ObserveSourceReq{
		HostKind: adapter.HostAgy, SessionID: agyChildID, TranscriptPath: agyChildPath, Cwd: ws,
	}); !errors.Is(err, ErrStaleFrontier) || res.Status != ObserveRejected || childAttempts.Load() != 3 {
		t.Fatalf("expected AGY child rejected after 3 attempts, got (%+v, %v, attempts=%d)", res, err, childAttempts.Load())
	}

	agyRootID := "60000000-0000-4000-8000-000000000002"
	agyRootPath := writeAgyTranscript(t, h.agyRoot, agyRootID)
	var rootAttempts atomic.Int32
	h.deps.Adapters[adapter.HostAgy] = &rootVerifierAdapter{
		HostAdapter: h.agyAd,
		verify: func(_ context.Context, _, sid string) adapter.RootSessionCheckOutcome {
			if sid == agyRootID && rootAttempts.Add(1) < 2 {
				return adapter.RootSessionReadError
			}
			return adapter.RootSessionRoot
		},
	}
	if res := h.mustObserve(t, ObserveSourceReq{
		HostKind: adapter.HostAgy, SessionID: agyRootID, TranscriptPath: agyRootPath, Cwd: ws,
	}); res.Status != ObserveTracked || rootAttempts.Load() != 2 {
		t.Fatalf("expected AGY root tracked after 2 attempts, got (%+v, attempts=%d)", res, rootAttempts.Load())
	}
}

func TestCrossDayDuplicateCollisionAndRecovery(t *testing.T) {
	h := newTestHarness(t)
	ctx := context.Background()
	ws := h.mkdir(t, "ws-dup")
	h.setRoots([]CatalogRoot{{HostKind: adapter.HostCodex, RootPath: h.codexRoot, State: RootStateReady}})

	dupThread := "70000000-0000-4000-8000-000000000001"
	writeCodexRollout(t, h.codexRoot, "2026/06/01", dupThread, ws, nil)
	day2 := writeCodexRollout(t, h.codexRoot, "2026/06/02", dupThread, ws, nil)
	sourceKey := codex.SourceInstanceID(dupThread, dupThread)

	if st1, err := h.catalog.Refresh(ctx); err != nil || st1.Conflicts == 0 {
		t.Fatalf("expected duplicate conflict, got (%+v, %v)", st1, err)
	}
	if s := h.getSession(t, sourceKey, true); s.WorkspaceResolutionKind != WorkspaceResolutionUnavailable || s.MetadataState != MetadataStatePartial {
		t.Fatalf("expected Unavailable/Partial on collision, got ws=%s meta=%s", s.WorkspaceResolutionKind, s.MetadataState)
	}

	if err := os.Remove(day2); err != nil {
		t.Fatalf("remove day2: %v", err)
	}
	if st2, err := h.catalog.Refresh(ctx); err != nil || st2.Recovered != 1 {
		t.Fatalf("expected Recovered=1 after duplicate removal, got (%+v, %v)", st2, err)
	}
	if s := h.getSession(t, sourceKey, false); s.WorkspaceResolutionKind != WorkspaceResolutionNonRepository {
		t.Fatalf("expected recovered non_repository, got %s", s.WorkspaceResolutionKind)
	}
}

func TestRetroactiveGitInitReadRestrictionsAndAgyClosedAppend(t *testing.T) {
	h := newTestHarness(t)
	ctx := context.Background()
	ws := h.mkdir(t, "retro-git")

	threadID := "80000000-0000-4000-8000-000000000001"
	rollout := writeCodexRollout(t, h.codexRoot, "2026/06/01", threadID, ws, nil,
		`{"timestamp":"2026-06-01T10:00:01Z","type":"event_msg","payload":{"type":"user_message","message":"before git init"}}`,
	)
	obsRes := h.mustObserve(t, ObserveSourceReq{HostKind: adapter.HostCodex, SessionID: threadID, TranscriptPath: rollout, Cwd: ws})
	if obsRes.WorkspaceKind != WorkspaceResolutionNonRepository {
		t.Fatalf("expected non_repository, got %+v", obsRes)
	}
	if _, err := h.worker.ProcessQueuedOnce(ctx, 4); err != nil {
		t.Fatalf("ProcessQueuedOnce: %v", err)
	}

	sess := h.getSession(t, obsRes.SourceKey, false)
	if allowed, err := CheckSessionReadAllowed(
		ctx, h.store, sess, decodeSessionMetadata(sess.MetadataJSON), h.deps.Authority, h.deps.gitProbe(),
	); err != nil || !allowed {
		t.Fatalf("expected read allowed before git init, got (%v, %v)", allowed, err)
	}

	runGitCmd(t, ws, "init")
	cfgData := []byte(fmt.Sprintf("[projects.%q]\ntrust_level = \"untrusted\"\n", ws))
	if err := os.WriteFile(filepath.Join(h.codexHome, "config.toml"), cfgData, 0o600); err != nil {
		t.Fatalf("write config.toml: %v", err)
	}
	repo.ResetTrustCaches()

	if _, err := h.catalog.Refresh(ctx); err != nil {
		t.Fatalf("Refresh after git init: %v", err)
	}
	sess = h.getSession(t, obsRes.SourceKey, false)
	if sess.WorkspaceResolutionKind != WorkspaceResolutionNonRepository || sess.ResolvedRepositoryID != nil {
		t.Fatalf("retroactive .git overwrote NonRepository: kind=%s repo=%v", sess.WorkspaceResolutionKind, sess.ResolvedRepositoryID)
	}
	if allowed, err := CheckSessionReadAllowed(
		ctx, h.store, sess, decodeSessionMetadata(sess.MetadataJSON), h.deps.Authority, h.deps.gitProbe(),
	); err != nil || allowed {
		t.Fatalf("expected read BLOCKED after retroactive untrusted .git, got (%v, %v)", allowed, err)
	}

	agyID := "80000000-0000-4000-8000-000000000002"
	agyWS := h.mkdir(t, "agy-closed-ws")
	agyPath := writeAgyTranscript(t, h.agyRoot, agyID)
	obsAgy := h.mustObserve(t, ObserveSourceReq{HostKind: adapter.HostAgy, SessionID: agyID, TranscriptPath: agyPath, Cwd: agyWS})
	if _, err := h.worker.ProcessQueuedOnce(ctx, 4); err != nil {
		t.Fatalf("import agy: %v", err)
	}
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
	h.appendFile(t, agyPath, `{"type":"USER_INPUT","step_index":1,"created_at":"2026-06-01T10:01:00Z","content":"appended after close"}`+"\n")
	if st, err := h.catalog.Refresh(ctx); err != nil || st.Queued != 0 {
		t.Fatalf("closed-origin AGY must not auto-queue, got (%+v, %v)", st, err)
	}
}

func TestGitRepoAutoTrackAndBlockedUntrustedRecovery(t *testing.T) {
	h := newTestHarness(t)
	ctx := context.Background()
	repoDir := h.mkdir(t, "git-repo-track")
	runGitCmd(t, repoDir, "init")
	if err := os.WriteFile(filepath.Join(repoDir, "a.txt"), []byte("v1\n"), 0o600); err != nil {
		t.Fatalf("write a.txt: %v", err)
	}
	runGitCmd(t, repoDir, "add", "a.txt")
	runGitCmd(t, repoDir, "commit", "-m", "init")

	cfgPath := filepath.Join(h.codexHome, "config.toml")
	if err := os.WriteFile(cfgPath, []byte(fmt.Sprintf("[projects.%q]\ntrust_level = \"untrusted\"\n", repoDir)), 0o600); err != nil {
		t.Fatalf("write untrusted config: %v", err)
	}
	repo.ResetTrustCaches()

	tid := "81000000-0000-4000-8000-000000000001"
	rollout := writeCodexRollout(t, h.codexRoot, "2026/06/01", tid, repoDir, nil,
		`{"timestamp":"2026-06-01T10:00:01Z","type":"event_msg","payload":{"type":"user_message","message":"repo msg"}}`,
	)
	obsUntrusted := h.mustObserve(t, ObserveSourceReq{HostKind: adapter.HostCodex, SessionID: tid, TranscriptPath: rollout, Cwd: repoDir})
	if obsUntrusted.BodyState != BodyStateBlockedUntrusted {
		t.Fatalf("expected BlockedUntrusted, got %+v", obsUntrusted)
	}
	if stAct, err := h.catalog.RefreshActive(ctx); err != nil || stAct.Scanned != 0 {
		t.Fatalf("expected BlockedUntrusted excluded from RefreshActive, got (%+v, %v)", stAct, err)
	}

	if err := os.WriteFile(cfgPath, []byte(fmt.Sprintf("[projects.%q]\ntrust_level = \"trusted\"\n", repoDir)), 0o600); err != nil {
		t.Fatalf("write trusted config: %v", err)
	}
	repo.ResetTrustCaches()
	if _, err := h.catalog.Refresh(ctx); err != nil {
		t.Fatalf("Refresh after re-trust: %v", err)
	}
	s := h.getSession(t, obsUntrusted.SourceKey, false)
	if s.BodyState == BodyStateBlockedUntrusted || s.WorkspaceResolutionKind != WorkspaceResolutionRepository ||
		s.ResolvedRepositoryID == nil || s.ResolvedWorktreeID == nil {
		t.Fatalf("expected recovered Repository session, got body=%s kind=%s repo=%v wt=%v",
			s.BodyState, s.WorkspaceResolutionKind, s.ResolvedRepositoryID, s.ResolvedWorktreeID)
	}

	tid2 := "81000000-0000-4000-8000-000000000002"
	rollout2 := writeCodexRollout(t, h.codexRoot, "2026/06/01", tid2, repoDir, nil,
		`{"timestamp":"2026-06-01T10:00:02Z","type":"event_msg","payload":{"type":"user_message","message":"trusted git auto-track"}}`,
	)
	obs2 := h.mustObserve(t, ObserveSourceReq{
		HostKind: adapter.HostCodex, SessionID: tid2, TranscriptPath: rollout2, Cwd: repoDir,
	})
	if obs2.Status != ObserveTracked || obs2.WorkspaceKind != WorkspaceResolutionRepository || !obs2.Queued {
		t.Fatalf("expected tracked Repository + queued, got %+v", obs2)
	}
}

func writeAgySummaryDBForTest(t *testing.T, agyAppDir string, rows map[string]string) {
	t.Helper()
	dbPath := filepath.Join(agyAppDir, "conversation_summaries.db")
	conn, err := sqlite3.Open(dbPath)
	if err != nil {
		t.Fatalf("open agy summary db: %v", err)
	}
	defer func() { _ = conn.Close(); _ = os.Chmod(dbPath, 0o600) }()
	if err := conn.Exec(`CREATE TABLE IF NOT EXISTS conversation_summaries (
		conversation_id text PRIMARY KEY, workspace_uris text NOT NULL, project_id text NOT NULL DEFAULT '',
		parent_conversation_id text NOT NULL DEFAULT '', nesting_depth integer NOT NULL DEFAULT 0,
		agent_name text NOT NULL DEFAULT '', title text NOT NULL DEFAULT '', preview text NOT NULL DEFAULT ''
	);`); err != nil {
		t.Fatalf("create conversation_summaries: %v", err)
	}
	for convID, wsPath := range rows {
		urisJSON, _ := json.Marshal([]string{"file://" + wsPath})
		stmt, _, err := conn.Prepare(`INSERT INTO conversation_summaries (conversation_id, workspace_uris, title) VALUES (?, ?, 'agy test')`)
		if err != nil {
			t.Fatalf("prepare insert: %v", err)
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
	repoDir := h.mkdir(t, "multi-host-unseen-repo")
	runGitCmd(t, repoDir, "init")
	_ = os.WriteFile(filepath.Join(repoDir, "README.md"), []byte("hello\n"), 0o600)
	runGitCmd(t, repoDir, "add", "README.md")
	runGitCmd(t, repoDir, "commit", "-m", "init")

	_ = os.WriteFile(filepath.Join(h.codexHome, "config.toml"), []byte(fmt.Sprintf("[projects.%q]\ntrust_level = \"trusted\"\n", repoDir)), 0o600)
	piTrust, _ := json.Marshal(map[string]any{repoDir: true})
	_ = os.WriteFile(filepath.Join(h.piAgentDir, "trust.json"), piTrust, 0o600)
	repo.ResetTrustCaches()

	writeCodexRollout(t, h.codexRoot, "2026/06/01", "82000000-0000-4000-8000-000000000001", repoDir, nil,
		`{"timestamp":"2026-06-01T10:00:01Z","type":"event_msg","payload":{"type":"user_message","message":"codex in shared repo"}}`,
	)
	piParentPath := writePiTranscript(t, h.piRoot, "--shared-repo--", "pi-shared-parent", repoDir, "",
		`{"type":"message","id":"m1","timestamp":"2026-06-01T10:00:02Z","message":{"role":"user","content":"pi parent"}}`,
	)
	writePiTranscript(t, h.piRoot, "--shared-repo--", "pi-shared-fork", repoDir, piParentPath,
		`{"type":"message","id":"m1","timestamp":"2026-06-01T10:00:02Z","message":{"role":"user","content":"pi parent"}}`,
		`{"type":"message","id":"m2","timestamp":"2026-06-01T10:00:03Z","message":{"role":"user","content":"pi fork"}}`,
	)
	agyID := "82000000-0000-4000-8000-000000000004"
	writeAgyTranscript(t, h.agyRoot, agyID, `{"type":"USER_INPUT","step_index":0,"created_at":"2026-06-01T10:00:04Z","content":"agy in shared repo"}`)
	writeAgySummaryDBForTest(t, h.agyAppDir, map[string]string{agyID: repoDir})

	if st, err := h.catalog.Refresh(ctx); err != nil || st.Updated < 4 {
		t.Fatalf("Refresh: (%+v, %v)", st, err)
	}

	var repoCount, wtCount int
	var allKeys []string
	var sharedID, sharedWT string
	if err := h.store.WithReadTx(ctx, func(rx *store.ReadTx) error {
		countQuery := func(q string) int {
			st, _, _ := rx.Conn().Prepare(q)
			defer st.Close()
			if st.Step() {
				return st.ColumnInt(0)
			}
			return 0
		}
		repoCount = countQuery(`SELECT COUNT(*) FROM repositories`)
		wtCount = countQuery(`SELECT COUNT(*) FROM worktrees WHERE is_current = 1`)
		sessions, err := rx.ListAllSessions()
		if err != nil || len(sessions) != 4 {
			return fmt.Errorf("expected 4 sessions, got %d (%v)", len(sessions), err)
		}
		for _, s := range sessions {
			if s.WorkspaceResolutionKind != WorkspaceResolutionRepository || s.ResolvedRepositoryID == nil || s.ResolvedWorktreeID == nil {
				return fmt.Errorf("session %s missing repo/wt", s.SourceKey)
			}
			if sharedID == "" {
				sharedID, sharedWT = *s.ResolvedRepositoryID, *s.ResolvedWorktreeID
			} else if *s.ResolvedRepositoryID != sharedID || *s.ResolvedWorktreeID != sharedWT {
				return fmt.Errorf("session %s repo mismatch", s.SourceKey)
			}
			allKeys = append(allKeys, s.SourceKey)
		}
		return nil
	}); err != nil {
		t.Fatalf("verify dedup: %v", err)
	}
	if repoCount != 1 || wtCount != 1 {
		t.Fatalf("expected 1 repo & 1 wt, got %d/%d", repoCount, wtCount)
	}

	if qRes, err := h.admin.QueueImport(ctx, "req-shared-repo-import", allKeys); err != nil ||
		qRes.Status != AdminStatusQueued || len(qRes.Changed) != 4 {
		t.Fatalf("QueueImport failed: (%+v, %v)", qRes, err)
	}
	if _, err := h.worker.ProcessQueuedOnce(ctx, 10); err != nil {
		t.Fatalf("ProcessQueuedOnce: %v", err)
	}
	for _, key := range allKeys {
		if s := h.getSession(t, key, false); s.BodyState != BodyStateImported {
			t.Fatalf("session %s expected Imported, got %s", key, s.BodyState)
		}
	}
}

func TestRefreshActivePersistsPartialAppendFileMetadataWithoutQueueing(t *testing.T) {
	h := newTestHarness(t)
	ctx := context.Background()
	ws := h.mkdir(t, "ws-partial-append")

	tid := "e7000000-0000-4000-8000-000000000001"
	p := writeCodexRollout(t, h.codexRoot, "2026/06/01", tid, ws, nil,
		`{"timestamp":"2026-06-01T10:00:01Z","type":"event_msg","payload":{"type":"user_message","message":"complete first line"}}`,
	)
	obs := h.mustObserve(t, ObserveSourceReq{HostKind: adapter.HostCodex, SessionID: tid, TranscriptPath: p, Cwd: ws})
	if n, err := h.worker.ProcessQueuedOnce(ctx, 4); err != nil || n != 1 {
		t.Fatalf("initial ProcessQueuedOnce: (%d, %v)", n, err)
	}
	initialSess := h.getSession(t, obs.SourceKey, false)

	h.appendFile(t, p, `{"timestamp":"2026-06-01T10:00:02Z","type":"event_msg","payload":{"type":"user_message","message":"partial in flight`)
	fiPartial, _ := os.Stat(p)
	if st1, err := h.catalog.RefreshActive(ctx); err != nil || st1.Updated != 1 || st1.Queued != 0 {
		t.Fatalf("expected Updated=1 Queued=0 on partial append, got (%+v, %v)", st1, err)
	}
	afterPartial := h.getSession(t, obs.SourceKey, false)
	if afterPartial.FileSize != fiPartial.Size() || afterPartial.SourceFingerprint == initialSess.SourceFingerprint ||
		afterPartial.BodyState != BodyStateImported || afterPartial.Revision <= initialSess.Revision {
		t.Fatalf("partial append metadata mismatch: %+v", afterPartial)
	}
	if snap := readSessionSnapshot(t, ctx, h.store, obs.SourceKey); snap.JobState != "succeeded" {
		t.Fatalf("expected no newly queued job, got %+v", snap)
	}

	if st2, err := h.catalog.RefreshActive(ctx); err != nil || st2.Updated != 0 || st2.Queued != 0 {
		t.Fatalf("expected unchanged 0/0, got (%+v, %v)", st2, err)
	}

	h.appendFile(t, p, `"}}`+"\n")
	if st3, err := h.catalog.RefreshActive(ctx); err != nil || st3.Updated != 1 || st3.Queued != 1 {
		t.Fatalf("expected Updated=1 Queued=1 after newline, got (%+v, %v)", st3, err)
	}
	if n, err := h.worker.ProcessQueuedOnce(ctx, 4); err != nil || n != 1 {
		t.Fatalf("ProcessQueuedOnce after newline: (%d, %v)", n, err)
	}
	fiFinal, _ := os.Stat(p)
	if s := h.getSession(t, obs.SourceKey, false); s.BodyState != BodyStateImported || s.FileSize != fiFinal.Size() {
		t.Fatalf("expected Imported at %d, got body=%s size=%d", fiFinal.Size(), s.BodyState, s.FileSize)
	}

	h.appendFile(t, p, `{"timestamp":"2026-06-01T10:00:03Z","type":"event_msg","payload":{"type":"user_message","message":"partial during revoke`)
	inTail, releaseTail := make(chan struct{}), make(chan struct{})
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
	go func() { _, err := h.catalog.RefreshActive(ctx); errCh <- err }()
	<-inTail
	revRes, err := h.admin.RevokeAccess(ctx, "req-revoke-partial-active", []string{obs.SourceKey})
	if err != nil || revRes.Status != AdminStatusRevoked {
		close(releaseTail)
		t.Fatalf("RevokeAccess: (%+v, %v)", revRes, err)
	}
	revokedRev := h.getSession(t, obs.SourceKey, true).Revision
	close(releaseTail)
	if err := <-errCh; err != nil {
		t.Fatalf("RefreshActive error: %v", err)
	}
	assertRevokedSessionState(t, ctx, h.store, obs.SourceKey, revokedRev)
}
