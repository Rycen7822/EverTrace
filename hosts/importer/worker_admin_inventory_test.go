package importer

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"

	"evertrace/core/model"
	"evertrace/hosts/adapter"
	"evertrace/hosts/repo"
	"evertrace/storage/store"
)

func TestSessionImporterRewriteGuardAndOversizedHandling(t *testing.T) {
	h := newTestHarness(t)
	ctx := context.Background()
	ws := h.mkdir(t, "ws-rw")

	t1 := "90000000-0000-4000-8000-000000000001"
	p1 := writeCodexRollout(t, h.codexRoot, "2026/06/01", t1, ws, nil,
		`{"timestamp":"2026-06-01T10:00:01Z","type":"event_msg","payload":{"type":"user_message","message":"first line"}}`,
	)
	obs1 := h.mustObserve(t, ObserveSourceReq{HostKind: adapter.HostCodex, SessionID: t1, TranscriptPath: p1, Cwd: ws})
	if _, err := h.worker.ProcessQueuedOnce(ctx, 4); err != nil {
		t.Fatalf("import t1: %v", err)
	}

	origBytes, err := os.ReadFile(p1)
	if err != nil {
		t.Fatalf("read p1: %v", err)
	}
	mutated := append(append([]byte(nil), origBytes[:len(origBytes)-1]...), ' ')
	mutated = append(mutated, []byte(
		`{"timestamp":"2026-06-01T10:00:02Z","type":"event_msg","payload":{"type":"user_message","message":"appended"}}`+"\n",
	)...)
	f, err := os.OpenFile(p1, os.O_WRONLY, 0o600)
	if err != nil {
		t.Fatalf("open p1: %v", err)
	}
	if _, err := f.WriteAt(mutated, 0); err != nil {
		_ = f.Close()
		t.Fatalf("writeAt p1: %v", err)
	}
	_ = f.Close()

	if _, err := h.catalog.RefreshActive(ctx); err != nil {
		t.Fatalf("RefreshActive t1: %v", err)
	}
	if _, err := h.worker.ProcessQueuedOnce(ctx, 4); err != nil {
		t.Fatalf("ProcessQueuedOnce rewrite: %v", err)
	}
	if s := h.getSession(t, obs1.SourceKey, false); s.BodyState != BodyStateSourceReplaced {
		t.Fatalf("expected BodyStateSourceReplaced from offset-1 != '\\n' check, got %s", s.BodyState)
	}

	bigID := "a0000000-0000-4000-8000-000000000100"
	bigLine := `{"type":"event_msg","payload":{"type":"user_message","message":"` + strings.Repeat("B", 600*1024) + `"}}`
	tailMsg := `{"timestamp":"2026-06-01T10:00:05Z","type":"event_msg","payload":{"type":"user_message","message":"after big line"}}`
	pBig := writeCodexRollout(t, h.codexRoot, "2026/06/01", bigID, ws, nil, bigLine, tailMsg)
	obsBig := h.mustObserve(t, ObserveSourceReq{HostKind: adapter.HostCodex, SessionID: bigID, TranscriptPath: pBig, Cwd: ws})

	h.worker.CheckpointMaxBytes = 256 * 1024
	for step := 0; step < 4; step++ {
		if _, err := h.worker.ProcessQueuedOnce(ctx, 2); err != nil {
			t.Fatalf("big step %d: %v", step, err)
		}
		if h.getSession(t, obsBig.SourceKey, false).BodyState == BodyStateImported {
			break
		}
	}
	if s := h.getSession(t, obsBig.SourceKey, false); s.BodyState != BodyStateImported {
		t.Fatalf("expected 600 KiB session Imported, got %s", s.BodyState)
	}
	var foundOversized, foundTail bool
	for _, r := range h.listRecords(t, obsBig.SourceKey) {
		if r.HasUnsupportedClass && strings.Contains(r.ReceiptJSON, "oversized_record") {
			foundOversized = true
		}
		if r.SurfaceText != nil && strings.Contains(*r.SurfaceText, "after big line") {
			foundTail = true
		}
	}
	if !foundOversized || !foundTail {
		t.Fatalf("expected oversized_record gap + trailing message, got oversized=%v tail=%v", foundOversized, foundTail)
	}

	incID := "d0000000-0000-4000-8000-000000000002"
	pInc := writeCodexRollout(t, h.codexRoot, "2026/06/01", incID, ws, nil)
	obsInc := h.mustObserve(t, ObserveSourceReq{HostKind: adapter.HostCodex, SessionID: incID, TranscriptPath: pInc, Cwd: ws})
	if _, err := h.worker.ProcessQueuedOnce(ctx, 4); err != nil {
		t.Fatalf("import inc hdr: %v", err)
	}
	h.appendFile(t, pInc, `{"type":"event_msg","payload":{"type":"user_message","message":"`+strings.Repeat("R", 80*1024))
	if err := h.store.WithWriteTx(ctx, func(tx *store.Tx) error {
		s, err := tx.GetSession(obsInc.SourceKey, false)
		if err != nil {
			return err
		}
		fi, _ := os.Stat(pInc)
		s.BodyState = BodyStateQueued
		if err := tx.UpsertSession(*s); err != nil {
			return err
		}
		_, err = enqueueSessionImportJob(tx, s.SourceKey, s.SourceRevision, fi.Size(), h.deps.ConfigHash, h.now.UnixMicro())
		return err
	}); err != nil {
		t.Fatalf("queue incomplete oversized: %v", err)
	}
	if n, err := h.worker.ProcessQueuedOnce(ctx, 4); err != nil || n != 0 {
		t.Fatalf("incomplete oversized at EOF should do 0 work, got (%d, %v)", n, err)
	}
	h.appendFile(t, pInc, `"}}`+"\n"+
		`{"timestamp":"2026-06-01T10:00:05Z","type":"event_msg","payload":{"type":"user_message","message":"clean resume tail"}}`+"\n")
	if _, err := h.worker.ProcessQueuedOnce(ctx, 4); err != nil {
		t.Fatalf("finish incomplete oversized: %v", err)
	}
	if s := h.getSession(t, obsInc.SourceKey, false); s.BodyState != BodyStateImported {
		t.Fatalf("expected clean oversized finish -> Imported, got %s", s.BodyState)
	}
	foundCleanTail := false
	for _, r := range h.listRecords(t, obsInc.SourceKey) {
		if r.SurfaceText != nil && strings.Contains(*r.SurfaceText, "clean resume tail") {
			foundCleanTail = true
		}
	}
	if !foundCleanTail {
		t.Fatalf("expected trailing message after incomplete oversized completion")
	}

	piHugeLine := `{"type":"message","id":"huge","timestamp":"2026-06-01T10:00:01Z","message":{"role":"user","content":"` +
		strings.Repeat("P", int(MaxOversizedPiRecordBytes)+1024) + `"}}`
	pPiHuge := writePiTranscript(t, h.piRoot, "--ws-rw--", "pi-huge-1", ws, "", piHugeLine)
	obsPiHuge := h.mustObserve(t, ObserveSourceReq{HostKind: adapter.HostPi, SessionID: "pi-huge-1", TranscriptPath: pPiHuge, Cwd: ws})
	h.worker.CheckpointMaxBytes = 4 * 1024 * 1024
	h.worker.CheckpointMaxWall = 5 * time.Second
	for step := 0; step < 4; step++ {
		if _, err := h.worker.ProcessQueuedOnce(ctx, 2); err != nil {
			t.Fatalf("pi huge step %d: %v", step, err)
		}
		if h.getSession(t, obsPiHuge.SourceKey, false).BodyState == BodyStateFailed {
			break
		}
	}
	if s := h.getSession(t, obsPiHuge.SourceKey, false); s.BodyState != BodyStateFailed {
		t.Fatalf("expected Pi >16 MiB line to fail closed (BodyStateFailed), got %s", s.BodyState)
	}
}

func TestPiForkPrefixDedupAndNoiseCoalescing(t *testing.T) {
	h := newTestHarness(t)
	ctx := context.Background()
	ws := h.mkdir(t, "ws-fork")

	parentLines := []string{
		`{"type":"model_change","id":"e1","timestamp":"2026-06-01T10:00:01Z","model":"claude"}`,
		`{"type":"message","id":"e2","timestamp":"2026-06-01T10:00:02Z","message":{"role":"user","content":"parent prompt"}}`,
		`{"type":"message","id":"e3","timestamp":"2026-06-01T10:00:03Z",` +
			`"message":{"role":"toolResult","content":[{"type":"text","text":"tool output 1"}]}}`,
		`{"type":"message","id":"e4","timestamp":"2026-06-01T10:00:04Z",` +
			`"message":{"role":"toolResult","content":[{"type":"text","text":"tool output 2"}]}}`,
	}
	parentPath := writePiTranscript(t, h.piRoot, "--ws-fork--", "pi-p1", ws, "", parentLines...)
	obsParent := h.mustObserve(t, ObserveSourceReq{HostKind: adapter.HostPi, SessionID: "pi-p1", TranscriptPath: parentPath, Cwd: ws})
	if _, err := h.worker.ProcessQueuedOnce(ctx, 4); err != nil {
		t.Fatalf("import parent: %v", err)
	}
	foundNoise := false
	for _, r := range h.listRecords(t, obsParent.SourceKey) {
		txt := receiptPresentationText(r.ReceiptJSON)
		if strings.Contains(txt, `"type":"indexed_noise_span"`) && strings.Contains(txt, `"skipped_entries":2`) {
			foundNoise = true
		}
	}
	if !foundNoise {
		t.Fatalf("expected 2 contiguous Pi toolResult lines coalesced into indexed_noise_span")
	}

	childLines := append(append([]string(nil), parentLines...),
		`{"type":"message","id":"c5","timestamp":"2026-06-01T10:00:05Z","message":{"role":"user","content":"child unique prompt"}}`,
		`{"type":"usage","id":"c6","timestamp":"2026-06-01T10:00:06Z"}`,
		`{"type":"label","id":"c7","timestamp":"2026-06-01T10:00:07Z"}`,
	)
	childPath := writePiTranscript(t, h.piRoot, "--ws-fork--", "pi-c1", ws, parentPath, childLines...)
	obsChild := h.mustObserve(t, ObserveSourceReq{HostKind: adapter.HostPi, SessionID: "pi-c1", TranscriptPath: childPath, Cwd: ws})
	if obsChild.Status != ObserveTracked {
		t.Fatalf("observe child fork: %+v", obsChild)
	}
	if _, err := h.worker.ProcessQueuedOnce(ctx, 4); err != nil {
		t.Fatalf("import child fork: %v", err)
	}

	var foundDedup, foundChildMsg, foundChildNoise bool
	for _, r := range h.listRecords(t, obsChild.SourceKey) {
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
		t.Fatalf("expected fork_prefix_dedup(4) + child msg + indexed_noise_span(2), got dedup=%v msg=%v noise=%v",
			foundDedup, foundChildMsg, foundChildNoise)
	}
	if h.worker.piForkCache.parentScanCount != 1 {
		t.Fatalf("expected 1 parent scan cached, got %d", h.worker.piForkCache.parentScanCount)
	}

	agyID := "b0000000-0000-4000-8000-000000000001"
	agyPath := writeAgyTranscript(t, h.agyRoot, agyID,
		`{"type":"CHECKPOINT","step_index":0,"created_at":"2026-06-01T10:00:00Z"}`,
		`{"type":"SYSTEM_MESSAGE","step_index":1,"created_at":"2026-06-01T10:00:01Z"}`,
		`{"type":"PLANNER_RESPONSE","step_index":2,"created_at":"2026-06-01T10:00:02Z",`+
			`"tool_calls":[{"id":"tc1","name":"run_command","args":{"CommandLine":"ls"}}]}`,
		`{"type":"GENERIC","step_index":3,"created_at":"2026-06-01T10:00:03Z","content":"tool stdout preserved"}`,
	)
	obsAgy := h.mustObserve(t, ObserveSourceReq{HostKind: adapter.HostAgy, SessionID: agyID, TranscriptPath: agyPath, Cwd: ws})
	if _, err := h.worker.ProcessQueuedOnce(ctx, 4); err != nil {
		t.Fatalf("import agy: %v", err)
	}
	recs := h.listRecords(t, obsAgy.SourceKey)
	if len(recs) != 3 || recs[1].SurfaceText == nil || recs[2].SurfaceText == nil {
		t.Fatalf("expected 3 AGY records with surface_text on tool call/output, got %d", len(recs))
	}
}

func TestAdminServiceIdempotentQueueAndRevoke(t *testing.T) {
	h := newTestHarness(t)
	ctx := context.Background()
	ws := h.mkdir(t, "ws-admin")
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
	if err != nil || res1.Status != AdminStatusPartial || len(res1.Changed) != 16 || len(res1.Remaining) != 2 {
		t.Fatalf("unexpected QueueImport batch cap result: (%+v, %v)", res1, err)
	}
	resReplay, err := h.admin.QueueImport(ctx, "req-queue-1", keys)
	if err != nil || !resReplay.Replayed || len(resReplay.Changed) != 16 {
		t.Fatalf("expected idempotent replay, got (%+v, %v)", resReplay, err)
	}
	if _, err := h.admin.RevokeAccess(ctx, "req-queue-1", keys); !errors.Is(err, ErrConflict) {
		t.Fatalf("expected ErrConflict on mismatched action, got %v", err)
	}

	revRes, err := h.admin.RevokeAccess(ctx, "req-revoke-1", []string{keys[0]})
	if err != nil || revRes.Status != AdminStatusRevoked || len(revRes.Changed) != 1 {
		t.Fatalf("RevokeAccess failed: (%+v, %v)", revRes, err)
	}
	s := h.getSession(t, keys[0], false)
	if s.BodyState != BodyStateBlockedUnapproved || derefStr(s.AccessDecision) != AccessDecisionRevoked {
		t.Fatalf("expected blocked_unapproved + revoked, got body=%s dec=%v", s.BodyState, s.AccessDecision)
	}
	if snap := readSessionSnapshot(t, ctx, h.store, keys[0]); snap.JobState != "failed" {
		t.Fatalf("expected active job failed on revoke, got %+v", snap)
	}
}

func TestCorruptLineGapsPiVsCodex(t *testing.T) {
	h := newTestHarness(t)
	ctx := context.Background()
	ws := h.mkdir(t, "ws-gaps")

	piPath := writePiTranscript(t, h.piRoot, "--ws-gaps--", "pi-corrupt-1", ws, "",
		`{not valid json at all`,
		`{"type":"message","id":"ok1","timestamp":"2026-06-01T10:00:02Z","message":{"role":"user","content":"survived corrupt line"}}`,
	)
	obsPi := h.mustObserve(t, ObserveSourceReq{HostKind: adapter.HostPi, SessionID: "pi-corrupt-1", TranscriptPath: piPath, Cwd: ws})
	if _, err := h.worker.ProcessQueuedOnce(ctx, 4); err != nil {
		t.Fatalf("import pi corrupt: %v", err)
	}
	if s := h.getSession(t, obsPi.SourceKey, false); s.BodyState != BodyStateImported {
		t.Fatalf("expected Pi session Imported, got %s", s.BodyState)
	}
	var foundCorrupt, foundSurvivor bool
	for _, r := range h.listRecords(t, obsPi.SourceKey) {
		if strings.Contains(receiptPresentationText(r.ReceiptJSON), `"type":"corrupt_record"`) {
			foundCorrupt = true
		}
		if r.SurfaceText != nil && strings.Contains(*r.SurfaceText, "survived corrupt line") {
			foundSurvivor = true
		}
	}
	if !foundCorrupt || !foundSurvivor {
		t.Fatalf("expected corrupt_record + survivor, got corrupt=%v survivor=%v", foundCorrupt, foundSurvivor)
	}

	codexID := "d0000000-0000-4000-8000-000000000001"
	codexPath := writeCodexRollout(t, h.codexRoot, "2026/06/01", codexID, ws, nil, `{corrupt codex line`)
	obsCodex := h.mustObserve(t, ObserveSourceReq{HostKind: adapter.HostCodex, SessionID: codexID, TranscriptPath: codexPath, Cwd: ws})
	if _, err := h.worker.ProcessQueuedOnce(ctx, 4); err != nil {
		t.Fatalf("import codex corrupt: %v", err)
	}
	if s := h.getSession(t, obsCodex.SourceKey, false); s.BodyState != BodyStateFailed {
		t.Fatalf("expected Codex fail-closed (BodyStateFailed), got %s", s.BodyState)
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
	if err := gate.MarkTrustRevoked(ctx, repoID, h.now.Add(time.Minute).UnixMicro()); err != nil {
		t.Fatalf("MarkTrustRevoked: %v", err)
	}
	states, err := gate.LoadRepositoryGateState(ctx, []model.RepositoryID{repoID})
	if err != nil {
		t.Fatalf("LoadRepositoryGateState: %v", err)
	}
	st := states[repoID]
	if st.Repository.RepositoryRevision != 2 ||
		st.Repository.PredecessorRevision == nil || *st.Repository.PredecessorRevision != 1 ||
		st.Repository.CapabilityState == nil || !st.Repository.CapabilityState.TrustRevoked {
		t.Fatalf("expected rev=2 pred=1 trust_revoked=true, got %+v", st.Repository)
	}

	fs := repo.FilesystemIdentity{Device: 11, Inode: 22}
	otherRepoID, unbornRepoID := model.NewRepositoryID(), model.NewRepositoryID()
	otherWTID, unbornWTID := model.NewWorktreeID(), model.NewWorktreeID()
	otherSnapID, unbornSnapID := model.NewWorktreeSnapshotID(), model.NewWorktreeSnapshotID()
	oldHead := "1111111111111111111111111111111111111111"
	firstCommit, err := repo.ParseGitOid("2222222222222222222222222222222222222222")
	if err != nil {
		t.Fatalf("ParseGitOid: %v", err)
	}
	view := repo.NewRepositoryCurrentView()
	view.Repositories[otherRepoID] = repo.RepositoryInstance{
		RepositoryID: otherRepoID, RepositoryRevision: 1, CommonDirFilesystem: &fs, CurrentPath: "/tmp/unborn-ws",
	}
	view.Repositories[unbornRepoID] = repo.RepositoryInstance{
		RepositoryID: unbornRepoID, RepositoryRevision: 1, CommonDirFilesystem: &fs, CurrentPath: "/tmp/unborn-ws",
	}
	view.Worktrees[otherWTID] = repo.WorktreeInstance{
		WorktreeInstanceID: otherWTID, RepositoryInstanceID: otherRepoID, CurrentSnapshotID: &otherSnapID, Lifecycle: repo.LifecycleActive,
	}
	view.Worktrees[unbornWTID] = repo.WorktreeInstance{
		WorktreeInstanceID: unbornWTID, RepositoryInstanceID: unbornRepoID, CurrentSnapshotID: &unbornSnapID, Lifecycle: repo.LifecycleActive,
	}
	view.Snapshots[otherSnapID] = repo.WorktreeSnapshot{WorktreeSnapshotID: otherSnapID, WorktreeInstanceID: otherWTID, HeadOid: &oldHead}
	view.Snapshots[unbornSnapID] = repo.WorktreeSnapshot{WorktreeSnapshotID: unbornSnapID, WorktreeInstanceID: unbornWTID}

	gotRepo, _, _ := extractDiscoveryIDs(
		repo.RepositoryResolution{}, view,
		&repo.WorkspaceGitLocation{WorktreePath: "/tmp/unborn-ws", CommonDirFilesystem: fs},
		&repo.GitProbeEvidence{HeadOid: &firstCommit},
	)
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
