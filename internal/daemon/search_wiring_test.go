//go:build linux

package daemon

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"evertrace/internal/governance"
	"evertrace/internal/ipc"
	"evertrace/internal/model"
	"evertrace/internal/repo"
	"evertrace/internal/store"
	"evertrace/internal/vector"
)

func daemonUnitVec(dims, axis int) []float32 {
	v := make([]float32, dims)
	v[axis] = 1.0
	return v
}

// TestDaemonOpsServiceHybridSearchVitalityRerankAndReload verifies Parity Gap #3 (G02):
//   - Daemon wires OpsService.Search onto internal/search's hybrid engine (Exact + FTS5 + SQ8 Vector)
//   - Cross-lingual SQ8 recall ("显存爆了" -> English "CUDA out of memory") works end-to-end via Daemon.OpsService
//   - Live forgetting.Overlay vitality fade penalizes fading atoms below active atoms and hides dormant atoms
//   - Live config reload updates [embedding] and [rerank] on OpsService.Search without daemon restart
//   - Strictly post-authorization Rerank strips untrusted repo candidates BEFORE /rerank HTTP dispatch
//   - Pre-retrieval blocked-repo short-circuit skips BOTH /embeddings and /rerank
func TestDaemonOpsServiceHybridSearchVitalityRerankAndReload(t *testing.T) {
	const dims = 64
	const embModel = "daemon-embed-v1"

	var (
		embedCalls   atomic.Int32
		rerankCalls  atomic.Int32
		rerankMu     sync.Mutex
		rerankBodies []string
	)
	provider := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		bodyStr := string(body)
		w.Header().Set("Content-Type", "application/json")
		switch {
		case strings.HasSuffix(r.URL.Path, "/embeddings"):
			embedCalls.Add(1)
			vec := daemonUnitVec(dims, 1)
			switch {
			case strings.Contains(bodyStr, "显存爆了") || strings.Contains(bodyStr, "CUDA"):
				vec = daemonUnitVec(dims, 0)
			case strings.Contains(bodyStr, "vitality_fade_token"):
				vec = daemonUnitVec(dims, 2)
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"object": "list",
				"data": []map[string]any{
					{"object": "embedding", "index": 0, "embedding": vec},
				},
				"usage": map[string]any{"prompt_tokens": 4, "total_tokens": 4},
			})

		case strings.HasSuffix(r.URL.Path, "/rerank"):
			rerankCalls.Add(1)
			rerankMu.Lock()
			rerankBodies = append(rerankBodies, bodyStr)
			rerankMu.Unlock()

			var payload struct {
				Documents []string `json:"documents"`
			}
			_ = json.Unmarshal(body, &payload)
			results := make([]map[string]any, len(payload.Documents))
			for i, doc := range payload.Documents {
				score := 0.10 + float64(i)*0.01
				if strings.Contains(doc, "DAEMON_RERANK_WINNER") {
					score = 0.99
				}
				results[i] = map[string]any{"index": i, "relevance_score": score}
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"results": results})

		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer provider.Close()

	baseURL := provider.URL + "/v1"
	extraTOML := fmt.Sprintf(`
[embedding]
enabled = true
base_url = %q
model = %q
api_key_env = "EVERTRACE_TEST_TOKEN"
dimensions = %d
timeout = "5s"

[rerank]
enabled = false
base_url = %q
model = "daemon-rerank-v1"
api_key_env = "EVERTRACE_TEST_TOKEN"
top_n = 8
timeout = "5s"
`, baseURL, embModel, dims, baseURL)

	env := newTestDaemonEnv(t, extraTOML)

	// Mark repoTrusted trusted and repoUntrusted untrusted in Codex config.
	codexDir := filepath.Join(env.home, ".codex")
	if err := os.MkdirAll(codexDir, 0o700); err != nil {
		t.Fatalf("mkdir codexDir: %v", err)
	}
	trustedPath := filepath.Join(env.root, "repo-trusted")
	untrustedPath := filepath.Join(env.root, "repo-untrusted")
	disabledPath := filepath.Join(env.root, "repo-disabled")
	for _, p := range []string{trustedPath, untrustedPath, disabledPath} {
		if err := os.MkdirAll(p, 0o700); err != nil {
			t.Fatalf("mkdir %s: %v", p, err)
		}
	}
	codexTOML := fmt.Sprintf(
		"[projects.%q]\ntrust_level = \"trusted\"\n\n[projects.%q]\ntrust_level = \"untrusted\"\n",
		trustedPath, untrustedPath,
	)
	if err := os.WriteFile(filepath.Join(codexDir, "config.toml"), []byte(codexTOML), 0o600); err != nil {
		t.Fatalf("write codex config: %v", err)
	}

	ctx := context.Background()
	d, _, _ := startTestDaemon(t, env, Options{
		ConfigPollInterval: time.Hour,
		BrowseOnly:         true,
	})
	d.OpsService().SetReadAuthority(repo.NewCurrentConfigAuthority(codexDir, "", ""))

	nowUS := time.Now().UTC().UnixMicro()
	repoTrusted := model.NewRepositoryID()
	repoUntrusted := model.NewRepositoryID()
	repoDisabled := model.NewRepositoryID()

	// Helper to seed an atom + search_doc with an explicit doc_id.
	type seededAtom struct {
		atomID string
		revID  string
		docID  string
	}
	seedAtomDoc := func(tx *store.Tx, repoID model.RepositoryID, docID, subject, text string, ts int64) (seededAtom, error) {
		aid := model.NewAtomID().String()
		rid := model.NewRevisionID().String()
		rStr := repoID.String()
		if err := tx.UpsertAtom(store.Atom{
			RevisionID:      rid,
			AtomID:          aid,
			IsCurrent:       true,
			Kind:            "fact",
			ScopeKind:       "repository",
			RepositoryID:    &rStr,
			LifecycleStatus: "active",
			EpistemicStatus: "confirmed",
			Authority:       "user_explicit",
			Subject:         subject,
			Predicate:       "states",
			Text:            text,
			CreatedAtUS:     ts,
			OccurredAtUS:    ts,
			IngestedAtUS:    ts,
			PayloadJSON:     fmt.Sprintf(`{"atom_id":%q,"revision_id":%q}`, aid, rid),
		}); err != nil {
			return seededAtom{}, err
		}
		objKind := "atom_revision"
		cur := "current"
		life := "active"
		ep := "confirmed"
		auth := "user_explicit"
		if _, err := tx.UpsertSearchDoc(store.SearchDoc{
			DocID:                 docID,
			RowVariant:            "object",
			CandidateID:           &rid,
			SourceRef:             &aid,
			ObjectKind:            &objKind,
			Currentness:           &cur,
			Lifecycle:             &life,
			Epistemic:             &ep,
			Authority:             &auth,
			InstructionAuthority:  string(model.InstructionAuthorityNone),
			RepositoryID:          &rStr,
			EventTimeUS:           ts,
			RecordedAtUS:          ts,
			TimeDomain:            "event_time",
			RetrievalCompleteness: "complete",
			Text:                  text,
		}); err != nil {
			return seededAtom{}, err
		}
		return seededAtom{atomID: aid, revID: rid, docID: docID}, nil
	}

	var aOOM, aFading, aActive, aDormant, aBaseline, aWinner, aUntrusted seededAtom
	if err := d.store.WithWriteTx(ctx, func(tx *store.Tx) error {
		for idx, rSpec := range []struct {
			id       model.RepositoryID
			path     string
			disabled bool
		}{
			{repoTrusted, trustedPath, false},
			{repoUntrusted, untrustedPath, false},
			{repoDisabled, disabledPath, true},
		} {
			if err := tx.UpsertRepository(store.Repository{
				RepositoryID:       rSpec.id.String(),
				RepositoryRevision: 1,
				ObjectFormat:       "sha1",
				CommonDirDev:       1,
				CommonDirIno:       int64(100 + idx),
				CurrentPath:        rSpec.path,
				UserDisabled:       rSpec.disabled,
				RecordedAtUS:       nowUS,
				PayloadJSON:        fmt.Sprintf(`{"repository_id":%q,"current_path":%q}`, rSpec.id.String(), rSpec.path),
			}); err != nil {
				return err
			}
		}

		var err error
		if aOOM, err = seedAtomDoc(
			tx, repoTrusted, "doc-oom", "gpu", "CUDA out of memory during batch_size=64", nowUS,
		); err != nil {
			return err
		}
		// Give aFading a lexicographically EARLIER doc_id ("doc-fade-0") than aActive ("doc-fade-1")
		// so equal BM25/RRF tie-break would put aFading first unless vitality fade actually scales it down!
		if aFading, err = seedAtomDoc(
			tx, repoTrusted, "doc-fade-0", "vit", "vitality_fade_token shared guidance", nowUS+1,
		); err != nil {
			return err
		}
		if aActive, err = seedAtomDoc(
			tx, repoTrusted, "doc-fade-1", "vit", "vitality_fade_token shared guidance", nowUS+2,
		); err != nil {
			return err
		}
		if aDormant, err = seedAtomDoc(
			tx, repoTrusted, "doc-fade-2", "vit", "vitality_fade_token shared guidance", nowUS+3,
		); err != nil {
			return err
		}
		if aBaseline, err = seedAtomDoc(
			tx, repoTrusted, "doc-rr-b", "rr", "rerank_scope_token baseline guidance", nowUS+4,
		); err != nil {
			return err
		}
		if aWinner, err = seedAtomDoc(
			tx, repoTrusted, "doc-rr-z", "rr", "rerank_scope_token DAEMON_RERANK_WINNER", nowUS+5,
		); err != nil {
			return err
		}
		if aUntrusted, err = seedAtomDoc(
			tx, repoUntrusted, "doc-rr-a", "rr", "rerank_scope_token SECRET_UNTRUSTED_DAEMON_CANARY", nowUS+6,
		); err != nil {
			return err
		}

		// Seed vitality rows: fading (1500 bps = 0.15x) and dormant.
		if err := tx.UpsertMemoryVitality(store.MemoryVitality{
			ObjectKind:        "atom",
			ObjectID:          aFading.atomID,
			State:             "fading",
			LastStrongUseAtUS: nowUS - 1_000_000,
			FadeMultiplierBPS: 1500,
			UpdatedAtUS:       nowUS,
		}); err != nil {
			return err
		}
		dormantAt := nowUS - 500_000
		dormantReason := "inactivity_decay"
		if err := tx.UpsertMemoryVitality(store.MemoryVitality{
			ObjectKind:        "atom",
			ObjectID:          aDormant.atomID,
			State:             "dormant",
			LastStrongUseAtUS: nowUS - 2_000_000,
			DormantAtUS:       &dormantAt,
			DormantReason:     &dormantReason,
			FadeMultiplierBPS: 0,
			UpdatedAtUS:       nowUS,
		}); err != nil {
			return err
		}

		// Upsert SQ8 vectors so "显存爆了" (axis 0) recalls English aOOM via vector similarity,
		// and rerank candidates share axis 1.
		return tx.UpsertVectors(embModel, dims, []vector.UpsertEntry{
			{
				DocID:       aOOM.docID,
				ContentHash: "h:oom",
				ObjectKind:  "atom_revision",
				RepoID:      repoTrusted.String(),
				Embedding:   daemonUnitVec(dims, 0),
			},
			{
				DocID:       aFading.docID,
				ContentHash: "h:fading",
				ObjectKind:  "atom_revision",
				RepoID:      repoTrusted.String(),
				Embedding:   daemonUnitVec(dims, 2),
			},
			{
				DocID:       aActive.docID,
				ContentHash: "h:active",
				ObjectKind:  "atom_revision",
				RepoID:      repoTrusted.String(),
				Embedding:   daemonUnitVec(dims, 2),
			},
			{
				DocID:       aDormant.docID,
				ContentHash: "h:dormant",
				ObjectKind:  "atom_revision",
				RepoID:      repoTrusted.String(),
				Embedding:   daemonUnitVec(dims, 2),
			},
			{
				DocID:       aBaseline.docID,
				ContentHash: "h:baseline",
				ObjectKind:  "atom_revision",
				RepoID:      repoTrusted.String(),
				Embedding:   daemonUnitVec(dims, 1),
			},
			{
				DocID:       aWinner.docID,
				ContentHash: "h:winner",
				ObjectKind:  "atom_revision",
				RepoID:      repoTrusted.String(),
				Embedding:   daemonUnitVec(dims, 1),
			},
			{
				DocID:       aUntrusted.docID,
				ContentHash: "h:untrusted",
				ObjectKind:  "atom_revision",
				RepoID:      repoUntrusted.String(),
				Embedding:   daemonUnitVec(dims, 1),
			},
		}, nowUS+10)
	}); err != nil {
		t.Fatalf("seed daemon search fixtures: %v", err)
	}
	if err := d.forgetting.Sync(ctx); err != nil {
		t.Fatalf("forgetting.Sync: %v", err)
	}

	// 1. Cross-lingual SQ8 hybrid vector recall via Daemon.OpsService.Search.
	zhPage, err := d.OpsService().Search(ctx, governance.HumanSearchRequest{
		Text: "显存爆了",
		Selection: governance.MemoryScopeSelection{
			Kind:         governance.ScopeSelectionRepository,
			RepositoryID: &repoTrusted,
		},
		Limit: 8,
	})
	if err != nil {
		t.Fatalf("cross-lingual OpsService.Search: %v", err)
	}
	if embedCalls.Load() == 0 {
		t.Fatalf("expected Daemon.OpsService.Search to call /embeddings")
	}
	foundOOM := false
	for _, c := range zhPage.Result.Candidates {
		if c.CandidateID == aOOM.revID {
			foundOOM = true
		}
	}
	if !foundOOM {
		t.Fatalf("expected cross-lingual SQ8 recall of %s, got %+v", aOOM.revID, zhPage.Result.Candidates)
	}

	// 2. Vitality fade ordering (aActive outranks aFading despite later doc_id) & dormant exclusion.
	vitPage, err := d.OpsService().Search(ctx, governance.HumanSearchRequest{
		Text: "vitality_fade_token",
		Selection: governance.MemoryScopeSelection{
			Kind:         governance.ScopeSelectionRepository,
			RepositoryID: &repoTrusted,
		},
		Limit: 8,
	})
	if err != nil {
		t.Fatalf("vitality OpsService.Search: %v", err)
	}
	activeIdx, fadingIdx := -1, -1
	for i, c := range vitPage.Result.Candidates {
		switch c.CandidateID {
		case aActive.revID:
			activeIdx = i
			if !slices.Contains(c.RetrievalOrigins, "fts") || !slices.Contains(c.RetrievalOrigins, "vector") {
				t.Fatalf("expected hybrid fts+vector origins on active hit, got %v", c.RetrievalOrigins)
			}
		case aFading.revID:
			fadingIdx = i
		case aDormant.revID:
			t.Fatalf("dormant atom %s must be excluded from default search", aDormant.revID)
		}
	}
	if activeIdx < 0 || fadingIdx < 0 || activeIdx >= fadingIdx {
		t.Fatalf("vitality fade did not rank active (%s @ %d) ahead of fading (%s @ %d): %+v",
			aActive.revID, activeIdx, aFading.revID, fadingIdx, vitPage.Result.Candidates)
	}

	// 3. Hot-reload config to enable [rerank], then verify post-auth rerank isolation across ScopeSelectionAll.
	cli, err := ipc.Connect(ctx, d.SocketPath(), testBuildVersion, ipc.ClientCLI, 2*time.Second)
	if err != nil {
		t.Fatalf("ipc.Connect: %v", err)
	}
	defer cli.Close()

	cfgRerankOn := fmt.Sprintf(`config_version = 1

[runtime]
data_dir = %q
log_level = "info"

[embedding]
enabled = true
base_url = %q
model = %q
api_key_env = "EVERTRACE_TEST_TOKEN"
dimensions = %d
timeout = "5s"

[rerank]
enabled = true
base_url = %q
model = "daemon-rerank-v1"
api_key_env = "EVERTRACE_TEST_TOKEN"
top_n = 8
timeout = "5s"
`, env.dataDir, baseURL, embModel, dims, baseURL)
	writeDaemonConfigAtomic(t, env.configPath, cfgRerankOn)
	relResp, err := cli.Call(ctx, model.NewRequestID(), ipc.Command{Kind: ipc.CommandConfigReload})
	if err != nil || relResp.ConfigReload == nil || relResp.ConfigReload.Outcome != ipc.ConfigReloadApplied {
		t.Fatalf("ConfigReload(rerank on): resp=%+v err=%v", relResp, err)
	}

	rerankCalls.Store(0)
	rerankMu.Lock()
	rerankBodies = nil
	rerankMu.Unlock()

	allPage, err := d.OpsService().Search(ctx, governance.HumanSearchRequest{
		Text:      "rerank_scope_token",
		Selection: governance.MemoryScopeSelection{Kind: governance.ScopeSelectionAll},
		Limit:     8,
	})
	if err != nil {
		t.Fatalf("ScopeSelectionAll OpsService.Search: %v", err)
	}
	if len(allPage.Result.Candidates) < 2 {
		t.Fatalf("expected >=2 authorized candidates via hybrid vector+FTS5, got %+v", allPage.Result.Candidates)
	}
	if allPage.Result.Candidates[0].CandidateID != aWinner.revID {
		t.Fatalf("expected post-auth rerank winner %s at rank 0, got %+v", aWinner.revID, allPage.Result.Candidates)
	}
	for _, c := range allPage.Result.Candidates {
		if c.CandidateID == aUntrusted.revID {
			t.Fatalf("untrusted candidate %s leaked into WebUI results", aUntrusted.revID)
		}
	}
	if rerankCalls.Load() == 0 {
		t.Fatalf("expected live-reloaded /rerank to be called")
	}
	rerankMu.Lock()
	captured := slices.Clone(rerankBodies)
	rerankMu.Unlock()
	for _, body := range captured {
		if strings.Contains(body, "SECRET_UNTRUSTED_DAEMON_CANARY") {
			t.Fatalf("SECURITY VIOLATION: untrusted repo row reached /rerank payload: %s", body)
		}
	}
	if allPage.Result.Completeness != governance.RetrievalPartial ||
		!slices.Contains(allPage.Result.DegradedReasons, "source_read_restricted") {
		t.Fatalf("expected partial + source_read_restricted, got comp=%s reasons=%v",
			allPage.Result.Completeness, allPage.Result.DegradedReasons)
	}

	// 4. Pre-retrieval blocked-repo short-circuit MUST NOT invoke /embeddings or /rerank.
	embedCalls.Store(0)
	rerankCalls.Store(0)
	blockedPage, err := d.OpsService().Search(ctx, governance.HumanSearchRequest{
		Text: "CUDA out of memory",
		Selection: governance.MemoryScopeSelection{
			Kind:         governance.ScopeSelectionRepository,
			RepositoryID: &repoDisabled,
		},
		Limit: 8,
	})
	if err != nil {
		t.Fatalf("blocked repo OpsService.Search: %v", err)
	}
	if embedCalls.Load() != 0 || rerankCalls.Load() != 0 {
		t.Fatalf("pre-retrieval blocked repo must not call /embeddings (%d) or /rerank (%d)",
			embedCalls.Load(), rerankCalls.Load())
	}
	if len(blockedPage.Result.Candidates) != 0 ||
		blockedPage.Result.Completeness != governance.RetrievalUnknown ||
		!slices.Contains(blockedPage.Result.DegradedReasons, "source_read_restricted") {
		t.Fatalf("unexpected blocked repo result: %+v", blockedPage.Result)
	}

	// 5. Hot-reload config to disable [embedding] and [rerank] -> zero HTTP calls, local FTS5 still succeeds.
	cfgLocalOnly := fmt.Sprintf(`config_version = 1

[runtime]
data_dir = %q
log_level = "info"

[embedding]
enabled = false

[rerank]
enabled = false
`, env.dataDir)
	writeDaemonConfigAtomic(t, env.configPath, cfgLocalOnly)
	relOff, err := cli.Call(ctx, model.NewRequestID(), ipc.Command{Kind: ipc.CommandConfigReload})
	if err != nil || relOff.ConfigReload == nil || relOff.ConfigReload.Outcome != ipc.ConfigReloadApplied {
		t.Fatalf("ConfigReload(local only): resp=%+v err=%v", relOff, err)
	}
	embedCalls.Store(0)
	rerankCalls.Store(0)
	ftsPage, err := d.OpsService().Search(ctx, governance.HumanSearchRequest{
		Text: "CUDA out of memory",
		Selection: governance.MemoryScopeSelection{
			Kind:         governance.ScopeSelectionRepository,
			RepositoryID: &repoTrusted,
		},
		Limit: 8,
	})
	if err != nil {
		t.Fatalf("local-only FTS5 OpsService.Search: %v", err)
	}
	if embedCalls.Load() != 0 || rerankCalls.Load() != 0 {
		t.Fatalf("expected 0 provider HTTP calls after disabling embedding+rerank, got embed=%d rerank=%d",
			embedCalls.Load(), rerankCalls.Load())
	}
	if len(ftsPage.Result.Candidates) != 1 || ftsPage.Result.Candidates[0].CandidateID != aOOM.revID {
		t.Fatalf("expected local FTS5 hit %s, got %+v", aOOM.revID, ftsPage.Result.Candidates)
	}
}
