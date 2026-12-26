//go:build linux

package daemon

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"evertrace/app/ops"
	"evertrace/core/model"
	"evertrace/edge/ipc"
	"evertrace/hosts/repo"
	"evertrace/storage/store"
	"evertrace/storage/vector"
	"evertrace/tests/memtest"
)

func TestDaemonOpsServiceHybridSearchVitalityRerankAndReload(t *testing.T) {
	const dims, embModel = 64, "daemon-embed-v1"

	var (
		embedCalls, rerankCalls atomic.Int32
		rerankMu                sync.Mutex
		rerankBodies            []string
	)
	provider := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		bodyStr := string(body)
		w.Header().Set("Content-Type", "application/json")
		switch {
		case strings.HasSuffix(r.URL.Path, "/embeddings"):
			embedCalls.Add(1)
			axis := 1
			if strings.Contains(bodyStr, "显存爆了") || strings.Contains(bodyStr, "CUDA") {
				axis = 0
			} else if strings.Contains(bodyStr, "vitality_fade_token") {
				axis = 2
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"object": "list",
				"data":   []map[string]any{{"object": "embedding", "index": 0, "embedding": memtest.UnitVec(dims, axis)}},
				"usage":  map[string]any{"prompt_tokens": 4, "total_tokens": 4},
			})
		case strings.HasSuffix(r.URL.Path, "/rerank"):
			rerankCalls.Add(1)
			rerankMu.Lock()
			rerankBodies = append(rerankBodies, bodyStr)
			rerankMu.Unlock()
			var payload struct{ Documents []string }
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
	embBlock := fmt.Sprintf(
		"\n[embedding]\nenabled = true\nbase_url = %q\nmodel = %q\napi_key_env = \"EVERTRACE_TEST_TOKEN\"\ndimensions = %d\ntimeout = \"5s\"\n",
		baseURL, embModel, dims,
	)
	rerankBlock := func(enabled bool) string {
		return fmt.Sprintf(
			"\n[rerank]\nenabled = %t\nbase_url = %q\nmodel = \"daemon-rerank-v1\"\napi_key_env = \"EVERTRACE_TEST_TOKEN\"\ntop_n = 8\ntimeout = \"5s\"\n",
			enabled, baseURL,
		)
	}

	env := newTestDaemonEnv(t, embBlock+rerankBlock(false))
	codexDir := filepath.Join(env.home, ".codex")
	trustedPath := filepath.Join(env.root, "repo-trusted")
	untrustedPath := filepath.Join(env.root, "repo-untrusted")
	disabledPath := filepath.Join(env.root, "repo-disabled")
	mustMkdirs(t, codexDir, trustedPath, untrustedPath, disabledPath)
	codexTOML := fmt.Sprintf("[projects.%q]\ntrust_level = \"trusted\"\n\n[projects.%q]\ntrust_level = \"untrusted\"\n", trustedPath, untrustedPath)
	mustWriteFile(t, filepath.Join(codexDir, "config.toml"), codexTOML)

	ctx := context.Background()
	d, _, _ := startTestDaemon(t, env, Options{ConfigPollInterval: time.Hour, Paused: true})
	d.OpsService().SetReadAuthority(repo.NewCurrentConfigAuthority(codexDir, "", ""))

	nowUS := time.Now().UTC().UnixMicro()
	repoTrusted, repoUntrusted, repoDisabled := model.NewRepositoryID(), model.NewRepositoryID(), model.NewRepositoryID()

	type seededAtom struct{ atomID, revID, docID string }
	seedAtomDoc := func(tx *store.Tx, repoID model.RepositoryID, docID, subject, text string, ts int64) (seededAtom, error) {
		aid, rid, rStr := model.NewAtomID().String(), model.NewRevisionID().String(), repoID.String()
		if err := tx.UpsertAtom(store.Atom{
			RevisionID: rid, AtomID: aid, IsCurrent: true, Kind: "fact", ScopeKind: "repository", RepositoryID: &rStr,
			LifecycleStatus: "active", EpistemicStatus: "confirmed", Authority: "user_explicit",
			Subject: subject, Predicate: "states", Text: text, CreatedAtUS: ts, OccurredAtUS: ts, IngestedAtUS: ts,
			PayloadJSON: fmt.Sprintf(`{"atom_id":%q,"revision_id":%q}`, aid, rid),
		}); err != nil {
			return seededAtom{}, err
		}
		objKind, cur, life, ep, auth := "atom_revision", "current", "active", "confirmed", "user_explicit"
		_, err := tx.UpsertSearchDoc(store.SearchDoc{
			DocID: docID, RowVariant: "object", CandidateID: &rid, SourceRef: &aid, ObjectKind: &objKind,
			Currentness: &cur, Lifecycle: &life, Epistemic: &ep, Authority: &auth,
			InstructionAuthority: string(model.InstructionAuthorityNone), RepositoryID: &rStr,
			EventTimeUS: ts, RecordedAtUS: ts, TimeDomain: "event_time", RetrievalCompleteness: "complete", Text: text,
		})
		return seededAtom{aid, rid, docID}, err
	}

	var aOOM, aFading, aActive, aDormant, aBaseline, aWinner, aUntrusted seededAtom
	if err := d.store.WithWriteTx(ctx, func(tx *store.Tx) error {
		for idx, rSpec := range []struct {
			id       model.RepositoryID
			path     string
			disabled bool
		}{
			{repoTrusted, trustedPath, false}, {repoUntrusted, untrustedPath, false}, {repoDisabled, disabledPath, true},
		} {
			if err := tx.UpsertRepository(store.Repository{
				RepositoryID: rSpec.id.String(), RepositoryRevision: 1, ObjectFormat: "sha1",
				CommonDirDev: 1, CommonDirIno: int64(100 + idx), CurrentPath: rSpec.path, UserDisabled: rSpec.disabled,
				RecordedAtUS: nowUS, PayloadJSON: fmt.Sprintf(`{"repository_id":%q,"current_path":%q}`, rSpec.id.String(), rSpec.path),
			}); err != nil {
				return err
			}
		}
		specs := []struct {
			dst  *seededAtom
			repo model.RepositoryID
			doc  string
			subj string
			text string
			dt   int64
		}{
			{&aOOM, repoTrusted, "doc-oom", "gpu", "CUDA out of memory during batch_size=64", 0},
			{&aFading, repoTrusted, "doc-fade-0", "vit", "vitality_fade_token shared guidance", 1},
			{&aActive, repoTrusted, "doc-fade-1", "vit", "vitality_fade_token shared guidance", 2},
			{&aDormant, repoTrusted, "doc-fade-2", "vit", "vitality_fade_token shared guidance", 3},
			{&aBaseline, repoTrusted, "doc-rr-b", "rr", "rerank_scope_token baseline guidance", 4},
			{&aWinner, repoTrusted, "doc-rr-z", "rr", "rerank_scope_token DAEMON_RERANK_WINNER", 5},
			{&aUntrusted, repoUntrusted, "doc-rr-a", "rr", "rerank_scope_token SECRET_UNTRUSTED_DAEMON_CANARY", 6},
		}
		for _, sp := range specs {
			var err error
			if *sp.dst, err = seedAtomDoc(tx, sp.repo, sp.doc, sp.subj, sp.text, nowUS+sp.dt); err != nil {
				return err
			}
		}
		if err := tx.UpsertMemoryVitality(store.MemoryVitality{
			ObjectKind: "atom", ObjectID: aFading.atomID, State: "fading",
			LastStrongUseAtUS: nowUS - 1_000_000, FadeMultiplierBPS: 1500, UpdatedAtUS: nowUS,
		}); err != nil {
			return err
		}
		dormantAt, dormantReason := nowUS-500_000, "inactivity_decay"
		if err := tx.UpsertMemoryVitality(store.MemoryVitality{
			ObjectKind: "atom", ObjectID: aDormant.atomID, State: "dormant",
			LastStrongUseAtUS: nowUS - 2_000_000, DormantAtUS: &dormantAt, DormantReason: &dormantReason, UpdatedAtUS: nowUS,
		}); err != nil {
			return err
		}
		vec := func(a seededAtom, hash string, repoID model.RepositoryID, axis int) vector.UpsertEntry {
			return vector.UpsertEntry{
				DocID: a.docID, ContentHash: hash, ObjectKind: "atom_revision",
				RepoID: repoID.String(), Embedding: memtest.UnitVec(dims, axis),
			}
		}
		return tx.UpsertVectors(embModel, dims, []vector.UpsertEntry{
			vec(aOOM, "h:oom", repoTrusted, 0), vec(aFading, "h:fading", repoTrusted, 2),
			vec(aActive, "h:active", repoTrusted, 2), vec(aDormant, "h:dormant", repoTrusted, 2),
			vec(aBaseline, "h:baseline", repoTrusted, 1), vec(aWinner, "h:winner", repoTrusted, 1),
			vec(aUntrusted, "h:untrusted", repoUntrusted, 1),
		}, nowUS+10)
	}); err != nil {
		t.Fatalf("seed daemon search fixtures: %v", err)
	}

	repoSel := func(id *model.RepositoryID) ops.MemoryScopeSelection {
		if id == nil {
			return ops.MemoryScopeSelection{Kind: ops.ScopeSelectionAll}
		}
		return ops.MemoryScopeSelection{Kind: ops.ScopeSelectionRepository, RepositoryID: id}
	}

	zhPage, err := d.OpsService().Search(ctx, ops.HumanSearchRequest{Text: "显存爆了", Selection: repoSel(&repoTrusted), Limit: 8})
	if err != nil || embedCalls.Load() == 0 {
		t.Fatalf("cross-lingual Search: err=%v embedCalls=%d", err, embedCalls.Load())
	}
	if !slices.ContainsFunc(zhPage.Result.Candidates, func(c ops.HumanSearchCandidate) bool { return c.CandidateID == aOOM.revID }) {
		t.Fatalf("expected cross-lingual SQ8 recall of %s, got %+v", aOOM.revID, zhPage.Result.Candidates)
	}

	vitPage, err := d.OpsService().Search(ctx, ops.HumanSearchRequest{Text: "vitality_fade_token", Selection: repoSel(&repoTrusted), Limit: 8})
	if err != nil {
		t.Fatalf("vitality Search: %v", err)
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
		t.Fatalf("vitality fade did not rank active (%d) ahead of fading (%d)", activeIdx, fadingIdx)
	}

	cli := dialTestIPC(t, d, ipc.ClientCLI, 2*time.Second)
	mustReloadConfig(t, cli, env.configPath, renderTestConfig(env.dataDir, "info", embBlock+rerankBlock(true)))

	rerankCalls.Store(0)
	rerankMu.Lock()
	rerankBodies = nil
	rerankMu.Unlock()

	allPage, err := d.OpsService().Search(ctx, ops.HumanSearchRequest{Text: "rerank_scope_token", Selection: repoSel(nil), Limit: 8})
	if err != nil || len(allPage.Result.Candidates) < 2 || allPage.Result.Candidates[0].CandidateID != aWinner.revID {
		t.Fatalf("ScopeSelectionAll Search: err=%v cands=%+v", err, allPage)
	}
	for _, c := range allPage.Result.Candidates {
		if c.CandidateID == aUntrusted.revID {
			t.Fatalf("untrusted candidate %s leaked into WebUI results", aUntrusted.revID)
		}
	}
	if rerankCalls.Load() == 0 {
		t.Fatal("expected live-reloaded /rerank to be called")
	}
	rerankMu.Lock()
	for _, body := range rerankBodies {
		if strings.Contains(body, "SECRET_UNTRUSTED_DAEMON_CANARY") {
			rerankMu.Unlock()
			t.Fatalf("SECURITY VIOLATION: untrusted repo row reached /rerank payload: %s", body)
		}
	}
	rerankMu.Unlock()
	if allPage.Result.Completeness != ops.RetrievalPartial || !slices.Contains(allPage.Result.DegradedReasons, "source_read_restricted") {
		t.Fatalf("expected partial + source_read_restricted, got comp=%s reasons=%v", allPage.Result.Completeness, allPage.Result.DegradedReasons)
	}

	embedCalls.Store(0)
	rerankCalls.Store(0)
	blockedPage, err := d.OpsService().Search(ctx, ops.HumanSearchRequest{Text: "CUDA out of memory", Selection: repoSel(&repoDisabled), Limit: 8})
	if err != nil || embedCalls.Load() != 0 || rerankCalls.Load() != 0 ||
		len(blockedPage.Result.Candidates) != 0 || blockedPage.Result.Completeness != ops.RetrievalUnknown ||
		!slices.Contains(blockedPage.Result.DegradedReasons, "source_read_restricted") {
		t.Fatalf("blocked repo check failed: embed=%d rerank=%d page=%+v err=%v", embedCalls.Load(), rerankCalls.Load(), blockedPage, err)
	}

	mustReloadConfig(t, cli, env.configPath, renderTestConfig(env.dataDir, "info", "\n[embedding]\nenabled = false\n\n[rerank]\nenabled = false\n"))
	embedCalls.Store(0)
	rerankCalls.Store(0)
	ftsPage, err := d.OpsService().Search(ctx, ops.HumanSearchRequest{Text: "CUDA out of memory", Selection: repoSel(&repoTrusted), Limit: 8})
	if err != nil || embedCalls.Load() != 0 || rerankCalls.Load() != 0 ||
		len(ftsPage.Result.Candidates) != 1 || ftsPage.Result.Candidates[0].CandidateID != aOOM.revID {
		t.Fatalf("local-only FTS5 Search failed: embed=%d rerank=%d page=%+v err=%v", embedCalls.Load(), rerankCalls.Load(), ftsPage, err)
	}
}
