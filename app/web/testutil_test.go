package web

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"evertrace/app/governance"
	"evertrace/app/ops"
	"evertrace/core/codec"
	"evertrace/core/config"
	"evertrace/core/model"
	"evertrace/edge/ipc"
	"evertrace/memory/forgetting"
	"evertrace/storage/store"
)

const (
	testRepoID     = "repo:019d0000-0000-7000-8000-000000000001"
	testWorktreeID = "wt:019d0000-0000-7000-8000-000000000002"
	testTaskID     = "task:019d0000-0000-7000-8000-000000000003"
	testJobID      = "019d0000-0000-7000-8000-0000000000aa"
	testPropID     = "proposal:019d0000-0000-7000-8000-000000000010"
	testPropRevID  = "019d0000-0000-7000-8000-000000000011"
	testProcID     = "proc:019d0000-0000-7000-8000-000000000020"
	testProcRevA   = "019d0000-0000-7000-8000-000000000021"
	testProcRevB   = "019d0000-0000-7000-8000-000000000022"
	testAtomID     = "atom:019d0000-0000-7000-8000-000000000030"
	testAtomRevID  = "019d0000-0000-7000-8000-000000000031"
	testDigest1    = "sdig:019d0000-0000-7000-8000-000000000041"
	testDigest2    = "sdig:019d0000-0000-7000-8000-000000000042"
	testReqID      = "019d0000-0000-7000-8000-0000000000ff"
)

type testEnv struct {
	t          *testing.T
	dir        string
	cfgPath    string
	store      *store.Store
	cfgMgr     *config.Manager
	review     *governance.ReviewService
	ops        *ops.Service
	forgetting *forgetting.Engine
	srv        *Server
	clockMu    sync.Mutex
	curTime    time.Time
}

func newTestEnv(t *testing.T, customize func(*Options)) *testEnv {
	t.Helper()
	dir := t.TempDir()
	dataDir := filepath.Join(dir, "data")
	if err := os.MkdirAll(dataDir, 0o700); err != nil {
		t.Fatalf("mkdir dataDir: %v", err)
	}
	cfgPath := filepath.Join(dir, "config.toml")
	cfgSrc := "config_version = 1\n\n[runtime]\ndata_dir = " + strconv.Quote(dataDir) + "\n"
	if err := os.WriteFile(cfgPath, []byte(cfgSrc), 0o600); err != nil {
		t.Fatalf("write config.toml: %v", err)
	}
	effCfg, err := config.ParseTOML(cfgSrc)
	if err != nil {
		t.Fatalf("parse config: %v", err)
	}
	cfgMgr, err := config.NewManager(cfgPath, effCfg, config.ManagerHooks{})
	if err != nil {
		t.Fatalf("new config manager: %v", err)
	}
	st, err := store.Open(dataDir)
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })

	env := &testEnv{t: t, dir: dir, cfgPath: cfgPath, store: st, cfgMgr: cfgMgr, curTime: time.Unix(1_700_000_000, 0)}
	clk := func() time.Time {
		env.clockMu.Lock()
		defer env.clockMu.Unlock()
		return env.curTime
	}
	rev := governance.NewReviewService(st, governance.WithReviewClock(clk))
	opsSvc, err := ops.NewService(st, ops.Options{
		ConfigManager: cfgMgr,
		Clock:         clk,
		RegisteredHosts: []ipc.RegisteredHostInfo{
			{HostID: "codex_installed", Label: "Codex (受管接入)", WiringVerified: true},
			{HostID: "pi_installed", Label: "Pi (受管接入)", WiringVerified: true},
			{HostID: "agy_installed", Label: "Antigravity (受管接入)", WiringVerified: true},
		},
	})
	if err != nil {
		t.Fatalf("new ops: %v", err)
	}
	fg, err := forgetting.New(st, forgetting.WithClock(clk))
	if err != nil {
		t.Fatalf("new forgetting: %v", err)
	}
	opts := Options{Store: st, ConfigManager: cfgMgr, Review: rev, Ops: opsSvc, Forgetting: fg, Clock: clk, Port: 8765}
	if customize != nil {
		customize(&opts)
	}
	srv, err := NewServer(opts)
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	env.review, env.ops, env.forgetting, env.srv = rev, opsSvc, fg, srv
	return env
}

func (e *testEnv) doReq(method, path string, headers map[string]string, body []byte) *httptest.ResponseRecorder {
	e.t.Helper()
	var rdr *bytes.Reader
	if body != nil {
		rdr = bytes.NewReader(body)
	} else {
		rdr = bytes.NewReader(nil)
	}
	req := httptest.NewRequest(method, "http://127.0.0.1:8765"+path, rdr)
	req.Host = "127.0.0.1:8765"
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	rec := httptest.NewRecorder()
	e.srv.ServeHTTP(rec, req)
	return rec
}

func (e *testEnv) postJSON(path string, payload any) (int, map[string]any, *httptest.ResponseRecorder) {
	e.t.Helper()
	b, err := json.Marshal(payload)
	if err != nil {
		e.t.Fatalf("marshal payload: %v", err)
	}
	rec := e.doReq(http.MethodPost, path, map[string]string{
		"Origin": "http://127.0.0.1:8765", "Content-Type": "application/json",
	}, b)
	var decoded map[string]any
	if rec.Body.Len() > 0 {
		_ = json.Unmarshal(rec.Body.Bytes(), &decoded)
	}
	return rec.Code, decoded, rec
}

func (e *testEnv) mustPostOK(path string, payload any) map[string]any {
	e.t.Helper()
	code, m, rec := e.postJSON(path, payload)
	if code != http.StatusOK {
		e.t.Fatalf("POST %s expected 200, got %d: %s", path, code, rec.Body.String())
	}
	return m
}

func seedRepoAndWorktree(t *testing.T, st *store.Store, repoPath string) {
	t.Helper()
	nowUS := int64(1_700_000_000_000_000)
	if err := st.WithWriteTx(context.Background(), func(tx *store.Tx) error {
		if err := tx.UpsertRepository(store.Repository{
			RepositoryID: testRepoID, CurrentPath: repoPath, RepositoryRevision: 1,
			ObjectFormat: "sha1", CommonDirDev: 1, CommonDirIno: 101,
			RecordedAtUS: nowUS, PayloadJSON: `{}`,
		}); err != nil {
			return err
		}
		if err := tx.UpsertWorktree(store.Worktree{
			WorktreeID: testWorktreeID, WorktreeRevision: 1, IsCurrent: true,
			RepositoryID: testRepoID, Kind: "main", Lifecycle: "active",
			CurrentPath: &repoPath, RecordedAtUS: nowUS, PayloadJSON: `{}`,
		}); err != nil {
			return err
		}
		return tx.UpsertTask(store.Task{
			RevisionID: newUUIDv7String(), TaskID: testTaskID, IsCurrent: true,
			CanonicalGoal: "Build EverTrace WebUI", Lifecycle: "active",
			CreatedAtUS: nowUS, OccurredAtUS: nowUS, IngestedAtUS: nowUS, PayloadJSON: `{}`,
		})
	}); err != nil {
		t.Fatalf("seedRepoAndWorktree: %v", err)
	}
}

func sampleAtom(atomID, revID, subject, text string, scope model.Scope) model.Atom {
	nowUS := int64(1_700_000_000_000_000)
	return model.Atom{
		AtomID: model.AtomID(atomID), RevisionID: model.RevisionID(revID),
		Kind: model.AtomKindConstraint, EpistemicStatus: model.EpistemicSupported,
		Authority: model.AuthorityUserExplicit, LifecycleStatus: model.AtomLifecycleActive,
		Scope: scope, ConditionIRVersion: 1, ApplicabilityExpr: model.ApplicabilityAlways(),
		ValidityInterval: model.ValidityInterval{ValidFromUS: nowUS},
		Value: model.AtomValue{
			Text: text, Subject: subject, Predicate: "requires",
			Qualifiers:           codec.NonNilSlice[model.SemanticQualifier]{},
			CriticalRevisionRefs: codec.NonNilSlice[model.RevisionID]{},
		},
		Provenance:              codec.NonNilSlice[model.AtomProvenance]{model.ProvenanceUserAsserted},
		SourceObservationRefs:   codec.NonNilSlice[model.SourceObservationID]{},
		EvidenceRefs:            codec.NonNilSlice[string]{},
		SupersedesRevisionRefs:  codec.NonNilSlice[model.RevisionID]{},
		SupportsRevisionRefs:    codec.NonNilSlice[model.RevisionID]{},
		ContradictsRevisionRefs: codec.NonNilSlice[model.RevisionID]{},
		CreatedAtUS:             nowUS,
	}
}

func seedAtom(t *testing.T, st *store.Store, a model.Atom, seqOffset int64) {
	t.Helper()
	raw, err := codec.MarshalCanonical(a)
	if err != nil {
		t.Fatalf("marshal atom: %v", err)
	}
	var repoID, wtID, taskID *string
	if a.Scope.RepositoryID != "" {
		s := a.Scope.RepositoryID.String()
		repoID = &s
	}
	if a.Scope.WorktreeID != "" {
		s := a.Scope.WorktreeID.String()
		wtID = &s
	}
	if a.Scope.TaskID != "" {
		s := a.Scope.TaskID.String()
		taskID = &s
	}
	if err := st.WithWriteTx(context.Background(), func(tx *store.Tx) error {
		return tx.UpsertAtom(store.Atom{
			RevisionID: a.RevisionID.String(), AtomID: a.AtomID.String(), IsCurrent: true,
			ScopeKind: string(a.Scope.Kind), RepositoryID: repoID, WorktreeID: wtID, TaskID: taskID,
			Kind: string(a.Kind), Authority: string(a.Authority), LifecycleStatus: string(a.LifecycleStatus),
			CreatedAtUS: a.CreatedAtUS, OccurredAtUS: a.CreatedAtUS + seqOffset*1000, IngestedAtUS: a.CreatedAtUS,
			PayloadJSON: string(raw),
		})
	}); err != nil {
		t.Fatalf("seedAtom: %v", err)
	}
}

func sampleProcedureDraft(title string) model.ProcedureDraft {
	return model.ProcedureDraft{
		Title: title, Summary: "统一后的构建与回归排查流程。", Kind: model.ProcedureKindWorkflow,
		Scope: model.RepositoryScope(testRepoID),
		When: model.ProcedureWhen{
			Stage: "diagnose", Goals: codec.NonNilSlice[string]{"排查失败测试"},
			Targets: codec.NonNilSlice[string]{"pytest"}, Signals: codec.NonNilSlice[string]{"exit code != 0"},
			Requires: codec.NonNilSlice[string]{}, Excludes: codec.NonNilSlice[string]{},
		},
		ConditionIRVersion: 1,
		ApplicabilityExpr:  model.ConstraintAll(),
		AvoidExpr:          model.ConstraintNot(model.ConstraintAll()),
		CompletionExpr:     model.ConstraintAll(),
		Actions: model.ProcedureActions{
			Stages:   codec.NonNilSlice[string]{"先运行最窄失败测试", "定位根因并验证修复"},
			Branches: codec.NonNilSlice[model.ProcedureBranch]{},
			Avoid:    codec.NonNilSlice[string]{"盲目修改无关模块"},
		},
		Done: model.ProcedureDone{
			Success: codec.NonNilSlice[string]{"目标测试通过"},
			Abort:   codec.NonNilSlice[string]{"依赖环境不可用"},
			Verify:  codec.NonNilSlice[string]{"运行 go test ./app/web/..."},
		},
		Pitfalls:            codec.NonNilSlice[string]{"不要跳过回归检查"},
		EvidenceRefs:        codec.NonNilSlice[string]{testDigest1, testDigest2},
		SupportRevisionRefs: codec.NonNilSlice[model.RevisionID]{},
	}
}

func ptrBool(v bool) *bool    { return &v }
func ptrStr(s string) *string { return &s }

func jsonContains(m any, needle string) bool {
	b, _ := json.Marshal(m)
	return strings.Contains(string(b), needle)
}
