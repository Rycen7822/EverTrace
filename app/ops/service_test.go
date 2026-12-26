package ops

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"evertrace/core/codec"
	"evertrace/core/config"
	"evertrace/core/model"
	"evertrace/edge/ipc"
	"evertrace/storage/store"
	"evertrace/tests/memtest"
	"github.com/google/uuid"
)

func revTestHash(b byte) [32]byte {
	var h [32]byte
	for i := range h {
		h[i] = b
	}
	return h
}

type opsTestEnv struct {
	t       *testing.T
	dataDir string
	store   *store.Store
	svc     *Service
	now     time.Time
	mu      sync.Mutex
}

func newOpsTestEnv(t *testing.T, opts ...func(*Options)) *opsTestEnv {
	t.Helper()
	dataDir := filepath.Join(t.TempDir(), "data")
	if err := os.MkdirAll(dataDir, 0o700); err != nil {
		t.Fatalf("mkdir dataDir: %v", err)
	}
	env := &opsTestEnv{
		t:       t,
		dataDir: dataDir,
		now:     time.Date(2026, 6, 15, 12, 0, 0, 0, time.UTC),
	}
	clock := func() time.Time {
		env.mu.Lock()
		defer env.mu.Unlock()
		return env.now
	}
	st := memtest.OpenWriter(t, dataDir, store.WithClock(clock))
	cfg := config.DefaultConfig()
	cfg.Runtime.DataDir = dataDir
	eff, err := config.NewEffectiveConfig(cfg)
	if err != nil {
		t.Fatalf("NewEffectiveConfig: %v", err)
	}
	svcOpts := Options{Config: eff, Clock: clock}
	for _, fn := range opts {
		fn(&svcOpts)
	}
	svc, err := NewService(st, svcOpts)
	if err != nil {
		t.Fatalf("NewService: %v", err)
	}
	env.store = st
	env.svc = svc
	return env
}

func (e *opsTestEnv) nowUS() int64 {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.now.UnixMicro()
}

func (e *opsTestEnv) frontier() uint64 {
	e.t.Helper()
	rs, err := e.svc.ReadState(context.Background())
	if err != nil {
		e.t.Fatalf("ReadState: %v", err)
	}
	return rs.Frontier
}

func opsWriteTx(t *testing.T, st *store.Store, fn func(tx *store.Tx) error) {
	t.Helper()
	if err := st.WithWriteTx(context.Background(), fn); err != nil {
		t.Fatalf("WithWriteTx: %v", err)
	}
}

func opsReadTx(t *testing.T, st *store.Store, fn func(rx *store.ReadTx) error) {
	t.Helper()
	if err := st.WithReadTx(context.Background(), fn); err != nil {
		t.Fatalf("WithReadTx: %v", err)
	}
}

func opsMustUUIDv7(t *testing.T) string {
	t.Helper()
	u, err := uuid.NewV7()
	if err != nil {
		t.Fatalf("uuid.NewV7: %v", err)
	}
	return u.String()
}

func opsSeedRepo(
	t *testing.T, st *store.Store, repoID model.RepositoryID, path string, rev int64, userDisabled, trustRevoked bool, recordedUS int64,
) store.Repository {
	t.Helper()
	r := store.Repository{
		RepositoryID: repoID.String(), RepositoryRevision: rev, ObjectFormat: "sha1",
		CommonDirDev: 1, CommonDirIno: rev + 100, CurrentPath: path,
		UserDisabled: userDisabled, TrustRevoked: trustRevoked, RecordedAtUS: recordedUS,
		PayloadJSON: fmt.Sprintf(`{"repository_id":%q,"current_path":%q}`, repoID.String(), path),
	}
	opsWriteTx(t, st, func(tx *store.Tx) error { return tx.UpsertRepository(r) })
	return r
}

func opsSeedWorktree(
	t *testing.T, st *store.Store, wtID model.WorktreeID, repoID model.RepositoryID, lifecycle, path string, rev int64, recordedUS int64,
) store.Worktree {
	t.Helper()
	wt := store.Worktree{
		WorktreeID: wtID.String(), WorktreeRevision: rev, IsCurrent: true,
		RepositoryID: repoID.String(), Kind: "main", Lifecycle: lifecycle,
		CurrentPath: opsPtr(path), RecordedAtUS: recordedUS,
		PayloadJSON: fmt.Sprintf(`{"worktree_id":%q,"repository_id":%q}`, wtID.String(), repoID.String()),
	}
	opsWriteTx(t, st, func(tx *store.Tx) error { return tx.UpsertWorktree(wt) })
	return wt
}

func opsSeedAtom(
	t *testing.T, st *store.Store, atomID model.AtomID, revID model.RevisionID,
	scopeKind string, repoID *model.RepositoryID, authority, subject, text, payloadJSON string, nowUS int64,
) store.Atom {
	t.Helper()
	if payloadJSON == "" {
		sc := model.GlobalScope()
		if scopeKind == string(model.ScopeRepository) && repoID != nil {
			sc = model.RepositoryScope(*repoID)
		}
		raw, err := json.Marshal(model.Atom{
			AtomID: atomID, RevisionID: revID, Kind: model.AtomKindFact, Scope: sc,
			Value: model.AtomValue{
				Text: text, Subject: subject, Predicate: "states",
				Qualifiers: codec.NonNilSlice[model.SemanticQualifier]{}, CriticalRevisionRefs: codec.NonNilSlice[model.RevisionID]{},
			},
			Authority: model.AtomAuthority(authority), LifecycleStatus: model.AtomLifecycleActive,
			EpistemicStatus: model.EpistemicStatus("confirmed"), ApplicabilityExpr: model.ApplicabilityAlways(), CreatedAtUS: nowUS,
		})
		if err != nil {
			t.Fatalf("marshal atom(%s): %v", atomID, err)
		}
		payloadJSON = string(raw)
	}
	var repoStr *string
	if repoID != nil {
		repoStr = opsPtr(repoID.String())
	}
	a := store.Atom{
		RevisionID: revID.String(), AtomID: atomID.String(), IsCurrent: true, Kind: "fact",
		ScopeKind: scopeKind, RepositoryID: repoStr, LifecycleStatus: "active", EpistemicStatus: "confirmed",
		Authority: authority, Subject: subject, Predicate: "states", Text: text,
		CreatedAtUS: nowUS, OccurredAtUS: nowUS, IngestedAtUS: nowUS, PayloadJSON: payloadJSON,
	}
	opsWriteTx(t, st, func(tx *store.Tx) error { return tx.UpsertAtom(a) })
	return a
}

func opsSeedProcedure(
	t *testing.T, st *store.Store, procID model.ProcedureID, revID model.RevisionID,
	scopeKind string, repoID *model.RepositoryID, pubState, title, summary, payloadJSON string, nowUS int64,
) store.Procedure {
	t.Helper()
	if payloadJSON == "" {
		sc := model.GlobalScope()
		if scopeKind == string(model.ScopeRepository) && repoID != nil {
			sc = model.RepositoryScope(*repoID)
		}
		raw, err := json.Marshal(model.ProcedureRevision{
			ProcedureID: procID, RevisionID: revID, RevisionGeneration: 1,
			Draft: model.ProcedureDraft{
				Scope: sc, Title: title, Summary: summary, Kind: model.ProcedureKindWorkflow,
				When: model.ProcedureWhen{Stage: "implement"}, ConditionIRVersion: 1,
				ApplicabilityExpr: model.ConstraintEq(model.FieldRevisionActive, model.BoolValue(true)),
				AvoidExpr:         model.ConstraintEq(model.FieldRevisionActive, model.BoolValue(false)),
				CompletionExpr:    model.ConstraintEq(model.FieldRevisionActive, model.BoolValue(false)),
				Actions:           model.ProcedureActions{Stages: codec.NonNilSlice[string]{"execute"}},
				Done: model.ProcedureDone{
					Success: codec.NonNilSlice[string]{"ok"}, Abort: codec.NonNilSlice[string]{"abort"}, Verify: codec.NonNilSlice[string]{"verify"},
				},
			},
			CreatedAtUS: nowUS,
		})
		if err != nil {
			t.Fatalf("marshal procedure(%s): %v", procID, err)
		}
		payloadJSON = string(raw)
	}
	var repoStr *string
	if repoID != nil {
		repoStr = opsPtr(repoID.String())
	}
	p := store.Procedure{
		RevisionID: revID.String(), ProcedureID: procID.String(), IsCurrent: true, ScopeKind: scopeKind,
		RepositoryID: repoStr, PublicationState: pubState, Title: title, Summary: summary,
		CreatedAtUS: nowUS, OccurredAtUS: nowUS, IngestedAtUS: nowUS, PayloadJSON: payloadJSON,
	}
	opsWriteTx(t, st, func(tx *store.Tx) error { return tx.UpsertProcedure(p) })
	return p
}

func opsSeedSearchDocForAtom(t *testing.T, st *store.Store, a store.Atom) {
	t.Helper()
	opsWriteTx(t, st, func(tx *store.Tx) error {
		_, err := tx.UpsertSearchDoc(store.SearchDoc{
			DocID: a.RevisionID, RowVariant: "object", CandidateID: opsPtr(a.RevisionID), SourceRef: opsPtr(a.AtomID),
			ObjectKind: opsPtr("atom"), Currentness: opsPtr("current"), Lifecycle: opsPtr("active"),
			Epistemic: opsPtr(a.EpistemicStatus), Authority: opsPtr(a.Authority), InstructionAuthority: a.Authority,
			RepositoryID: a.RepositoryID, WorktreeID: a.WorktreeID, TaskID: a.TaskID,
			EventTimeUS: a.OccurredAtUS, RecordedAtUS: a.IngestedAtUS, TimeDomain: "event_time",
			RetrievalCompleteness: "complete", Text: a.Subject + " " + a.Text,
		})
		return err
	})
}

func opsAssertDomainErr(t *testing.T, err error, want model.ErrorCode) {
	t.Helper()
	if err == nil {
		t.Fatalf("expected error code %q, got nil", want)
	}
	var de *model.DomainError
	if !errors.As(err, &de) || de.Code != want {
		t.Fatalf("expected DomainError(%q), got %T: %v", want, err, err)
	}
}

func TestOpsServiceReadStateAndConcurrency(t *testing.T) {
	env := newOpsTestEnv(t)
	ctx := context.Background()

	repoID := model.NewRepositoryID()
	opsSeedRepo(t, env.store, repoID, "/workspace/concurrent", 1, false, false, env.nowUS())
	atomID := model.NewAtomID()
	atom := opsSeedAtom(
		t, env.store, atomID, model.NewRevisionID(), "repository", &repoID,
		"user_explicit", "concurrent-topic", "concurrent search target", "", env.nowUS(),
	)
	opsSeedSearchDocForAtom(t, env.store, atom)

	expRes, err := env.svc.ExportForWeb(ctx, []ipc.HumanExportSelection{{ObjectRef: atomID.String()}})
	if err != nil || expRes.Result.Status != ipc.HumanExportPublished || expRes.Result.Path != nil {
		t.Fatalf("ExportForWeb: (%+v, %v)", expRes, err)
	}
	exportID := *expRes.Result.ExportID

	rs, err := env.svc.ReadState(ctx)
	if err != nil || rs.Frontier == 0 || rs.DataIdentity.DatabaseInode == 0 || rs.EffectiveConfigHash == "" {
		t.Fatalf("ReadState: (%+v, %v)", rs, err)
	}

	var wg sync.WaitGroup
	errCh := make(chan error, 40)
	for range 4 {
		wg.Add(4)
		go func() {
			defer wg.Done()
			if rep, err := env.svc.Diagnostics(ctx); err != nil || !rep.Diagnostics.Validate() {
				errCh <- fmt.Errorf("Diagnostics: valid=%v err=%v", rep != nil && rep.Diagnostics.Validate(), err)
			}
		}()
		go func() {
			defer wg.Done()
			if page, err := env.svc.Search(ctx, HumanSearchRequest{
				Text: "concurrent", Selection: MemoryScopeSelection{Kind: ScopeSelectionAll}, Limit: 10,
			}); err != nil || len(page.Result.Candidates) != 1 {
				errCh <- fmt.Errorf("Search: page=%+v err=%v", page, err)
			}
		}()
		go func() {
			defer wg.Done()
			fname := "01-object.md"
			if dl, err := env.svc.ReadExportDownload(ctx, exportID, &fname, 0, ExportStreamChunkBytes); err != nil || len(dl.Data) == 0 {
				errCh <- fmt.Errorf("ReadExportDownload: dl=%+v err=%v", dl, err)
			}
		}()
		go func() {
			defer wg.Done()
			if ov, err := env.svc.RepositoryAccessOverview(ctx, nil, 10); err != nil || len(ov.Items) != 1 {
				errCh <- fmt.Errorf("RepositoryAccessOverview: ov=%+v err=%v", ov, err)
			}
		}()
	}
	wg.Wait()
	close(errCh)
	for err := range errCh {
		t.Error(err)
	}
}

func TestOpsServiceRequiresNonNilStore(t *testing.T) {
	_, err := NewService(nil, Options{})
	opsAssertDomainErr(t, err, model.ErrorInvalidInput)
}

func TestOpsStoreGateAdapterMarkTrustRevokedSyncsPayloadAndConfigManager(t *testing.T) {
	ctx := context.Background()
	cfgDir := filepath.Join(t.TempDir(), "cfg")
	if err := os.MkdirAll(cfgDir, 0o700); err != nil {
		t.Fatalf("mkdir cfgDir: %v", err)
	}
	cfgPath := filepath.Join(cfgDir, "config.toml")
	var mgr *config.Manager
	env := newOpsTestEnv(t, func(o *Options) {
		initTOML := "config_version = 1\n[runtime]\ndata_dir = \"" + o.Config.Config().Runtime.DataDir + "\"\n"
		if err := os.WriteFile(cfgPath, []byte(initTOML), 0o600); err != nil {
			t.Fatalf("write config.toml: %v", err)
		}
		eff, err := config.ParseTOML(initTOML)
		if err != nil {
			t.Fatalf("ParseTOML: %v", err)
		}
		if mgr, err = config.NewManager(cfgPath, eff, config.ManagerHooks{}); err != nil {
			t.Fatalf("NewManager: %v", err)
		}
		if err := mgr.Initialize(ctx, nil); err != nil {
			t.Fatalf("mgr.Initialize: %v", err)
		}
		o.ConfigManager = mgr
	})

	repoID := model.NewRepositoryID()
	opsSeedRepo(t, env.store, repoID, "/workspace/revoke-payload", 1, false, false, env.nowUS())

	adapter := &opsStoreGateAdapter{store: env.store, clock: env.svc.clock}
	if err := adapter.MarkTrustRevoked(ctx, repoID, env.nowUS()+500); err != nil {
		t.Fatalf("MarkTrustRevoked: %v", err)
	}
	opsReadTx(t, env.store, func(rx *store.ReadTx) error {
		row, err := rx.GetRepository(repoID.String())
		if err != nil {
			return err
		}
		if !row.TrustRevoked || row.RepositoryRevision != 2 || row.PredecessorRevision == nil || *row.PredecessorRevision != 1 {
			t.Fatalf("unexpected repo row after revocation: %+v", row)
		}
		var payload map[string]any
		if err := json.Unmarshal([]byte(row.PayloadJSON), &payload); err != nil {
			t.Fatalf("unmarshal PayloadJSON: %v", err)
		}
		cs, _ := payload["capability_state"].(map[string]any)
		if revoked, _ := payload["trust_revoked"].(bool); !revoked || payload["repository_revision"] != float64(2) || cs["trust_revoked"] != true {
			t.Fatalf("unexpected PayloadJSON after trust revocation: %s", row.PayloadJSON)
		}
		return nil
	})

	nextDir := filepath.Join(t.TempDir(), "data-next")
	if err := os.WriteFile(cfgPath, []byte("config_version = 1\n[runtime]\ndata_dir = \""+nextDir+"\"\n"), 0o600); err != nil {
		t.Fatalf("rewrite config.toml: %v", err)
	}
	if _, err := mgr.Reload(ctx, config.ReloadSourceWeb); err != nil {
		t.Fatalf("mgr.Reload: %v", err)
	}
	if _, pending, restart := env.svc.ConfigStatus(); !restart || pending == nil {
		t.Fatalf("expected ConfigStatus to reflect pending restart, got pending=%v restart=%v", pending, restart)
	}
}
