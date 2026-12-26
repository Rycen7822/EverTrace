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
	"evertrace/storage/sqlite"
	"evertrace/storage/store"
	"github.com/google/uuid"
	"github.com/ncruces/go-sqlite3"
)

func opsExecSQL(conn *sqlite3.Conn, query string, args ...any) error {
	return sqlite.Exec(conn, query, args...)
}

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
	base := t.TempDir()
	dataDir := filepath.Join(base, "data")
	if err := os.MkdirAll(dataDir, 0o700); err != nil {
		t.Fatalf("mkdir dataDir: %v", err)
	}
	if err := os.Chmod(dataDir, 0o700); err != nil {
		t.Fatalf("chmod dataDir: %v", err)
	}

	fixedNow := time.Date(2026, 6, 15, 12, 0, 0, 0, time.UTC)
	env := &opsTestEnv{
		t:       t,
		dataDir: dataDir,
		now:     fixedNow,
	}
	clock := func() time.Time {
		env.mu.Lock()
		defer env.mu.Unlock()
		return env.now
	}

	st, err := store.OpenWriter(dataDir, store.WithClock(clock))
	if err != nil {
		t.Fatalf("OpenWriter: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })

	cfg := config.DefaultConfig()
	cfg.Runtime.DataDir = dataDir
	eff, err := config.NewEffectiveConfig(cfg)
	if err != nil {
		t.Fatalf("NewEffectiveConfig: %v", err)
	}

	svcOpts := Options{
		Config: eff,
		Clock:  clock,
	}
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

func (e *opsTestEnv) setNow(tm time.Time) {
	e.mu.Lock()
	e.now = tm
	e.mu.Unlock()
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

func opsMustUUIDv7(t *testing.T) string {
	t.Helper()
	u, err := uuid.NewV7()
	if err != nil {
		t.Fatalf("uuid.NewV7: %v", err)
	}
	return u.String()
}

func opsMustRepoID(t *testing.T) model.RepositoryID {
	t.Helper()
	return model.NewRepositoryID()
}

func opsMustWorktreeID(t *testing.T) model.WorktreeID {
	t.Helper()
	return model.NewWorktreeID()
}

func opsMustAtomID(t *testing.T) model.AtomID {
	t.Helper()
	return model.NewAtomID()
}

func opsMustProcID(t *testing.T) model.ProcedureID {
	t.Helper()
	return model.NewProcedureID()
}

func opsMustCoreID(t *testing.T) model.CoreMembershipID {
	t.Helper()
	return model.NewCoreMembershipID()
}

func opsMustJobID(t *testing.T) model.JobID {
	t.Helper()
	return model.NewJobID()
}

func opsMustRequestID(t *testing.T) model.RequestID {
	t.Helper()
	return model.NewRequestID()
}

func opsMustRevisionID(t *testing.T) model.RevisionID {
	t.Helper()
	return model.NewRevisionID()
}

func opsSeedRepo(t *testing.T, st *store.Store, repoID model.RepositoryID, path string, rev int64, userDisabled, trustRevoked bool, recordedUS int64) store.Repository {
	t.Helper()
	r := store.Repository{
		RepositoryID:       repoID.String(),
		RepositoryRevision: rev,
		ObjectFormat:       "sha1",
		CommonDirDev:       1,
		CommonDirIno:       rev + 100,
		CurrentPath:        path,
		UserDisabled:       userDisabled,
		TrustRevoked:       trustRevoked,
		RecordedAtUS:       recordedUS,
		PayloadJSON:        fmt.Sprintf(`{"repository_id":%q,"current_path":%q}`, repoID.String(), path),
	}
	if err := st.WithWriteTx(context.Background(), func(tx *store.Tx) error {
		return tx.UpsertRepository(r)
	}); err != nil {
		t.Fatalf("UpsertRepository(%s): %v", repoID, err)
	}
	return r
}

func opsSeedWorktree(t *testing.T, st *store.Store, wtID model.WorktreeID, repoID model.RepositoryID, lifecycle, path string, rev int64, recordedUS int64) store.Worktree {
	t.Helper()
	wt := store.Worktree{
		WorktreeID:       wtID.String(),
		WorktreeRevision: rev,
		IsCurrent:        true,
		RepositoryID:     repoID.String(),
		Kind:             "main",
		Lifecycle:        lifecycle,
		CurrentPath:      opsPtr(path),
		RecordedAtUS:     recordedUS,
		PayloadJSON:      fmt.Sprintf(`{"worktree_id":%q,"repository_id":%q}`, wtID.String(), repoID.String()),
	}
	if err := st.WithWriteTx(context.Background(), func(tx *store.Tx) error {
		return tx.UpsertWorktree(wt)
	}); err != nil {
		t.Fatalf("UpsertWorktree(%s): %v", wtID, err)
	}
	return wt
}

func opsSeedAtom(
	t *testing.T,
	st *store.Store,
	atomID model.AtomID,
	revID model.RevisionID,
	scopeKind string,
	repoID *model.RepositoryID,
	authority, subject, text string,
	payloadJSON string,
	nowUS int64,
) store.Atom {
	t.Helper()
	if payloadJSON == "" {
		sc := model.GlobalScope()
		if scopeKind == string(model.ScopeRepository) && repoID != nil {
			sc = model.RepositoryScope(*repoID)
		}
		raw, err := json.Marshal(model.Atom{
			AtomID:     atomID,
			RevisionID: revID,
			Kind:       model.AtomKindFact,
			Scope:      sc,
			Value: model.AtomValue{
				Text:                 text,
				Subject:              subject,
				Predicate:            "states",
				Qualifiers:           codec.NonNilSlice[model.SemanticQualifier]{},
				CriticalRevisionRefs: codec.NonNilSlice[model.RevisionID]{},
			},
			Authority:         model.AtomAuthority(authority),
			LifecycleStatus:   model.AtomLifecycleActive,
			EpistemicStatus:   model.EpistemicStatus("confirmed"),
			ApplicabilityExpr: model.ApplicabilityAlways(),
			CreatedAtUS:       nowUS,
		})
		if err != nil {
			t.Fatalf("marshal atom(%s): %v", atomID, err)
		}
		payloadJSON = string(raw)
	}
	var repoStr *string
	if repoID != nil {
		s := repoID.String()
		repoStr = &s
	}
	a := store.Atom{
		RevisionID:      revID.String(),
		AtomID:          atomID.String(),
		IsCurrent:       true,
		Kind:            "fact",
		ScopeKind:       scopeKind,
		RepositoryID:    repoStr,
		LifecycleStatus: "active",
		EpistemicStatus: "confirmed",
		Authority:       authority,
		Subject:         subject,
		Predicate:       "states",
		Text:            text,
		CreatedAtUS:     nowUS,
		OccurredAtUS:    nowUS,
		IngestedAtUS:    nowUS,
		PayloadJSON:     payloadJSON,
	}
	if err := st.WithWriteTx(context.Background(), func(tx *store.Tx) error {
		return tx.UpsertAtom(a)
	}); err != nil {
		t.Fatalf("UpsertAtom(%s): %v", atomID, err)
	}
	return a
}

func opsSeedProcedure(
	t *testing.T,
	st *store.Store,
	procID model.ProcedureID,
	revID model.RevisionID,
	scopeKind string,
	repoID *model.RepositoryID,
	pubState, title, summary, payloadJSON string,
	nowUS int64,
) store.Procedure {
	t.Helper()
	if payloadJSON == "" {
		sc := model.GlobalScope()
		if scopeKind == string(model.ScopeRepository) && repoID != nil {
			sc = model.RepositoryScope(*repoID)
		}
		raw, err := json.Marshal(model.ProcedureRevision{
			ProcedureID:        procID,
			RevisionID:         revID,
			RevisionGeneration: 1,
			Draft: model.ProcedureDraft{
				Scope:              sc,
				Title:              title,
				Summary:            summary,
				Kind:               model.ProcedureKindWorkflow,
				When:               model.ProcedureWhen{Stage: "implement"},
				ConditionIRVersion: 1,
				ApplicabilityExpr:  model.ConstraintEq(model.FieldRevisionActive, model.BoolValue(true)),
				AvoidExpr:          model.ConstraintEq(model.FieldRevisionActive, model.BoolValue(false)),
				CompletionExpr:     model.ConstraintEq(model.FieldRevisionActive, model.BoolValue(false)),
				Actions:            model.ProcedureActions{Stages: codec.NonNilSlice[string]{"execute"}},
				Done:               model.ProcedureDone{Success: codec.NonNilSlice[string]{"ok"}, Abort: codec.NonNilSlice[string]{"abort"}, Verify: codec.NonNilSlice[string]{"verify"}},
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
		s := repoID.String()
		repoStr = &s
	}
	p := store.Procedure{
		RevisionID:       revID.String(),
		ProcedureID:      procID.String(),
		IsCurrent:        true,
		ScopeKind:        scopeKind,
		RepositoryID:     repoStr,
		PublicationState: pubState,
		Title:            title,
		Summary:          summary,
		CreatedAtUS:      nowUS,
		OccurredAtUS:     nowUS,
		IngestedAtUS:     nowUS,
		PayloadJSON:      payloadJSON,
	}
	if err := st.WithWriteTx(context.Background(), func(tx *store.Tx) error {
		return tx.UpsertProcedure(p)
	}); err != nil {
		t.Fatalf("UpsertProcedure(%s): %v", procID, err)
	}
	return p
}

func opsSeedSearchDocForAtom(t *testing.T, st *store.Store, a store.Atom) {
	t.Helper()
	doc := store.SearchDoc{
		DocID:                 a.RevisionID,
		RowVariant:            "object",
		CandidateID:           opsPtr(a.RevisionID),
		SourceRef:             opsPtr(a.AtomID),
		ObjectKind:            opsPtr("atom"),
		Currentness:           opsPtr("current"),
		Lifecycle:             opsPtr("active"),
		Epistemic:             opsPtr(a.EpistemicStatus),
		Authority:             opsPtr(a.Authority),
		InstructionAuthority:  a.Authority,
		RepositoryID:          a.RepositoryID,
		WorktreeID:            a.WorktreeID,
		TaskID:                a.TaskID,
		EventTimeUS:           a.OccurredAtUS,
		RecordedAtUS:          a.IngestedAtUS,
		TimeDomain:            "event_time",
		RetrievalCompleteness: "complete",
		Text:                  a.Subject + " " + a.Text,
	}
	if err := st.WithWriteTx(context.Background(), func(tx *store.Tx) error {
		_, err := tx.UpsertSearchDoc(doc)
		return err
	}); err != nil {
		t.Fatalf("UpsertSearchDoc(%s): %v", a.RevisionID, err)
	}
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

	repoID := opsMustRepoID(t)
	opsSeedRepo(t, env.store, repoID, "/workspace/concurrent", 1, false, false, env.nowUS())
	atomID := opsMustAtomID(t)
	atomRev := opsMustRevisionID(t)
	atom := opsSeedAtom(t, env.store, atomID, atomRev, "repository", &repoID, "user_explicit", "concurrent-topic", "concurrent search target", "", env.nowUS())
	opsSeedSearchDocForAtom(t, env.store, atom)

	expRes, err := env.svc.ExportForWeb(ctx, []ipc.HumanExportSelection{{ObjectRef: atomID.String()}})
	if err != nil {
		t.Fatalf("ExportForWeb: %v", err)
	}
	if expRes.Result.Status != ipc.HumanExportPublished {
		t.Fatalf("expected published export, got %+v", expRes.Result)
	}
	if expRes.Result.Path != nil {
		t.Fatalf("expected Web export Path == nil, got %q", *expRes.Result.Path)
	}
	exportID := *expRes.Result.ExportID

	rs, err := env.svc.ReadState(ctx)
	if err != nil {
		t.Fatalf("ReadState: %v", err)
	}
	if rs.Frontier == 0 || rs.DataIdentity.DatabaseInode == 0 || rs.EffectiveConfigHash == "" {
		t.Fatalf("unexpected ReadState: %+v", rs)
	}

	var wg sync.WaitGroup
	errCh := make(chan error, 40)

	for i := 0; i < 4; i++ {
		wg.Add(4)
		go func() {
			defer wg.Done()
			rep, err := env.svc.Diagnostics(ctx)
			if err != nil {
				errCh <- fmt.Errorf("Diagnostics: %w", err)
				return
			}
			if !rep.Diagnostics.Validate() {
				errCh <- fmt.Errorf("Diagnostics.Validate() returned false")
			}
		}()
		go func() {
			defer wg.Done()
			page, err := env.svc.Search(ctx, HumanSearchRequest{
				Text:      "concurrent",
				Selection: MemoryScopeSelection{Kind: ScopeSelectionAll},
				Limit:     10,
			})
			if err != nil {
				errCh <- fmt.Errorf("Search: %w", err)
				return
			}
			if len(page.Result.Candidates) != 1 {
				errCh <- fmt.Errorf("expected 1 search candidate, got %d", len(page.Result.Candidates))
			}
		}()
		go func() {
			defer wg.Done()
			fname := "01-object.md"
			dl, err := env.svc.ReadExportDownload(ctx, exportID, &fname, 0, ExportStreamChunkBytes)
			if err != nil {
				errCh <- fmt.Errorf("ReadExportDownload: %w", err)
				return
			}
			if len(dl.Data) == 0 {
				errCh <- fmt.Errorf("empty export download")
			}
		}()
		go func() {
			defer wg.Done()
			ov, err := env.svc.RepositoryAccessOverview(ctx, nil, 10)
			if err != nil {
				errCh <- fmt.Errorf("RepositoryAccessOverview: %w", err)
				return
			}
			if len(ov.Items) != 1 {
				errCh <- fmt.Errorf("expected 1 repo in overview, got %d", len(ov.Items))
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

func TestOpsStoreGateAdapterMarkTrustRevokedSyncsPayloadAndSetConfigManager(t *testing.T) {
	env := newOpsTestEnv(t)
	ctx := context.Background()
	nowUS := env.nowUS()

	repoID := opsMustRepoID(t)
	opsSeedRepo(t, env.store, repoID, "/workspace/revoke-payload", 1, false, false, nowUS)

	adapter := &opsStoreGateAdapter{store: env.store, clock: env.svc.clock}
	if err := adapter.MarkTrustRevoked(ctx, repoID, nowUS+500); err != nil {
		t.Fatalf("MarkTrustRevoked: %v", err)
	}
	if err := env.store.WithReadTx(ctx, func(rx *store.ReadTx) error {
		row, err := rx.GetRepository(repoID.String())
		if err != nil {
			return err
		}
		if !row.TrustRevoked || row.RepositoryRevision != 2 ||
			row.PredecessorRevision == nil || *row.PredecessorRevision != 1 {
			t.Fatalf("unexpected repo row after revocation: %+v", row)
		}
		var payload map[string]any
		if err := json.Unmarshal([]byte(row.PayloadJSON), &payload); err != nil {
			t.Fatalf("unmarshal PayloadJSON: %v", err)
		}
		if revoked, _ := payload["trust_revoked"].(bool); !revoked {
			t.Fatalf("expected PayloadJSON.trust_revoked=true, got %s", row.PayloadJSON)
		}
		if rev, _ := payload["repository_revision"].(float64); int64(rev) != 2 {
			t.Fatalf("expected PayloadJSON.repository_revision=2, got %s", row.PayloadJSON)
		}
		cs, _ := payload["capability_state"].(map[string]any)
		if csRevoked, _ := cs["trust_revoked"].(bool); !csRevoked {
			t.Fatalf("expected PayloadJSON.capability_state.trust_revoked=true, got %s", row.PayloadJSON)
		}
		return nil
	}); err != nil {
		t.Fatalf("verify trust revocation payload: %v", err)
	}

	cfgDir := filepath.Join(t.TempDir(), "cfg")
	if err := os.MkdirAll(cfgDir, 0o700); err != nil {
		t.Fatalf("mkdir cfgDir: %v", err)
	}
	cfgPath := filepath.Join(cfgDir, "config.toml")
	initTOML := "config_version = 1\n[runtime]\ndata_dir = \"" + env.dataDir + "\"\n"
	if err := os.WriteFile(cfgPath, []byte(initTOML), 0o600); err != nil {
		t.Fatalf("write config.toml: %v", err)
	}
	eff, err := config.ParseTOML(initTOML)
	if err != nil {
		t.Fatalf("ParseTOML: %v", err)
	}
	mgr, err := config.NewManager(cfgPath, eff, config.ManagerHooks{})
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}
	if err := mgr.Initialize(ctx, nil); err != nil {
		t.Fatalf("mgr.Initialize: %v", err)
	}
	env.svc.SetConfigManager(mgr)

	nextDir := filepath.Join(t.TempDir(), "data-next")
	if err := os.WriteFile(cfgPath, []byte("config_version = 1\n[runtime]\ndata_dir = \""+nextDir+"\"\n"), 0o600); err != nil {
		t.Fatalf("rewrite config.toml: %v", err)
	}
	if _, err := mgr.Reload(ctx, config.ReloadSourceWeb); err != nil {
		t.Fatalf("mgr.Reload: %v", err)
	}
	_, pending, restart := env.svc.ConfigStatus()
	if !restart || pending == nil {
		t.Fatalf("expected ConfigStatus to reflect pending restart after SetConfigManager, got pending=%v restart=%v", pending, restart)
	}
}
