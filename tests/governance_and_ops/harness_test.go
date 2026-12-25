//go:build linux

package governance_and_ops_test

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"

	"evertrace/internal/codec"
	"evertrace/internal/config"
	"evertrace/internal/governance"
	"evertrace/internal/model"
	"evertrace/internal/repo"
	"evertrace/internal/security"
	"evertrace/internal/store"
	"evertrace/internal/testkit"
	"evertrace/internal/vector"

	"github.com/ncruces/go-sqlite3"
)

func TestMain(m *testing.M) {
	code := m.Run()
	testkit.CleanupBinaries()
	os.Exit(code)
}

type govHarness struct {
	t         *testing.T
	env       *testkit.TestEnv
	clk       *testkit.FakeClock
	vecIdx    *vector.SQ8Index
	st        *store.Store
	devKey    *security.DeviceKey
	auth      *repo.ReadAuthority
	effCfg    *config.EffectiveConfig
	opsSvc    *governance.OpsService
	reviewSvc *governance.ReviewService
}

func newGovHarness(t *testing.T, opts ...func(*governance.OpsServiceOptions)) *govHarness {
	t.Helper()
	env := testkit.NewEnv(t)
	clk := testkit.NewFakeClock(time.Date(2026, 12, 25, 10, 0, 0, 0, time.UTC))
	vecIdx := vector.NewIndex(vector.WithClock(clk.Now))
	st, err := store.Open(env.DataDir, store.WithClock(clk.Now), store.WithVectorIndex(vecIdx))
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	t.Cleanup(func() {
		_ = st.Close()
		_ = vecIdx.Close()
	})
	devKey, err := security.LoadOrCreateDeviceKey(env.DataDir)
	if err != nil {
		t.Fatalf("LoadOrCreateDeviceKey: %v", err)
	}
	cfg := config.DefaultConfig()
	cfg.Runtime.DataDir = env.DataDir
	effCfg, err := config.NewEffectiveConfig(cfg)
	if err != nil {
		t.Fatalf("NewEffectiveConfig: %v", err)
	}
	codexDir := filepath.Join(env.HomeDir, ".codex")
	testkit.Mkdir700(t, codexDir)
	auth := repo.NewCurrentConfigAuthority(codexDir, "", "")
	opsOpts := governance.OpsServiceOptions{
		Config:        effCfg,
		ReadAuthority: auth,
		Clock:         clk.Now,
	}
	for _, fn := range opts {
		if fn != nil {
			fn(&opsOpts)
		}
	}
	opsSvc, err := governance.NewOpsService(st, opsOpts)
	if err != nil {
		t.Fatalf("NewOpsService: %v", err)
	}
	reviewSvc := governance.NewReviewService(
		st,
		governance.WithReviewConfigHash(effCfg.Hash()),
		governance.WithReviewClock(clk.Now),
		governance.WithReviewDeviceKey(devKey),
	)
	return &govHarness{
		t:         t,
		env:       env,
		clk:       clk,
		vecIdx:    vecIdx,
		st:        st,
		devKey:    devKey,
		auth:      auth,
		effCfg:    effCfg,
		opsSvc:    opsSvc,
		reviewSvc: reviewSvc,
	}
}

func (h *govHarness) frontier() uint64 {
	h.t.Helper()
	var seq int64
	if err := h.st.WithReadTx(context.Background(), func(rx *store.ReadTx) error {
		meta, err := rx.GetStoreMeta()
		if err != nil {
			return err
		}
		seq = meta.SeqCounter
		return nil
	}); err != nil {
		h.t.Fatalf("frontier: %v", err)
	}
	return uint64(seq)
}

func (h *govHarness) seedRepo(repoID model.RepositoryID, path string, rev int64, userDisabled, trustRevoked bool) {
	h.t.Helper()
	nowUS := h.clk.NowUS()
	if err := h.st.WithWriteTx(context.Background(), func(tx *store.Tx) error {
		return tx.UpsertRepository(store.Repository{
			RepositoryID:       repoID.String(),
			RepositoryRevision: rev,
			ObjectFormat:       "sha1",
			CommonDirDev:       1,
			CommonDirIno:       1,
			CurrentPath:        path,
			UserDisabled:       userDisabled,
			TrustRevoked:       trustRevoked,
			RecordedAtUS:       nowUS,
			PayloadJSON:        `{}`,
		})
	}); err != nil {
		h.t.Fatalf("seedRepo(%s): %v", repoID, err)
	}
}

func (h *govHarness) seedWorktree(wtID model.WorktreeID, repoID model.RepositoryID, lifecycle, path string) {
	h.t.Helper()
	nowUS := h.clk.NowUS()
	if err := h.st.WithWriteTx(context.Background(), func(tx *store.Tx) error {
		return tx.UpsertWorktree(store.Worktree{
			WorktreeID:       wtID.String(),
			WorktreeRevision: 1,
			IsCurrent:        true,
			RepositoryID:     repoID.String(),
			Kind:             "main",
			Lifecycle:        lifecycle,
			CurrentPath:      strPtr(path),
			RecordedAtUS:     nowUS,
			PayloadJSON:      `{}`,
		})
	}); err != nil {
		h.t.Fatalf("seedWorktree(%s): %v", wtID, err)
	}
}

func (h *govHarness) seedAtom(
	atomID model.AtomID,
	revID model.RevisionID,
	scopeKind string,
	repoID *model.RepositoryID,
	authority, subject, text string,
) store.Atom {
	h.t.Helper()
	nowUS := h.clk.NowUS()
	var repoStr *string
	scope := model.Scope{Kind: model.ScopeKind(scopeKind)}
	if repoID != nil {
		s := repoID.String()
		repoStr = &s
		scope.RepositoryID = *repoID
	}
	revObj := model.Atom{
		AtomID:          atomID,
		RevisionID:      revID,
		Kind:            model.AtomKindFact,
		Scope:           scope,
		LifecycleStatus: model.AtomLifecycleActive,
		EpistemicStatus: model.EpistemicSupported,
		Authority:       model.AtomAuthority(authority),
		Provenance:      codec.NonNilSlice[model.AtomProvenance]{model.ProvenanceUserAsserted},
		Value:             model.AtomValue{Subject: subject, Predicate: "states", Text: text},
		ApplicabilityExpr: model.ApplicabilityAlways(),
		EvidenceRefs:    codec.NonNilSlice[string]{"obs:seed"},
		CreatedAtUS:     nowUS,
	}
	payload, err := json.Marshal(revObj)
	if err != nil {
		h.t.Fatalf("marshal atom payload: %v", err)
	}
	row := store.Atom{
		RevisionID:      revID.String(),
		AtomID:          atomID.String(),
		IsCurrent:       true,
		Kind:            "fact",
		ScopeKind:       scopeKind,
		RepositoryID:    repoStr,
		LifecycleStatus: "active",
		EpistemicStatus: "supported",
		Authority:       authority,
		Subject:         subject,
		Predicate:       "states",
		Text:            text,
		CreatedAtUS:     nowUS,
		OccurredAtUS:    nowUS,
		IngestedAtUS:    nowUS,
		PayloadJSON:     string(payload),
	}
	if err := h.st.WithWriteTx(context.Background(), func(tx *store.Tx) error {
		if err := tx.UpsertAtom(row); err != nil {
			return err
		}
		_, err := tx.UpsertSearchDoc(store.SearchDoc{
			DocID:                 revID.String(),
			RowVariant:            "object",
			CandidateID:           strPtr(revID.String()),
			SourceRef:             strPtr(atomID.String()),
			ObjectKind:            strPtr("atom_revision"),
			Currentness:           strPtr("current"),
			Lifecycle:             strPtr("active"),
			Epistemic:             strPtr("supported"),
			Authority:             strPtr(authority),
			InstructionAuthority:  string(model.InstructionAuthorityNone),
			RepositoryID:          repoStr,
			EventTimeUS:           nowUS,
			RecordedAtUS:          nowUS,
			SourceSequence:        1,
			TimeDomain:            "event_time",
			RetrievalCompleteness: "complete",
			Text:                  subject + " " + text,
		})
		return err
	}); err != nil {
		h.t.Fatalf("seedAtom(%s): %v", atomID, err)
	}
	return row
}

func (h *govHarness) seedProcedure(
	procID model.ProcedureID,
	revID model.RevisionID,
	scopeKind string,
	repoID *model.RepositoryID,
	pubState, title, summary string,
) store.Procedure {
	h.t.Helper()
	nowUS := h.clk.NowUS()
	var repoStr *string
	scope := model.Scope{Kind: model.ScopeKind(scopeKind)}
	if repoID != nil {
		s := repoID.String()
		repoStr = &s
		scope.RepositoryID = *repoID
	}
	revObj := model.ProcedureRevision{
		ProcedureID:        procID,
		RevisionID:         revID,
		RevisionGeneration: 1,
		Draft: model.ProcedureDraft{
			Scope:              scope,
			Title:              title,
			Summary:            summary,
			Kind:               model.ProcedureKindWorkflow,
			When:               model.ProcedureWhen{Goals: codec.NonNilSlice[string]{"trigger"}, Targets: codec.NonNilSlice[string]{}, Signals: codec.NonNilSlice[string]{}, Requires: codec.NonNilSlice[string]{}, Excludes: codec.NonNilSlice[string]{}},
			ConditionIRVersion: 1,
			ApplicabilityExpr:  model.ConstraintEq(model.FieldPhaseKind, model.TextValue(string(model.PhaseImplement))),
			AvoidExpr:          model.ConstraintEq(model.FieldPhase, model.TextValue("unsafe")),
			CompletionExpr:     model.ConstraintEq(model.FieldPhaseKind, model.TextValue(string(model.PhaseVerify))),
			Actions: model.ProcedureActions{
				Stages:   codec.NonNilSlice[string]{"step 1"},
				Branches: codec.NonNilSlice[model.ProcedureBranch]{},
				Avoid:    codec.NonNilSlice[string]{},
			},
			Done: model.ProcedureDone{
				Success: codec.NonNilSlice[string]{"tests pass"},
				Abort:   codec.NonNilSlice[string]{},
				Verify:  codec.NonNilSlice[string]{"go test"},
			},
			Pitfalls:            codec.NonNilSlice[string]{},
			EvidenceRefs:        codec.NonNilSlice[string]{"obs:proc-seed"},
			SupportRevisionRefs: codec.NonNilSlice[model.RevisionID]{},
		},
		CreatedAtUS: nowUS,
	}
	payload, err := json.Marshal(revObj)
	if err != nil {
		h.t.Fatalf("marshal proc payload: %v", err)
	}
	row := store.Procedure{
		RevisionID:       revID.String(),
		ProcedureID:      procID.String(),
		IsCurrent:        true,
		ScopeKind:        scopeKind,
		RepositoryID:     repoStr,
		PublicationState: pubState,
		SupportState:     strPtr("valid"),
		Title:            title,
		Summary:          summary,
		CreatedAtUS:      nowUS,
		OccurredAtUS:     nowUS,
		IngestedAtUS:     nowUS,
		PayloadJSON:      string(payload),
	}
	if err := h.st.WithWriteTx(context.Background(), func(tx *store.Tx) error {
		if err := tx.UpsertProcedure(row); err != nil {
			return err
		}
		_, err := tx.UpsertSearchDoc(store.SearchDoc{
			DocID:                 revID.String(),
			RowVariant:            "object",
			CandidateID:           strPtr(revID.String()),
			SourceRef:             strPtr(procID.String()),
			ObjectKind:            strPtr("procedure_revision"),
			Currentness:           strPtr("current"),
			Lifecycle:             strPtr("active"),
			InstructionAuthority:  string(model.InstructionAuthorityNone),
			RepositoryID:          repoStr,
			EventTimeUS:           nowUS,
			RecordedAtUS:          nowUS,
			SourceSequence:        1,
			TimeDomain:            "event_time",
			RetrievalCompleteness: "complete",
			Text:                  title + " " + summary,
		})
		return err
	}); err != nil {
		h.t.Fatalf("seedProcedure(%s): %v", procID, err)
	}
	return row
}

func seedClosedEpisodeWithPendingDelta(
	t *testing.T,
	st *store.Store,
	repoID model.RepositoryID,
	wtID model.WorktreeID,
	obsID model.SourceObservationID,
	nowUS int64,
) model.WorkEpisode {
	t.Helper()
	taskID := model.NewTaskID()
	wsID := model.NewWorkstreamID()
	ep := model.WorkEpisode{
		EpisodeID:             model.NewWorkEpisodeID(),
		RevisionID:            model.NewRevisionID(),
		RevisionGeneration:    1,
		TaskID:                taskID,
		WorkstreamID:          wsID,
		RepositoryInstanceID:  &repoID,
		WorktreeInstanceID:    &wtID,
		LifecycleStatus:       model.EpisodeClosed,
		BoundaryStatus:        model.BoundaryConfirmed,
		SourceWatermark:       1,
		ConfirmationWatermark: 1,
		SemanticWatermark:     0,
		PendingDeltaStats:     model.PendingDeltaStats{HighValueSignalCount: 1},
		PhaseContract: model.PhaseContract{
			PhaseKind:               model.PhaseImplement,
			PhaseLabel:              "impl-phase",
			LocalGoal:               "finish implementation",
			PrimaryTargets:          codec.NonNilSlice[string]{"internal/scheduler/scheduler.go"},
			EntryConditions:         codec.NonNilSlice[string]{},
			AcceptanceBoundary:      "tests-pass",
			ExpectedStateTransition: "done",
		},
		PendingSemanticDelta: &model.PendingSemanticInterval{
			AfterWatermark:   0,
			ThroughWatermark: 1,
		},
		CaptureSummary:        model.DefaultCaptureSummary(),
		SourceObservationRefs: codec.NonNilSlice[model.SourceObservationID]{obsID},
		OpenLoops:             codec.NonNilSlice[string]{},
		CompletedOutcomeRefs:  codec.NonNilSlice[string]{},
		SelectedOutcomeRefs:   codec.NonNilSlice[string]{},
		FailureRefs:           codec.NonNilSlice[string]{},
		VerificationRefs:      codec.NonNilSlice[string]{},
		SemanticDigestRefs:    codec.NonNilSlice[string]{},
	}
	raw, err := codec.MarshalCanonical(ep)
	if err != nil {
		t.Fatalf("marshal episode: %v", err)
	}
	repoStr := repoID.String()
	wtStr := wtID.String()
	taskStr := taskID.String()
	surfText := "User asked to implement the background scheduler with 4-way LLM pool concurrency, circuit-breaker cooldowns, and daily token quota reservations, then verify every invariant with go test -race."
	if err := st.WithWriteTx(context.Background(), func(tx *store.Tx) error {
		if err := tx.UpsertSourceRecord(store.SourceRecord{
			SourceObservationID:  obsID.String(),
			SourceReceiptID:      model.SourceReceiptIDFromDigest(sha256.Sum256([]byte(obsID.String()))).String(),
			SourceInstanceID:     "src:gov-test",
			SourceRevision:       "rev:1",
			SourceRecordIdentity: "rec:" + obsID.String(),
			SourceSessionRef:     "sess-" + ep.EpisodeID.String(),
			SourceKind:           string(model.EvidenceSourceCodexSessionJSONL),
			ObservationRole:      string(model.ObservationRoleMessage),
			ArchiveMode:          "exact",
			SourceSequence:       1,
			EventTimeUS:          nowUS - 10_000_000,
			RecordedAtUS:         nowUS - 10_000_000,
			RepositoryID:         &repoStr,
			WorktreeID:           &wtStr,
			TaskID:               &taskStr,
			SurfaceText:          &surfText,
			ReceiptJSON:          `{"source_role":"user","content_trust":"observed"}`,
			ObservationJSON:      `{"role":"user","text":"` + surfText + `"}`,
		}); err != nil {
			return err
		}
		return tx.UpsertWorkEpisode(store.WorkEpisode{
			RevisionID:        ep.RevisionID.String(),
			EpisodeID:         ep.EpisodeID.String(),
			IsCurrent:         true,
			TaskID:            taskStr,
			WorkstreamID:      ep.WorkstreamID.String(),
			RepositoryID:      &repoStr,
			WorktreeID:        &wtStr,
			LifecycleStatus:   string(ep.LifecycleStatus),
			BoundaryStatus:    string(ep.BoundaryStatus),
			SourceWatermark:   int64(ep.SourceWatermark),
			SemanticWatermark: int64(ep.SemanticWatermark),
			OccurredAtUS:      nowUS,
			IngestedAtUS:      nowUS,
			PayloadJSON:       string(raw),
		}, "sess-"+ep.EpisodeID.String())
	}); err != nil {
		t.Fatalf("seedClosedEpisode: %v", err)
	}
	return ep
}

func makeQueuedJob(kind, idem, target string, prio, wm, gen int64, cfgHash [32]byte, modelID *string, budgetJSON string, occurredAtUS int64) store.Job {
	if budgetJSON == "" {
		budgetJSON = `{"max_items":1,"max_wall_time_ms":5000}`
	}
	return store.Job{
		JobID:             model.NewJobID().String(),
		IdempotencyKey:    idem,
		Kind:              kind,
		TargetRevision:    target,
		TargetWatermark:   wm,
		TargetGeneration:  gen,
		AlgorithmRevision: kind,
		ModelID:           modelID,
		Priority:          prio,
		State:             "queued",
		Attempt:           1,
		ConfigHash:        cfgHash,
		BudgetJSON:        budgetJSON,
		OccurredAtUS:      occurredAtUS,
	}
}

func countSQLRows(t *testing.T, conn *sqlite3.Conn, query string, args ...string) int64 {
	t.Helper()
	stmt, _, err := conn.Prepare(query)
	if err != nil {
		t.Fatalf("prepare %q: %v", query, err)
	}
	defer stmt.Close()
	for i, a := range args {
		stmt.BindText(i+1, a)
	}
	if !stmt.Step() {
		t.Fatalf("no row for %q: %v", query, stmt.Err())
	}
	return stmt.ColumnInt64(0)
}

func strPtr(s string) *string { return &s }

func mustBaseURL(t *testing.T, raw string) config.ValidatedBaseUrl {
	t.Helper()
	u, err := config.ParseBaseURL(raw)
	if err != nil {
		t.Fatalf("ParseBaseURL(%q): %v", raw, err)
	}
	return u
}

func makeLLMEffectiveConfig(t *testing.T, dataDir, baseURL string, maxConc uint8) *config.EffectiveConfig {
	t.Helper()
	cfg := config.DefaultConfig()
	cfg.Runtime.DataDir = dataDir
	cfg.Llm.Enabled = true
	cfg.Llm.Provider = "openai_compatible"
	cfg.Llm.Model = "test-model"
	cfg.Llm.APIKeyEnv = "TEST_EVERTRACE_LLM_KEY"
	cfg.Llm.MaxConcurrency = maxConc
	if baseURL != "" {
		cfg.Llm.BaseURL = mustBaseURL(t, baseURL)
	}
	cfg.Dreaming.MaxLlmTasksPerRun = 8
	cfg.Dreaming.ForgettingEnabled = false
	eff, err := config.NewEffectiveConfig(cfg)
	if err != nil {
		t.Fatalf("NewEffectiveConfig: %v", err)
	}
	return eff
}

func unitVec(dims, idx int) []float32 {
	v := make([]float32, dims)
	if idx >= 0 && idx < dims {
		v[idx] = 1.0
	}
	return v
}
