package scheduler

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"evertrace/core/codec"
	"evertrace/core/config"
	"evertrace/core/model"
	"evertrace/memory/llm"
	"evertrace/memory/pipeline/distill"
	"evertrace/memory/pipeline/dream"
	"evertrace/memory/pipeline/segment"
	"evertrace/memory/pipeline/synthesis"
	"evertrace/storage/store"
	"evertrace/storage/vector"
	"evertrace/tests/memtest"
)

type fakeClock struct {
	mu  sync.Mutex
	now time.Time
}

func newFakeClock(t time.Time) *fakeClock { return &fakeClock{now: t.UTC()} }
func (c *fakeClock) Now() time.Time       { c.mu.Lock(); defer c.mu.Unlock(); return c.now }
func (c *fakeClock) NowUS() int64         { return c.Now().UnixMicro() }
func (c *fakeClock) Advance(d time.Duration) {
	c.mu.Lock()
	c.now = c.now.Add(d)
	c.mu.Unlock()
}

func newPrivateDataDir(t *testing.T) string {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "data")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatalf("mkdir data dir: %v", err)
	}
	return dir
}

func openTestStore(t *testing.T, clk *fakeClock, extra ...store.Option) *store.Store {
	t.Helper()
	opts := make([]store.Option, 0, len(extra)+1)
	if clk != nil {
		opts = append(opts, store.WithClock(clk.Now))
	}
	opts = append(opts, extra...)
	return memtest.OpenStore(t, newPrivateDataDir(t), opts...)
}

func openTestStoreWithVector(t *testing.T, clk *fakeClock) *store.Store {
	t.Helper()
	return openTestStore(t, clk, store.WithVectorIndex(vector.NewIndex(vector.WithClock(clk.Now))))
}

func makeTestEffectiveConfig(t *testing.T, baseURL string, maxConc uint8) *config.EffectiveConfig {
	t.Helper()
	cfg := config.DefaultConfig()
	if baseURL != "" {
		cfg.Llm.BaseURL = memtest.MustBaseURL(t, baseURL)
	}
	cfg.Llm.Enabled = true
	cfg.Llm.Provider = "openai_compatible"
	cfg.Llm.Model = "test-model"
	cfg.Llm.APIKeyEnv = "TEST_EVERTRACE_LLM_KEY"
	cfg.Llm.MaxConcurrency = maxConc
	cfg.Dreaming.MaxLlmTasksPerRun = 8
	cfg.Dreaming.ForgettingEnabled = false
	eff, err := config.NewEffectiveConfig(cfg)
	if err != nil {
		t.Fatalf("NewEffectiveConfig: %v", err)
	}
	return eff
}

func makeQueuedJob(kind, idem, target string, prio, wm, gen int64, cfgHash [32]byte, modelID *string, budgetJSON string) store.Job {
	if budgetJSON == "" {
		budgetJSON = `{"max_items":1,"max_wall_time_ms":5000}`
	}
	return store.Job{
		JobID: model.NewJobID().String(), IdempotencyKey: idem, Kind: kind, TargetRevision: target,
		TargetWatermark: wm, TargetGeneration: gen, AlgorithmRevision: kind, ModelID: modelID,
		Priority: prio, State: "queued", Attempt: 1, ConfigHash: cfgHash, BudgetJSON: budgetJSON, OccurredAtUS: 1_000_000,
	}
}

func upsertJobsTx(t *testing.T, st *store.Store, jobs ...store.Job) {
	t.Helper()
	if err := st.WithWriteTx(context.Background(), func(tx *store.Tx) error {
		for _, j := range jobs {
			j.UpdatedSeq = tx.Seq()
			if err := tx.UpsertJob(j); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		t.Fatalf("upsertJobsTx: %v", err)
	}
}

func mustGetJob(t *testing.T, st *store.Store, jobID string) *store.Job {
	t.Helper()
	var got *store.Job
	if err := st.WithReadTx(context.Background(), func(rx *store.ReadTx) error {
		var err error
		got, err = rx.GetJob(jobID)
		return err
	}); err != nil {
		t.Fatalf("GetJob(%s): %v", jobID, err)
	}
	return got
}

func assertFailedStaleGeneration(t *testing.T, job *store.Job, label string) {
	t.Helper()
	if job == nil || job.State != "failed" {
		t.Fatalf("%s: expected failed job, got %+v", label, job)
	}
	audit, ok := store.DecodeTerminalAudit(job.TerminalJSON)
	if !ok || audit.Outcome != "failed" || audit.Reason != "stale_generation" {
		t.Fatalf("%s: expected failed/stale_generation, got raw=%v audit=%+v", label, job.TerminalJSON, audit)
	}
	if job.LeaseUntilUS != nil || job.BackoffUntilUS != nil {
		t.Fatalf("%s: expected nil lease/backoff, got lease=%v backoff=%v", label, job.LeaseUntilUS, job.BackoffUntilUS)
	}
}

func newTestObsID(seed string) model.SourceObservationID {
	return model.SourceObservationIDFromDigest(sha256.Sum256([]byte(seed + ":" + model.NewRevisionID().String())))
}

func seedRepoRow(t *testing.T, tx *store.Tx, repoID string, ino int64, userDisabled, trustRevoked bool, nowUS int64) {
	t.Helper()
	if err := tx.UpsertRepository(store.Repository{
		RepositoryID: repoID, RepositoryRevision: 1, ObjectFormat: "sha1",
		CommonDirDev: 1, CommonDirIno: ino, CurrentPath: "/tmp/" + repoID,
		UserDisabled: userDisabled, TrustRevoked: trustRevoked, RecordedAtUS: nowUS, PayloadJSON: `{}`,
	}); err != nil {
		t.Fatalf("UpsertRepository(%s): %v", repoID, err)
	}
}

func seedWorktreeRow(t *testing.T, tx *store.Tx, wtID, repoID string, nowUS int64) {
	t.Helper()
	if err := tx.UpsertWorktree(store.Worktree{
		WorktreeID: wtID, WorktreeRevision: 1, IsCurrent: true, RepositoryID: repoID,
		Kind: "main", Lifecycle: "active", RecordedAtUS: nowUS, PayloadJSON: `{}`,
	}); err != nil {
		t.Fatalf("UpsertWorktree(%s): %v", wtID, err)
	}
}

func seedSourceRecTx(
	tx *store.Tx,
	obsID model.SourceObservationID,
	inst, recID, sessRef string,
	role model.ObservationRole,
	seq, atUS int64,
	repoStr, wtStr, taskStr, supHash *string,
	surf, receipt, obsJSON string,
) error {
	if receipt == "" {
		receipt = `{"source_role":"user","content_trust":"observed"}`
	}
	if obsJSON == "" {
		obsJSON = `{}`
	}
	var surfPtr *string
	if surf != "" {
		surfPtr = &surf
	}
	return tx.UpsertSourceRecord(store.SourceRecord{
		SourceObservationID: obsID.String(),
		SourceReceiptID:     model.SourceReceiptIDFromDigest(sha256.Sum256([]byte(obsID.String()))).String(),
		SourceInstanceID:    inst, SourceRevision: "r1", SourceRecordIdentity: recID,
		SourceSessionRef: sessRef, SourceKind: string(model.EvidenceSourceCodexSessionJSONL),
		ObservationRole: string(role), ArchiveMode: "exact", SourceSequence: seq,
		EventTimeUS: atUS, RecordedAtUS: atUS, RepositoryID: repoStr, WorktreeID: wtStr,
		TaskID: taskStr, SuppressionRefHash: supHash, SurfaceText: surfPtr,
		ReceiptJSON: receipt, ObservationJSON: obsJSON,
	})
}

func seedEpisodeTx(tx *store.Tx, ep model.WorkEpisode, atUS int64, sessIDs ...string) error {
	raw, err := codec.MarshalCanonical(ep)
	if err != nil {
		return err
	}
	var repoStr, wtStr *string
	if ep.RepositoryInstanceID != nil {
		s := ep.RepositoryInstanceID.String()
		repoStr = &s
	}
	if ep.WorktreeInstanceID != nil {
		s := ep.WorktreeInstanceID.String()
		wtStr = &s
	}
	return tx.UpsertWorkEpisode(store.WorkEpisode{
		RevisionID: ep.RevisionID.String(), EpisodeID: ep.EpisodeID.String(), IsCurrent: true,
		TaskID: ep.TaskID.String(), WorkstreamID: ep.WorkstreamID.String(),
		RepositoryID: repoStr, WorktreeID: wtStr, LifecycleStatus: string(ep.LifecycleStatus),
		BoundaryStatus: string(ep.BoundaryStatus), SourceWatermark: int64(ep.SourceWatermark),
		SemanticWatermark: int64(ep.SemanticWatermark), OccurredAtUS: atUS, IngestedAtUS: atUS,
		PayloadJSON: string(raw),
	}, sessIDs...)
}

func seedDigestTx(tx *store.Tx, dig model.SemanticDigest) error {
	raw, err := codec.MarshalCanonical(dig)
	if err != nil {
		return err
	}
	var repoStr, wtStr, epStr, taskStr *string
	if dig.RepositoryID != nil {
		s := dig.RepositoryID.String()
		repoStr = &s
	}
	if dig.WorktreeID != nil {
		s := dig.WorktreeID.String()
		wtStr = &s
	}
	if dig.EpisodeID != nil {
		s := dig.EpisodeID.String()
		epStr = &s
	}
	if dig.TaskID != nil {
		s := dig.TaskID.String()
		taskStr = &s
	}
	return tx.UpsertSemanticDigest(store.SemanticDigest{
		SemanticDigestID: dig.SemanticDigestID.String(), EpisodeID: epStr, RepositoryID: repoStr,
		WorktreeID: wtStr, TaskID: taskStr, TriggerKind: string(dig.Trigger),
		FromWatermark: int64(dig.FromWatermark), ToWatermark: int64(dig.ToWatermark),
		Status: string(dig.Status), CreatedAtUS: dig.CreatedAtUS, OccurredAtUS: dig.CreatedAtUS,
		IngestedAtUS: dig.CreatedAtUS, PayloadJSON: string(raw),
	})
}

func makeAtomDraft(
	repo model.RepositoryID, obs model.SourceObservationID, kind model.AtomKind,
	subject, text string, validFromUS int64,
) model.AtomDraft {
	return model.AtomDraft{
		Kind: kind, EpistemicStatus: model.EpistemicUnverified,
		Value: model.AtomValue{
			Subject: subject, Predicate: "requires", Text: text,
			Qualifiers: codec.NonNilSlice[model.SemanticQualifier]{}, CriticalRevisionRefs: codec.NonNilSlice[model.RevisionID]{},
		},
		Scope: model.RepositoryScope(repo), ApplicabilityExpr: model.ApplicabilityAlways(),
		ValidityInterval:       model.ValidityInterval{ValidFromUS: validFromUS},
		Provenance:             codec.NonNilSlice[model.AtomProvenance]{model.ProvenanceLlmDerived},
		SourceObservationRefs:  codec.NonNilSlice[model.SourceObservationID]{obs},
		EvidenceRefs:           codec.NonNilSlice[string]{obs.String()},
		SupersedesRevisionRefs: codec.NonNilSlice[model.RevisionID]{}, SupportsRevisionRefs: codec.NonNilSlice[model.RevisionID]{},
		ContradictsRevisionRefs: codec.NonNilSlice[model.RevisionID]{},
	}
}

func makeClosedEpisode(
	repo *model.RepositoryID, wt *model.WorktreeID, taskID model.TaskID,
	obs []model.SourceObservationID, digRefs []string, wm, semWM uint64,
	delta *model.PendingSemanticInterval, goal, label string,
) model.WorkEpisode {
	if taskID == "" {
		taskID = model.NewTaskID()
	}
	return model.WorkEpisode{
		EpisodeID: model.NewWorkEpisodeID(), RevisionID: model.NewRevisionID(),
		TaskID: taskID, WorkstreamID: model.NewWorkstreamID(),
		RepositoryInstanceID: repo, WorktreeInstanceID: wt, RevisionGeneration: 1,
		LifecycleStatus: model.EpisodeClosed, BoundaryStatus: model.BoundaryConfirmed,
		SourceWatermark: wm, ConfirmationWatermark: wm, SemanticWatermark: semWM,
		PendingSemanticDelta: delta,
		PhaseContract: model.PhaseContract{
			LocalGoal: goal, PhaseKind: model.PhaseImplement, PhaseLabel: label,
			PrimaryTargets:  codec.NonNilSlice[string]{"app/scheduler/llm_pool.go"},
			EntryConditions: codec.NonNilSlice[string]{}, AcceptanceBoundary: "Verified", ExpectedStateTransition: "Done",
		},
		SourceObservationRefs: codec.NonNilSlice[model.SourceObservationID](obs),
		SemanticDigestRefs:    codec.NonNilSlice[string](digRefs),
		OpenLoops:             codec.NonNilSlice[string]{},
	}
}

func makeEnrichedDigest(
	ep model.WorkEpisode, repo *model.RepositoryID, wt *model.WorktreeID,
	obs *model.SourceObservationID, modelID string, cfgHash [32]byte, toWM uint64, atUS int64,
	keyInsight, approach *string, cands []model.SemanticCandidate,
) model.SemanticDigest {
	score, hasExp, hasCorr := uint8(88), true, false
	var directRefs codec.NonNilSlice[string]
	if obs != nil {
		directRefs = codec.NonNilSlice[string]{obs.String()}
	}
	epWM := toWM
	return model.SemanticDigest{
		SemanticDigestID: model.NewSemanticDigestID(), EpisodeID: &ep.EpisodeID, EpisodeRevisionID: &ep.RevisionID,
		TaskID: &ep.TaskID, RepositoryID: repo, WorktreeID: wt, FromWatermark: 0, ToWatermark: toWM,
		EpisodeSourceWatermark: &epWM, EpisodeConfirmationWatermark: &epWM,
		Trigger: model.DigestTriggerEpisodeFinal, SelectedDirectRefs: directRefs,
		Application: model.SemanticDigestApplication{
			ProgressDelta: codec.NonNilSlice[model.SemanticStructuredDelta]{},
			DecisionDelta: codec.NonNilSlice[model.SemanticStructuredDelta]{},
			FailedRoutes:  codec.NonNilSlice[model.SemanticStructuredDelta]{},
			ResolvedItems: codec.NonNilSlice[model.SemanticStructuredDelta]{},
			OpenLoops:     codec.NonNilSlice[model.SemanticStructuredDelta]{},
			OutcomeDelta:  codec.NonNilSlice[model.SemanticStructuredDelta]{},
			Omissions:     codec.NonNilSlice[model.SemanticOmission]{},
			Candidates:    codec.NonNilSlice[model.SemanticCandidate](cands),
			OutcomeScore:  &score, KeyInsight: keyInsight, Approach: approach,
			HasExploration: &hasExp, HasUserCorrection: &hasCorr, Completeness: model.CompletenessComplete,
		},
		ModelID: modelID, SchemaVersion: model.SingleHopSchemaVersion, AlgorithmRevision: synthesis.JobKind,
		EffectiveConfigHash: cfgHash, Status: model.DigestStatusLLMEnriched, CreatedAtUS: atUS,
	}
}

func seedClosedEpisode(
	t *testing.T, st *store.Store, repoID model.RepositoryID, wtID model.WorktreeID,
	obsID model.SourceObservationID, nowUS int64,
) model.WorkEpisode {
	t.Helper()
	delta := model.PendingSemanticInterval{AfterWatermark: 0, ThroughWatermark: 1}
	ep := makeClosedEpisode(&repoID, &wtID, "", []model.SourceObservationID{obsID}, []string{}, 1, 0, &delta, "Wire scheduler tests", "scheduler-test")
	repoStr, wtStr, taskStr := repoID.String(), wtID.String(), ep.TaskID.String()
	surf := "User asked to implement the scheduler with 4-way concurrency and verified with go test -race."
	if err := st.WithWriteTx(context.Background(), func(tx *store.Tx) error {
		if err := seedSourceRecTx(tx, obsID, "src:test", "rec:"+obsID.String(), "sess:test",
			model.ObservationRoleMessage, 1, nowUS-10_000_000, &repoStr, &wtStr, &taskStr, nil,
			surf, "", `{"role":"user","text":"`+surf+`"}`); err != nil {
			return err
		}
		return seedEpisodeTx(tx, ep, nowUS)
	}); err != nil {
		t.Fatalf("seedClosedEpisode: %v", err)
	}
	return ep
}

func seedSearchDocRow(t *testing.T, tx *store.Tx, docID, objKind string, repoID, candID, srcRef, wtID, taskID *string, text string, nowUS int64) {
	t.Helper()
	if _, err := tx.UpsertSearchDoc(store.SearchDoc{
		DocID: docID, RowVariant: "object", CandidateID: candID, SourceRef: srcRef,
		ObjectKind: &objKind, Currentness: memtest.StrPtr("current"), Lifecycle: memtest.StrPtr("active"),
		InstructionAuthority: string(model.InstructionAuthorityNone),
		TaskID:               taskID, RepositoryID: repoID, WorktreeID: wtID,
		EventTimeUS: nowUS, RecordedAtUS: nowUS, SourceSequence: 1,
		TimeDomain: "event_time", RetrievalCompleteness: "complete", Text: text,
	}); err != nil {
		t.Fatalf("UpsertSearchDoc(%s): %v", docID, err)
	}
}

type fakeEmbeddingClient struct {
	model     string
	dim       uint32
	batchSize uint16
	mu        sync.Mutex
	calls     int
	seenTexts []string
	failNext  bool
}

func (f *fakeEmbeddingClient) Model() string      { return f.model }
func (f *fakeEmbeddingClient) Dimensions() uint32 { return f.dim }
func (f *fakeEmbeddingClient) BatchSize() uint16  { return f.batchSize }

func (f *fakeEmbeddingClient) EmbedBatch(_ context.Context, texts []string) ([][]float32, error) {
	f.mu.Lock()
	f.calls++
	fail := f.failNext
	f.failNext = false
	f.seenTexts = append(f.seenTexts, texts...)
	dim := int(f.dim)
	f.mu.Unlock()
	if fail {
		return nil, context.DeadlineExceeded
	}
	out := make([][]float32, len(texts))
	for i, txt := range texts {
		vec := make([]float32, dim)
		for d := range vec {
			vec[d] = float32(len(txt)+i+d+1) / float32(dim+10)
		}
		out[i] = vec
	}
	return out, nil
}

func (f *fakeEmbeddingClient) snapshot() (int, []string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.calls, append([]string(nil), f.seenTexts...)
}

func writeChatCompletionJSON(w http.ResponseWriter, content string) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{
		"choices": []map[string]any{{"finish_reason": "stop", "message": map[string]any{"role": "assistant", "content": content}}},
		"usage":   map[string]any{"prompt_tokens": 32, "completion_tokens": 12},
	})
}

type llmPoolHarness struct {
	t        *testing.T
	clk      *fakeClock
	st       *store.Store
	effCfg   *config.EffectiveConfig
	cfg      config.Config
	cfgHash  [32]byte
	cb       *llm.CircuitBreaker
	sem      *llm.DynamicSemaphore
	client   llm.SemanticClient
	distSvc  *distill.Service
	dreamSvc *dream.Service
	sched    *Scheduler
}

func newLLMPoolHarness(t *testing.T, now time.Time, handler http.Handler, mutateCfg func(*config.Config)) *llmPoolHarness {
	t.Helper()
	srv := httptest.NewServer(handler)
	t.Cleanup(srv.Close)

	clk := newFakeClock(now)
	st := openTestStore(t, clk)
	cfg := makeTestEffectiveConfig(t, srv.URL+"/v1", 2).Config()
	cfg.Dreaming.ProcedureDistillationMode = config.ProcedureDistillationClusteredAuto
	cfg.Dreaming.DeepEnabled = true
	if mutateCfg != nil {
		mutateCfg(&cfg)
	}
	effCfg, err := config.NewEffectiveConfig(cfg)
	if err != nil {
		t.Fatalf("NewEffectiveConfig: %v", err)
	}
	cfg, cfgHash := effCfg.Config(), effCfg.Hash()
	cb, sem := llm.NewCircuitBreaker(clk), llm.NewDynamicSemaphore(2)
	client, err := llm.NewSemanticClient(cfg.Llm, llm.WithClock(clk), llm.WithCircuitBreaker(cb), llm.WithSemaphore(sem),
		llm.WithEnvLookup(func(k string) (string, bool) { return "sk-test", k == cfg.Llm.APIKeyEnv }))
	if err != nil {
		t.Fatalf("NewSemanticClient: %v", err)
	}
	distSvc := distill.NewService(st, client, nil, clk)
	dreamSvc := dream.NewService(st, client, dream.Options{Clock: clk})
	sched, err := New(Options{
		Store: st, Config: effCfg, Clock: clk, LLMClient: client, CircuitBreaker: cb, Semaphore: sem,
		Distill: distSvc, Dream: dreamSvc,
	})
	if err != nil {
		t.Fatalf("New scheduler: %v", err)
	}
	return &llmPoolHarness{
		t: t, clk: clk, st: st, effCfg: effCfg, cfg: cfg, cfgHash: cfgHash,
		cb: cb, sem: sem, client: client, distSvc: distSvc, dreamSvc: dreamSvc, sched: sched,
	}
}

func (h *llmPoolHarness) seedJob(kind, tag string, manualDream bool) store.Job {
	h.t.Helper()
	nowUS := h.clk.NowUS()
	repo, wt := model.NewRepositoryID(), model.NewWorktreeID()
	repoStr, wtStr := repo.String(), wt.String()

	switch kind {
	case JobKindSemanticSynthesis:
		o1, o2, o3 := newTestObsID(tag+"-u1"), newTestObsID(tag+"-t1"), newTestObsID(tag+"-t2")
		delta := model.PendingSemanticInterval{AfterWatermark: 0, ThroughWatermark: 10}
		ep := makeClosedEpisode(&repo, &wt, "", []model.SourceObservationID{o1, o2, o3}, []string{},
			10, 0, &delta, "Verify LLM pool cancel and timeout lease handling", "llm-pool")
		taskStr := ep.TaskID.String()
		toolRcpt := `{"source_role":"tool","content_trust":"observed"}`
		if err := h.st.WithWriteTx(context.Background(), func(tx *store.Tx) error {
			_ = seedSourceRecTx(tx, o1, "src-"+tag, "r1:"+tag, "sess-"+tag, model.ObservationRoleMessage, 1, nowUS-30_000_000,
				&repoStr, &wtStr, &taskStr, nil,
				`{"type":"event_msg","payload":{"type":"user_message",`+
					`"message":"Investigate and fix mid-HTTP cancel and timeout lease handling in scheduler"}}`,
				"", "")
			_ = seedSourceRecTx(tx, o2, "src-"+tag, "r2:"+tag, "sess-"+tag, model.ObservationRoleOther, 2, nowUS-20_000_000,
				&repoStr, &wtStr, &taskStr, nil,
				`{"type":"response_item","payload":{"type":"function_call","name":"run_command",`+
					`"arguments":"{\"command\":\"go test -race ./app/scheduler/...\"}"}}`,
				toolRcpt, "")
			_ = seedSourceRecTx(tx, o3, "src-"+tag, "r3:"+tag, "sess-"+tag, model.ObservationRoleOther, 3, nowUS-10_000_000,
				&repoStr, &wtStr, &taskStr, nil,
				`{"type":"response_item","payload":{"type":"function_call_output","output":"ok evertrace/app/scheduler"}}`,
				toolRcpt, "")
			return seedEpisodeTx(tx, ep, nowUS-10_000_000)
		}); err != nil {
			h.t.Fatal(err)
		}
		planned, err := synthesis.PlanJobs(context.Background(), h.st, h.cfg, h.cfgHash, time.Minute, nowUS, 4)
		if err != nil || len(planned) != 1 {
			h.t.Fatalf("synthesis.PlanJobs: len=%d err=%v", len(planned), err)
		}
		upsertJobsTx(h.t, h.st, planned[0])
		return planned[0]

	case JobKindProcedureDistillation:
		if err := h.st.WithWriteTx(context.Background(), func(tx *store.Tx) error {
			for i := range 3 {
				obs := newTestObsID(fmt.Sprintf("dist-%d", i))
				wm, atUS := uint64(i+1), nowUS-int64(30-i*10)*1_000_000
				ep := makeClosedEpisode(&repo, &wt, "", []model.SourceObservationID{obs}, nil, wm, wm, nil, "Release staging", "staging")
				insight, step := fmt.Sprintf("Staging release step %d with checksum", i), fmt.Sprintf("1. Run staging_dir step %d", i)
				dig := makeEnrichedDigest(ep, &repo, &wt, &obs, h.cfg.Llm.Model, h.cfgHash, wm, atUS, &insight, &step, []model.SemanticCandidate{})
				ep.SemanticDigestRefs = codec.NonNilSlice[string]{dig.SemanticDigestID.String()}
				if err := seedEpisodeTx(tx, ep, atUS); err != nil {
					return err
				}
				if err := seedDigestTx(tx, dig); err != nil {
					return err
				}
			}
			return nil
		}); err != nil {
			h.t.Fatal(err)
		}
		jobs, err := h.distSvc.PlanJobs(context.Background(), h.cfg, h.cfgHash, time.Minute, 4, nowUS)
		if err != nil || len(jobs) != 1 {
			h.t.Fatalf("distill.PlanJobs: len=%d err=%v", len(jobs), err)
		}
		upsertJobsTx(h.t, h.st, jobs[0])
		return jobs[0]

	case JobKindDeepDream:
		atUS := nowUS - 15_000_000
		if !manualDream {
			atUS = nowUS - int64(2*time.Hour/time.Microsecond)
		}
		obs := newTestObsID("dream-" + tag)
		if err := h.st.WithWriteTx(context.Background(), func(tx *store.Tx) error {
			seedRepoRow(h.t, tx, repoStr, 1, false, false, atUS)
			if err := seedSourceRecTx(tx, obs, "src-dream", "rec-dream", "sess-dream", model.ObservationRoleOther, 1, atUS,
				&repoStr, &wtStr, nil, nil, "Ground deep dream",
				`{"source_role":"tool","content_trust":"observed"}`, `{"text":"Ground deep dream"}`); err != nil {
				return err
			}
			draft := makeAtomDraft(repo, obs, model.AtomKindClaim, "dream", "Deep dream test proposal", atUS)
			prop := model.RevisionProposal{
				ProposalID: model.NewRevisionProposalID(), ProposalRevisionID: model.NewRevisionID(),
				TargetKind: model.ProposalTargetAtom, Operation: model.ProposalOpCreate,
				Payload: model.ProposalPayload{
					Kind: model.ProposalTargetAtom,
					Atom: &model.AtomProposalPayload{Operation: model.ProposalOpCreate, Draft: &draft},
				},
				EvidenceRefs: codec.NonNilSlice[string]{obs.String()}, SourceCohortRefs: codec.NonNilSlice[string]{obs.String()},
				Eligibility: model.EligibilityManualRequired, Status: model.ProposalStatusPending,
				WaitingOn: codec.NonNilSlice[model.ProposalWaitingOn]{}, CreatedBy: model.ProposalCreatedByAgent, CreatedAtUS: atUS,
			}
			_ = prop.Seal()
			row, err := store.ProposalRowFromModel(prop, nil, true, atUS)
			if err != nil {
				return err
			}
			return tx.UpsertProposal(row)
		}); err != nil {
			h.t.Fatal(err)
		}
		if manualDream {
			out, err := h.dreamSvc.TriggerManual(context.Background(), &repo, model.NewRequestID(), h.cfg, h.cfgHash)
			if err != nil || out.Status != dream.TriggerQueued || len(out.Jobs) != 1 {
				h.t.Fatalf("dream.TriggerManual: status=%s jobs=%d err=%v", out.Status, len(out.Jobs), err)
			}
			return out.Jobs[0]
		}
		jobs, err := h.dreamSvc.PlanScheduled(context.Background(), h.cfg, h.cfgHash, nowUS, 4)
		if err != nil || len(jobs) != 1 {
			h.t.Fatalf("dream.PlanScheduled: len=%d err=%v", len(jobs), err)
		}
		upsertJobsTx(h.t, h.st, jobs[0])
		return jobs[0]

	case JobKindSessionSegmentation:
		closed := true
		if err := h.st.WithWriteTx(context.Background(), func(tx *store.Tx) error {
			if err := tx.UpsertSession(store.Session{
				SourceKey: "src-seg", SessionID: "sess-seg", Revision: 1, SourcePath: "/p/seg", SourceFormat: "codex",
				SourceRevision: "r1", SourceFingerprint: "fp-seg", MetadataState: "ready", BodyState: "partial",
				ProspectiveOriginClosed: &closed, WorkspaceResolutionKind: "resolved", MetadataJSON: `{}`,
			}); err != nil {
				return err
			}
			for i, msg := range []string{
				`{"type":"event_msg","payload":{"type":"user_message","message":"Implement lease cleanup on cancel"}}`,
				`{"type":"event_msg","payload":{"type":"agent_message","message":"Added lease release back to queued"}}`,
			} {
				if err := seedSourceRecTx(tx, newTestObsID(fmt.Sprintf("seg-%d", i)), "inst-seg", fmt.Sprintf("rec-seg-%d", i),
					"sess-seg", model.ObservationRoleMessage, int64(i+1), nowUS-int64(20-i)*1_000_000, &repoStr, &wtStr, nil, nil, msg, "", ""); err != nil {
					return err
				}
			}
			return nil
		}); err != nil {
			h.t.Fatal(err)
		}
		jobs, err := segment.PlanJobs(context.Background(), h.st, h.cfg, nil, h.cfgHash, nowUS, 4, true)
		if err != nil || len(jobs) != 1 {
			h.t.Fatalf("segment.PlanJobs: len=%d err=%v", len(jobs), err)
		}
		upsertJobsTx(h.t, h.st, jobs[0])
		return jobs[0]
	}
	h.t.Fatalf("unsupported job kind %q", kind)
	return store.Job{}
}

func (h *llmPoolHarness) readJobAndUsage(jobID string) (*store.Job, model.DerivationQuotaUsage, bool) {
	h.t.Helper()
	var (
		live      *store.Job
		usage     model.DerivationQuotaUsage
		hasLeased bool
	)
	if err := h.st.WithReadTx(context.Background(), func(rx *store.ReadTx) error {
		var err error
		if live, err = rx.GetJob(jobID); err != nil {
			return err
		}
		usage, hasLeased, err = rx.ReadDailyLLMUsage(context.Background(), h.clk.NowUS(), "")
		return err
	}); err != nil {
		h.t.Fatal(err)
	}
	return live, usage, hasLeased
}
