package scheduler

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"evertrace/core/codec"
	"evertrace/core/config"
	"evertrace/core/model"
	"evertrace/memory/llm"
	"evertrace/memory/pipeline/distill"
	"evertrace/memory/pipeline/dream"
	"evertrace/memory/pipeline/extract"
	"evertrace/memory/pipeline/segment"
	"evertrace/memory/pipeline/synthesis"
	"evertrace/storage/store"
)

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
	extSvc   *extract.Service
	distSvc  *distill.Service
	dreamSvc *dream.Service
	sched    *Scheduler
}

func newBlockingLLMPoolHarness(t *testing.T, now time.Time) (*llmPoolHarness, <-chan struct{}) {
	t.Helper()
	var reqOnce sync.Once
	reqStarted := make(chan struct{})
	unblock := make(chan struct{})
	h := newLLMPoolHarness(t, now, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		reqOnce.Do(func() { close(reqStarted) })
		select {
		case <-r.Context().Done():
		case <-unblock:
		}
	}), nil)
	t.Cleanup(func() { close(unblock) })
	return h, reqStarted
}

func newLLMPoolHarness(
	t *testing.T,
	now time.Time,
	handler http.Handler,
	mutateCfg func(*config.Config),
) *llmPoolHarness {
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
	cfg = effCfg.Config()
	cfgHash := effCfg.Hash()

	cb := llm.NewCircuitBreaker(clk)
	sem := llm.NewDynamicSemaphore(2)
	client, err := llm.NewSemanticClient(
		cfg.Llm,
		llm.WithClock(clk),
		llm.WithCircuitBreaker(cb),
		llm.WithSemaphore(sem),
		llm.WithEnvLookup(func(k string) (string, bool) {
			if k == cfg.Llm.APIKeyEnv {
				return "sk-test", true
			}
			return "", false
		}),
	)
	if err != nil {
		t.Fatalf("NewSemanticClient: %v", err)
	}

	extSvc := extract.NewService(st, client, nil, clk)
	distSvc := distill.NewService(st, client, nil, clk)
	dreamSvc := dream.NewService(st, client, dream.Options{Clock: clk})
	sched, err := New(Options{
		Store:          st,
		Config:         effCfg,
		Clock:          clk,
		LLMClient:      client,
		CircuitBreaker: cb,
		Semaphore:      sem,
		Extract:        extSvc,
		Distill:        distSvc,
		Dream:          dreamSvc,
	})
	if err != nil {
		t.Fatalf("New scheduler: %v", err)
	}

	return &llmPoolHarness{
		t: t, clk: clk, st: st, effCfg: effCfg, cfg: cfg, cfgHash: cfgHash,
		cb: cb, sem: sem, client: client,
		extSvc: extSvc, distSvc: distSvc, dreamSvc: dreamSvc, sched: sched,
	}
}

func (h *llmPoolHarness) seedJob(kind, tag string, manualDream bool) store.Job {
	h.t.Helper()
	nowUS := h.clk.NowUS()
	switch kind {
	case JobKindSemanticSynthesis:
		seedRichSynthesisEpisode(h.t, h.st, model.NewRepositoryID(), model.NewWorktreeID(), tag, nowUS)
		planned, err := synthesis.PlanJobs(context.Background(), h.st, h.cfg, h.cfgHash, time.Minute, nowUS, 4)
		if err != nil || len(planned) != 1 {
			h.t.Fatalf("synthesis.PlanJobs: len=%d err=%v", len(planned), err)
		}
		return upsertPlannedJob(h.t, h.st, planned[0], false)
	case JobKindAssetExtraction:
		return seedExtractFixtureJob(h.t, h.st, h.extSvc, h.cfg, h.cfgHash, nowUS)
	case JobKindProcedureDistillation:
		return seedDistillFixtureJob(h.t, h.st, h.distSvc, h.cfg, h.cfgHash, nowUS)
	case JobKindDeepDream:
		return seedDreamFixtureJob(h.t, h.st, h.dreamSvc, h.cfg, h.cfgHash, nowUS, manualDream)
	case JobKindSessionSegmentation:
		return seedSegmentationFixtureJob(h.t, h.st, h.cfg, h.cfgHash, nowUS)
	default:
		h.t.Fatalf("unsupported job kind %q", kind)
		return store.Job{}
	}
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

func upsertPlannedJob(t *testing.T, st *store.Store, job store.Job, setSeq bool) store.Job {
	t.Helper()
	if err := st.WithWriteTx(context.Background(), func(tx *store.Tx) error {
		if setSeq {
			job.UpdatedSeq = tx.Seq()
		}
		return tx.UpsertJob(job)
	}); err != nil {
		t.Fatal(err)
	}
	return job
}

func upsertTestSourceRec(
	tx *store.Tx,
	obsID model.SourceObservationID,
	inst, recID, sessRef string,
	role model.ObservationRole,
	seq, atUS int64,
	repoStr, wtStr string,
	taskStr *string,
	surf, receipt, obsJSON string,
) error {
	s := surf
	return tx.UpsertSourceRecord(store.SourceRecord{
		SourceObservationID:  obsID.String(),
		SourceReceiptID:      model.SourceReceiptIDFromDigest(sha256.Sum256([]byte(obsID.String()))).String(),
		SourceInstanceID:     inst,
		SourceRevision:       "r1",
		SourceRecordIdentity: recID,
		SourceSessionRef:     sessRef,
		SourceKind:           string(model.EvidenceSourceCodexSessionJSONL),
		ObservationRole:      string(role),
		ArchiveMode:          "exact",
		SourceSequence:       seq,
		EventTimeUS:          atUS,
		RecordedAtUS:         atUS,
		RepositoryID:         &repoStr,
		WorktreeID:           &wtStr,
		TaskID:               taskStr,
		SurfaceText:          &s,
		ReceiptJSON:          receipt,
		ObservationJSON:      obsJSON,
	})
}

func upsertTestWorkEpisode(tx *store.Tx, ep model.WorkEpisode, repoStr, wtStr string, atUS int64) error {
	raw, err := codec.MarshalCanonical(ep)
	if err != nil {
		return err
	}
	return tx.UpsertWorkEpisode(store.WorkEpisode{
		RevisionID:        ep.RevisionID.String(),
		EpisodeID:         ep.EpisodeID.String(),
		IsCurrent:         true,
		TaskID:            ep.TaskID.String(),
		WorkstreamID:      ep.WorkstreamID.String(),
		RepositoryID:      &repoStr,
		WorktreeID:        &wtStr,
		LifecycleStatus:   string(ep.LifecycleStatus),
		BoundaryStatus:    string(ep.BoundaryStatus),
		SourceWatermark:   int64(ep.SourceWatermark),
		SemanticWatermark: int64(ep.SemanticWatermark),
		OccurredAtUS:      atUS,
		IngestedAtUS:      atUS,
		PayloadJSON:       string(raw),
	})
}

func upsertTestSemanticDigest(tx *store.Tx, dig model.SemanticDigest, repoStr, wtStr string) error {
	raw, err := codec.MarshalCanonical(dig)
	if err != nil {
		return err
	}
	epStr := dig.EpisodeID.String()
	taskStr := dig.TaskID.String()
	return tx.UpsertSemanticDigest(store.SemanticDigest{
		SemanticDigestID: dig.SemanticDigestID.String(),
		EpisodeID:        &epStr,
		RepositoryID:     &repoStr,
		WorktreeID:       &wtStr,
		TaskID:           &taskStr,
		TriggerKind:      string(dig.Trigger),
		FromWatermark:    int64(dig.FromWatermark),
		ToWatermark:      int64(dig.ToWatermark),
		Status:           string(dig.Status),
		CreatedAtUS:      dig.CreatedAtUS,
		OccurredAtUS:     dig.CreatedAtUS,
		IngestedAtUS:     dig.CreatedAtUS,
		PayloadJSON:      string(raw),
	})
}

func makeTestAtomDraft(
	repo model.RepositoryID,
	obs model.SourceObservationID,
	kind model.AtomKind,
	subject, text string,
	validFromUS int64,
) model.AtomDraft {
	return model.AtomDraft{
		Kind:            kind,
		EpistemicStatus: model.EpistemicUnverified,
		Value: model.AtomValue{
			Subject:              subject,
			Predicate:            "requires",
			Text:                 text,
			Qualifiers:           codec.NonNilSlice[model.SemanticQualifier]{},
			CriticalRevisionRefs: codec.NonNilSlice[model.RevisionID]{},
		},
		Scope:                   model.RepositoryScope(repo),
		ApplicabilityExpr:       model.ApplicabilityAlways(),
		ValidityInterval:        model.ValidityInterval{ValidFromUS: validFromUS},
		Provenance:              codec.NonNilSlice[model.AtomProvenance]{model.ProvenanceLlmDerived},
		SourceObservationRefs:   codec.NonNilSlice[model.SourceObservationID]{obs},
		EvidenceRefs:            codec.NonNilSlice[string]{obs.String()},
		SupersedesRevisionRefs:  codec.NonNilSlice[model.RevisionID]{},
		SupportsRevisionRefs:    codec.NonNilSlice[model.RevisionID]{},
		ContradictsRevisionRefs: codec.NonNilSlice[model.RevisionID]{},
	}
}

func makeClosedEpisode(
	repo model.RepositoryID,
	wt model.WorktreeID,
	obs []model.SourceObservationID,
	digRefs []string,
	wm, semWM uint64,
	delta *model.PendingSemanticInterval,
	goal, label, target, accept, trans string,
) model.WorkEpisode {
	return model.WorkEpisode{
		EpisodeID:             model.NewWorkEpisodeID(),
		RevisionID:            model.NewRevisionID(),
		TaskID:                model.NewTaskID(),
		WorkstreamID:          model.NewWorkstreamID(),
		RepositoryInstanceID:  &repo,
		WorktreeInstanceID:    &wt,
		RevisionGeneration:    1,
		LifecycleStatus:       model.EpisodeClosed,
		BoundaryStatus:        model.BoundaryConfirmed,
		SourceWatermark:       wm,
		ConfirmationWatermark: wm,
		SemanticWatermark:     semWM,
		PendingSemanticDelta:  delta,
		PhaseContract: model.PhaseContract{
			LocalGoal:               goal,
			PhaseKind:               model.PhaseImplement,
			PhaseLabel:              label,
			PrimaryTargets:          codec.NonNilSlice[string]{target},
			EntryConditions:         codec.NonNilSlice[string]{},
			AcceptanceBoundary:      accept,
			ExpectedStateTransition: trans,
		},
		SourceObservationRefs: codec.NonNilSlice[model.SourceObservationID](obs),
		SemanticDigestRefs:    codec.NonNilSlice[string](digRefs),
		OpenLoops:             codec.NonNilSlice[string]{},
	}
}

func makeEnrichedDigest(
	ep model.WorkEpisode,
	repo model.RepositoryID,
	wt model.WorktreeID,
	obs model.SourceObservationID,
	modelID string,
	cfgHash [32]byte,
	toWM uint64,
	atUS int64,
	keyInsight, approach *string,
	cands []model.SemanticCandidate,
) model.SemanticDigest {
	score := uint8(88)
	hasExp, hasCorr := true, false
	return model.SemanticDigest{
		SemanticDigestID:   model.NewSemanticDigestID(),
		EpisodeID:          &ep.EpisodeID,
		EpisodeRevisionID:  &ep.RevisionID,
		TaskID:             &ep.TaskID,
		RepositoryID:       &repo,
		WorktreeID:         &wt,
		FromWatermark:      0,
		ToWatermark:        toWM,
		Trigger:            model.DigestTriggerEpisodeFinal,
		SelectedDirectRefs: codec.NonNilSlice[string]{obs.String()},
		Application: model.SemanticDigestApplication{
			ProgressDelta:     codec.NonNilSlice[model.SemanticStructuredDelta]{},
			DecisionDelta:     codec.NonNilSlice[model.SemanticStructuredDelta]{},
			FailedRoutes:      codec.NonNilSlice[model.SemanticStructuredDelta]{},
			ResolvedItems:     codec.NonNilSlice[model.SemanticStructuredDelta]{},
			OpenLoops:         codec.NonNilSlice[model.SemanticStructuredDelta]{},
			OutcomeDelta:      codec.NonNilSlice[model.SemanticStructuredDelta]{},
			Omissions:         codec.NonNilSlice[model.SemanticOmission]{},
			Candidates:        codec.NonNilSlice[model.SemanticCandidate](cands),
			OutcomeScore:      &score,
			KeyInsight:        keyInsight,
			Approach:          approach,
			HasExploration:    &hasExp,
			HasUserCorrection: &hasCorr,
			Completeness:      model.CompletenessComplete,
		},
		ModelID:             modelID,
		SchemaVersion:       model.SingleHopSchemaVersion,
		AlgorithmRevision:   synthesis.JobKind,
		EffectiveConfigHash: cfgHash,
		Status:              model.DigestStatusLLMEnriched,
		CreatedAtUS:         atUS,
	}
}

func seedRichSynthesisEpisode(
	t *testing.T,
	st *store.Store,
	repoID model.RepositoryID,
	wtID model.WorktreeID,
	tag string,
	nowUS int64,
) model.WorkEpisode {
	t.Helper()
	o1, o2, o3 := newTestObsID(tag+"-u1"), newTestObsID(tag+"-t1"), newTestObsID(tag+"-t2")
	delta := model.PendingSemanticInterval{AfterWatermark: 0, ThroughWatermark: 10}
	ep := makeClosedEpisode(
		repoID, wtID,
		[]model.SourceObservationID{o1, o2, o3}, []string{},
		10, 0, &delta,
		"Verify LLM pool cancel and timeout lease handling", "llm-pool-cancel-timeout",
		"internal/scheduler/llm_pool.go",
		"No stale_generation kill on cancel; no stuck leases on timeout", "Verified",
	)
	repoStr, wtStr, taskStr := repoID.String(), wtID.String(), ep.TaskID.String()

	recs := []struct {
		obs  model.SourceObservationID
		seq  int64
		role model.ObservationRole
		surf string
		rcpt string
		atUS int64
	}{
		{
			o1, 1, model.ObservationRoleMessage,
			`{"type":"event_msg","payload":{"type":"user_message",` +
				`"message":"Investigate and fix mid-HTTP cancellation and timeout lease handling in the scheduler LLM pool"}}`,
			`{"source_role":"user","content_trust":"observed"}`, nowUS - 30_000_000,
		},
		{
			o2, 2, model.ObservationRoleOther,
			`{"type":"response_item","payload":{"type":"function_call",` +
				`"name":"run_command","arguments":"{\"command\":\"go test -race ./internal/scheduler/...\"}"}}`,
			`{"source_role":"tool","content_trust":"observed"}`, nowUS - 20_000_000,
		},
		{
			o3, 3, model.ObservationRoleOther,
			`{"type":"response_item","payload":{"type":"function_call_output","output":"ok evertrace/app/scheduler"}}`,
			`{"source_role":"tool","content_trust":"observed"}`, nowUS - 10_000_000,
		},
	}

	if err := st.WithWriteTx(context.Background(), func(tx *store.Tx) error {
		for _, r := range recs {
			if err := upsertTestSourceRec(
				tx, r.obs, "src-"+tag, "rec:"+r.obs.String(), "sess-"+tag,
				r.role, r.seq, r.atUS, repoStr, wtStr, &taskStr, r.surf, r.rcpt, `{}`,
			); err != nil {
				return err
			}
		}
		return upsertTestWorkEpisode(tx, ep, repoStr, wtStr, nowUS-10_000_000)
	}); err != nil {
		t.Fatalf("seed rich synthesis episode: %v", err)
	}
	return ep
}

func seedExtractFixtureJob(
	t *testing.T,
	st *store.Store,
	svc *extract.Service,
	cfg config.Config,
	cfgHash [32]byte,
	nowUS int64,
) store.Job {
	t.Helper()
	repo, wt := model.NewRepositoryID(), model.NewWorktreeID()
	obs1, obs2 := newTestObsID("ext-atom-1"), newTestObsID("ext-dig-2")
	repoStr, wtStr := repo.String(), wt.String()

	if err := st.WithWriteTx(context.Background(), func(tx *store.Tx) error {
		d1 := makeTestAtomDraft(
			repo, obs1, model.AtomKindFact, "retry policy",
			"Use bounded exponential retry backoff for timed out LLM workers", nowUS-20_000_000,
		)
		atom := model.Atom{
			AtomID: model.NewAtomID(), RevisionID: model.NewRevisionID(),
			Kind: d1.Kind, EpistemicStatus: d1.EpistemicStatus,
			LifecycleStatus: model.AtomLifecycleActive, Authority: model.AuthorityAgentInferred,
			Value: d1.Value, Scope: d1.Scope, ConditionIRVersion: 1,
			ApplicabilityExpr: d1.ApplicabilityExpr, ValidityInterval: d1.ValidityInterval,
			Provenance: d1.Provenance, SourceObservationRefs: d1.SourceObservationRefs,
			EvidenceRefs: d1.EvidenceRefs, SupersedesRevisionRefs: d1.SupersedesRevisionRefs,
			SupportsRevisionRefs: d1.SupportsRevisionRefs, ContradictsRevisionRefs: d1.ContradictsRevisionRefs,
			CreatedAtUS: nowUS - 20_000_000,
		}
		rawAtom, err := codec.MarshalCanonical(atom)
		if err != nil {
			return err
		}
		if err := tx.UpsertAtom(store.Atom{
			RevisionID: atom.RevisionID.String(), AtomID: atom.AtomID.String(), IsCurrent: true,
			Kind: string(atom.Kind), ScopeKind: string(atom.Scope.Kind), RepositoryID: &repoStr,
			LifecycleStatus: string(atom.LifecycleStatus), EpistemicStatus: string(atom.EpistemicStatus),
			Authority: string(atom.Authority), Subject: atom.Value.Subject,
			Predicate: atom.Value.Predicate, Text: atom.Value.Text,
			CreatedAtUS: atom.CreatedAtUS, OccurredAtUS: atom.CreatedAtUS,
			IngestedAtUS: atom.CreatedAtUS, PayloadJSON: string(rawAtom),
		}); err != nil {
			return err
		}

		candDraft := makeTestAtomDraft(
			repo, obs2, model.AtomKindFact, "retry policy",
			"Use bounded exponential retry backoff for timed out LLM workers in llm_pool", nowUS-5_000_000,
		)
		ep := makeClosedEpisode(
			repo, wt, []model.SourceObservationID{obs2}, nil, 5, 5, nil,
			"Implement bounded retry backoff", "retry-policy",
			"internal/scheduler/llm_pool.go", "Verified", "Done",
		)
		dig := makeEnrichedDigest(
			ep, repo, wt, obs2, cfg.Llm.Model, cfgHash, 5, nowUS-5_000_000, nil, nil,
			[]model.SemanticCandidate{{
				Kind:        model.CandidateKindAtomProposal,
				AtomPayload: &model.AtomProposalPayload{Operation: model.ProposalOpCreate, Draft: &candDraft},
			}},
		)
		ep.SemanticDigestRefs = codec.NonNilSlice[string]{dig.SemanticDigestID.String()}
		if err := upsertTestWorkEpisode(tx, ep, repoStr, wtStr, nowUS-10_000_000); err != nil {
			return err
		}
		return upsertTestSemanticDigest(tx, dig, repoStr, wtStr)
	}); err != nil {
		t.Fatalf("seed extract fixture: %v", err)
	}

	jobs, err := svc.PlanJobs(context.Background(), cfg, cfgHash, time.Minute, 4, nowUS)
	if err != nil || len(jobs) != 1 {
		t.Fatalf("extract.PlanJobs: len=%d err=%v", len(jobs), err)
	}
	return upsertPlannedJob(t, st, jobs[0], false)
}

func seedDistillFixtureJob(
	t *testing.T,
	st *store.Store,
	svc *distill.Service,
	cfg config.Config,
	cfgHash [32]byte,
	nowUS int64,
) store.Job {
	t.Helper()
	repo, wt := model.NewRepositoryID(), model.NewWorktreeID()
	repoStr, wtStr := repo.String(), wt.String()

	entries := []struct {
		goal, insight, step, tag string
		atUS                     int64
	}{
		{"Release build staging", "Build release artifact in staging_dir with checksum", "1. Build in staging_dir", "d1", nowUS - 30_000_000},
		{"Release verify staging", "Verify staging_dir checksum before atomic swap", "1. Verify checksum in staging_dir", "d2", nowUS - 20_000_000},
		{"Release swap staging", "Swap verified staging_dir binary into place", "1. Swap staging_dir binary", "d3", nowUS - 10_000_000},
	}

	if err := st.WithWriteTx(context.Background(), func(tx *store.Tx) error {
		for idx, e := range entries {
			obs := newTestObsID("dist-" + e.tag)
			wm := uint64(idx + 1)
			ep := makeClosedEpisode(
				repo, wt, []model.SourceObservationID{obs}, nil, wm, wm, nil,
				e.goal, "staging-release", "deploy/staging.sh", "Verified", "Done",
			)
			insight, step := e.insight, e.step
			dig := makeEnrichedDigest(
				ep, repo, wt, obs, cfg.Llm.Model, cfgHash, wm, e.atUS, &insight, &step, []model.SemanticCandidate{},
			)
			ep.SemanticDigestRefs = codec.NonNilSlice[string]{dig.SemanticDigestID.String()}
			if err := upsertTestWorkEpisode(tx, ep, repoStr, wtStr, e.atUS); err != nil {
				return err
			}
			if err := upsertTestSemanticDigest(tx, dig, repoStr, wtStr); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		t.Fatalf("seed distill fixture: %v", err)
	}

	jobs, err := svc.PlanJobs(context.Background(), cfg, cfgHash, time.Minute, 4, nowUS)
	if err != nil || len(jobs) != 1 {
		t.Fatalf("distill.PlanJobs: len=%d err=%v", len(jobs), err)
	}
	return upsertPlannedJob(t, st, jobs[0], false)
}

func seedDreamFixtureJob(
	t *testing.T,
	st *store.Store,
	svc *dream.Service,
	cfg config.Config,
	cfgHash [32]byte,
	nowUS int64,
	manual bool,
) store.Job {
	t.Helper()
	repo, wt := model.NewRepositoryID(), model.NewWorktreeID()
	repoStr, wtStr := repo.String(), wt.String()

	obsTag, repoPath, srcInst, recID, sessRef := "dream-obs-1", "/workspace/dream-test-repo", "src-dream", "rec-dream-1", "sess-dream"
	surf := "Observation grounding deep dream proposal"
	subject, text := "dream_cancel", "Release leased deep_dream_v1 jobs back to queued on graceful cancel."
	repoAtUS, obsAtUS, propAtUS := nowUS-10_000_000, nowUS-20_000_000, nowUS-15_000_000
	if !manual {
		oldUS := nowUS - int64(2*time.Hour/time.Microsecond)
		obsTag, repoPath = "dream-sched-obs-1", "/workspace/dream-sched-repo"
		srcInst, recID, sessRef = "src-dream-sched", "rec-dream-sched-1", "sess-dream-sched"
		surf = "Observation grounding scheduled deep dream retry test"
		subject, text = "dream_retry", "Retry failed transient scheduled deep_dream_v1 jobs after backoff."
		repoAtUS, obsAtUS, propAtUS = oldUS, oldUS, oldUS
	}
	obs := newTestObsID(obsTag)

	if err := st.WithWriteTx(context.Background(), func(tx *store.Tx) error {
		if err := tx.UpsertRepository(store.Repository{
			RepositoryID: repoStr, RepositoryRevision: 1, ObjectFormat: "sha1",
			CommonDirDev: 1, CommonDirIno: 1, CurrentPath: repoPath,
			RecordedAtUS: repoAtUS, PayloadJSON: `{}`,
		}); err != nil {
			return err
		}
		if err := upsertTestSourceRec(
			tx, obs, srcInst, recID, sessRef, model.ObservationRoleOther, 1, obsAtUS,
			repoStr, wtStr, nil, surf,
			`{"source_role":"tool","content_trust":"observed"}`,
			`{"text":"`+surf+`"}`,
		); err != nil {
			return err
		}
		draft := makeTestAtomDraft(repo, obs, model.AtomKindClaim, subject, text, propAtUS)
		prop := model.RevisionProposal{
			ProposalID: model.NewRevisionProposalID(), ProposalRevisionID: model.NewRevisionID(),
			TargetKind: model.ProposalTargetAtom, Operation: model.ProposalOpCreate,
			Payload: model.ProposalPayload{
				Kind: model.ProposalTargetAtom,
				Atom: &model.AtomProposalPayload{Operation: model.ProposalOpCreate, Draft: &draft},
			},
			EvidenceRefs: codec.NonNilSlice[string]{obs.String()}, SourceCohortRefs: codec.NonNilSlice[string]{obs.String()},
			Eligibility: model.EligibilityManualRequired, Status: model.ProposalStatusPending,
			WaitingOn: codec.NonNilSlice[model.ProposalWaitingOn]{},
			CreatedBy: model.ProposalCreatedByAgent, CreatedAtUS: propAtUS,
		}
		if err := prop.Seal(); err != nil {
			return err
		}
		row, err := store.ProposalRowFromModel(prop, nil, true, propAtUS)
		if err != nil {
			return err
		}
		return tx.UpsertProposal(row)
	}); err != nil {
		t.Fatalf("seed dream fixture: %v", err)
	}

	if manual {
		out, err := svc.TriggerManual(context.Background(), &repo, model.NewRequestID(), cfg, cfgHash)
		if err != nil || out.Status != dream.TriggerQueued || len(out.Jobs) != 1 {
			t.Fatalf("dream.TriggerManual: status=%s jobs=%d err=%v", out.Status, len(out.Jobs), err)
		}
		return out.Jobs[0]
	}
	jobs, err := svc.PlanScheduled(context.Background(), cfg, cfgHash, nowUS, 4)
	if err != nil || len(jobs) != 1 {
		t.Fatalf("dream.PlanScheduled: len=%d err=%v", len(jobs), err)
	}
	return upsertPlannedJob(t, st, jobs[0], true)
}

func seedSegmentationFixtureJob(t *testing.T, st *store.Store, cfg config.Config, cfgHash [32]byte, nowUS int64) store.Job {
	t.Helper()
	repo, wt := model.NewRepositoryID(), model.NewWorktreeID()
	repoStr, wtStr := repo.String(), wt.String()
	closed := true

	if err := st.WithWriteTx(context.Background(), func(tx *store.Tx) error {
		if err := tx.UpsertSession(store.Session{
			SourceKey: "src-seg-pool", SessionID: "sess-seg-pool", Revision: 1,
			SourcePath: "/p/seg-pool", SourceFormat: "codex", SourceRevision: "r1", SourceFingerprint: "fp-seg-pool",
			MetadataState: "ready", BodyState: "partial", ProspectiveOriginClosed: &closed,
			WorkspaceResolutionKind: "resolved", MetadataJSON: `{}`,
		}); err != nil {
			return err
		}
		for i, msg := range []string{
			`{"type":"event_msg","payload":{"type":"user_message","message":"Implement lease cleanup on cancel"}}`,
			`{"type":"event_msg","payload":{"type":"agent_message","message":"Added lease release back to queued"}}`,
		} {
			obs := newTestObsID(fmt.Sprintf("seg-pool-%d", i))
			if err := upsertTestSourceRec(
				tx, obs, "inst-seg-pool", fmt.Sprintf("rec-seg-pool-%d", i), "sess-seg-pool",
				model.ObservationRoleMessage, int64(i+1), nowUS-int64(20-i)*1_000_000,
				repoStr, wtStr, nil, msg, `{"source_role":"user","content_trust":"observed"}`, `{}`,
			); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		t.Fatalf("seed segmentation fixture: %v", err)
	}

	jobs, err := segment.PlanJobs(context.Background(), st, nil, cfg, nil, cfgHash, nowUS, 4, true, nil)
	if err != nil || len(jobs) != 1 {
		t.Fatalf("segment.PlanJobs: len=%d err=%v", len(jobs), err)
	}
	return upsertPlannedJob(t, st, jobs[0], false)
}

var allLLMPoolKinds = []string{
	JobKindSemanticSynthesis,
	JobKindAssetExtraction,
	JobKindProcedureDistillation,
	JobKindDeepDream,
	JobKindSessionSegmentation,
}

func TestLLMPool_MidHTTPCancelReleasesLeaseToQueued(t *testing.T) {
	for _, kind := range allLLMPoolKinds {
		t.Run(kind, func(t *testing.T) {
			h, reqStarted := newBlockingLLMPoolHarness(t, time.Date(2026, 12, 25, 16, 0, 0, 0, time.UTC))
			job := h.seedJob(kind, "cancel-syn", true)

			runCtx, cancel := context.WithCancel(context.Background())
			go func() {
				select {
				case <-reqStarted:
					cancel()
				case <-time.After(3 * time.Second):
					cancel()
				}
			}()

			if _, err := h.sched.dispatchSynthesisJobs(runCtx, []store.Job{job}, h.cfg, h.cfgHash, nil, time.Minute); err != nil {
				t.Fatalf("dispatchSynthesisJobs returned unexpected error: %v", err)
			}
			select {
			case <-reqStarted:
			default:
				t.Fatalf("expected outbound LLM HTTP request to start before cancellation")
			}

			live, _, hasLeased := h.readJobAndUsage(job.JobID)
			if live.State != "queued" {
				t.Fatalf("BUG-055 REGRESSION (%s): expected state=queued after mid-HTTP cancel, got state=%q terminal=%v",
					kind, live.State, live.TerminalJSON)
			}
			if live.LeaseUntilUS != nil {
				t.Fatalf("BUG-055 REGRESSION (%s): expected lease_until_us=nil after cancel, got %d", kind, *live.LeaseUntilUS)
			}
			if live.TerminalJSON != nil {
				t.Fatalf("BUG-055 REGRESSION (%s): canceled job must not record terminal failure, got %s", kind, *live.TerminalJSON)
			}
			if live.BackoffUntilUS != nil {
				t.Fatalf("BUG-055 REGRESSION (%s): canceled job must not park backoff_until_us, got %d", kind, *live.BackoffUntilUS)
			}
			if hasLeased {
				t.Fatalf("BUG-055 REGRESSION (%s): canceled job still counted as in-flight leased", kind)
			}
		})
	}
}

func TestLLMPool_MidHTTPDeadlineExceededReleasesLeaseWithBackoff(t *testing.T) {
	for _, kind := range allLLMPoolKinds {
		t.Run(kind, func(t *testing.T) {
			h, reqStarted := newBlockingLLMPoolHarness(t, time.Date(2026, 12, 25, 17, 0, 0, 0, time.UTC))
			job := h.seedJob(kind, "timeout-syn", true)

			prog, err := h.sched.dispatchSynthesisJobs(
				context.Background(), []store.Job{job}, h.cfg, h.cfgHash, nil, 300*time.Millisecond,
			)
			if err != nil {
				t.Fatalf("dispatchSynthesisJobs returned unexpected error: %v", err)
			}
			if !prog.Retryable {
				t.Fatalf("expected Retryable=true on timed-out %s job", kind)
			}
			select {
			case <-reqStarted:
			default:
				t.Fatalf("expected outbound LLM HTTP request to start before deadline")
			}

			live, usage, hasLeased := h.readJobAndUsage(job.JobID)
			if live.State != "failed" {
				t.Fatalf("BUG-055 REGRESSION (%s): expected state=failed (not stuck leased!), got state=%q", kind, live.State)
			}
			if live.LeaseUntilUS != nil {
				t.Fatalf("BUG-055 REGRESSION (%s): expected lease_until_us=nil after timeout, got %d", kind, *live.LeaseUntilUS)
			}
			audit, ok := store.DecodeTerminalAudit(live.TerminalJSON)
			if !ok || audit.Reason != "source_unavailable" {
				t.Fatalf("BUG-055 REGRESSION (%s): expected terminal reason=source_unavailable, got %v", kind, live.TerminalJSON)
			}
			if live.BackoffUntilUS == nil || *live.BackoffUntilUS <= h.clk.NowUS() {
				t.Fatalf("BUG-055 REGRESSION (%s): expected future exponential backoff_until_us, got %v (now=%d)",
					kind, live.BackoffUntilUS, h.clk.NowUS())
			}
			if hasLeased {
				t.Fatalf("BUG-055 REGRESSION (%s): timed-out job still counted as in-flight leased", kind)
			}

			if kind == JobKindSemanticSynthesis {
				if usage.InputTokens != 0 || usage.Calls != 0 {
					t.Fatalf("timed-out synthesis job must release 100k worst-case reservation, got usage=%+v", usage)
				}
				var retries []store.Job
				if err := h.st.WithReadTx(context.Background(), func(rx *store.ReadTx) error {
					var rErr error
					retries, rErr = synthesis.RetryFailedJobs(rx, h.cfg.Llm, h.cfgHash, time.Minute, *live.BackoffUntilUS+1, 4)
					return rErr
				}); err != nil {
					t.Fatal(err)
				}
				if len(retries) != 1 || retries[0].JobID != job.JobID || retries[0].State != "queued" {
					t.Fatalf("expected timed-out synthesis job to be retryable via RetryFailedJobs after backoff, got %+v", retries)
				}
			}
		})
	}
}

func TestLLMPool_ReleaseCanceledLeaseFencesStaleAttempt(t *testing.T) {
	clk := newFakeClock(time.Date(2026, 12, 25, 18, 0, 0, 0, time.UTC))
	st := openTestStore(t, clk)
	effCfg := config.DefaultEffectiveConfig()
	cfgHash := effCfg.Hash()
	m := effCfg.Config().Llm.Model

	jobA := makeQueuedJob(JobKindSemanticSynthesis, "syn:stale-cancel", "rev:1", 0, 1, 1, cfgHash, &m, `{"max_wall_time_ms":60000}`)
	jobA.State = "leased"
	jobA.Attempt = 2
	leaseA := clk.NowUS() + int64(time.Minute/time.Microsecond)
	jobA.LeaseUntilUS = &leaseA

	jobB := jobA
	jobB.Attempt = 4
	leaseB := clk.NowUS() + int64(2*time.Minute/time.Microsecond)
	jobB.LeaseUntilUS = &leaseB
	upsertPlannedJob(t, st, jobB, false)

	sched, err := New(Options{Store: st, Config: effCfg, Clock: clk})
	if err != nil {
		t.Fatalf("New scheduler: %v", err)
	}
	if err := sched.releaseCanceledLease(jobA, clk.NowUS()); err != nil {
		t.Fatalf("releaseCanceledLease: %v", err)
	}

	got := mustGetJob(t, st, jobA.JobID)
	if got.State != "leased" || got.Attempt != 4 || got.LeaseUntilUS == nil || *got.LeaseUntilUS != leaseB {
		b, _ := json.Marshal(got)
		t.Fatalf("stale releaseCanceledLease clobbered live Worker B: %s", string(b))
	}
}
