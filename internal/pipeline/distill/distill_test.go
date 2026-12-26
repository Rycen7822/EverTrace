package distill_test

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"evertrace/internal/codec"
	"evertrace/internal/config"
	"evertrace/internal/llm"
	"evertrace/internal/model"
	"evertrace/internal/pipeline/distill"
	"evertrace/internal/pipeline/extract"
	"evertrace/internal/store"
)

// --- Test Fakes ---

type fakeSemanticClient struct {
	mu           sync.Mutex
	distillFn    func(ctx context.Context, in llm.ProcedureDistillInput, maxOut uint64, admit llm.AdmissionFunc) (llm.ProcedureDistillOutput, llm.Usage, error)
	distillCalls atomic.Int32
	lastInput    *llm.ProcedureDistillInput
}

func (f *fakeSemanticClient) DetectSessionBoundaries(context.Context, llm.BoundaryInput, uint64, llm.AdmissionFunc) (llm.BoundaryDecision, llm.Usage, error) {
	return llm.BoundaryDecision{}, llm.Usage{}, errors.New("unexpected call")
}
func (f *fakeSemanticClient) CompressToolChunk(context.Context, []llm.ToolPreCompressItem, llm.AdmissionFunc) ([]llm.CompressedToolItem, llm.Usage, error) {
	return nil, llm.Usage{}, errors.New("unexpected call")
}
func (f *fakeSemanticClient) DeriveEpisodeSummary(context.Context, llm.EpisodeTrajectoryInput, llm.AdmissionFunc) (llm.EpisodeSummary, llm.Usage, error) {
	return llm.EpisodeSummary{}, llm.Usage{}, errors.New("unexpected call")
}
func (f *fakeSemanticClient) ExtractAssets(context.Context, llm.AssetExtractionInput, uint64, llm.AdmissionFunc) (llm.AssetExtractionOutput, llm.Usage, error) {
	return llm.AssetExtractionOutput{}, llm.Usage{}, errors.New("unexpected call")
}
func (f *fakeSemanticClient) ReconcileAssets(context.Context, llm.AssetReconcileInput, uint64, llm.AdmissionFunc) (llm.AssetReconcileOutput, llm.Usage, error) {
	return llm.AssetReconcileOutput{}, llm.Usage{}, errors.New("unexpected call")
}
func (f *fakeSemanticClient) DistillProcedures(ctx context.Context, in llm.ProcedureDistillInput, maxOut uint64, admit llm.AdmissionFunc) (llm.ProcedureDistillOutput, llm.Usage, error) {
	f.distillCalls.Add(1)
	f.mu.Lock()
	inCopy := in
	f.lastInput = &inCopy
	f.mu.Unlock()
	if admit != nil {
		if err := admit(ctx); err != nil {
			return llm.ProcedureDistillOutput{}, llm.Usage{}, err
		}
	}
	if f.distillFn != nil {
		return f.distillFn(ctx, in, maxOut, admit)
	}
	return llm.ProcedureDistillOutput{}, llm.Usage{InputTokens: 200, OutputTokens: 80, Calls: 1, WallTimeUS: 1500}, nil
}
func (f *fakeSemanticClient) CleanupDeepDream(context.Context, llm.DeepDreamCleanupInput, llm.AdmissionFunc) (llm.DeepDreamCleanupOutput, llm.Usage, error) {
	return llm.DeepDreamCleanupOutput{}, llm.Usage{}, errors.New("unexpected call")
}
func (f *fakeSemanticClient) InspectDeepDreamActive(context.Context, llm.DeepDreamActiveInput, llm.AdmissionFunc) (llm.DeepDreamActiveOutput, llm.Usage, error) {
	return llm.DeepDreamActiveOutput{}, llm.Usage{}, errors.New("unexpected call")
}
func (f *fakeSemanticClient) EvaluateDeepSearch(context.Context, llm.DeepSearchRewriteInput, uint64, llm.AdmissionFunc) (llm.DeepSearchRewriteDecision, llm.Usage, error) {
	return llm.DeepSearchRewriteDecision{}, llm.Usage{}, errors.New("unexpected call")
}
func (f *fakeSemanticClient) CooldownRemaining(string) time.Duration { return 0 }
func (f *fakeSemanticClient) ResetCircuitForReload(...string)        {}
func (f *fakeSemanticClient) SetMaxConcurrency(uint8)                {}

type fakeEmbeddingClient struct {
	model string
	dim   uint32
	fn    func(ctx context.Context, texts []string) ([][]float32, error)
}

func (f *fakeEmbeddingClient) EmbedBatch(ctx context.Context, texts []string) ([][]float32, error) {
	return f.fn(ctx, texts)
}
func (f *fakeEmbeddingClient) Model() string      { return f.model }
func (f *fakeEmbeddingClient) Dimensions() uint32 { return f.dim }
func (f *fakeEmbeddingClient) BatchSize() uint16  { return 16 }

type fixedClock int64

func (c fixedClock) Now() time.Time { return time.UnixMicro(int64(c)) }
func (c fixedClock) NowUS() int64   { return int64(c) }

// --- Test Helpers ---

func openTestStore(t *testing.T) *store.Store {
	t.Helper()
	st, err := store.Open(filepath.Join(t.TempDir(), "data"))
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })
	return st
}

func makeObsID(idx uint16) model.SourceObservationID {
	var d [32]byte
	d[30] = byte(idx >> 8)
	d[31] = byte(idx & 0xff)
	d[0] = 0xAA
	return model.SourceObservationIDFromDigest(d)
}

func strPtr(s string) *string { return &s }
func boolPtr(b bool) *bool    { return &b }
func u8Ptr(v uint8) *uint8    { return &v }

func sampleProcedureContent(title string) llm.ProviderProcedureContent {
	return llm.ProviderProcedureContent{
		Title:         title,
		Summary:       "Rebuild signed release artifacts in staging_dir and verify before atomic swap.",
		ProcedureKind: model.ProcedureKindGuardrail,
		When: model.ProcedureWhen{
			Goals:    codec.NonNilSlice[string]{"update signed release outputs"},
			Targets:  codec.NonNilSlice[string]{"cmd/evertraced"},
			Signals:  codec.NonNilSlice[string]{"existing signed binary needs replacement"},
			Stage:    "deliver",
			Requires: codec.NonNilSlice[string]{"go 1.27"},
			Excludes: codec.NonNilSlice[string]{"read-only audits"},
		},
		ApplicabilityExpr: model.ConstraintEq(model.FieldPhaseKind, model.TextValue("deliver")),
		AvoidExpr:         model.ConstraintEq(model.FieldVerifierState, model.TextValue("failed")),
		CompletionExpr:    model.ConstraintEq(model.FieldVerifierState, model.TextValue("passed")),
		Actions: model.ProcedureActions{
			Stages: codec.NonNilSlice[string]{
				"Build binary in /tmp/staging_dir using go build ./cmd/evertraced",
				"Run invariant assertions via go test -race ./internal/store/...",
				"Swap verified binary atomically via mv staging_dir/evertraced ~/.evertrace/bin/",
			},
			Branches: codec.NonNilSlice[model.ProcedureBranch]{},
			Avoid:    codec.NonNilSlice[string]{"Never overwrite running binary in place"},
		},
		Done: model.ProcedureDone{
			Success: codec.NonNilSlice[string]{"All assertions pass and binary checksum updated"},
			Abort:   codec.NonNilSlice[string]{"Any invariant assertion fails"},
			Verify:  codec.NonNilSlice[string]{"Run evertrace --doctor"},
		},
		Pitfalls: []string{"Editing running binary in place causes ETXTBSY or partial corruption"},
	}
}

func seedSignalDigest(
	t *testing.T,
	st *store.Store,
	repo model.RepositoryID,
	score uint8,
	label, insight, approach string,
	obsRefs []string,
	createdAtUS int64,
) (model.WorkEpisode, model.SemanticDigest) {
	t.Helper()
	sortedObs := slices.Clone(obsRefs)
	slices.Sort(sortedObs)
	sortedObs = slices.Compact(sortedObs)

	digID := model.NewSemanticDigestID()
	ep := model.WorkEpisode{
		EpisodeID:            model.NewWorkEpisodeID(),
		RevisionID:           model.NewRevisionID(),
		RevisionGeneration:   1,
		TaskID:               model.NewTaskID(),
		WorkstreamID:         model.NewWorkstreamID(),
		RepositoryInstanceID: &repo,
		PhaseContract: model.PhaseContract{
			LocalGoal:               label,
			PhaseKind:               model.PhaseVerify,
			PhaseLabel:              label,
			PrimaryTargets:          codec.NonNilSlice[string]{},
			EntryConditions:         codec.NonNilSlice[string]{},
			AcceptanceBoundary:      "verified",
			ExpectedStateTransition: "done",
		},
		LifecycleStatus:                model.EpisodeClosed,
		BoundaryStatus:                 model.BoundaryConfirmed,
		SourceWatermark:                1,
		SemanticWatermark:              1,
		ConfirmationWatermark:          1,
		CaptureWatermark:               1,
		SessionIDs:                     codec.NonNilSlice[string]{"s1"},
		ExecutionLaneIDs:               codec.NonNilSlice[model.ExecutionLaneID]{},
		AttemptIDs:                     codec.NonNilSlice[model.AttemptID]{},
		CompetingAttemptGroupIDs:       codec.NonNilSlice[model.CompetingAttemptGroupID]{},
		OperationBurstRefs:             codec.NonNilSlice[model.OperationBurstID]{},
		WorktreeTransitionRefs:         codec.NonNilSlice[model.WorktreeTransitionID]{},
		FailedAttemptIDs:               codec.NonNilSlice[model.AttemptID]{},
		InterruptedAttemptIDs:          codec.NonNilSlice[model.AttemptID]{},
		ReturnedButUnselectedAttemptID: codec.NonNilSlice[model.AttemptID]{},
		SelectedAttemptIDs:             codec.NonNilSlice[model.AttemptID]{},
		FailureRefs:                    codec.NonNilSlice[string]{},
		InterruptionRefs:               codec.NonNilSlice[string]{},
		CompletedOutcomeRefs:           codec.NonNilSlice[string]{},
		SelectedOutcomeRefs:            codec.NonNilSlice[string]{},
		VerificationRefs:               codec.NonNilSlice[string]{},
		OpenLoops:                      codec.NonNilSlice[string]{},
		CheckpointRefs:                 codec.NonNilSlice[string]{},
		CaptureReceiptRevisionIDs:      codec.NonNilSlice[model.CaptureReceiptID]{},
		CaptureGapRefs:                 codec.NonNilSlice[string]{},
		CaptureOutageRefs:              codec.NonNilSlice[model.CaptureOutageIntervalID]{},
		CaptureSummary:                 model.DefaultCaptureSummary(),
		SegmentationCorrectionRefs:     codec.NonNilSlice[model.RevisionID]{},
		WorkArtifactRefs:               codec.NonNilSlice[model.WorkArtifactID]{},
		SemanticDigestRefs:             codec.NonNilSlice[string]{digID.String()},
		SourceObservationRefs:          codec.NonNilSlice[model.SourceObservationID]{},
	}

	epID := ep.EpisodeID
	epRev := ep.RevisionID
	taskID := ep.TaskID
	wm := uint64(1)
	digest := model.SemanticDigest{
		SemanticDigestID:             digID,
		EpisodeID:                    &epID,
		EpisodeRevisionID:            &epRev,
		TaskID:                       &taskID,
		RepositoryID:                 &repo,
		FromWatermark:                0,
		ToWatermark:                  1,
		EpisodeSourceWatermark:       &wm,
		EpisodeConfirmationWatermark: &wm,
		Trigger:                      model.DigestTriggerEpisodeFinal,
		SelectedDirectRefs:           codec.NonNilSlice[string](sortedObs),
		Application: model.SemanticDigestApplication{
			ProgressDelta:     codec.NonNilSlice[model.SemanticStructuredDelta]{},
			DecisionDelta:     codec.NonNilSlice[model.SemanticStructuredDelta]{},
			FailedRoutes:      codec.NonNilSlice[model.SemanticStructuredDelta]{},
			ResolvedItems:     codec.NonNilSlice[model.SemanticStructuredDelta]{},
			OpenLoops:         codec.NonNilSlice[model.SemanticStructuredDelta]{},
			OutcomeDelta:      codec.NonNilSlice[model.SemanticStructuredDelta]{},
			Omissions:         codec.NonNilSlice[model.SemanticOmission]{},
			Candidates:        codec.NonNilSlice[model.SemanticCandidate]{}, // ZERO Atom candidates!
			Completeness:      model.CompletenessComplete,
			Approach:          &approach,
			KeyInsight:        &insight,
			OutcomeScore:      &score,
			HasExploration:    boolPtr(true),
			HasUserCorrection: boolPtr(false),
		},
		ModelID:             "test-model",
		PromptHash:          [32]byte{1},
		SchemaVersion:       model.SingleHopSchemaVersion, // v2 single-hop!
		AlgorithmRevision:   llm.JobKindSemanticSynthesis,
		EffectiveConfigHash: [32]byte{2},
		Status:              model.DigestStatusLLMEnriched,
		CreatedAtUS:         createdAtUS,
	}
	fp, err := digest.RecomputeJobFingerprint()
	if err != nil {
		t.Fatal(err)
	}
	digest.JobFingerprint = fp

	if err := st.WithWriteTx(context.Background(), func(tx *store.Tx) error {
		epBytes, _ := codec.MarshalCanonical(ep)
		digBytes, _ := codec.MarshalCanonical(digest)
		repoStr := repo.String()
		taskStr := ep.TaskID.String()
		epIDStr := ep.EpisodeID.String()
		if err := tx.UpsertWorkEpisode(store.WorkEpisode{
			RevisionID:        ep.RevisionID.String(),
			EpisodeID:         epIDStr,
			IsCurrent:         true,
			TaskID:            taskStr,
			WorkstreamID:      ep.WorkstreamID.String(),
			RepositoryID:      &repoStr,
			LifecycleStatus:   string(ep.LifecycleStatus),
			BoundaryStatus:    string(ep.BoundaryStatus),
			SourceWatermark:   1,
			SemanticWatermark: 1,
			OccurredAtUS:      createdAtUS,
			IngestedAtUS:      createdAtUS,
			PayloadJSON:       string(epBytes),
		}); err != nil {
			return err
		}
		return tx.UpsertSemanticDigest(store.SemanticDigest{
			SemanticDigestID: digID.String(),
			EpisodeID:        &epIDStr,
			Status:           string(digest.Status),
			TriggerKind:      string(digest.Trigger),
			FromWatermark:    0,
			ToWatermark:      1,
			RepositoryID:     &repoStr,
			TaskID:           &taskStr,
			CreatedAtUS:      createdAtUS,
			OccurredAtUS:     createdAtUS,
			IngestedAtUS:     createdAtUS,
			PayloadJSON:      string(digBytes),
		})
	}); err != nil {
		t.Fatal(err)
	}
	return ep, digest
}

func seedActiveProcedure(t *testing.T, tx *store.Tx, repo model.RepositoryID, title string, pubState model.ProcedurePublicationState, createdAtUS int64, obs string) model.ProcedureRevision {
	t.Helper()
	draft, ok := distill.BuildValidatedProcedureDraft(model.RepositoryScope(repo), sampleProcedureContent(title), []string{obs})
	if !ok {
		t.Fatal("failed to build valid procedure draft")
	}
	rev := model.ProcedureRevision{
		ProcedureID:        model.NewProcedureID(),
		RevisionID:         model.NewRevisionID(),
		RevisionGeneration: 1,
		Draft:              draft,
		SourceWatermark:    1,
		CreatedAtUS:        createdAtUS,
	}
	if err := rev.Validate(); err != nil {
		t.Fatal(err)
	}
	payloadBytes, err := codec.MarshalCanonical(rev)
	if err != nil {
		t.Fatal(err)
	}
	repoStr := repo.String()
	if err := tx.UpsertProcedure(store.Procedure{
		RevisionID:       rev.RevisionID.String(),
		ProcedureID:      rev.ProcedureID.String(),
		IsCurrent:        true,
		ScopeKind:        string(rev.Draft.Scope.Kind),
		RepositoryID:     &repoStr,
		PublicationState: string(pubState),
		Title:            rev.Draft.Title,
		Summary:          rev.Draft.Summary,
		CreatedAtUS:      createdAtUS,
		OccurredAtUS:     createdAtUS,
		IngestedAtUS:     createdAtUS,
		PayloadJSON:      string(payloadBytes),
	}); err != nil {
		t.Fatal(err)
	}
	return rev
}

// --- Tests ---

// CRITICAL Regression Test (Commit 24281f95):
// v2 single-hop digests that emitted ZERO Atom candidates MUST still flow into
// procedure_distillation_v1 via DigestHasDistillationSignal while extract plans 0 jobs!
func TestDistillDecoupled24281f95ZeroAtomCandidates(t *testing.T) {
	st := openTestStore(t)
	repo := model.NewRepositoryID()
	cfgHash := [32]byte{0x24}
	cfg := config.DefaultConfig()
	cfg.Llm.Enabled = true
	cfg.Llm.Model = "test-model"
	cfg.Dreaming.ProcedureDistillationMode = config.ProcedureDistillationClusteredAuto

	_, d1 := seedSignalDigest(t, st, repo, 85, "SQLite WAL checkpoint tuning", "SQLite WAL checkpoint busy_timeout contention fix", "1. Tuned WAL checkpoint", []string{makeObsID(1).String()}, 10_000)
	_, d2 := seedSignalDigest(t, st, repo, 88, "Debug SQLite WAL checkpoint stall", "SQLite WAL checkpoint busy_timeout contention in store", "1. Inspected WAL busy_timeout", []string{makeObsID(2).String()}, 11_000)
	_, _ = seedSignalDigest(t, st, repo, 35, "Failed SQLite WAL checkpoint retry", "SQLite WAL checkpoint failed without busy_timeout", "1. Failed attempt", []string{makeObsID(3).String()}, 12_000)

	// 1. Verify extract.PlanJobsTx plans ZERO jobs because all 3 v2 digests have Candidates=[]!
	if err := st.WithReadTx(context.Background(), func(rx *store.ReadTx) error {
		extJobs, err := extract.PlanJobsTx(rx, cfg, cfgHash, time.Minute, 10, 20_000)
		if err != nil {
			return err
		}
		if len(extJobs) != 0 {
			t.Fatalf("expected 0 extract jobs for v2 digests with 0 Atom candidates, got %d", len(extJobs))
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}

	// 2. Verify distill.PlanJobs plans 1 job and distills a Procedure Create proposal!
	client := &fakeSemanticClient{
		distillFn: func(_ context.Context, in llm.ProcedureDistillInput, _ uint64, _ llm.AdmissionFunc) (llm.ProcedureDistillOutput, llm.Usage, error) {
			proc := sampleProcedureContent("SQLite WAL checkpoint recovery")
			return llm.ProcedureDistillOutput{
				Ops: []llm.ProcedureDistillationOp{{
					Action:            llm.DistillActionAdd,
					SupportingDigests: []string{d1.SemanticDigestID.String(), d2.SemanticDigestID.String()},
					SupportingRefs:    []string{makeObsID(1).String(), makeObsID(2).String()},
					Procedure:         &proc,
				}},
			}, llm.Usage{InputTokens: 300, OutputTokens: 120, Calls: 1, WallTimeUS: 2000}, nil
		},
	}
	svc := distill.NewService(st, client, nil, fixedClock(20_000))
	jobs, err := svc.PlanJobs(context.Background(), cfg, cfgHash, time.Minute, 4, 20_000)
	if err != nil || len(jobs) != 1 {
		t.Fatalf("24281f95 regression: expected 1 distill job for zero-atom v2 digests, got %d err=%v", len(jobs), err)
	}

	out, err := svc.Execute(context.Background(), jobs[0], cfg, 21_000, nil)
	if err != nil {
		t.Fatalf("Execute: %v", err)
	}
	if out.AppliedCount != 1 || out.ZeroLLMAdvance || client.distillCalls.Load() != 1 {
		t.Fatalf("unexpected distill outcome: %+v calls=%d", out, client.distillCalls.Load())
	}
}

func TestPlanJobsWatermarkInitialIncrementalAndModes(t *testing.T) {
	st := openTestStore(t)
	repo := model.NewRepositoryID()
	cfgHash := [32]byte{0x55}
	cfg := config.DefaultConfig()
	cfg.Llm.Enabled = true
	cfg.Llm.Model = "test-model"
	cfg.Dreaming.ProcedureDistillationMode = config.ProcedureDistillationClusteredAuto

	client := &fakeSemanticClient{}
	svc := distill.NewService(st, client, nil, fixedClock(50_000))

	// 2 digests (< MinNewDigestsInitial=3): must NOT plan.
	seedSignalDigest(t, st, repo, 80, "Deploy step A", "deploy insight A", "1. deploy A", []string{makeObsID(1).String()}, 10_000)
	seedSignalDigest(t, st, repo, 85, "Deploy step B", "deploy insight B", "1. deploy B", []string{makeObsID(2).String()}, 11_000)
	jobs, err := svc.PlanJobs(context.Background(), cfg, cfgHash, time.Minute, 4, 20_000)
	if err != nil || len(jobs) != 0 {
		t.Fatalf("expected 0 jobs with only 2 initial digests, got %d err=%v", len(jobs), err)
	}

	// Add 3rd digest (failure-only < 60): total=3, successes=2 >= 2 -> plans 1 job!
	seedSignalDigest(t, st, repo, 30, "Deploy step C fail", "deploy fail C", "1. failed C", []string{makeObsID(3).String()}, 12_000)
	jobs, err = svc.PlanJobs(context.Background(), cfg, cfgHash, time.Minute, 4, 20_000)
	if err != nil || len(jobs) != 1 {
		t.Fatalf("expected 1 job with 3 digests (>=2 success), got %d err=%v", len(jobs), err)
	}
	firstJob := jobs[0]

	// SeededOnly skips repo when no existing procedure exists; Off always returns 0.
	cfgSeeded := cfg
	cfgSeeded.Dreaming.ProcedureDistillationMode = config.ProcedureDistillationSeededOnly
	if j, err := svc.PlanJobs(context.Background(), cfgSeeded, cfgHash, time.Minute, 4, 20_000); err != nil || len(j) != 0 {
		t.Fatalf("SeededOnly must plan 0 jobs when repo has no existing procedure, got %d err=%v", len(j), err)
	}
	cfgOff := cfg
	cfgOff.Dreaming.ProcedureDistillationMode = config.ProcedureDistillationOff
	if j, err := svc.PlanJobs(context.Background(), cfgOff, cfgHash, time.Minute, 4, 20_000); err != nil || len(j) != 0 {
		t.Fatalf("Off mode must plan 0 jobs, got %d err=%v", len(j), err)
	}

	// Active queued job blocks duplicate planning for the same repo.
	if err := st.WithWriteTx(context.Background(), func(tx *store.Tx) error {
		return tx.UpsertJob(firstJob)
	}); err != nil {
		t.Fatal(err)
	}
	if j, err := svc.PlanJobs(context.Background(), cfg, cfgHash, time.Minute, 4, 21_000); err != nil || len(j) != 0 {
		t.Fatalf("active queued job must block duplicate planning, got %d err=%v", len(j), err)
	}

	// Mark firstJob succeeded AND seed an active procedure -> watermark advances!
	if err := st.WithWriteTx(context.Background(), func(tx *store.Tx) error {
		firstJob.State = "succeeded"
		if err := tx.UpsertJob(firstJob); err != nil {
			return err
		}
		seedActiveProcedure(t, tx, repo, "Safe Deploy Workflow", model.ProcedureActiveProbationary, 15_000, makeObsID(1).String())
		return nil
	}); err != nil {
		t.Fatal(err)
	}

	// Add 2 new digests -> satisfies incremental threshold (>=2) in both ClusteredAuto AND SeededOnly!
	_, d4 := seedSignalDigest(t, st, repo, 85, "Safe Deploy Workflow check", "Rebuild signed release artifacts in staging_dir", "1. Build binary in /tmp/staging_dir", []string{makeObsID(4).String()}, 22_000)
	_, d5 := seedSignalDigest(t, st, repo, 90, "Safe Deploy Workflow swap", "Swap verified binary atomically in staging_dir", "1. Swap verified binary", []string{makeObsID(5).String()}, 23_000)

	incJobs, err := svc.PlanJobs(context.Background(), cfgSeeded, cfgHash, time.Minute, 4, 25_000)
	if err != nil || len(incJobs) != 1 {
		t.Fatalf("SeededOnly must plan incremental job when existing procedure exists, got %d err=%v", len(incJobs), err)
	}
	if incJobs[0].TargetWatermark <= firstJob.TargetWatermark {
		t.Fatalf("expected watermark to advance: old=%d new=%d", firstJob.TargetWatermark, incJobs[0].TargetWatermark)
	}

	// Verify SeededOnly Execute strictly strips Add ops even if LLM emits Add!
	client.distillFn = func(_ context.Context, _ llm.ProcedureDistillInput, _ uint64, _ llm.AdmissionFunc) (llm.ProcedureDistillOutput, llm.Usage, error) {
		proc := sampleProcedureContent("Forbidden New Procedure Under SeededOnly")
		return llm.ProcedureDistillOutput{
			Ops: []llm.ProcedureDistillationOp{{
				Action:            llm.DistillActionAdd,
				SupportingDigests: []string{d4.SemanticDigestID.String(), d5.SemanticDigestID.String()},
				SupportingRefs:    []string{makeObsID(4).String(), makeObsID(5).String()},
				Procedure:         &proc,
			}},
		}, llm.Usage{Calls: 1}, nil
	}
	out, err := svc.Execute(context.Background(), incJobs[0], cfgSeeded, 26_000, nil)
	if err != nil {
		t.Fatalf("SeededOnly Execute: %v", err)
	}
	if out.AppliedCount != 0 {
		t.Fatalf("SeededOnly must strip Add ops, got applied=%d", out.AppliedCount)
	}
}

func TestPreLLMTopicClusteringAndZeroLLMWatermarkAdvance(t *testing.T) {
	st := openTestStore(t)
	repo := model.NewRepositoryID()
	cfgHash := [32]byte{0x77}
	cfg := config.DefaultConfig()
	cfg.Llm.Enabled = true
	cfg.Llm.Model = "test-model"
	cfg.Dreaming.ProcedureDistillationMode = config.ProcedureDistillationClusteredAuto

	// Seed 3 completely unrelated isolated tasks.
	seedSignalDigest(t, st, repo, 85, "Fix SQLite WAL checkpoint contention", "busy_timeout tuning in evertrace-store", "1. Tuned WAL", []string{makeObsID(1).String()}, 10_000)
	seedSignalDigest(t, st, repo, 88, "Update CSS dark theme header colors", "WebUI stylesheet button contrast spacing", "1. Edited CSS", []string{makeObsID(2).String()}, 11_000)
	seedSignalDigest(t, st, repo, 90, "Configure systemd journal log rotation", "journald MaxFileSec vacuuming on Linux", "1. Configured journald", []string{makeObsID(3).String()}, 12_000)

	client := &fakeSemanticClient{
		distillFn: func(context.Context, llm.ProcedureDistillInput, uint64, llm.AdmissionFunc) (llm.ProcedureDistillOutput, llm.Usage, error) {
			t.Fatal("LLM MUST NOT be called when tasks are isolated!")
			return llm.ProcedureDistillOutput{}, llm.Usage{}, nil
		},
	}
	svc := distill.NewService(st, client, nil, fixedClock(30_000))
	jobs, err := svc.PlanJobs(context.Background(), cfg, cfgHash, time.Minute, 4, 30_000)
	if err != nil || len(jobs) != 1 {
		t.Fatalf("PlanJobs: len=%d err=%v", len(jobs), err)
	}

	// Execute MUST advance watermark with ZERO LLM calls!
	out, err := svc.Execute(context.Background(), jobs[0], cfg, 31_000, nil)
	if err != nil {
		t.Fatalf("Execute isolated cluster: %v", err)
	}
	if !out.ZeroLLMAdvance || out.AppliedCount != 0 || !out.Usage.IsZero() || client.distillCalls.Load() != 0 {
		t.Fatalf("expected 0-LLM watermark advance, got out=%+v calls=%d", out, client.distillCalls.Load())
	}
	if out.ResultRef != fmt.Sprintf("%s:0", repo) {
		t.Fatalf("expected result_ref=%s:0, got %s", repo, out.ResultRef)
	}

	// Verify watermark persisted so next PlanJobs returns 0 jobs.
	nextJobs, err := svc.PlanJobs(context.Background(), cfg, cfgHash, time.Minute, 4, 32_000)
	if err != nil || len(nextJobs) != 0 {
		t.Fatalf("expected 0 jobs after 0-LLM watermark advance, got %d err=%v", len(nextJobs), err)
	}

	// Verify hybrid vector clustering connects zero-lexical-overlap digests!
	var entries []distill.RepoDigestEntry
	if err := st.WithReadTx(context.Background(), func(rx *store.ReadTx) error {
		byRepo, err := distill.CollectRepoDigests(rx)
		entries = byRepo[repo]
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if len(entries) != 3 {
		t.Fatalf("expected 3 repo digests, got %d", len(entries))
	}
	vecSame := []float32{1, 0, 0, 0}
	vecDiff := []float32{0, 1, 0, 0}
	digestVecs := map[string][]float32{
		entries[0].DigestID.String(): vecSame,
		entries[1].DigestID.String(): vecSame, // 0.65*1.0 = 0.65 >= 0.42 hybrid threshold!
		entries[2].DigestID.String(): vecDiff,
	}
	cluster := distill.SelectFocusedCluster(entries, nil, nil, config.ProcedureDistillationClusteredAuto, digestVecs, nil)
	if cluster == nil || len(cluster.NewDigests) != 2 {
		t.Fatalf("expected hybrid vectors to cluster 2 digests and exclude outlier, got %+v", cluster)
	}
}

func TestUsageTelemetryInjectionIntoPrompt(t *testing.T) {
	st := openTestStore(t)
	repo := model.NewRepositoryID()
	cfgHash := [32]byte{0x88}
	cfg := config.DefaultConfig()
	cfg.Llm.Enabled = true
	cfg.Llm.Model = "test-model"
	cfg.Dreaming.ProcedureDistillationMode = config.ProcedureDistillationClusteredAuto

	var procRev model.ProcedureRevision
	if err := st.WithWriteTx(context.Background(), func(tx *store.Tx) error {
		procRev = seedActiveProcedure(t, tx, repo, "Signed Artifact Staging Deploy", model.ProcedureActiveProbationary, 5_000, makeObsID(1).String())
		repoStr := repo.String()

		// Seed 3 usages: (1) Routed only, (2) Action executed (not positive), (3) Outcome positive!
		mkUsage := func(stage model.ProcedureUsageStage, outcome model.ProcedureTruth) {
			u := model.ProcedureUsageRevision{
				ProcedureUsageID:          model.NewProcedureUsageID(),
				UsageRevisionID:           model.NewRevisionID(),
				RevisionGeneration:        1,
				ProcedureRevisionID:       procRev.RevisionID,
				TaskID:                    model.NewTaskID(),
				WorkstreamID:              model.NewWorkstreamID(),
				ExposureEpisodeRevisionID: model.NewRevisionID(),
				DecisionBoundaryRef:       "req-1",
				RouteDecision:             model.RouteDecisionApply,
				Stage:                     stage,
				CorrelationState:          model.ProcCorrelationResolved,
				Eligible:                  model.ProcTruthTrue,
				ActionAligned:             model.ProcTruthTrue,
				VerifierAligned:           model.ProcTruthTrue,
				OutcomeSupported:          outcome,
				LocalContext:              model.ProcedureLocalContext{RepositoryID: &repo, Phase: model.UsagePhaseAtEntry},
				SourceWatermark:           1,
				EvidenceRefs:              codec.NonNilSlice[string]{makeObsID(1).String()},
				CreatedAtUS:               6_000,
			}
			b, _ := codec.MarshalCanonical(u)
			if err := tx.UpsertProcedureUsage(store.ProcedureUsage{
				UsageRevisionID:     u.UsageRevisionID.String(),
				ProcedureUsageID:    u.ProcedureUsageID.String(),
				ProcedureRevisionID: procRev.RevisionID.String(),
				IsCurrent:           true,
				TaskID:              u.TaskID.String(),
				WorkstreamID:        u.WorkstreamID.String(),
				RepositoryID:        &repoStr,
				OutcomeSupported:    string(outcome),
				PayloadJSON:         string(b),
			}); err != nil {
				t.Fatal(err)
			}
		}
		mkUsage(model.UsageStageRouted, model.ProcTruthUnknown)
		mkUsage(model.UsageStageAction, model.ProcTruthFalse)
		mkUsage(model.UsageStageOutcome, model.ProcTruthTrue)

		// Seed 4 negative evidence records: pending ineffective, pending suspected_harm (localized quarantine!),
		// upheld confirmed_harm, and dismissed suspected_harm (excluded!).
		mkNeg := func(level model.ProcedureNegativeLevel, status model.ProcedureNegativeReviewStatus, localized bool) {
			var localCtx *model.ProcedureLocalContext
			basis := model.AttributionContextUnbounded
			if level == model.ProcNegativeIneffective {
				basis = model.AttributionNoAdditionalHarm
			} else if level == model.ProcNegativeConfirmedHarm {
				basis = model.AttributionReplayInvariantViolation
			} else if localized {
				basis = model.AttributionResolvedLocalized
				localCtx = &model.ProcedureLocalContext{RepositoryID: &repo, Phase: model.UsagePhaseInProgress}
			}
			neg := model.ProcedureNegativeEvidence{
				NegativeEvidenceID:  model.NewProcedureNegativeEvidenceID(),
				Level:               level,
				ProcedureRevisionID: procRev.RevisionID,
				ProcedureUsageID:    model.NewProcedureUsageID(),
				TaskID:              model.NewTaskID(),
				SessionID:           "s1",
				EvidenceRefs:        codec.NonNilSlice[string]{makeObsID(1).String()},
				ObservedEffect:      "failed",
				ExpectedEffect:      "pass",
				Confounders:         codec.NonNilSlice[string]{"none"},
				AttributionBasis:    basis,
				DecisionSource:      model.NegativeSourceAdoptedAttemptFailed,
				LocalContext:        localCtx,
				CreatedAtUS:         7_000,
			}
			b, _ := codec.MarshalCanonical(neg)
			if err := tx.UpsertProcedureNegativeEvidence(store.ProcedureNegativeEvidence{
				NegativeEvidenceID:  neg.NegativeEvidenceID.String(),
				ProcedureRevisionID: procRev.RevisionID.String(),
				TaskID:              neg.TaskID.String(),
				RepositoryID:        &repoStr,
				Level:               string(level),
				ReviewStatus:        string(status),
				PayloadJSON:         string(b),
			}); err != nil {
				t.Fatal(err)
			}
		}
		mkNeg(model.ProcNegativeIneffective, model.ProcNegReviewPending, false)
		mkNeg(model.ProcNegativeSuspectedHarm, model.ProcNegReviewPending, true)
		mkNeg(model.ProcNegativeConfirmedHarm, model.ProcNegReviewUpheld, false)
		mkNeg(model.ProcNegativeSuspectedHarm, model.ProcNegReviewDismissed, true) // MUST be ignored!
		return nil
	}); err != nil {
		t.Fatal(err)
	}

	// Seed 2 matching digests (incremental threshold = 2 since active procedure exists).
	seedSignalDigest(t, st, repo, 80, "Signed Artifact Staging Deploy fix", "Rebuild signed release artifacts in staging_dir", "1. Build binary in /tmp/staging_dir", []string{makeObsID(10).String()}, 10_000)
	seedSignalDigest(t, st, repo, 85, "Signed Artifact Staging Deploy verify", "Swap verified binary atomically in staging_dir", "1. Run invariant assertions", []string{makeObsID(11).String()}, 11_000)

	client := &fakeSemanticClient{}
	svc := distill.NewService(st, client, nil, fixedClock(20_000))
	jobs, err := svc.PlanJobs(context.Background(), cfg, cfgHash, time.Minute, 4, 20_000)
	if err != nil || len(jobs) != 1 {
		t.Fatalf("PlanJobs: len=%d err=%v", len(jobs), err)
	}
	if _, err := svc.Execute(context.Background(), jobs[0], cfg, 21_000, nil); err != nil {
		t.Fatalf("Execute: %v", err)
	}
	if client.lastInput == nil || len(client.lastInput.ExistingProcedures) != 1 {
		t.Fatalf("expected 1 existing procedure in prompt, got %+v", client.lastInput)
	}
	u := client.lastInput.ExistingProcedures[0].Usage
	if u == nil {
		t.Fatal("expected ProcedureUsageFeedback injected into LLM prompt")
	}
	if u.PublicationState == nil || *u.PublicationState != "active_probationary" ||
		u.RoutedCount != 3 || u.ExecutedCount != 2 || u.PositiveCount != 1 ||
		u.NegativePendingCount != 2 || u.NegativeUpheldCount != 1 ||
		u.IneffectiveCount != 1 || u.HarmfulCount != 2 || u.QuarantinedContexts != 1 {
		t.Fatalf("unexpected usage telemetry injected: %+v", *u)
	}
}

func TestAll11ProcedurePatchOpsAndListCaps(t *testing.T) {
	repo := model.NewRepositoryID()
	obs1 := makeObsID(1).String()
	obs2 := makeObsID(2).String()
	base, ok := distill.BuildValidatedProcedureDraft(model.RepositoryScope(repo), sampleProcedureContent("Atomic Deploy"), []string{obs1})
	if !ok {
		t.Fatal("failed to construct base procedure draft")
	}
	baseSnapshot := base.Clone()

	// Apply ALL 11 ProcedurePatchOp variants in one test, including out-of-range replace_stage!
	ops := []llm.ProcedurePatchOp{
		{Op: llm.PatchOpSetDescription, Summary: "Use when deploying evertraced binary; skip for read-only audits."},
		{Op: llm.PatchOpAddWhenGoal, Value: "roll out evertraced release safely"},
		{Op: llm.PatchOpAddWhenSignal, Value: "evertraced binary updated on disk"},
		{Op: llm.PatchOpAddWhenTarget, Value: "internal/daemon/service.go"},
		{Op: llm.PatchOpAddWhenRequire, Value: "systemctl --user access"},
		{Op: llm.PatchOpAddWhenExclude, Value: "schema-only dry runs"},
		{Op: llm.PatchOpReplaceStage, Index: 1, Stage: "Run CGO_ENABLED=1 go test -race ./internal/store/..."},
		{Op: llm.PatchOpReplaceStage, Index: 99, Stage: "out-of-range positive index safely ignored"},
		{Op: llm.PatchOpReplaceStage, Index: -1, Stage: "out-of-range negative index safely ignored"},
		{Op: llm.PatchOpAppendStage, Stage: "Restart evertraced.service via systemctl --user restart evertraced"},
		{Op: llm.PatchOpAppendPitfall, Pitfall: "Forgetting systemctl restart keeps stale binary active"},
		{Op: llm.PatchOpAppendAvoid, Item: "Do not delete WAL files during upgrade"},
		{Op: llm.PatchOpUpsertBranch, Label: "Doctor check fails", Stages: []string{"Inspect journalctl logs before rollback"}},
		// Upsert same branch label replaces its stages without duplicating branch!
		{Op: llm.PatchOpUpsertBranch, Label: "Doctor check fails", Stages: []string{"Inspect journalctl logs", "Restore previous binary from backup"}},
	}

	patched, ok := distill.ApplyProcedurePatchOps(base, ops, []string{obs1, obs2})
	if !ok {
		t.Fatal("expected all 11 valid ProcedurePatchOps to succeed")
	}
	// Verify base was NOT mutated!
	if !base.Equal(baseSnapshot) {
		t.Fatal("ApplyProcedurePatchOps mutated base ProcedureDraft!")
	}
	if patched.Summary != "Use when deploying evertraced binary; skip for read-only audits." {
		t.Fatalf("set_description failed: %q", patched.Summary)
	}
	if !slices.Contains(patched.When.Goals, "roll out evertraced release safely") ||
		!slices.Contains(patched.When.Signals, "evertraced binary updated on disk") ||
		!slices.Contains(patched.When.Targets, "internal/daemon/service.go") ||
		!slices.Contains(patched.When.Requires, "systemctl --user access") ||
		!slices.Contains(patched.When.Excludes, "schema-only dry runs") {
		t.Fatalf("one of add_when_* ops failed: %+v", patched.When)
	}
	if patched.Actions.Stages[0] != base.Actions.Stages[0] {
		t.Fatalf("untouched stage[0] changed: got %q", patched.Actions.Stages[0])
	}
	if patched.Actions.Stages[1] != "Run CGO_ENABLED=1 go test -race ./internal/store/..." {
		t.Fatalf("replace_stage[1] failed: %q", patched.Actions.Stages[1])
	}
	if len(patched.Actions.Stages) != 4 || !strings.Contains(patched.Actions.Stages[3], "systemctl --user restart") {
		t.Fatalf("append_stage failed: %+v", patched.Actions.Stages)
	}
	if !slices.Contains(patched.Pitfalls, "Forgetting systemctl restart keeps stale binary active") {
		t.Fatalf("append_pitfall failed: %+v", patched.Pitfalls)
	}
	if !slices.Contains(patched.Actions.Avoid, "Do not delete WAL files during upgrade") {
		t.Fatalf("append_avoid failed: %+v", patched.Actions.Avoid)
	}
	if len(patched.Actions.Branches) != 1 || patched.Actions.Branches[0].Label != "Doctor check fails" || len(patched.Actions.Branches[0].Stages) != 2 {
		t.Fatalf("upsert_branch failed: %+v", patched.Actions.Branches)
	}

	// Verify caps: stages <= 5, pitfalls <= 4, when.goals <= 8, avoid <= 8, branches <= 8 x 5 stages.
	var capOps []llm.ProcedurePatchOp
	for i := 0; i < 12; i++ {
		capOps = append(capOps,
			llm.ProcedurePatchOp{Op: llm.PatchOpAppendStage, Stage: fmt.Sprintf("Extra stage number %d", i)},
			llm.ProcedurePatchOp{Op: llm.PatchOpAppendPitfall, Pitfall: fmt.Sprintf("Extra pitfall number %d", i)},
			llm.ProcedurePatchOp{Op: llm.PatchOpAddWhenGoal, Value: fmt.Sprintf("extra goal %d", i)},
			llm.ProcedurePatchOp{Op: llm.PatchOpAppendAvoid, Item: fmt.Sprintf("extra avoid %d", i)},
			llm.ProcedurePatchOp{Op: llm.PatchOpUpsertBranch, Label: fmt.Sprintf("Branch %d", i), Stages: []string{"s1", "s2", "s3", "s4", "s5", "s6", "s7"}},
		)
	}
	capped, ok := distill.ApplyProcedurePatchOps(base, capOps, []string{obs1})
	if !ok {
		t.Fatal("expected cap-bounded patch ops to succeed")
	}
	if len(capped.Actions.Stages) != 5 || len(capped.Pitfalls) != 4 || len(capped.When.Goals) != 8 ||
		len(capped.Actions.Avoid) != 8 || len(capped.Actions.Branches) != 8 || len(capped.Actions.Branches[0].Stages) != 5 {
		t.Fatalf("list caps violated: stages=%d pitfalls=%d goals=%d avoid=%d branches=%d brStages=%d",
			len(capped.Actions.Stages), len(capped.Pitfalls), len(capped.When.Goals),
			len(capped.Actions.Avoid), len(capped.Actions.Branches), len(capped.Actions.Branches[0].Stages))
	}

	// No-op patch (out-of-range replace_stage only) returns ok=false.
	if _, ok := distill.ApplyProcedurePatchOps(base, []llm.ProcedurePatchOp{{Op: llm.PatchOpReplaceStage, Index: 99, Stage: "nope"}}, base.EvidenceRefs); ok {
		t.Fatal("no-op out-of-range patch alone must return ok=false")
	}
}

func TestDistillAddUpdateSkipGuardsCollapseAndPerOp256Refs(t *testing.T) {
	st := openTestStore(t)
	repo := model.NewRepositoryID()
	obs1, obs2, obs3, obs4 := makeObsID(1).String(), makeObsID(2).String(), makeObsID(3).String(), makeObsID(4).String()

	ep1, d1 := seedSignalDigest(t, st, repo, 85, "Staging swap A", "staging insight A", "1. swap A", []string{obs1}, 20_000)
	ep2, d2 := seedSignalDigest(t, st, repo, 88, "Staging swap B", "staging insight B", "1. swap B", []string{obs2}, 21_000)
	epF1, dF1 := seedSignalDigest(t, st, repo, 30, "Staging fail C", "staging fail C", "1. fail C", []string{obs3}, 22_000)
	epF2, dF2 := seedSignalDigest(t, st, repo, 25, "Staging fail D", "staging fail D", "1. fail D", []string{obs4}, 23_000)

	e1 := distill.RepoDigestEntry{DigestID: d1.SemanticDigestID, Seq: 1, Episode: ep1, Digest: d1, IsFailureOnly: false}
	e2 := distill.RepoDigestEntry{DigestID: d2.SemanticDigestID, Seq: 2, Episode: ep2, Digest: d2, IsFailureOnly: false}
	ef1 := distill.RepoDigestEntry{DigestID: dF1.SemanticDigestID, Seq: 3, Episode: epF1, Digest: dF1, IsFailureOnly: true}
	ef2 := distill.RepoDigestEntry{DigestID: dF2.SemanticDigestID, Seq: 4, Episode: epF2, Digest: dF2, IsFailureOnly: true}
	digestMap := map[string]*distill.RepoDigestEntry{
		d1.SemanticDigestID.String():  &e1,
		d2.SemanticDigestID.String():  &e2,
		dF1.SemanticDigestID.String(): &ef1,
		dF2.SemanticDigestID.String(): &ef2,
	}
	newIDs := []string{d1.SemanticDigestID.String(), d2.SemanticDigestID.String()}

	// 1. Add hard gates: single digest rejected, failure-only (>=2) rejected, non-nil stage_alignment rejected.
	if err := st.WithWriteTx(context.Background(), func(tx *store.Tx) error {
		da, _ := extract.LoadDeletionAdmission(tx, []string{obs1, obs2, obs3, obs4})
		em := extract.NewProposalEmitter(tx, da, 25_000, distill.Kind, nil)

		pSingle := sampleProcedureContent("Single Digest SOP")
		pFailOnly := sampleProcedureContent("Failure Only SOP")
		pWithAlign := sampleProcedureContent("With Stage Alignment")
		pWithAlign.StageAlignment = &model.ProcedureStageAlignment{
			Main: codec.NonNilSlice[model.ProcedureStepAlignment]{},
		}
		badOps := []llm.ProcedureDistillationOp{
			{Action: llm.DistillActionAdd, SupportingDigests: []string{d1.SemanticDigestID.String()}, SupportingRefs: []string{obs1}, Procedure: &pSingle},
			{Action: llm.DistillActionAdd, SupportingDigests: []string{dF1.SemanticDigestID.String(), dF2.SemanticDigestID.String()}, SupportingRefs: []string{obs3, obs4}, Procedure: &pFailOnly},
			{Action: llm.DistillActionAdd, SupportingDigests: []string{d1.SemanticDigestID.String(), d2.SemanticDigestID.String()}, SupportingRefs: []string{obs1, obs2}, Procedure: &pWithAlign},
		}
		applied, _, err := distill.ApplyDistillationOps(em, repo, badOps, map[string]distill.ExistingProcedureEntry{}, digestMap, newIDs, 25_000)
		if err != nil {
			return err
		}
		if applied != 0 {
			t.Fatalf("expected all 3 invalid Add ops blocked, got applied=%d", applied)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}

	// 2. Full rewrite collapse guard (textguard.ProcedureRewriteCollapsesContent) + time-order guard + Deferred wake!
	var deferredProp model.RevisionProposal
	if err := st.WithWriteTx(context.Background(), func(tx *store.Tx) error {
		baseDraft, ok := distill.BuildValidatedProcedureDraft(model.RepositoryScope(repo), sampleProcedureContent("Safe Staging Replacement"), []string{obs1})
		if !ok {
			t.Fatal("invalid base draft")
		}
		revAt := int64(15_000)
		deferredProp = model.RevisionProposal{
			ProposalID:         model.NewRevisionProposalID(),
			ProposalRevisionID: model.NewRevisionID(),
			TargetKind:         model.ProposalTargetProcedure,
			Operation:          model.ProposalOpCreate,
			Payload:            model.ProposalPayload{Kind: model.ProposalTargetProcedure, Procedure: &model.ProcedureProposalPayload{Operation: model.ProposalOpCreate, Draft: &baseDraft}},
			EvidenceRefs:       codec.NonNilSlice[string]{d1.SemanticDigestID.String()},
			SourceCohortRefs:   codec.NonNilSlice[string]{obs1},
			Eligibility:        model.EligibilityManualRequired,
			Status:             model.ProposalStatusDeferred,
			WaitingOn:          codec.NonNilSlice[model.ProposalWaitingOn]{model.WaitingOnNewEvidence},
			CreatedBy:          model.ProposalCreatedByAgent,
			CreatedAtUS:        15_000,
			ReviewedAtUS:       &revAt,
		}
		if err := deferredProp.Seal(); err != nil {
			return err
		}
		row, err := store.ProposalRowFromModel(deferredProp, nil, true, 15_000)
		if err != nil {
			return err
		}
		return tx.UpsertProposal(row)
	}); err != nil {
		t.Fatal(err)
	}

	if err := st.WithWriteTx(context.Background(), func(tx *store.Tx) error {
		existing, err := distill.CollectExistingProcedures(tx, repo, false)
		if err != nil || len(existing) != 1 {
			t.Fatalf("CollectExistingProcedures: len=%d err=%v", len(existing), err)
		}
		existingMap := map[string]distill.ExistingProcedureEntry{existing[0].CandidateID: existing[0]}
		da, _ := extract.LoadDeletionAdmission(tx, []string{obs1, obs2, obs3})
		em := extract.NewProposalEmitter(tx, da, 26_000, distill.Kind, nil)

		// 2a. Time-order block (latestEpisodeTimeUS 10_000 < created_at_us 15_000).
		patchOp := llm.ProcedureDistillationOp{
			Action:            llm.DistillActionUpdate,
			TargetID:          strPtr(deferredProp.ProposalID.String()),
			SupportingDigests: []string{d2.SemanticDigestID.String()},
			SupportingRefs:    []string{obs2},
			PatchOps:          []llm.ProcedurePatchOp{{Op: llm.PatchOpAppendPitfall, Pitfall: "New pitfall from digest 2"}},
		}
		if applied, _, err := distill.ApplyDistillationOps(em, repo, []llm.ProcedureDistillationOp{patchOp}, existingMap, digestMap, newIDs, 10_000); err != nil || applied != 0 {
			t.Fatalf("expected older batch update blocked by time guard, applied=%d err=%v", applied, err)
		}

		// 2b. Full rewrite collapse (3 detailed technical stages collapsed to 1 vague stage) MUST be blocked!
		collapsed := sampleProcedureContent("Safe Staging Replacement")
		collapsed.Actions.Stages = codec.NonNilSlice[string]{"Deploy files carefully when ready"}
		collapsed.Pitfalls = []string{"Be careful during deploy"}
		collapsed.Actions.Avoid = codec.NonNilSlice[string]{"Avoid mistakes"}
		collapsed.When.Targets = codec.NonNilSlice[string]{"app"}
		collapsed.When.Requires = codec.NonNilSlice[string]{"shell"}
		collapseOp := llm.ProcedureDistillationOp{
			Action:            llm.DistillActionUpdate,
			TargetID:          strPtr(deferredProp.ProposalID.String()),
			SupportingDigests: []string{d2.SemanticDigestID.String()},
			SupportingRefs:    []string{obs2},
			Procedure:         &collapsed,
		}
		if applied, _, err := distill.ApplyDistillationOps(em, repo, []llm.ProcedureDistillationOp{collapseOp}, existingMap, digestMap, newIDs, 26_000); err != nil || applied != 0 {
			t.Fatalf("expected ProcedureRewriteCollapsesContent to block collapsed rewrite, applied=%d err=%v", applied, err)
		}

		// 2c. Valid patch update wakes Deferred -> Pending in-place!
		applied, corrob, err := distill.ApplyDistillationOps(em, repo, []llm.ProcedureDistillationOp{patchOp}, existingMap, digestMap, newIDs, 26_000)
		if err != nil || applied != 1 || len(corrob) != 1 {
			t.Fatalf("expected valid patch update to wake deferred proposal, applied=%d corrob=%+v err=%v", applied, corrob, err)
		}
		woken, err := extract.LoadCurrentProposal(tx, deferredProp.ProposalID)
		if err != nil || woken.Status != model.ProposalStatusPending || woken.ReviewReason == nil || *woken.ReviewReason != distill.Kind {
			t.Fatalf("unexpected woken procedure proposal: %+v err=%v", woken, err)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}

	// 3. >256 candidate refs across ops degrades cleanly to per-op deletion admission validation!
	st2 := openTestStore(t)
	repo2 := model.NewRepositoryID()
	cfgHash := [32]byte{0xEE}
	cfg := config.DefaultConfig()
	cfg.Llm.Enabled = true
	cfg.Llm.Model = "test-model"
	cfg.Dreaming.ProcedureDistillationMode = config.ProcedureDistillationClusteredAuto

	// Seed 2 pending procedure proposals, each with 150 distinct SourceCohortRefs (union = 300 > 256!).
	// Also mark proposal A's base active procedure as forgotten so per-op deletion admission blocks A
	// while still allowing B!
	var propA, propB model.RevisionProposal
	var forgottenProcID model.ProcedureID
	if err := st2.WithWriteTx(context.Background(), func(tx *store.Tx) error {
		mkCohort := func(base uint16, n int) codec.NonNilSlice[string] {
			refs := make(codec.NonNilSlice[string], n)
			for i := 0; i < n; i++ {
				refs[i] = makeObsID(base + uint16(i)).String()
			}
			slices.Sort(refs)
			return refs
		}
		cohortA := mkCohort(100, 150)
		cohortB := mkCohort(500, 150)

		// Seed active proc A so propA can be a Replace proposal targeting it, then forget proc A!
		activeA := seedActiveProcedure(t, tx, repo2, "Staging Swap Pipeline Alpha", model.ProcedureActiveProbationary, 1_000, cohortA[0])
		forgottenProcID = activeA.ProcedureID

		draftA, _ := distill.BuildValidatedProcedureDraft(model.RepositoryScope(repo2), sampleProcedureContent("Staging Swap Pipeline Alpha"), []string{cohortA[0]})
		draftB, _ := distill.BuildValidatedProcedureDraft(model.RepositoryScope(repo2), sampleProcedureContent("Staging Swap Pipeline Beta"), []string{cohortB[0]})

		tidA := &model.ProposalTargetID{Kind: model.ProposalTargetProcedure, ProcedureID: activeA.ProcedureID}
		baseA := activeA.RevisionID
		propA = model.RevisionProposal{
			ProposalID:         model.NewRevisionProposalID(),
			ProposalRevisionID: model.NewRevisionID(),
			TargetKind:         model.ProposalTargetProcedure,
			TargetID:           tidA,
			BaseRevisionID:     &baseA,
			Operation:          model.ProposalOpReplace,
			Payload:            model.ProposalPayload{Kind: model.ProposalTargetProcedure, Procedure: &model.ProcedureProposalPayload{Operation: model.ProposalOpReplace, Draft: &draftA}},
			EvidenceRefs:       codec.NonNilSlice[string]{model.NewSemanticDigestID().String()},
			SourceCohortRefs:   cohortA,
			Eligibility:        model.EligibilityManualRequired,
			Status:             model.ProposalStatusPending,
			WaitingOn:          codec.NonNilSlice[model.ProposalWaitingOn]{},
			CreatedBy:          model.ProposalCreatedByAgent,
			CreatedAtUS:        2_000,
		}
		if err := propA.Seal(); err != nil {
			return err
		}
		rowA, _ := store.ProposalRowFromModel(propA, nil, true, 2_000)

		propB = model.RevisionProposal{
			ProposalID:         model.NewRevisionProposalID(),
			ProposalRevisionID: model.NewRevisionID(),
			TargetKind:         model.ProposalTargetProcedure,
			Operation:          model.ProposalOpCreate,
			Payload:            model.ProposalPayload{Kind: model.ProposalTargetProcedure, Procedure: &model.ProcedureProposalPayload{Operation: model.ProposalOpCreate, Draft: &draftB}},
			EvidenceRefs:       codec.NonNilSlice[string]{model.NewSemanticDigestID().String()},
			SourceCohortRefs:   cohortB,
			Eligibility:        model.EligibilityManualRequired,
			Status:             model.ProposalStatusPending,
			WaitingOn:          codec.NonNilSlice[model.ProposalWaitingOn]{},
			CreatedBy:          model.ProposalCreatedByAgent,
			CreatedAtUS:        2_000,
		}
		if err := propB.Seal(); err != nil {
			return err
		}
		rowB, _ := store.ProposalRowFromModel(propB, nil, true, 2_000)
		if err := tx.UpsertProposal(rowB); err != nil {
			return err
		}

		// Record permanent tombstone for forgottenProcID AFTER inserting propA (simulate raced tombstone on target_id).
		if _, err := tx.ForgetObject(store.ForgetObjectRequest{
			TargetKind:   "procedure",
			TargetID:     forgottenProcID.String(),
			RecordedAtUS: 2_500,
			Guards: model.ObjectDeletionGuards{
				SemanticKindHash:          strings.Repeat("a", 64),
				CanonicalPayloadHash:      strings.Repeat("b", 64),
				ScopeIdentityHash:         strings.Repeat("c", 64),
				SourceDerivationGuardHash: strings.Repeat("d", 64),
			},
		}); err != nil {
			return err
		}
		// Re-insert propA so it is present in the candidate pool while its target_id is in object_deletions.
		return tx.UpsertProposal(rowA)
	}); err != nil {
		t.Fatal(err)
	}

	_, nd1 := seedSignalDigest(t, st2, repo2, 85, "Staging Swap Pipeline Alpha Beta", "Rebuild signed release artifacts in staging_dir", "1. Build binary in /tmp/staging_dir", []string{makeObsID(900).String()}, 10_000)
	_, nd2 := seedSignalDigest(t, st2, repo2, 90, "Staging Swap Pipeline Alpha Beta check", "Swap verified binary atomically in staging_dir", "1. Run invariant assertions", []string{makeObsID(901).String()}, 11_000)

	client2 := &fakeSemanticClient{
		distillFn: func(_ context.Context, _ llm.ProcedureDistillInput, _ uint64, _ llm.AdmissionFunc) (llm.ProcedureDistillOutput, llm.Usage, error) {
			return llm.ProcedureDistillOutput{
				Ops: []llm.ProcedureDistillationOp{
					{
						Action:            llm.DistillActionUpdate,
						TargetID:          strPtr(propA.ProposalID.String()),
						SupportingDigests: []string{nd1.SemanticDigestID.String()},
						SupportingRefs:    []string{makeObsID(900).String()},
						PatchOps:          []llm.ProcedurePatchOp{{Op: llm.PatchOpAppendPitfall, Pitfall: "Blocked forgotten target pitfall"}},
					},
					{
						Action:            llm.DistillActionUpdate,
						TargetID:          strPtr(propB.ProposalID.String()),
						SupportingDigests: []string{nd2.SemanticDigestID.String()},
						SupportingRefs:    []string{makeObsID(901).String()},
						PatchOps:          []llm.ProcedurePatchOp{{Op: llm.PatchOpAppendPitfall, Pitfall: "Allowed surviving target pitfall"}},
					},
				},
			}, llm.Usage{InputTokens: 250, OutputTokens: 90, Calls: 1, WallTimeUS: 1000}, nil
		},
	}

	svc2 := distill.NewService(st2, client2, nil, fixedClock(20_000))
	jobs2, err := svc2.PlanJobs(context.Background(), cfg, cfgHash, time.Minute, 4, 20_000)
	if err != nil || len(jobs2) != 1 {
		t.Fatalf("PlanJobs >256 refs test: len=%d err=%v", len(jobs2), err)
	}
	out2, err := svc2.Execute(context.Background(), jobs2[0], cfg, 21_000, nil)
	if err != nil {
		t.Fatalf("Execute >256 refs per-op fallback: %v", err)
	}
	// Union had 302 > 256 refs -> degraded to per-op deletion admission:
	// propA blocked (target forgotten!), propB updated cleanly -> AppliedCount == 1!
	if out2.AppliedCount != 1 || len(out2.CorroboratedProposals) != 1 || out2.CorroboratedProposals[0].ProposalID != propB.ProposalID {
		t.Fatalf("expected >256 per-op degradation to block propA and apply propB, got %+v", out2)
	}
}

func TestDistillConcurrentRaceSafety(t *testing.T) {
	st := openTestStore(t)
	cfgHash := [32]byte{0xCC}
	cfg := config.DefaultConfig()
	cfg.Llm.Enabled = true
	cfg.Llm.Model = "test-model"
	cfg.Dreaming.ProcedureDistillationMode = config.ProcedureDistillationClusteredAuto

	repo1 := model.NewRepositoryID()
	repo2 := model.NewRepositoryID()
	for rIdx, repo := range []model.RepositoryID{repo1, repo2} {
		for i := 0; i < 3; i++ {
			seedSignalDigest(t, st, repo, 85,
				fmt.Sprintf("Repo%d SQLite WAL checkpoint %d", rIdx, i),
				fmt.Sprintf("Repo%d SQLite WAL checkpoint contention busy_timeout", rIdx),
				"1. Verified WAL checkpoint",
				[]string{makeObsID(uint16(rIdx*100 + i + 1)).String()},
				int64(10_000+i*1000),
			)
		}
	}

	client := &fakeSemanticClient{
		distillFn: func(_ context.Context, in llm.ProcedureDistillInput, _ uint64, _ llm.AdmissionFunc) (llm.ProcedureDistillOutput, llm.Usage, error) {
			if len(in.NewDigests) < 2 {
				return llm.ProcedureDistillOutput{}, llm.Usage{Calls: 1}, nil
			}
			proc := sampleProcedureContent("Concurrent WAL Recovery Procedure")
			return llm.ProcedureDistillOutput{
				Ops: []llm.ProcedureDistillationOp{{
					Action:            llm.DistillActionAdd,
					SupportingDigests: []string{in.NewDigests[0].DigestID, in.NewDigests[1].DigestID},
					SupportingRefs:    append(slices.Clone(in.NewDigests[0].DirectRefs), in.NewDigests[1].DirectRefs...),
					Procedure:         &proc,
				}},
			}, llm.Usage{InputTokens: 150, OutputTokens: 60, Calls: 1, WallTimeUS: 500}, nil
		},
	}

	svc := distill.NewService(st, client, nil, fixedClock(40_000))
	jobs, err := svc.PlanJobs(context.Background(), cfg, cfgHash, time.Minute, 4, 40_000)
	if err != nil || len(jobs) != 2 {
		t.Fatalf("expected 2 jobs across 2 repos, got %d err=%v", len(jobs), err)
	}

	var wg sync.WaitGroup
	errs := make(chan error, len(jobs))
	for _, j := range jobs {
		wg.Add(1)
		go func(job store.Job) {
			defer wg.Done()
			out, err := svc.Execute(context.Background(), job, cfg, 41_000, nil)
			if err != nil {
				errs <- err
				return
			}
			if out.AppliedCount != 1 {
				errs <- fmt.Errorf("expected 1 applied procedure, got %d", out.AppliedCount)
			}
		}(j)
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatalf("concurrent distill Execute failed: %v", err)
	}
}

func TestDistillHybridEmbeddingClusterSkipPendingAndUpdateActive(t *testing.T) {
	st := openTestStore(t)
	repo := model.NewRepositoryID()
	cfgHash := [32]byte{0xD2}
	cfg := config.DefaultConfig()
	cfg.Llm.Enabled = true
	cfg.Llm.Model = "test-model"
	cfg.Embedding.Enabled = true
	cfg.Embedding.Model = "embed-test"
	cfg.Embedding.Dimensions = 4
	cfg.Dreaming.ProcedureDistillationMode = config.ProcedureDistillationClusteredAuto

	obs1, obs2, obs3 := makeObsID(0xE1).String(), makeObsID(0xE2).String(), makeObsID(0xE3).String()

	var activeProc model.ProcedureRevision
	var pendingProp model.RevisionProposal
	if err := st.WithWriteTx(context.Background(), func(tx *store.Tx) error {
		activeProc = seedActiveProcedure(t, tx, repo, "Staging Release Rollout", model.ProcedureActiveProbationary, 4_000, obs1)
		pDraft, ok := distill.BuildValidatedProcedureDraft(model.RepositoryScope(repo), sampleProcedureContent("Backup Snapshot Verification"), []string{obs1})
		if !ok {
			t.Fatal("invalid pending procedure draft")
		}
		pendingProp = model.RevisionProposal{
			ProposalID:         model.NewRevisionProposalID(),
			ProposalRevisionID: model.NewRevisionID(),
			TargetKind:         model.ProposalTargetProcedure,
			Operation:          model.ProposalOpCreate,
			Payload:            model.ProposalPayload{Kind: model.ProposalTargetProcedure, Procedure: &model.ProcedureProposalPayload{Operation: model.ProposalOpCreate, Draft: &pDraft}},
			EvidenceRefs:       codec.NonNilSlice[string]{model.NewSemanticDigestID().String()},
			SourceCohortRefs:   codec.NonNilSlice[string]{obs1},
			Eligibility:        model.EligibilityManualRequired,
			Status:             model.ProposalStatusPending,
			WaitingOn:          codec.NonNilSlice[model.ProposalWaitingOn]{},
			CreatedBy:          model.ProposalCreatedByAgent,
			CreatedAtUS:        4_000,
		}
		if err := pendingProp.Seal(); err != nil {
			return err
		}
		row, err := store.ProposalRowFromModel(pendingProp, nil, true, 4_000)
		if err != nil {
			return err
		}
		return tx.UpsertProposal(row)
	}); err != nil {
		t.Fatal(err)
	}

	// Two Chinese digests with ZERO lexical overlap with English activeProc / pendingProp —
	// matched ONLY via hybrid embedding similarity (>= 0.42)!
	_, d1 := seedSignalDigest(t, st, repo, 85, "预发布镜像验证", "校验签名产物并原子切换", "1. 验证镜像签名", []string{obs2}, 10_000)
	_, d2 := seedSignalDigest(t, st, repo, 90, "备份快照一致性检查", "核对快照校验和再清理旧卷", "1. 校验快照摘要", []string{obs3}, 11_000)

	embClient := &fakeEmbeddingClient{
		model: "embed-test",
		dim:   4,
		fn: func(_ context.Context, texts []string) ([][]float32, error) {
			out := make([][]float32, len(texts))
			for i, txt := range texts {
				switch {
				case strings.Contains(txt, "预发布") || strings.Contains(txt, "Staging Release"):
					out[i] = []float32{1, 0, 0, 0}
				case strings.Contains(txt, "备份快照") || strings.Contains(txt, "Backup Snapshot"):
					out[i] = []float32{0, 1, 0, 0}
				default:
					out[i] = []float32{0, 0, 1, 0}
				}
			}
			return out, nil
		},
	}

	client := &fakeSemanticClient{
		distillFn: func(_ context.Context, _ llm.ProcedureDistillInput, _ uint64, _ llm.AdmissionFunc) (llm.ProcedureDistillOutput, llm.Usage, error) {
			return llm.ProcedureDistillOutput{
				Ops: []llm.ProcedureDistillationOp{
					{
						Action:            llm.DistillActionUpdate,
						TargetID:          strPtr(activeProc.ProcedureID.String()),
						SupportingDigests: []string{d1.SemanticDigestID.String()},
						SupportingRefs:    []string{obs2},
						PatchOps:          []llm.ProcedurePatchOp{{Op: llm.PatchOpAppendPitfall, Pitfall: "Verify checksum before flipping symlink"}},
					},
					{
						Action:            llm.DistillActionSkip,
						TargetID:          strPtr(pendingProp.ProposalID.String()),
						SupportingDigests: []string{d2.SemanticDigestID.String()},
					},
				},
			}, llm.Usage{InputTokens: 180, OutputTokens: 70, Calls: 1, WallTimeUS: 900}, nil
		},
	}

	svc := distill.NewService(st, client, embClient, fixedClock(20_000))
	jobs, err := svc.PlanJobs(context.Background(), cfg, cfgHash, time.Minute, 4, 20_000)
	if err != nil || len(jobs) != 1 {
		t.Fatalf("PlanJobs hybrid embedding: len=%d err=%v", len(jobs), err)
	}
	out, err := svc.Execute(context.Background(), jobs[0], cfg, 21_000, nil)
	if err != nil {
		t.Fatalf("Execute hybrid embedding: %v", err)
	}
	if out.ZeroLLMAdvance || out.AppliedCount != 2 {
		t.Fatalf("expected 2 applied ops (active Replace + pending Skip corroboration), got %+v", out)
	}
	if len(out.CorroboratedProposals) != 1 || out.CorroboratedProposals[0].ProposalID != pendingProp.ProposalID {
		t.Fatalf("expected pendingProp corroborated by Skip, got %+v", out.CorroboratedProposals)
	}

	if err := st.WithReadTx(context.Background(), func(rx *store.ReadTx) error {
		curPending, err := extract.LoadCurrentProposal(rx, pendingProp.ProposalID)
		if err != nil || curPending == nil {
			t.Fatalf("load pendingProp: %v", err)
		}
		if len(curPending.EvidenceRefs) != 2 || !slices.Contains(curPending.EvidenceRefs, d2.SemanticDigestID.String()) {
			t.Fatalf("expected Skip to append d2 to pendingProp evidence_refs, got %v", curPending.EvidenceRefs)
		}

		// Verify Replace proposal targeting activeProc was created with ManualRequired.
		existing, err := distill.CollectExistingProcedures(rx, repo, false)
		if err != nil {
			return err
		}
		foundReplace := false
		for _, ex := range existing {
			if ex.TargetKind == distill.ExistingTargetPending && ex.PendingProp != nil {
				p := ex.PendingProp
				if p.Operation == model.ProposalOpReplace &&
					p.TargetID != nil && p.TargetID.ProcedureID == activeProc.ProcedureID &&
					p.BaseRevisionID != nil && *p.BaseRevisionID == activeProc.RevisionID &&
					p.Eligibility == model.EligibilityManualRequired &&
					slices.Contains(p.Payload.Procedure.Draft.Pitfalls, "Verify checksum before flipping symlink") {
					foundReplace = true
				}
			}
		}
		if !foundReplace {
			t.Fatal("expected ManualRequired Replace proposal targeting activeProc")
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}

func TestExecute_ContextCancelTimeoutAndStaleAttemptFencing(t *testing.T) {
	setupFixture := func(t *testing.T) (*store.Store, config.Config, store.Job, []model.SemanticDigestID) {
		t.Helper()
		st := openTestStore(t)
		repo := model.NewRepositoryID()
		cfgHash := [32]byte{0xD7}
		cfg := config.DefaultConfig()
		cfg.Llm.Enabled = true
		cfg.Llm.Model = "test-model"
		cfg.Dreaming.ProcedureDistillationMode = config.ProcedureDistillationClusteredAuto

		_, d1 := seedSignalDigest(
			t, st, repo, 85, "Release build staging",
			"Build release artifact in staging_dir with checksum", "1. Build in staging_dir",
			[]string{makeObsID(1).String()}, 10_000,
		)
		_, d2 := seedSignalDigest(
			t, st, repo, 88, "Release verify staging",
			"Verify staging_dir checksum before atomic swap", "1. Verify checksum in staging_dir",
			[]string{makeObsID(2).String()}, 11_000,
		)
		_, d3 := seedSignalDigest(
			t, st, repo, 90, "Release swap staging",
			"Swap verified staging_dir binary into place", "1. Swap staging_dir binary",
			[]string{makeObsID(3).String()}, 12_000,
		)

		svc := distill.NewService(st, &fakeSemanticClient{}, nil, fixedClock(20_000))
		jobs, err := svc.PlanJobs(context.Background(), cfg, cfgHash, time.Minute, 4, 20_000)
		if err != nil || len(jobs) != 1 {
			t.Fatalf("PlanJobs: len=%d err=%v", len(jobs), err)
		}
		return st, cfg, jobs[0], []model.SemanticDigestID{d1.SemanticDigestID, d2.SemanticDigestID, d3.SemanticDigestID}
	}

	t.Run("MidHTTPCancelAndDeadlineExceededNeverWrapIntoBaseConflict", func(t *testing.T) {
		for _, wantErr := range []error{context.Canceled, context.DeadlineExceeded} {
			st, cfg, job, _ := setupFixture(t)
			callCtx, cancel := context.WithCancel(context.Background())
			if errors.Is(wantErr, context.DeadlineExceeded) {
				cancel()
				var dCancel context.CancelFunc
				callCtx, dCancel = context.WithDeadline(context.Background(), time.Now().Add(250*time.Millisecond))
				defer dCancel()
			} else {
				defer cancel()
			}

			client := &fakeSemanticClient{
				distillFn: func(ctx context.Context, _ llm.ProcedureDistillInput, _ uint64, _ llm.AdmissionFunc) (llm.ProcedureDistillOutput, llm.Usage, error) {
					if errors.Is(wantErr, context.Canceled) {
						cancel()
						return llm.ProcedureDistillOutput{}, llm.Usage{}, context.Canceled
					}
					<-ctx.Done()
					return llm.ProcedureDistillOutput{}, llm.Usage{}, llm.ErrTimeout
				},
			}
			svc := distill.NewService(st, client, nil, fixedClock(20_000))
			_, err := svc.Execute(callCtx, job, cfg, 21_000, nil)
			if !errors.Is(err, wantErr) {
				t.Fatalf("expected %v, got %v", wantErr, err)
			}
			if errors.Is(err, distill.ErrBaseConflict) {
				t.Fatalf("%v must NOT be wrapped into ErrBaseConflict: %v", wantErr, err)
			}
		}
	})

	t.Run("PostHTTPAdmissionCancelReturnsContextCanceled", func(t *testing.T) {
		st, cfg, job, digs := setupFixture(t)
		callCtx, cancel := context.WithCancel(context.Background())
		defer cancel()

		client := &fakeSemanticClient{
			distillFn: func(_ context.Context, _ llm.ProcedureDistillInput, _ uint64, _ llm.AdmissionFunc) (llm.ProcedureDistillOutput, llm.Usage, error) {
				cancel()
				proc := sampleProcedureContent("Safe Staging Release")
				return llm.ProcedureDistillOutput{
					Ops: []llm.ProcedureDistillationOp{{
						Action:            llm.DistillActionAdd,
						SupportingDigests: []string{digs[0].String(), digs[1].String()},
						SupportingRefs:    []string{makeObsID(1).String(), makeObsID(2).String()},
						Procedure:         &proc,
					}},
				}, llm.Usage{Calls: 1}, nil
			},
		}
		svc := distill.NewService(st, client, nil, fixedClock(20_000))
		_, err := svc.Execute(callCtx, job, cfg, 21_000, func(ctx context.Context, _ []string) error { return ctx.Err() })
		if !errors.Is(err, context.Canceled) || errors.Is(err, distill.ErrBaseConflict) {
			t.Fatalf("expected raw context.Canceled on post-HTTP admission, got %v", err)
		}
	})

	t.Run("StaleAttemptCannotOverwriteReclaimedLiveJob", func(t *testing.T) {
		st, cfg, baseJob, digs := setupFixture(t)
		workerA := baseJob
		workerA.State = "leased"
		workerA.Attempt = 2
		leaseA := int64(60_000_000)
		workerA.LeaseUntilUS = &leaseA

		liveWorkerB := workerA
		liveWorkerB.Attempt = 4
		leaseB := int64(120_000_000)
		liveWorkerB.LeaseUntilUS = &leaseB

		if err := st.WithWriteTx(context.Background(), func(tx *store.Tx) error {
			return tx.UpsertJob(workerA)
		}); err != nil {
			t.Fatal(err)
		}

		client := &fakeSemanticClient{
			distillFn: func(_ context.Context, _ llm.ProcedureDistillInput, _ uint64, _ llm.AdmissionFunc) (llm.ProcedureDistillOutput, llm.Usage, error) {
				if err := st.WithWriteTx(context.Background(), func(tx *store.Tx) error {
					return tx.UpsertJob(liveWorkerB)
				}); err != nil {
					t.Errorf("seed liveWorkerB: %v", err)
				}
				proc := sampleProcedureContent("Safe Staging Release")
				return llm.ProcedureDistillOutput{
					Ops: []llm.ProcedureDistillationOp{{
						Action:            llm.DistillActionAdd,
						SupportingDigests: []string{digs[0].String(), digs[1].String()},
						SupportingRefs:    []string{makeObsID(1).String(), makeObsID(2).String()},
						Procedure:         &proc,
					}},
				}, llm.Usage{InputTokens: 200, OutputTokens: 80, Calls: 1}, nil
			},
		}
		svc := distill.NewService(st, client, nil, fixedClock(20_000))
		_, err := svc.Execute(context.Background(), workerA, cfg, 21_000, nil)
		if !errors.Is(err, distill.ErrBaseConflict) {
			t.Fatalf("expected ErrBaseConflict for stale worker A, got %v", err)
		}

		if err := st.WithReadTx(context.Background(), func(rx *store.ReadTx) error {
			got, err := rx.GetJob(workerA.JobID)
			if err != nil {
				return err
			}
			if got.State != "leased" || got.Attempt != 4 || got.LeaseUntilUS == nil || *got.LeaseUntilUS != leaseB {
				t.Fatalf("stale worker A clobbered live Worker B: state=%q attempt=%d lease=%v", got.State, got.Attempt, got.LeaseUntilUS)
			}
			items, _, err := rx.ListMemories(store.MemoryBrowseQuery{Filter: store.MemoryFilterReferences})
			if err != nil {
				return err
			}
			if len(items) != 0 {
				t.Fatalf("stale worker A must commit 0 proposals, got %d", len(items))
			}
			return nil
		}); err != nil {
			t.Fatal(err)
		}
	})
}
