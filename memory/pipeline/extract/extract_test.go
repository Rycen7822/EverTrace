package extract_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"evertrace/core/codec"
	"evertrace/core/config"
	"evertrace/core/model"
	"evertrace/memory/llm"
	"evertrace/memory/pipeline/extract"
	"evertrace/memory/pipeline/pipetest"
	"evertrace/memory/pipeline/textguard"
	"evertrace/storage/store"
	"evertrace/storage/vector"
	"evertrace/tests/memtest"
)

type fakeSemanticClient struct {
	llm.SemanticClient
	mu              sync.Mutex
	reconcileFn     func(context.Context, llm.AssetReconcileInput, uint64, llm.AdmissionFunc) (llm.AssetReconcileOutput, llm.Usage, error)
	reconcileCalls  atomic.Int32
	lastReconcileIn *llm.AssetReconcileInput
}

func (f *fakeSemanticClient) ReconcileAssets(
	ctx context.Context, in llm.AssetReconcileInput, maxOut uint64, admit llm.AdmissionFunc,
) (llm.AssetReconcileOutput, llm.Usage, error) {
	f.reconcileCalls.Add(1)
	f.mu.Lock()
	inCopy := in
	f.lastReconcileIn = &inCopy
	f.mu.Unlock()
	if admit != nil {
		if err := admit(ctx); err != nil {
			return llm.AssetReconcileOutput{}, llm.Usage{}, err
		}
	}
	if f.reconcileFn != nil {
		return f.reconcileFn(ctx, in, maxOut, admit)
	}
	return llm.AssetReconcileOutput{}, llm.Usage{InputTokens: 80, OutputTokens: 30, Calls: 1, WallTimeUS: 900}, nil
}
func (f *fakeSemanticClient) CooldownRemaining(string) time.Duration { return 0 }
func (f *fakeSemanticClient) ResetCircuitForReload(...string)        {}
func (f *fakeSemanticClient) SetMaxConcurrency(uint8)                {}

type (
	fakeEmbeddingClient = pipetest.FakeEmbeddingClient
	fixedClock          = pipetest.FixedClock
)

var (
	openTestStore        = pipetest.OpenStore
	leaseTestJob         = pipetest.LeaseJob
	boolPtr              = memtest.BoolPtr
	strPtr               = memtest.StrPtr
	u8Ptr                = pipetest.U8Ptr
	seedEpisodeAndDigest = pipetest.SeedEpisodeAndDigestTx
	seedSourceSurface    = pipetest.SeedSourceSurfaceTx
)

func makeExtractCfg(embed bool, dim uint32) config.Config {
	cfg := config.DefaultConfig()
	cfg.Llm.Enabled = true
	cfg.Llm.Model = "test-model"
	if embed {
		cfg.Embedding.Enabled = true
		cfg.Embedding.Model = "embed-test"
		cfg.Embedding.Dimensions = dim
	}
	return cfg
}

func makeObsID(seed byte) model.SourceObservationID {
	var d [32]byte
	for i := range d {
		d[i] = seed
	}
	return model.SourceObservationIDFromDigest(d)
}

func makeReceiptID(seed byte) model.SourceReceiptID {
	var d [32]byte
	for i := range d {
		d[i] = seed ^ 0x55
	}
	return model.SourceReceiptIDFromDigest(d)
}

func atomCandidate(d model.AtomDraft) model.SemanticCandidate {
	return model.SemanticCandidate{
		Kind:        model.CandidateKindAtomProposal,
		AtomPayload: &model.AtomProposalPayload{Operation: model.ProposalOpCreate, Draft: &d},
	}
}

func makeClosedEpisode(repo *model.RepositoryID, digestIDs ...model.SemanticDigestID) model.WorkEpisode {
	refs := make(codec.NonNilSlice[string], 0, len(digestIDs))
	for _, id := range digestIDs {
		refs = append(refs, id.String())
	}
	return model.WorkEpisode{
		EpisodeID: model.NewWorkEpisodeID(), RevisionID: model.NewRevisionID(), RevisionGeneration: 1,
		TaskID: model.NewTaskID(), WorkstreamID: model.NewWorkstreamID(), RepositoryInstanceID: repo,
		PhaseContract: model.PhaseContract{
			LocalGoal: "Resolve SQLite lock ordering deadlock", PhaseKind: model.PhaseVerify,
			PhaseLabel: "Fix lock ordering", PrimaryTargets: codec.NonNilSlice[string]{"internal/store/store.go"},
			EntryConditions: codec.NonNilSlice[string]{}, AcceptanceBoundary: "tests pass",
			ExpectedStateTransition: "deadlock resolved",
		},
		LifecycleStatus: model.EpisodeClosed, BoundaryStatus: model.BoundaryConfirmed,
		SourceWatermark: 10, SemanticWatermark: 10, ConfirmationWatermark: 10,
		SessionIDs: codec.NonNilSlice[string]{"sess-1"}, OpenLoops: codec.NonNilSlice[string]{},
		SemanticDigestRefs: refs, SourceObservationRefs: codec.NonNilSlice[model.SourceObservationID]{},
	}
}

func makeDigest(
	ep model.WorkEpisode, schemaVersion uint32, score *uint8, hasExp, hasCorr *bool,
	obsRefs []string, cands []model.SemanticCandidate,
) model.SemanticDigest {
	epID, epRev, taskID := ep.EpisodeID, ep.RevisionID, ep.TaskID
	wm, conf := ep.SourceWatermark, ep.ConfirmationWatermark
	d := model.SemanticDigest{
		SemanticDigestID: model.NewSemanticDigestID(), EpisodeID: &epID, EpisodeRevisionID: &epRev,
		TaskID: &taskID, RepositoryID: ep.RepositoryInstanceID, WorktreeID: ep.WorktreeInstanceID,
		FromWatermark: 0, ToWatermark: wm, EpisodeSourceWatermark: &wm, EpisodeConfirmationWatermark: &conf,
		Trigger: model.DigestTriggerEpisodeFinal, SelectedDirectRefs: codec.NonNilSlice[string](obsRefs),
		Application: model.SemanticDigestApplication{
			ProgressDelta: codec.NonNilSlice[model.SemanticStructuredDelta]{},
			DecisionDelta: codec.NonNilSlice[model.SemanticStructuredDelta]{{Label: "lock_order", Value: "Acquire fence before readerSem"}},
			FailedRoutes:  codec.NonNilSlice[model.SemanticStructuredDelta]{},
			ResolvedItems: codec.NonNilSlice[model.SemanticStructuredDelta]{},
			OpenLoops:     codec.NonNilSlice[model.SemanticStructuredDelta]{},
			OutcomeDelta:  codec.NonNilSlice[model.SemanticStructuredDelta]{},
			Omissions:     codec.NonNilSlice[model.SemanticOmission]{},
			Candidates:    codec.NonNilSlice[model.SemanticCandidate](cands),
			Completeness:  model.CompletenessComplete,
			Approach:      strPtr("1. Enforced strict lock hierarchy fence -> writerMu -> readerSem."),
			KeyInsight:    strPtr("Acquiring fence.RLock before readerSem eliminates backup deadlock."),
			OutcomeScore:  score, HasExploration: hasExp, HasUserCorrection: hasCorr,
		},
		ModelID: "test-model", PromptHash: [32]byte{1}, SchemaVersion: schemaVersion,
		AlgorithmRevision: llm.JobKindSemanticSynthesis, EffectiveConfigHash: [32]byte{2},
		Status: model.DigestStatusLLMEnriched, CreatedAtUS: 1_796_469_600_000_000,
	}
	fp, err := d.RecomputeJobFingerprint()
	if err != nil {
		panic(err)
	}
	d.JobFingerprint = fp
	return d
}

func makeAtomDraft(repo model.RepositoryID, kind model.AtomKind, subject, text string, obsRefs ...string) model.AtomDraft {
	ep := model.EpistemicUnverified
	if kind.IsNormative() {
		ep = model.EpistemicNotApplicable
	}
	return model.AtomDraft{
		Kind: kind, EpistemicStatus: ep,
		Value: model.AtomValue{
			Subject: subject, Predicate: "requires", Text: text,
			Qualifiers: codec.NonNilSlice[model.SemanticQualifier]{}, CriticalRevisionRefs: codec.NonNilSlice[model.RevisionID]{},
		},
		Scope: model.RepositoryScope(repo), ApplicabilityExpr: model.ApplicabilityAlways(),
		ValidityInterval:        model.ValidityInterval{ValidFromUS: 2_000},
		Provenance:              codec.NonNilSlice[model.AtomProvenance]{model.ProvenanceLlmDerived},
		SourceObservationRefs:   codec.NonNilSlice[model.SourceObservationID]{},
		EvidenceRefs:            codec.NonNilSlice[string](obsRefs),
		SupersedesRevisionRefs:  codec.NonNilSlice[model.RevisionID]{},
		SupportsRevisionRefs:    codec.NonNilSlice[model.RevisionID]{},
		ContradictsRevisionRefs: codec.NonNilSlice[model.RevisionID]{},
	}
}

func seedActiveAtom(
	t *testing.T, tx *store.Tx, repoID model.RepositoryID, kind model.AtomKind,
	subject, text string, createdAtUS int64, obsRefs ...model.SourceObservationID,
) model.Atom {
	return seedActiveAtomWithPredicate(t, tx, repoID, kind, subject, "requires", text, createdAtUS, obsRefs...)
}

func seedActiveAtomWithPredicate(
	t *testing.T, tx *store.Tx, repoID model.RepositoryID, kind model.AtomKind,
	subject, predicate, text string, createdAtUS int64, obsRefs ...model.SourceObservationID,
) model.Atom {
	t.Helper()
	epStatus := model.EpistemicUnverified
	if kind.IsNormative() {
		epStatus = model.EpistemicNotApplicable
	}
	evRefs := make(codec.NonNilSlice[string], 0, len(obsRefs))
	for _, obs := range obsRefs {
		evRefs = append(evRefs, obs.String())
	}
	if len(evRefs) == 0 {
		evRefs = codec.NonNilSlice[string]{makeObsID(0x99).String()}
	}
	atom := model.Atom{
		AtomID: model.NewAtomID(), RevisionID: model.NewRevisionID(), Kind: kind,
		EpistemicStatus: epStatus, LifecycleStatus: model.AtomLifecycleActive,
		Authority: model.AuthorityAgentInferred,
		Value: model.AtomValue{
			Subject: subject, Predicate: predicate, Text: text,
			Qualifiers: codec.NonNilSlice[model.SemanticQualifier]{}, CriticalRevisionRefs: codec.NonNilSlice[model.RevisionID]{},
		},
		Scope: model.RepositoryScope(repoID), ConditionIRVersion: 1,
		ApplicabilityExpr: model.ApplicabilityAlways(), ValidityInterval: model.ValidityInterval{ValidFromUS: createdAtUS},
		Provenance:            codec.NonNilSlice[model.AtomProvenance]{model.ProvenanceLlmDerived},
		SourceObservationRefs: codec.NonNilSlice[model.SourceObservationID](obsRefs), EvidenceRefs: evRefs,
		SupersedesRevisionRefs:  codec.NonNilSlice[model.RevisionID]{},
		SupportsRevisionRefs:    codec.NonNilSlice[model.RevisionID]{},
		ContradictsRevisionRefs: codec.NonNilSlice[model.RevisionID]{}, CreatedAtUS: createdAtUS,
	}
	if err := atom.Validate(); err != nil {
		t.Fatalf("seedActiveAtom validate: %v", err)
	}
	payloadBytes, err := codec.MarshalCanonical(atom)
	if err != nil {
		t.Fatal(err)
	}
	repoStr := repoID.String()
	if err := tx.UpsertAtom(store.Atom{
		RevisionID: atom.RevisionID.String(), AtomID: atom.AtomID.String(), IsCurrent: true,
		Kind: string(atom.Kind), ScopeKind: string(atom.Scope.Kind), RepositoryID: &repoStr,
		LifecycleStatus: string(atom.LifecycleStatus), EpistemicStatus: string(atom.EpistemicStatus),
		Authority: string(atom.Authority), Subject: atom.Value.Subject, Predicate: atom.Value.Predicate,
		Text: atom.Value.Text, CreatedAtUS: createdAtUS, OccurredAtUS: createdAtUS,
		IngestedAtUS: createdAtUS, PayloadJSON: string(payloadBytes),
	}); err != nil {
		t.Fatal(err)
	}
	return atom
}

func seedAtomProposal(
	t *testing.T, tx *store.Tx, draft model.AtomDraft, status model.ProposalStatus,
	waiting []model.ProposalWaitingOn, evRef, cohortRef string, createdAt, rowTime int64, reviewedAt *int64,
) model.RevisionProposal {
	t.Helper()
	if waiting == nil {
		waiting = []model.ProposalWaitingOn{}
	}
	prop := model.RevisionProposal{
		ProposalID: model.NewRevisionProposalID(), ProposalRevisionID: model.NewRevisionID(),
		TargetKind: model.ProposalTargetAtom, Operation: model.ProposalOpCreate,
		Payload: model.ProposalPayload{
			Kind: model.ProposalTargetAtom,
			Atom: &model.AtomProposalPayload{Operation: model.ProposalOpCreate, Draft: &draft},
		},
		EvidenceRefs: codec.NonNilSlice[string]{evRef}, SourceCohortRefs: codec.NonNilSlice[string]{cohortRef},
		Eligibility: model.EligibilityManualRequired, Status: status,
		WaitingOn: codec.NonNilSlice[model.ProposalWaitingOn](waiting),
		CreatedBy: model.ProposalCreatedByAgent, CreatedAtUS: createdAt, ReviewedAtUS: reviewedAt,
	}
	if err := prop.Seal(); err != nil {
		t.Fatal(err)
	}
	row, err := store.ProposalRowFromModel(prop, nil, true, rowTime)
	if err != nil {
		t.Fatal(err)
	}
	if err := tx.UpsertProposal(row); err != nil {
		t.Fatal(err)
	}
	return prop
}

func TestDecoupledEligibility24281f95AndV1Fallback(t *testing.T) {
	repo := model.NewRepositoryID()
	ep, epNoRepo, obs := makeClosedEpisode(&repo), makeClosedEpisode(nil), makeObsID(0x01).String()
	draft := makeAtomDraft(repo, model.AtomKindConstraint, "EverTrace SQLite sync",
		"EverTrace store must preserve PRAGMA synchronous=FULL.", obs)

	v2NoAtoms := makeDigest(ep, model.SingleHopSchemaVersion, u8Ptr(88), boolPtr(true), boolPtr(false), []string{obs}, nil)
	if extract.DigestEligibleForAtomReconcile(v2NoAtoms, ep) {
		t.Fatal("v2 digest with 0 Atom candidates must NOT be eligible for atom reconcile")
	}
	if !extract.DigestHasDistillationSignal(v2NoAtoms, ep) {
		t.Fatal("24281f95 regression: v2 digest with 0 Atom candidates but has_exploration=true MUST pass DigestHasDistillationSignal")
	}

	v2WithAtom := makeDigest(ep, model.SingleHopSchemaVersion, u8Ptr(90), boolPtr(false), boolPtr(false),
		[]string{obs}, []model.SemanticCandidate{atomCandidate(draft)})
	if !extract.DigestEligibleForAtomReconcile(v2WithAtom, ep) {
		t.Fatal("v2 digest with AtomProposal::Create must be eligible for atom reconcile")
	}
	if extract.DigestHasDistillationSignal(v2WithAtom, ep) {
		t.Fatal("digest with has_exploration=false and has_user_correction=false must not pass distillation signal")
	}

	v2NoRepo := makeDigest(epNoRepo, model.SingleHopSchemaVersion, u8Ptr(90), boolPtr(true), boolPtr(false),
		[]string{obs}, []model.SemanticCandidate{atomCandidate(draft)})
	if extract.DigestEligibleForAtomReconcile(v2NoRepo, epNoRepo) || extract.DigestHasDistillationSignal(v2NoRepo, epNoRepo) {
		t.Fatal("episode without repository_id must be rejected")
	}
	v2FallbackSignals := makeDigest(ep, model.SingleHopSchemaVersion, u8Ptr(40), nil, nil, []string{obs}, nil)
	if !extract.DigestHasDistillationSignal(v2FallbackSignals, ep) {
		t.Fatal("digest with nil flags and non-empty decision_delta must pass distillation signal gate")
	}
}

func TestNormalizeAtomAndClosedConstraintIRWhitelist(t *testing.T) {
	val := model.AtomValue{
		Text: "line1\nline2\tvalue", Subject: "EverTrace\nStore", Predicate: "requires", Object: strPtr("   "),
		Qualifiers: codec.NonNilSlice[model.SemanticQualifier]{
			{Name: "zeta", Value: "2"}, {Name: "alpha", Value: "1"}, {Name: "alpha", Value: "1"}, {Name: "   ", Value: "empty"},
		},
	}
	textguard.NormalizeAtomValue(&val)
	if err := val.Validate(); err != nil {
		t.Fatalf("normalized AtomValue invalid: %v", err)
	}
	if val.Object != nil || len(val.Qualifiers) != 2 || val.Qualifiers[0].Name != "alpha" || val.Qualifiers[1].Name != "zeta" {
		t.Fatalf("unexpected normalized AtomValue: object=%v qualifiers=%+v", val.Object, val.Qualifiers)
	}

	validExpr := model.ConstraintIn(model.FieldPhaseKind,
		model.TextValue("verify"), model.TextValue("diagnose"), model.TextValue("verify"))
	if kept := model.SanitizeLLMApplicability(model.ApplicabilityConstraint(validExpr)); kept.Kind != model.ApplicabilityKindConstraint ||
		len(kept.Constraint.Values) != 2 {
		t.Fatalf("expected valid closed phase_kind constraint to survive, got %+v", kept)
	}

	for _, bad := range []model.ConstraintExpr{
		model.ConstraintEq(model.ConstraintField("operation_kind"), model.TextValue("job_retirement")),
		model.ConstraintEq(model.FieldPhase, model.TextValue("custom_phase")),
		model.ConstraintEq(model.FieldPhaseKind, model.TextValue("invented_phase")),
	} {
		if got := model.SanitizeLLMApplicability(model.ApplicabilityConstraint(bad)); got.Kind != model.ApplicabilityKindAlways {
			t.Fatalf("expected fabricated constraint %+v to downgrade to Always, got %+v", bad, got)
		}
	}

	procDraft := model.ProcedureDraft{
		Scope: model.RepositoryScope(model.NewRepositoryID()), Title: "Local\ndaemon deploy",
		Summary: "Use when deploying local evertraced.", Kind: model.ProcedureKindWorkflow,
		When: model.ProcedureWhen{Stage: "deliver", Goals: codec.NonNilSlice[string]{"deploy"}}, ConditionIRVersion: 1,
		ApplicabilityExpr: model.ConstraintEq(model.FieldPhase, model.TextValue("EverTrace")),
		AvoidExpr:         model.ConstraintEq(model.ConstraintField("operation_kind"), model.TextValue("one-off")),
		CompletionExpr:    model.ConstraintEq(model.FieldVerifierState, model.TextValue("passing")),
		Actions: model.ProcedureActions{
			Stages: codec.NonNilSlice[string]{"go build ./cmd/evertraced"},
			Branches: codec.NonNilSlice[model.ProcedureBranch]{
				{Label: "Failed", Condition: model.ConstraintEq(model.FieldVerifierState, model.TextValue("failed")),
					Stages: codec.NonNilSlice[string]{"inspect logs"}},
				{Label: "BadField", Condition: model.ConstraintEq(model.FieldPhase, model.TextValue("binary")),
					Stages: codec.NonNilSlice[string]{"restart"}},
			},
		},
		Done: model.ProcedureDone{
			Success: codec.NonNilSlice[string]{"healthy"}, Abort: codec.NonNilSlice[string]{"failed"}, Verify: codec.NonNilSlice[string]{"doctor"},
		},
		EvidenceRefs: codec.NonNilSlice[string]{makeObsID(1).String()},
	}
	textguard.NormalizeProcedureDraft(&procDraft)
	if !procDraft.ApplicabilityExpr.Equal(model.DefaultProcedureConstraintExpr(true)) ||
		!procDraft.AvoidExpr.Equal(model.DefaultProcedureConstraintExpr(false)) ||
		!procDraft.CompletionExpr.Equal(model.DefaultProcedureConstraintExpr(false)) {
		t.Fatalf("fabricated procedure constraints were not sanitized: app=%+v avoid=%+v comp=%+v",
			procDraft.ApplicabilityExpr, procDraft.AvoidExpr, procDraft.CompletionExpr)
	}
	if !procDraft.Actions.Branches[0].Condition.Equal(model.ConstraintEq(model.FieldVerifierState, model.TextValue("failed"))) {
		t.Fatalf("valid closed verifier_state branch condition should survive")
	}
	if !procDraft.Actions.Branches[1].Condition.Equal(model.DefaultProcedureConstraintExpr(true)) {
		t.Fatalf("fabricated branch condition should downgrade to revision_active=true")
	}
}

func TestSelectSupportingRefsPriorityAndFallback(t *testing.T) {
	repo := model.NewRepositoryID()
	ep := makeClosedEpisode(&repo)
	obsList := make([]string, 20)
	for i := range obsList {
		obsList[i] = makeObsID(byte(i + 1)).String()
	}
	digest := makeDigest(ep, 2, u8Ptr(85), boolPtr(true), boolPtr(false), obsList, nil)
	digest.Application.DecisionDelta[0].DirectRefs = codec.NonNilSlice[string]{obsList[5], obsList[8]}

	if cited := extract.SelectSupportingRefs(digest, []string{obsList[12], "obs:invalid", obsList[2]}); len(cited) != 2 ||
		cited[0] != obsList[2] || cited[1] != obsList[12] {
		t.Fatalf("expected valid sorted cited refs, got %v", cited)
	}
	if fromDelta := extract.SelectSupportingRefs(digest, nil); len(fromDelta) != 2 ||
		fromDelta[0] != obsList[5] || fromDelta[1] != obsList[8] {
		t.Fatalf("expected delta refs fallback, got %v", fromDelta)
	}
	digest.Application.DecisionDelta[0].DirectRefs = nil
	if fallback := extract.SelectSupportingRefs(digest, nil); len(fallback) != extract.FallbackDirectRefs {
		t.Fatalf("expected fallback cap %d, got %d", extract.FallbackDirectRefs, len(fallback))
	}
}

func TestHybridRankingTop8AndZeroLexicalSemanticRecall(t *testing.T) {
	repo, obs := model.NewRepositoryID(), makeObsID(0x01).String()
	makeCand := func(id, text string, createdAt int64) extract.CandidateEntry {
		return extract.CandidateEntry{
			CandidateID: id, Source: "active_atom", AssetKind: "atom", Kind: "fact",
			Title: id, Text: text, CreatedAtUS: createdAt, Features: textguard.FeatureSet(text),
		}
	}

	pool := make([]extract.CandidateEntry, 0, 15)
	for i := 0; i < 14; i++ {
		pool = append(pool, makeCand(fmt.Sprintf("noise-%02d", i),
			fmt.Sprintf("unrelated hardware sensor calibration %d", i), int64(100+i)))
	}
	pool = append(pool, makeCand("cn-oom", "内存溢出导致工作进程被内核强行终止", 500))

	draft := extract.PreparedDraft{
		Draft:      makeAtomDraft(repo, model.AtomKindFact, "OOM crash", "Out of memory kills worker process", obs),
		SourceRefs: []string{obs},
	}
	if got := extract.RankCandidates(draft, pool, nil); len(got) != 0 {
		t.Fatalf("expected 0 lexical candidates without semantic ranks, got %d", len(got))
	}
	if hybrid := extract.RankCandidates(draft, pool, map[string]int{"cn-oom": 0}); len(hybrid) != 1 || hybrid[0].CandidateID != "cn-oom" {
		t.Fatalf("expected hybrid ranker to recall zero-lexical cn-oom candidate, got %+v", hybrid)
	}

	matchPool := make([]extract.CandidateEntry, 0, 12)
	for i := 0; i < 12; i++ {
		matchPool = append(matchPool, makeCand(fmt.Sprintf("cand-%02d", i),
			"Out of memory kills worker process OOM crash", int64(1000+i)))
	}
	top := extract.RankCandidates(draft, matchPool, nil)
	if len(top) != extract.MaxReconcileCandidates || top[0].CandidateID != "cand-11" || top[7].CandidateID != "cand-04" {
		t.Fatalf("unexpected Top-%d ranking: len=%d first=%s last=%s",
			extract.MaxReconcileCandidates, len(top), top[0].CandidateID, top[len(top)-1].CandidateID)
	}
}

func TestReconcileGuardsTimeNormativeAnchorDeferredWakeAndCorroboration(t *testing.T) {
	st, repo := openTestStore(t), model.NewRepositoryID()
	obs1, obs2, obs3 := makeObsID(0x01), makeObsID(0x02), makeObsID(0x03)
	digOld, digNew := model.NewSemanticDigestID(), model.NewSemanticDigestID()

	var deferredProp model.RevisionProposal
	var activeFact, activeNorm model.Atom
	if err := st.WithWriteTx(context.Background(), func(tx *store.Tx) error {
		d := makeAtomDraft(repo, model.AtomKindDecision, "EverTrace negative sampling",
			"EverTrace internal/pipeline/extract requires blind_review before admitting HTTP 429 rows", obs1.String())
		revAt := int64(5_000)
		deferredProp = seedAtomProposal(t, tx, d, model.ProposalStatusDeferred,
			[]model.ProposalWaitingOn{model.WaitingOnNewEvidence}, digOld.String(), obs1.String(), 5_000, 5_000, &revAt)
		activeFact = seedActiveAtom(t, tx, repo, model.AtomKindFact, "EverTrace scheduler reload",
			"Config reload in internal/scheduler/tick.go retires jobs on HTTP 429", 5_000, obs1)
		activeNorm = seedActiveAtom(t, tx, repo, model.AtomKindConstraint, "EverTrace WAL sync",
			"EverTrace internal/store/schema.go enforces PRAGMA synchronous=2", 5_000, obs1)
		return nil
	}); err != nil {
		t.Fatal(err)
	}

	var cands []extract.CandidateEntry
	if err := st.WithReadTx(context.Background(), func(rx *store.ReadTx) error {
		var err error
		cands, err = extract.CollectRepoCandidates(rx, repo)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	findCand := func(id string) extract.RankedCandidate {
		for _, c := range cands {
			if c.CandidateID == id {
				return extract.RankedCandidate{CandidateID: id, Entry: c, Score: 0.80}
			}
		}
		t.Fatalf("candidate %s not found", id)
		return extract.RankedCandidate{}
	}

	blockedCases := []struct {
		name    string
		epTime  int64
		drafts  []extract.PreparedDraft
		offered [][]extract.RankedCandidate
		ops     []llm.AssetReconcileOp
	}{
		{
			name:   "older_episode_time_guard",
			epTime: 3_000,
			drafts: []extract.PreparedDraft{
				{Draft: makeAtomDraft(repo, model.AtomKindDecision, "EverTrace negative sampling",
					"Updated rule in internal/pipeline/extract for HTTP 503", obs2.String()), SourceRefs: []string{obs2.String()}},
				{Draft: makeAtomDraft(repo, model.AtomKindFact, "EverTrace scheduler reload",
					"Refuted old reload claim in internal/scheduler/tick.go", obs2.String()), SourceRefs: []string{obs2.String()}},
			},
			offered: [][]extract.RankedCandidate{{findCand(deferredProp.ProposalID.String())}, {findCand(activeFact.AtomID.String())}},
			ops: []llm.AssetReconcileOp{
				{DraftIdx: 0, Action: llm.ReconcileActionUpdate, TargetID: strPtr(deferredProp.ProposalID.String())},
				{DraftIdx: 1, Action: llm.ReconcileActionDeprecate, TargetID: strPtr(activeFact.AtomID.String()), Reason: strPtr("obsolete")},
			},
		},
		{
			name:   "normative_downgrade_and_anchor_strip",
			epTime: 6_000,
			drafts: []extract.PreparedDraft{
				{Draft: makeAtomDraft(repo, model.AtomKindFact, "EverTrace WAL sync",
					"EverTrace internal/store/schema.go uses synchronous=2", obs2.String()), SourceRefs: []string{obs2.String()}},
				{Draft: makeAtomDraft(repo, model.AtomKindDecision, "Review policy",
					"Always review items carefully before training", obs2.String()), SourceRefs: []string{obs2.String()}},
			},
			offered: [][]extract.RankedCandidate{{findCand(activeNorm.AtomID.String())}, {findCand(deferredProp.ProposalID.String())}},
			ops: []llm.AssetReconcileOp{
				{DraftIdx: 0, Action: llm.ReconcileActionUpdate, TargetID: strPtr(activeNorm.AtomID.String())},
				{DraftIdx: 1, Action: llm.ReconcileActionUpdate, TargetID: strPtr(deferredProp.ProposalID.String())},
			},
		},
	}
	for _, tc := range blockedCases {
		if err := st.WithWriteTx(context.Background(), func(tx *store.Tx) error {
			da, _ := extract.LoadDeletionAdmission(tx, []string{obs2.String()})
			em := extract.NewProposalEmitter(tx, da, 6_000, extract.Kind, []string{digNew.String()})
			res, err := extract.ApplyReconcilePlan(em, tc.drafts, tc.offered, tc.ops, false, tc.epTime)
			if err != nil {
				return err
			}
			if res.AppliedCount != 0 {
				t.Fatalf("%s: expected 0 mutations, got %d", tc.name, res.AppliedCount)
			}
			return nil
		}); err != nil {
			t.Fatal(err)
		}
	}

	if err := st.WithWriteTx(context.Background(), func(tx *store.Tx) error {
		da, _ := extract.LoadDeletionAdmission(tx, []string{obs2.String(), obs3.String()})
		em := extract.NewProposalEmitter(tx, da, 7_000, extract.Kind, []string{digNew.String()})
		drafts := []extract.PreparedDraft{
			{Draft: makeAtomDraft(repo, model.AtomKindDecision, "EverTrace negative sampling",
				"EverTrace internal/pipeline/extract requires blind_review before admitting HTTP 503 rows", obs2.String()),
				SourceRefs: []string{obs2.String()}},
			{Draft: makeAtomDraft(repo, model.AtomKindFact, "EverTrace scheduler reload",
				"Reload alone does not retire jobs in internal/scheduler/tick.go; restart required", obs3.String()),
				SourceRefs: []string{obs3.String()}},
			{Draft: makeAtomDraft(repo, model.AtomKindConstraint, "EverTrace WAL sync duplicate",
				"EverTrace internal/store/schema.go keeps PRAGMA synchronous=2", obs3.String()),
				SourceRefs: []string{obs3.String()}},
		}
		offered := [][]extract.RankedCandidate{
			{findCand(deferredProp.ProposalID.String())},
			{findCand(activeFact.AtomID.String())},
			{findCand(activeNorm.AtomID.String())},
		}
		ops := []llm.AssetReconcileOp{
			{DraftIdx: 0, Action: llm.ReconcileActionUpdate, TargetID: strPtr(deferredProp.ProposalID.String()),
				MergedValue: &llm.ProviderAtomValue{
					Subject: "EverTrace negative sampling", Predicate: "requires",
					Text: "EverTrace internal/pipeline/extract requires blind_review before admitting HTTP 503 rows",
				}},
			{DraftIdx: 1, Action: llm.ReconcileActionDeprecate, TargetID: strPtr(activeFact.AtomID.String()),
				Reason: strPtr("Replaced by restart requirement")},
			{DraftIdx: 2, Action: llm.ReconcileActionSkip, TargetID: strPtr(activeNorm.AtomID.String())},
		}
		res, err := extract.ApplyReconcilePlan(em, drafts, offered, ops, false, 7_000)
		if err != nil {
			return err
		}
		if res.AppliedCount != 2 || len(res.CorroboratedProposals) != 1 || res.CorroboratedProposals[0].ProposalID != deferredProp.ProposalID ||
			len(res.CorroboratedAtoms) != 1 || res.CorroboratedAtoms[0] != activeNorm.AtomID {
			t.Fatalf("unexpected reconcile result: %+v", res)
		}
		woken, err := extract.LoadCurrentProposal(tx, deferredProp.ProposalID)
		if err != nil || woken == nil {
			t.Fatalf("load woken proposal: %v", err)
		}
		if woken.Status != model.ProposalStatusPending || len(woken.WaitingOn) != 0 || woken.ReviewedAtUS != nil ||
			woken.Eligibility != model.EligibilityManualRequired ||
			woken.ParentProposalRevisionID == nil || *woken.ParentProposalRevisionID != deferredProp.ProposalRevisionID ||
			len(woken.EvidenceRefs) != 2 || len(woken.SourceCohortRefs) != 2 ||
			!strings.Contains(woken.Payload.Atom.Draft.Value.Text, "HTTP 503") {
			t.Fatalf("unexpected woken proposal: %+v", woken)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}

func TestSingleHopHybridVectorRetryableAbortAndSchemaFallback(t *testing.T) {
	vecIdx := vector.NewIndex()
	defer vecIdx.Close()
	st := openTestStore(t, store.WithVectorIndex(vecIdx))

	repo, obs1, obs2 := model.NewRepositoryID(), makeObsID(0xA1), makeObsID(0xA2)
	cfg := makeExtractCfg(true, 64)

	var (
		cnAtom model.Atom
		ep     model.WorkEpisode
		digest model.SemanticDigest
	)
	if err := st.WithWriteTx(context.Background(), func(tx *store.Tx) error {
		seedRepoRow(t, tx, repo, 1, false, false)
		seedSourceSurface(t, tx, obs1, makeReceiptID(0xA1), repo, 10_000, "Kernel OOM killer terminated evertrace worker at 4GiB RSS", nil)
		seedSourceSurface(t, tx, obs2, makeReceiptID(0xA2), repo, 11_000, "Always enable busy_timeout=2000 on RO SQLite connections", nil)

		for i := 0; i < 14; i++ {
			seedActiveAtomWithPredicate(t, tx, repo, model.AtomKindFact, fmt.Sprintf("Sensor %d", i), "measures",
				fmt.Sprintf("Unrelated thermal sensor %d readout", i), 2_000, obs1)
		}
		cnAtom = seedActiveAtomWithPredicate(t, tx, repo, model.AtomKindFact, "内存溢出", "导致", "工作进程内存溢出被内核终止", 2_500, obs1)

		repoStr, srcRef, objKind, cur, lc := repo.String(), cnAtom.AtomID.String(), "atom_revision", "current", "active"
		if _, err := tx.UpsertSearchDoc(store.SearchDoc{
			DocID: cnAtom.RevisionID.String(), RowVariant: "object", SourceRef: &srcRef, ObjectKind: &objKind,
			Currentness: &cur, Lifecycle: &lc, InstructionAuthority: "none", RepositoryID: &repoStr, Text: cnAtom.Value.Text,
		}); err != nil {
			return err
		}
		vec64 := make([]float32, 64)
		vec64[0] = 1.0
		if err := tx.UpsertVectors("embed-test", 64, []vector.UpsertEntry{{
			DocID: cnAtom.RevisionID.String(), ContentHash: "h-cn-oom", ObjectKind: "atom_revision", RepoID: repoStr, Embedding: vec64,
		}}, 3_000); err != nil {
			return err
		}

		d0 := makeAtomDraft(repo, model.AtomKindFact, "Worker OOM crash", "Out of memory kills worker process", obs1.String())
		d1 := makeAtomDraft(repo, model.AtomKindConstraint, "EverTrace SQLite RO busy_timeout",
			"Read-only connections must set PRAGMA busy_timeout=2000", obs2.String())
		ep = makeClosedEpisode(&repo)
		digest = makeDigest(ep, model.SingleHopSchemaVersion, u8Ptr(92), boolPtr(true), boolPtr(false),
			[]string{obs1.String(), obs2.String()}, []model.SemanticCandidate{atomCandidate(d0), atomCandidate(d1)})
		seedEpisodeAndDigest(t, tx, ep, digest)
		return nil
	}); err != nil {
		t.Fatal(err)
	}

	embClient := &fakeEmbeddingClient{
		ModelName: "embed-test", Dim: 64,
		Fn: func(_ context.Context, texts []string) ([][]float32, error) {
			out := make([][]float32, len(texts))
			for i := range texts {
				v := make([]float32, 64)
				if i == 0 {
					v[0] = 1.0
				} else {
					v[1] = 1.0
				}
				out[i] = v
			}
			return out, nil
		},
	}

	client := &fakeSemanticClient{
		reconcileFn: func(context.Context, llm.AssetReconcileInput, uint64, llm.AdmissionFunc) (
			llm.AssetReconcileOutput, llm.Usage, error,
		) {
			return llm.AssetReconcileOutput{}, llm.Usage{}, llm.ErrTransport
		},
	}
	if _, err := extract.PrepareSingleHopReconcile(
		context.Background(), st, client, embClient, cfg.Embedding, ep, digest, nil, 1536, 20_000, nil,
	); !errors.Is(err, extract.ErrBaseConflict) {
		t.Fatalf("expected ErrBaseConflict on retryable reconcile failure, got %v", err)
	}
	if client.lastReconcileIn == nil || len(client.lastReconcileIn.Groups) != 1 {
		t.Fatalf("expected 1 reconcile group (vector-recalled cnAtom for draft 0), got %+v", client.lastReconcileIn)
	}
	grp0 := client.lastReconcileIn.Groups[0]
	if grp0.Draft.DraftIdx != 0 || len(grp0.Candidates) != 1 || grp0.Candidates[0].CandidateID != cnAtom.AtomID.String() ||
		len(grp0.Candidates[0].EvidenceSnippets) != 1 || !strings.Contains(grp0.Candidates[0].EvidenceSnippets[0], "Kernel OOM killer") {
		t.Fatalf("expected cnAtom recalled via SQ8 vector search with grounded snippet, got %+v", grp0.Candidates)
	}

	client.reconcileFn = func(context.Context, llm.AssetReconcileInput, uint64, llm.AdmissionFunc) (
		llm.AssetReconcileOutput, llm.Usage, error,
	) {
		return llm.AssetReconcileOutput{}, llm.Usage{}, llm.ErrSchema
	}
	plan, err := extract.PrepareSingleHopReconcile(
		context.Background(), st, client, embClient, cfg.Embedding, ep, digest, nil, 1536, 21_000, nil,
	)
	if err != nil {
		t.Fatalf("PrepareSingleHopReconcile with schema fallback failed: %v", err)
	}
	var res extract.ReconcilePlanResult
	if err := st.WithWriteTx(context.Background(), func(tx *store.Tx) error {
		var err error
		res, err = extract.ApplySingleHopReconcileTx(tx, digest.SemanticDigestID, plan, 21_000)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if res.AppliedCount != 1 || len(res.CorroboratedAtoms) != 1 || res.CorroboratedAtoms[0] != cnAtom.AtomID {
		t.Fatalf("unexpected schema fallback outcome: %+v", res)
	}
}

func TestIntraBatchDedupRejectionSuppressionAndDeletionAdmission(t *testing.T) {
	st, repo := openTestStore(t), model.NewRepositoryID()
	obs, dig := makeObsID(0x77).String(), model.NewSemanticDigestID()

	if err := st.WithWriteTx(context.Background(), func(tx *store.Tx) error {
		da, _ := extract.LoadDeletionAdmission(tx, []string{obs})
		em := extract.NewProposalEmitter(tx, da, 10_000, extract.Kind, []string{dig.String()})
		drafts := []extract.PreparedDraft{
			{Draft: makeAtomDraft(repo, model.AtomKindFact, "EverTrace SQLite lock",
				"Acquire fence RLock before readerSem permit", obs), SourceRefs: []string{obs}},
			{Draft: makeAtomDraft(repo, model.AtomKindFact, "EverTrace SQLite lock",
				"Acquire fence RLock before readerSem permit always", obs), SourceRefs: []string{obs}},
		}
		if res, err := extract.ApplyReconcilePlan(em, drafts, nil, nil, false, 10_000); err != nil || res.AppliedCount != 1 {
			t.Fatalf("expected intra-batch >= 0.72 dedup to emit 1 proposal, got res=%+v err=%v", res, err)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}

	rejectedDraft := makeAtomDraft(repo, model.AtomKindFact, "Rejected rule", "Do not re-propose rejected finding in evertrace", obs)
	if err := st.WithWriteTx(context.Background(), func(tx *store.Tx) error {
		revAt := int64(11_000)
		seedAtomProposal(t, tx, rejectedDraft, model.ProposalStatusRejected, nil, dig.String(), obs, 10_000, 11_000, &revAt)
		da, _ := extract.LoadDeletionAdmission(tx, []string{obs})
		em := extract.NewProposalEmitter(tx, da, 12_000, extract.Kind, []string{model.NewSemanticDigestID().String()})
		ok, err := em.SubmitProposal(
			[]string{model.NewSemanticDigestID().String()}, []string{obs}, model.ProposalTargetAtom, nil, nil, model.ProposalOpCreate,
			model.ProposalPayload{Kind: model.ProposalTargetAtom,
				Atom: &model.AtomProposalPayload{Operation: model.ProposalOpCreate, Draft: &rejectedDraft}},
		)
		if err != nil || ok {
			t.Fatalf("expected rejected suppression_key to block re-submission, ok=%v err=%v", ok, err)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}

	forgottenDraft := makeAtomDraft(repo, model.AtomKindFailure, "Forgotten secret crash", "Secret endpoint failed with code 502", obs)
	target := model.ObjectDeletionTarget{Kind: model.ProposalTargetAtom, AtomID: model.NewAtomID()}
	guards, err := model.DeriveAtomDeletionGuards(target.AtomID, forgottenDraft.Kind, forgottenDraft.Value, forgottenDraft.Scope, []string{obs})
	if err != nil {
		t.Fatal(err)
	}
	if err := st.WithWriteTx(context.Background(), func(tx *store.Tx) error {
		if _, err := tx.ForgetObject(store.ForgetObjectRequest{
			TargetKind: "atom", TargetID: target.AtomID.String(), Guards: guards, RecordedAtUS: 13_000,
		}); err != nil {
			return err
		}
		da, err := extract.LoadDeletionAdmission(tx, []string{obs})
		if err != nil {
			return err
		}
		em := extract.NewProposalEmitter(tx, da, 14_000, extract.Kind, []string{dig.String()})

		okExact, err := em.SubmitProposal(
			[]string{dig.String()}, []string{obs}, model.ProposalTargetAtom, nil, nil, model.ProposalOpCreate,
			model.ProposalPayload{Kind: model.ProposalTargetAtom,
				Atom: &model.AtomProposalPayload{Operation: model.ProposalOpCreate, Draft: &forgottenDraft}},
		)
		if err != nil || okExact {
			t.Fatalf("expected FixedSuppression to block forgotten payload, ok=%v err=%v", okExact, err)
		}

		obsOther := makeObsID(0x88).String()
		otherFailure := makeAtomDraft(repo, model.AtomKindFailure, "New timeout failure",
			"RPC deadline exceeded in internal/ipc/client.go", obsOther)
		okConflict, err := em.SubmitProposal(
			[]string{dig.String()}, []string{obsOther}, model.ProposalTargetAtom, nil, nil, model.ProposalOpCreate,
			model.ProposalPayload{Kind: model.ProposalTargetAtom,
				Atom: &model.AtomProposalPayload{Operation: model.ProposalOpCreate, Draft: &otherFailure}},
		)
		if err != nil || !okConflict {
			t.Fatalf("expected HistoricalConflict proposal to be accepted as ManualRequired, ok=%v err=%v", okConflict, err)
		}
		items, _, err := tx.ListMemories(store.MemoryBrowseQuery{Filter: store.MemoryFilterReferences})
		if err != nil {
			return err
		}
		foundConflictReason := false
		for _, it := range items {
			var p model.RevisionProposal
			if json.Unmarshal([]byte(it.PayloadJSON), &p) == nil &&
				p.ReviewReason != nil && *p.ReviewReason == "forgotten_object_historical_conflict" &&
				p.Eligibility == model.EligibilityManualRequired {
				foundConflictReason = true
			}
		}
		if !foundConflictReason {
			t.Fatal("expected HistoricalConflict proposal to carry review_reason=forgotten_object_historical_conflict")
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}

func TestSingleHopPendingSkipCorroborationAndContextCancel(t *testing.T) {
	st, repo := openTestStore(t), model.NewRepositoryID()
	obs1, obs2, digOld := makeObsID(0xC1).String(), makeObsID(0xC2).String(), model.NewSemanticDigestID()
	cfg := makeExtractCfg(false, 0)

	var (
		pendingProp model.RevisionProposal
		ep          model.WorkEpisode
		digV2       model.SemanticDigest
	)
	if err := st.WithWriteTx(context.Background(), func(tx *store.Tx) error {
		d := makeAtomDraft(repo, model.AtomKindFact, "WAL checkpoint interval",
			"SQLite WAL checkpoints every 1000 pages under go-sqlite3", obs1)
		pendingProp = seedAtomProposal(t, tx, d, model.ProposalStatusPending, nil, digOld.String(), obs1, 5_000, 5_000, nil)

		ep = makeClosedEpisode(&repo)
		dDup := makeAtomDraft(repo, model.AtomKindFact, "WAL checkpoint interval",
			"SQLite WAL checkpoints every 1000 pages under go-sqlite3", obs2)
		dNew := makeAtomDraft(repo, model.AtomKindConstraint, "go-sqlite3 busy timeout",
			"Set busy_timeout=5000 on SQLite write connections", obs2)
		digV2 = makeDigest(ep, model.SingleHopSchemaVersion, u8Ptr(85), boolPtr(true), boolPtr(false),
			[]string{obs2}, []model.SemanticCandidate{atomCandidate(dDup), atomCandidate(dNew)})
		seedEpisodeAndDigest(t, tx, ep, digV2)
		return nil
	}); err != nil {
		t.Fatal(err)
	}

	// Context cancellation never wraps into ErrBaseConflict.
	callCtx, cancel := context.WithCancel(context.Background())
	cancelClient := &fakeSemanticClient{
		reconcileFn: func(context.Context, llm.AssetReconcileInput, uint64, llm.AdmissionFunc) (
			llm.AssetReconcileOutput, llm.Usage, error,
		) {
			cancel()
			return llm.AssetReconcileOutput{}, llm.Usage{}, context.Canceled
		},
	}
	if _, err := extract.PrepareSingleHopReconcile(
		callCtx, st, cancelClient, nil, cfg.Embedding, ep, digV2, nil, 1536, 20_000, nil,
	); !errors.Is(err, context.Canceled) || errors.Is(err, extract.ErrBaseConflict) {
		t.Fatalf("expected raw context.Canceled, got %v", err)
	}

	client := &fakeSemanticClient{
		reconcileFn: func(context.Context, llm.AssetReconcileInput, uint64, llm.AdmissionFunc) (
			llm.AssetReconcileOutput, llm.Usage, error,
		) {
			return llm.AssetReconcileOutput{
				Ops: []llm.AssetReconcileOp{{DraftIdx: 1, Action: llm.ReconcileActionAdd}},
			}, llm.Usage{InputTokens: 90, OutputTokens: 30, Calls: 1, WallTimeUS: 600}, nil
		},
	}
	plan, err := extract.PrepareSingleHopReconcile(
		context.Background(), st, client, nil, cfg.Embedding, ep, digV2, nil, 1536, 21_000, nil,
	)
	if err != nil {
		t.Fatalf("PrepareSingleHopReconcile: %v", err)
	}
	var out extract.ReconcilePlanResult
	if err := st.WithWriteTx(context.Background(), func(tx *store.Tx) error {
		var err error
		out, err = extract.ApplySingleHopReconcileTx(tx, digV2.SemanticDigestID, plan, 21_000)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if client.reconcileCalls.Load() != 1 || out.AppliedCount != 2 ||
		len(out.CorroboratedProposals) != 1 || out.CorroboratedProposals[0].ProposalID != pendingProp.ProposalID {
		t.Fatalf("unexpected single-hop outcome: calls=%d out=%+v", client.reconcileCalls.Load(), out)
	}
	if err := st.WithReadTx(context.Background(), func(rx *store.ReadTx) error {
		cur, err := extract.LoadCurrentProposal(rx, pendingProp.ProposalID)
		if err != nil || cur == nil || len(cur.EvidenceRefs) != 2 || cur.ReviewReason == nil || *cur.ReviewReason != extract.Kind {
			t.Fatalf("unexpected corroborated pending proposal: %+v err=%v", cur, err)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}
