package extract_test

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"evertrace/internal/codec"
	"evertrace/internal/config"
	"evertrace/internal/llm"
	"evertrace/internal/model"
	"evertrace/internal/pipeline/extract"
	"evertrace/internal/store"
	"evertrace/internal/textguard"
	"evertrace/internal/vector"
)

// --- Test Fakes ---

type fakeSemanticClient struct {
	mu              sync.Mutex
	extractFn       func(ctx context.Context, in llm.AssetExtractionInput, maxOut uint64, admit llm.AdmissionFunc) (llm.AssetExtractionOutput, llm.Usage, error)
	reconcileFn     func(ctx context.Context, in llm.AssetReconcileInput, maxOut uint64, admit llm.AdmissionFunc) (llm.AssetReconcileOutput, llm.Usage, error)
	extractCalls    atomic.Int32
	reconcileCalls  atomic.Int32
	lastReconcileIn *llm.AssetReconcileInput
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
func (f *fakeSemanticClient) ExtractAssets(ctx context.Context, in llm.AssetExtractionInput, maxOut uint64, admit llm.AdmissionFunc) (llm.AssetExtractionOutput, llm.Usage, error) {
	f.extractCalls.Add(1)
	if admit != nil {
		if err := admit(ctx); err != nil {
			return llm.AssetExtractionOutput{}, llm.Usage{}, err
		}
	}
	if f.extractFn != nil {
		return f.extractFn(ctx, in, maxOut, admit)
	}
	return llm.AssetExtractionOutput{}, llm.Usage{InputTokens: 100, OutputTokens: 20, Calls: 1, WallTimeUS: 1000}, nil
}
func (f *fakeSemanticClient) ReconcileAssets(ctx context.Context, in llm.AssetReconcileInput, maxOut uint64, admit llm.AdmissionFunc) (llm.AssetReconcileOutput, llm.Usage, error) {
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
func (f *fakeSemanticClient) DistillProcedures(context.Context, llm.ProcedureDistillInput, uint64, llm.AdmissionFunc) (llm.ProcedureDistillOutput, llm.Usage, error) {
	return llm.ProcedureDistillOutput{}, llm.Usage{}, errors.New("unexpected call")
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

func openTestStore(t *testing.T, opts ...store.Option) *store.Store {
	t.Helper()
	st, err := store.Open(filepath.Join(t.TempDir(), "data"), opts...)
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })
	return st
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

func boolPtr(b bool) *bool    { return &b }
func strPtr(s string) *string { return &s }
func u8Ptr(v uint8) *uint8    { return &v }

func makeClosedEpisode(repo *model.RepositoryID, digestIDs ...model.SemanticDigestID) model.WorkEpisode {
	refs := make(codec.NonNilSlice[string], 0, len(digestIDs))
	for _, id := range digestIDs {
		refs = append(refs, id.String())
	}
	return model.WorkEpisode{
		EpisodeID:            model.NewWorkEpisodeID(),
		RevisionID:           model.NewRevisionID(),
		RevisionGeneration:   1,
		TaskID:               model.NewTaskID(),
		WorkstreamID:         model.NewWorkstreamID(),
		RepositoryInstanceID: repo,
		PhaseContract: model.PhaseContract{
			LocalGoal:               "Resolve SQLite lock ordering deadlock",
			PhaseKind:               model.PhaseVerify,
			PhaseLabel:              "Fix lock ordering",
			PrimaryTargets:          codec.NonNilSlice[string]{"internal/store/store.go"},
			EntryConditions:         codec.NonNilSlice[string]{},
			AcceptanceBoundary:      "tests pass",
			ExpectedStateTransition: "deadlock resolved",
		},
		LifecycleStatus:                model.EpisodeClosed,
		BoundaryStatus:                 model.BoundaryConfirmed,
		SourceWatermark:                10,
		SemanticWatermark:              10,
		ConfirmationWatermark:          10,
		CaptureWatermark:               10,
		SessionIDs:                     codec.NonNilSlice[string]{"sess-1"},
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
		SemanticDigestRefs:             refs,
		SourceObservationRefs:          codec.NonNilSlice[model.SourceObservationID]{},
	}
}

func makeDigest(
	ep model.WorkEpisode,
	schemaVersion uint32,
	score *uint8,
	hasExp, hasCorr *bool,
	obsRefs []string,
	cands []model.SemanticCandidate,
) model.SemanticDigest {
	epID := ep.EpisodeID
	epRev := ep.RevisionID
	taskID := ep.TaskID
	wm := ep.SourceWatermark
	conf := ep.ConfirmationWatermark
	d := model.SemanticDigest{
		SemanticDigestID:             model.NewSemanticDigestID(),
		EpisodeID:                    &epID,
		EpisodeRevisionID:            &epRev,
		TaskID:                       &taskID,
		RepositoryID:                 ep.RepositoryInstanceID,
		WorktreeID:                   ep.WorktreeInstanceID,
		FromWatermark:                0,
		ToWatermark:                  wm,
		EpisodeSourceWatermark:       &wm,
		EpisodeConfirmationWatermark: &conf,
		Trigger:                      model.DigestTriggerEpisodeFinal,
		SelectedDirectRefs:           codec.NonNilSlice[string](obsRefs),
		Application: model.SemanticDigestApplication{
			ProgressDelta:     codec.NonNilSlice[model.SemanticStructuredDelta]{},
			DecisionDelta:     codec.NonNilSlice[model.SemanticStructuredDelta]{{Label: "lock_order", Value: "Acquire fence before readerSem"}},
			FailedRoutes:      codec.NonNilSlice[model.SemanticStructuredDelta]{},
			ResolvedItems:     codec.NonNilSlice[model.SemanticStructuredDelta]{},
			OpenLoops:         codec.NonNilSlice[model.SemanticStructuredDelta]{},
			OutcomeDelta:      codec.NonNilSlice[model.SemanticStructuredDelta]{},
			Omissions:         codec.NonNilSlice[model.SemanticOmission]{},
			Candidates:        codec.NonNilSlice[model.SemanticCandidate](cands),
			Completeness:      model.CompletenessComplete,
			Approach:          strPtr("1. Enforced strict lock hierarchy fence -> writerMu -> readerSem."),
			KeyInsight:        strPtr("Acquiring fence.RLock before readerSem eliminates backup deadlock."),
			OutcomeScore:      score,
			HasExploration:    hasExp,
			HasUserCorrection: hasCorr,
		},
		ModelID:             "test-model",
		PromptHash:          [32]byte{1},
		SchemaVersion:       schemaVersion,
		AlgorithmRevision:   llm.JobKindSemanticSynthesis,
		EffectiveConfigHash: [32]byte{2},
		Status:              model.DigestStatusLLMEnriched,
		CreatedAtUS:         1_796_469_600_000_000,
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
		Kind:                    kind,
		EpistemicStatus:         ep,
		Value:                   model.AtomValue{Subject: subject, Predicate: "requires", Text: text, Qualifiers: codec.NonNilSlice[model.SemanticQualifier]{}, CriticalRevisionRefs: codec.NonNilSlice[model.RevisionID]{}},
		Scope:                   model.RepositoryScope(repo),
		ApplicabilityExpr:       model.ApplicabilityAlways(),
		ValidityInterval:        model.ValidityInterval{ValidFromUS: 2_000},
		Provenance:              codec.NonNilSlice[model.AtomProvenance]{model.ProvenanceLlmDerived},
		SourceObservationRefs:   codec.NonNilSlice[model.SourceObservationID]{},
		EvidenceRefs:            codec.NonNilSlice[string](obsRefs),
		SupersedesRevisionRefs:  codec.NonNilSlice[model.RevisionID]{},
		SupportsRevisionRefs:    codec.NonNilSlice[model.RevisionID]{},
		ContradictsRevisionRefs: codec.NonNilSlice[model.RevisionID]{},
	}
}

func seedEpisodeAndDigest(t *testing.T, tx *store.Tx, ep model.WorkEpisode, digest model.SemanticDigest) {
	t.Helper()
	ep.SemanticDigestRefs = codec.NonNilSlice[string]{digest.SemanticDigestID.String()}
	epJSON, err := codec.MarshalCanonical(ep)
	if err != nil {
		t.Fatal(err)
	}
	digJSON, err := codec.MarshalCanonical(digest)
	if err != nil {
		t.Fatal(err)
	}
	var repoStr *string
	if ep.RepositoryInstanceID != nil {
		s := ep.RepositoryInstanceID.String()
		repoStr = &s
	}
	if err := tx.UpsertWorkEpisode(store.WorkEpisode{
		RevisionID:        ep.RevisionID.String(),
		EpisodeID:         ep.EpisodeID.String(),
		IsCurrent:         true,
		TaskID:            ep.TaskID.String(),
		WorkstreamID:      ep.WorkstreamID.String(),
		RepositoryID:      repoStr,
		LifecycleStatus:   string(ep.LifecycleStatus),
		BoundaryStatus:    string(ep.BoundaryStatus),
		SourceWatermark:   int64(ep.SourceWatermark),
		SemanticWatermark: int64(ep.SemanticWatermark),
		OccurredAtUS:      digest.CreatedAtUS,
		IngestedAtUS:      digest.CreatedAtUS,
		PayloadJSON:       string(epJSON),
	}); err != nil {
		t.Fatal(err)
	}
	epIDStr := ep.EpisodeID.String()
	taskStr := ep.TaskID.String()
	if err := tx.UpsertSemanticDigest(store.SemanticDigest{
		SemanticDigestID: digest.SemanticDigestID.String(),
		EpisodeID:        &epIDStr,
		Status:           string(digest.Status),
		TriggerKind:      string(digest.Trigger),
		FromWatermark:    int64(digest.FromWatermark),
		ToWatermark:      int64(digest.ToWatermark),
		RepositoryID:     repoStr,
		TaskID:           &taskStr,
		CreatedAtUS:      digest.CreatedAtUS,
		OccurredAtUS:     digest.CreatedAtUS,
		IngestedAtUS:     digest.CreatedAtUS,
		PayloadJSON:      string(digJSON),
	}); err != nil {
		t.Fatal(err)
	}
}

func seedSourceSurface(t *testing.T, tx *store.Tx, obsID model.SourceObservationID, recID model.SourceReceiptID, repoID model.RepositoryID, eventTimeUS int64, text string, suppHash *string) {
	t.Helper()
	span, err := model.DeriveEvidenceSpanHash(obsID, 1, text)
	if err != nil {
		t.Fatal(err)
	}
	spanHex := hex.EncodeToString(span[:])
	surf := model.EvidenceSurface{
		SourceObservationRef:    obsID,
		CanonicalizationVersion: 1,
		ProjectionGeneration:    1,
		ContentTrust:            model.ContentTrustUserStatement,
		InstructionAuthority:    model.InstructionAuthorityNone,
		SourceSequence:          1,
		CaptureCompleteness:     model.CaptureCompletenessComplete,
		EventTimeUS:             eventTimeUS,
		RecordedAtUS:            eventTimeUS,
		SpanHash:                spanHex,
		ProtectedText:           text,
	}
	surfBytes, err := codec.MarshalCanonical(surf)
	if err != nil {
		t.Fatal(err)
	}
	surfJSON := string(surfBytes)
	repoStr := repoID.String()
	if err := tx.UpsertSourceRecord(store.SourceRecord{
		SourceObservationID:  obsID.String(),
		SourceReceiptID:      recID.String(),
		SourceInstanceID:     "si-1",
		SourceRevision:       "rev-1",
		SourceRecordIdentity: obsID.String(),
		SourceSessionRef:     "sess-1",
		SourceKind:           "codex_session_jsonl",
		ObservationRole:      "message",
		ArchiveMode:          "external_indexed",
		SourceSequence:       1,
		CasRef:               "cas:0000000000000000000000000000000000000000000000000000000000000001",
		ProtectedLength:      int64(len(text)),
		OriginalLength:       int64(len(text)),
		EventTimeUS:          eventTimeUS,
		RecordedAtUS:         eventTimeUS,
		RepositoryID:         &repoStr,
		SurfaceText:          &text,
		SurfaceSpanHash:      &spanHex,
		SuppressionRefHash:   suppHash,
		ReceiptJSON:          `{}`,
		ObservationJSON:      `{}`,
		SurfaceJSON:          &surfJSON,
	}); err != nil {
		t.Fatal(err)
	}
}

func seedActiveAtom(t *testing.T, tx *store.Tx, repoID model.RepositoryID, kind model.AtomKind, subject, text string, createdAtUS int64, obsRefs ...model.SourceObservationID) model.Atom {
	return seedActiveAtomWithPredicate(t, tx, repoID, kind, subject, "requires", text, createdAtUS, obsRefs...)
}

func seedActiveAtomWithPredicate(t *testing.T, tx *store.Tx, repoID model.RepositoryID, kind model.AtomKind, subject, predicate, text string, createdAtUS int64, obsRefs ...model.SourceObservationID) model.Atom {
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
		AtomID:                  model.NewAtomID(),
		RevisionID:              model.NewRevisionID(),
		Kind:                    kind,
		EpistemicStatus:         epStatus,
		LifecycleStatus:         model.AtomLifecycleActive,
		Authority:               model.AuthorityAgentInferred,
		Value:                   model.AtomValue{Subject: subject, Predicate: predicate, Text: text, Qualifiers: codec.NonNilSlice[model.SemanticQualifier]{}, CriticalRevisionRefs: codec.NonNilSlice[model.RevisionID]{}},
		Scope:                   model.RepositoryScope(repoID),
		ConditionIRVersion:      1,
		ApplicabilityExpr:       model.ApplicabilityAlways(),
		ValidityInterval:        model.ValidityInterval{ValidFromUS: createdAtUS},
		Provenance:              codec.NonNilSlice[model.AtomProvenance]{model.ProvenanceLlmDerived},
		SourceObservationRefs:   codec.NonNilSlice[model.SourceObservationID](obsRefs),
		EvidenceRefs:            evRefs,
		SupersedesRevisionRefs:  codec.NonNilSlice[model.RevisionID]{},
		SupportsRevisionRefs:    codec.NonNilSlice[model.RevisionID]{},
		ContradictsRevisionRefs: codec.NonNilSlice[model.RevisionID]{},
		CreatedAtUS:             createdAtUS,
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
		RevisionID:      atom.RevisionID.String(),
		AtomID:          atom.AtomID.String(),
		IsCurrent:       true,
		Kind:            string(atom.Kind),
		ScopeKind:       string(atom.Scope.Kind),
		RepositoryID:    &repoStr,
		LifecycleStatus: string(atom.LifecycleStatus),
		EpistemicStatus: string(atom.EpistemicStatus),
		Authority:       string(atom.Authority),
		Subject:         atom.Value.Subject,
		Predicate:       atom.Value.Predicate,
		Text:            atom.Value.Text,
		CreatedAtUS:     createdAtUS,
		OccurredAtUS:    createdAtUS,
		IngestedAtUS:    createdAtUS,
		PayloadJSON:     string(payloadBytes),
	}); err != nil {
		t.Fatal(err)
	}
	return atom
}

// --- Tests ---

// Regression test for Commit 24281f95: single-hop v2 digests with NO Atom candidates
// MUST NOT enter asset_extraction_v1, yet MUST still satisfy DigestHasDistillationSignal!
func TestDecoupledEligibility24281f95AndV1Fallback(t *testing.T) {
	repo := model.NewRepositoryID()
	ep := makeClosedEpisode(&repo)
	epNoRepo := makeClosedEpisode(nil)
	obs := makeObsID(0x01).String()

	// CRITICAL 24281f95 case: v2 single-hop digest with exploration=true, rich approach, and ZERO Atom candidates.
	v2NoAtoms := makeDigest(ep, model.SingleHopSchemaVersion, u8Ptr(88), boolPtr(true), boolPtr(false), []string{obs}, nil)
	if extract.DigestEligibleForAtomReconcile(v2NoAtoms, ep) {
		t.Fatal("v2 digest with 0 Atom candidates must NOT be eligible for atom reconcile")
	}
	if !extract.DigestHasDistillationSignal(v2NoAtoms, ep) {
		t.Fatal("24281f95 regression: v2 digest with 0 Atom candidates but has_exploration=true MUST pass DigestHasDistillationSignal")
	}

	// v2 digest WITH AtomProposal::Create candidate and has_exploration=false, has_user_correction=false:
	// MUST enter atom reconcile, while NOT having distillation signal.
	draft := makeAtomDraft(repo, model.AtomKindConstraint, "EverTrace SQLite sync", "EverTrace store must preserve PRAGMA synchronous=FULL.", obs)
	v2WithAtom := makeDigest(ep, model.SingleHopSchemaVersion, u8Ptr(90), boolPtr(false), boolPtr(false), []string{obs}, []model.SemanticCandidate{{
		Kind:        model.CandidateKindAtomProposal,
		AtomPayload: &model.AtomProposalPayload{Operation: model.ProposalOpCreate, Draft: &draft},
	}})
	if !extract.DigestEligibleForAtomReconcile(v2WithAtom, ep) {
		t.Fatal("v2 digest with AtomProposal::Create must be eligible for atom reconcile")
	}
	if extract.DigestHasDistillationSignal(v2WithAtom, ep) {
		t.Fatal("digest with has_exploration=false and has_user_correction=false must not pass distillation signal")
	}

	// Legacy v1 digests reuse DigestHasDistillationSignal for both predicates.
	v1Routine := makeDigest(ep, 1, u8Ptr(90), boolPtr(false), boolPtr(false), []string{obs}, nil)
	if extract.DigestEligibleForAtomReconcile(v1Routine, ep) || extract.DigestHasDistillationSignal(v1Routine, ep) {
		t.Fatal("routine v1 digest with no signal must be rejected")
	}
	v1NoRepo := makeDigest(epNoRepo, 1, u8Ptr(90), boolPtr(true), boolPtr(false), []string{obs}, nil)
	if extract.DigestEligibleForAtomReconcile(v1NoRepo, epNoRepo) || extract.DigestHasDistillationSignal(v1NoRepo, epNoRepo) {
		t.Fatal("episode without repository_id must be rejected")
	}
	v1FallbackSignals := makeDigest(ep, 1, u8Ptr(40), nil, nil, []string{obs}, nil)
	if !extract.DigestEligibleForAtomReconcile(v1FallbackSignals, ep) || !extract.DigestHasDistillationSignal(v1FallbackSignals, ep) {
		t.Fatal("legacy v1 digest with nil flags and non-empty decision_delta must pass fallback signal gate")
	}
}

func TestNormalizeAtomAndClosedConstraintIRWhitelist(t *testing.T) {
	val := model.AtomValue{
		Text:      "line1\nline2\tvalue",
		Subject:   "EverTrace\nStore",
		Predicate: "requires",
		Object:    strPtr("   "),
		Qualifiers: codec.NonNilSlice[model.SemanticQualifier]{
			{Name: "zeta", Value: "2"},
			{Name: "alpha", Value: "1"},
			{Name: "alpha", Value: "1"},
			{Name: "   ", Value: "empty"},
		},
	}
	textguard.NormalizeAtomValue(&val)
	if err := val.Validate(); err != nil {
		t.Fatalf("normalized AtomValue invalid: %v", err)
	}
	if val.Object != nil {
		t.Fatalf("whitespace object should become nil, got %q", *val.Object)
	}
	if len(val.Qualifiers) != 2 || val.Qualifiers[0].Name != "alpha" || val.Qualifiers[1].Name != "zeta" {
		t.Fatalf("unexpected normalized qualifiers: %+v", val.Qualifiers)
	}

	// Closed phase_kind In constraint survives after sort+dedup.
	validExpr := model.ConstraintIn(model.FieldPhaseKind,
		model.TextValue("verify"), model.TextValue("diagnose"), model.TextValue("verify"))
	kept := model.SanitizeLLMApplicability(model.ApplicabilityConstraint(validExpr))
	if kept.Kind != model.ApplicabilityKindConstraint || len(kept.Constraint.Values) != 2 {
		t.Fatalf("expected valid closed phase_kind constraint to survive, got %+v", kept)
	}

	// Fabricated or non-closed fields downgrade to Always.
	for _, bad := range []model.ConstraintExpr{
		model.ConstraintEq(model.FieldOperationKind, model.TextValue("job_retirement")),
		model.ConstraintEq(model.FieldToolchain, model.TextValue("git")),
		model.ConstraintEq(model.FieldPhaseKind, model.TextValue("invented_phase")),
	} {
		got := model.SanitizeLLMApplicability(model.ApplicabilityConstraint(bad))
		if got.Kind != model.ApplicabilityKindAlways {
			t.Fatalf("expected fabricated constraint %+v to downgrade to Always, got %+v", bad, got)
		}
	}

	// Procedure draft sanitization.
	procDraft := model.ProcedureDraft{
		Scope:              model.RepositoryScope(model.NewRepositoryID()),
		Title:              "Local\ndaemon deploy",
		Summary:            "Use when deploying local evertraced.",
		Kind:               model.ProcedureKindWorkflow,
		When:               model.ProcedureWhen{Stage: "deliver", Goals: codec.NonNilSlice[string]{"deploy"}},
		ConditionIRVersion: 1,
		ApplicabilityExpr:  model.ConstraintEq(model.FieldProjectFamily, model.TextValue("EverTrace")),
		AvoidExpr:          model.ConstraintEq(model.FieldOperationKind, model.TextValue("one-off")),
		CompletionExpr:     model.ConstraintEq(model.FieldVerifierState, model.TextValue("passing")),
		Actions: model.ProcedureActions{
			Stages: codec.NonNilSlice[string]{"go build ./cmd/evertraced"},
			Branches: codec.NonNilSlice[model.ProcedureBranch]{
				{Label: "Failed", Condition: model.ConstraintEq(model.FieldVerifierState, model.TextValue("failed")), Stages: codec.NonNilSlice[string]{"inspect logs"}},
				{Label: "BadField", Condition: model.ConstraintEq(model.FieldArtifactKind, model.TextValue("binary")), Stages: codec.NonNilSlice[string]{"restart"}},
			},
		},
		Done:         model.ProcedureDone{Success: codec.NonNilSlice[string]{"healthy"}, Abort: codec.NonNilSlice[string]{"failed"}, Verify: codec.NonNilSlice[string]{"doctor"}},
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

	cited := extract.SelectSupportingRefs(digest, []string{obsList[12], "obs:invalid", obsList[2]})
	if len(cited) != 2 || cited[0] != obsList[2] || cited[1] != obsList[12] {
		t.Fatalf("expected valid sorted cited refs, got %v", cited)
	}

	fromDelta := extract.SelectSupportingRefs(digest, nil)
	if len(fromDelta) != 2 || fromDelta[0] != obsList[5] || fromDelta[1] != obsList[8] {
		t.Fatalf("expected delta refs fallback, got %v", fromDelta)
	}

	digest.Application.DecisionDelta[0].DirectRefs = nil
	fallback := extract.SelectSupportingRefs(digest, nil)
	if len(fallback) != extract.FallbackDirectRefs {
		t.Fatalf("expected fallback cap %d, got %d", extract.FallbackDirectRefs, len(fallback))
	}
}

func TestLoadGroundedObsSnippetsScopeOrderCapAndSuppression(t *testing.T) {
	st := openTestStore(t)
	repoA := model.NewRepositoryID()
	repoB := model.NewRepositoryID()
	obs1 := makeObsID(0x11)
	obs2 := makeObsID(0x22)
	obs3 := makeObsID(0x33)
	obsOtherRepo := makeObsID(0x44)
	obsSuppressed := makeObsID(0x55)
	rec1 := makeReceiptID(0x11)
	suppHash := strings.Repeat("c", 64)
	longText := strings.Repeat("anchor_token_", 40) // > 320 bytes

	if err := st.WithWriteTx(context.Background(), func(tx *store.Tx) error {
		seedSourceSurface(t, tx, obs1, rec1, repoA, 1000, longText, nil)
		seedSourceSurface(t, tx, obs2, makeReceiptID(0x22), repoA, 2000, "Second user correction\nwith newline", nil)
		seedSourceSurface(t, tx, obs3, makeReceiptID(0x33), repoA, 3000, "Third snippet should be capped", nil)
		seedSourceSurface(t, tx, obsOtherRepo, makeReceiptID(0x44), repoB, 4000, "Other repo confidential text", nil)
		seedSourceSurface(t, tx, obsSuppressed, makeReceiptID(0x55), repoA, 5000, "Forgotten suppressed snippet", &suppHash)

		// Forget a dummy atom to record suppHash in suppression_hashes.
		_, err := tx.ForgetObject(store.ForgetObjectRequest{
			TargetKind:                    "atom",
			TargetID:                      model.NewAtomID().String(),
			CandidateSuppressionRefHashes: []string{suppHash},
			RecordedAtUS:                  6000,
			Guards: model.ObjectDeletionGuards{
				SemanticKindHash:          strings.Repeat("1", 64),
				CanonicalPayloadHash:      strings.Repeat("2", 64),
				ScopeIdentityHash:         strings.Repeat("3", 64),
				SourceDerivationGuardHash: strings.Repeat("4", 64),
			},
		})
		return err
	}); err != nil {
		t.Fatal(err)
	}

	if err := st.WithReadTx(context.Background(), func(rx *store.ReadTx) error {
		// Pass suppressed, other repo, obs2, src:rec1 (resolves to obs1), obs3 -> expect [obs2, obs1] only!
		ordered := []string{obsSuppressed.String(), obsOtherRepo.String(), obs2.String(), rec1.String(), obs3.String()}
		snips, err := extract.LoadGroundedObsSnippets(rx, ordered, repoA, extract.MaxCandidateEvidenceSnippets, extract.MaxCandidateSnippetBytes)
		if err != nil {
			return err
		}
		if len(snips) != 2 {
			t.Fatalf("expected 2 snippets (max cap), got %d: %+v", len(snips), snips)
		}
		if snips[0].ObsRef != obs2.String() || snips[0].Text != "Second user correction with newline" {
			t.Fatalf("unexpected snippet[0]: %+v", snips[0])
		}
		if snips[1].ObsRef != obs1.String() || len(snips[1].Text) > extract.MaxCandidateSnippetBytes {
			t.Fatalf("snippet[1] failed receipt resolve or 320B cap: len=%d %+v", len(snips[1].Text), snips[1])
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}

func TestHybridRankingTop8AndZeroLexicalSemanticRecall(t *testing.T) {
	repo := model.NewRepositoryID()
	obs := makeObsID(0x01).String()

	makeCand := func(id, text string, createdAt int64) extract.CandidateEntry {
		return extract.CandidateEntry{
			CandidateID: id,
			Source:      "active_atom",
			AssetKind:   "atom",
			Kind:        "fact",
			Title:       id,
			Text:        text,
			CreatedAtUS: createdAt,
			Features:    textguard.FeatureSet(text),
		}
	}

	// 1. Zero-lexical-overlap cross-lingual recall via semantic rank when pool > SmallSameKindPool (12).
	pool := make([]extract.CandidateEntry, 0, 15)
	for i := 0; i < 14; i++ {
		pool = append(pool, makeCand(fmt.Sprintf("noise-%02d", i), fmt.Sprintf("unrelated hardware sensor calibration %d", i), int64(100+i)))
	}
	pool = append(pool, makeCand("cn-oom", "内存溢出导致工作进程被内核强行终止", 500))

	draft := extract.PreparedDraft{
		Draft:      makeAtomDraft(repo, model.AtomKindFact, "OOM crash", "Out of memory kills worker process", obs),
		SourceRefs: []string{obs},
	}
	if got := extract.RankCandidates(draft, pool, nil); len(got) != 0 {
		t.Fatalf("expected 0 lexical candidates without semantic ranks, got %d", len(got))
	}
	hybrid := extract.RankCandidates(draft, pool, map[string]int{"cn-oom": 0})
	if len(hybrid) != 1 || hybrid[0].CandidateID != "cn-oom" {
		t.Fatalf("expected hybrid ranker to recall zero-lexical cn-oom candidate, got %+v", hybrid)
	}

	// 2. Top-8 truncation with deterministic (score DESC, created_at_us DESC, candidate_id ASC) ordering.
	matchPool := make([]extract.CandidateEntry, 0, 12)
	for i := 0; i < 12; i++ {
		matchPool = append(matchPool, makeCand(fmt.Sprintf("cand-%02d", i), "Out of memory kills worker process OOM crash", int64(1000+i)))
	}
	top := extract.RankCandidates(draft, matchPool, nil)
	if len(top) != extract.MaxReconcileCandidates {
		t.Fatalf("expected Top %d candidates, got %d", extract.MaxReconcileCandidates, len(top))
	}
	if top[0].CandidateID != "cand-11" || top[7].CandidateID != "cand-04" {
		t.Fatalf("unexpected Top-8 tie-break ordering: first=%s last=%s", top[0].CandidateID, top[7].CandidateID)
	}
}

func TestReconcileGuardsTimeNormativeAnchorDeferredWakeAndCorroboration(t *testing.T) {
	st := openTestStore(t)
	repo := model.NewRepositoryID()
	obs1 := makeObsID(0x01)
	obs2 := makeObsID(0x02)
	obs3 := makeObsID(0x03)
	digOld := model.NewSemanticDigestID()
	digNew := model.NewSemanticDigestID()

	// Seed a Deferred normative Decision proposal (created at 5_000) and an Active Fact atom (created at 5_000)
	// plus an Active normative Constraint atom (created at 5_000).
	var deferredProp model.RevisionProposal
	var activeFact model.Atom
	var activeNorm model.Atom
	if err := st.WithWriteTx(context.Background(), func(tx *store.Tx) error {
		d := makeAtomDraft(repo, model.AtomKindDecision, "EverTrace negative sampling",
			"EverTrace internal/pipeline/extract requires blind_review before admitting HTTP 429 rows", obs1.String())
		revAt := int64(5_000)
		deferredProp = model.RevisionProposal{
			ProposalID:         model.NewRevisionProposalID(),
			ProposalRevisionID: model.NewRevisionID(),
			TargetKind:         model.ProposalTargetAtom,
			Operation:          model.ProposalOpCreate,
			Payload:            model.ProposalPayload{Kind: model.ProposalTargetAtom, Atom: &model.AtomProposalPayload{Operation: model.ProposalOpCreate, Draft: &d}},
			EvidenceRefs:       codec.NonNilSlice[string]{digOld.String()},
			SourceCohortRefs:   codec.NonNilSlice[string]{obs1.String()},
			Eligibility:        model.EligibilityManualRequired,
			Status:             model.ProposalStatusDeferred,
			WaitingOn:          codec.NonNilSlice[model.ProposalWaitingOn]{model.WaitingOnNewEvidence},
			CreatedBy:          model.ProposalCreatedByAgent,
			CreatedAtUS:        5_000,
			ReviewedAtUS:       &revAt,
		}
		if err := deferredProp.Seal(); err != nil {
			return err
		}
		row, err := extract.StoreProposalFromModel(deferredProp, 5_000)
		if err != nil {
			return err
		}
		if err := tx.UpsertProposal(row); err != nil {
			return err
		}

		activeFact = seedActiveAtom(t, tx, repo, model.AtomKindFact, "EverTrace scheduler reload",
			"Config reload in internal/scheduler/tick.go retires jobs on HTTP 429", 5_000, obs1)
		activeNorm = seedActiveAtom(t, tx, repo, model.AtomKindConstraint, "EverTrace WAL sync",
			"EverTrace internal/store/schema.go enforces PRAGMA synchronous=2", 5_000, obs1)
		return nil
	}); err != nil {
		t.Fatal(err)
	}

	// Helper to build offered candidates.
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

	// 1. Hard episode_time_us < target.created_at_us blocks BOTH update and deprecate!
	if err := st.WithWriteTx(context.Background(), func(tx *store.Tx) error {
		da, _ := extract.LoadDeletionAdmission(tx, []string{obs2.String()})
		em := extract.NewProposalEmitter(tx, da, 6_000, extract.Kind, []string{digNew.String()})
		drafts := []extract.PreparedDraft{
			{Draft: makeAtomDraft(repo, model.AtomKindDecision, "EverTrace negative sampling", "Updated rule in internal/pipeline/extract for HTTP 503", obs2.String()), SourceRefs: []string{obs2.String()}},
			{Draft: makeAtomDraft(repo, model.AtomKindFact, "EverTrace scheduler reload", "Refuted old reload claim in internal/scheduler/tick.go", obs2.String()), SourceRefs: []string{obs2.String()}},
		}
		offered := [][]extract.RankedCandidate{
			{findCand(deferredProp.ProposalID.String())},
			{findCand(activeFact.AtomID.String())},
		}
		ops := []llm.AssetReconcileOp{
			{DraftIdx: 0, Action: llm.ReconcileActionUpdate, TargetID: strPtr(deferredProp.ProposalID.String())},
			{DraftIdx: 1, Action: llm.ReconcileActionDeprecate, TargetID: strPtr(activeFact.AtomID.String()), Reason: strPtr("obsolete")},
		}
		res, err := extract.ApplyReconcilePlan(em, drafts, offered, ops, false, 3_000 /* older than 5_000! */)
		if err != nil {
			return err
		}
		if res.AppliedCount != 0 {
			t.Fatalf("expected 0 mutations when episode_time_us < created_at_us, got %d", res.AppliedCount)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}

	// 2. Normative downgrade forbidden (Constraint/Decision CANNOT be updated by Fact) AND
	//    textguard.AtomRefineStripsAllAnchors blocks anchor-stripping update!
	if err := st.WithWriteTx(context.Background(), func(tx *store.Tx) error {
		da, _ := extract.LoadDeletionAdmission(tx, []string{obs2.String()})
		em := extract.NewProposalEmitter(tx, da, 6_000, extract.Kind, []string{digNew.String()})
		drafts := []extract.PreparedDraft{
			// Normative downgrade attempt on active Constraint atom.
			{Draft: makeAtomDraft(repo, model.AtomKindFact, "EverTrace WAL sync", "EverTrace internal/store/schema.go uses synchronous=2", obs2.String()), SourceRefs: []string{obs2.String()}},
			// Anchor-stripping update attempt on deferred Decision proposal (strips internal/pipeline/extract, blind_review, 429!).
			{Draft: makeAtomDraft(repo, model.AtomKindDecision, "Review policy", "Always review items carefully before training", obs2.String()), SourceRefs: []string{obs2.String()}},
		}
		offered := [][]extract.RankedCandidate{
			{findCand(activeNorm.AtomID.String())},
			{findCand(deferredProp.ProposalID.String())},
		}
		ops := []llm.AssetReconcileOp{
			{DraftIdx: 0, Action: llm.ReconcileActionUpdate, TargetID: strPtr(activeNorm.AtomID.String())},
			{DraftIdx: 1, Action: llm.ReconcileActionUpdate, TargetID: strPtr(deferredProp.ProposalID.String())},
		}
		res, err := extract.ApplyReconcilePlan(em, drafts, offered, ops, false, 6_000)
		if err != nil {
			return err
		}
		if res.AppliedCount != 0 {
			t.Fatalf("expected normative downgrade & anchor-stripping updates to be blocked, got applied=%d", res.AppliedCount)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}

	// 3. Valid update (429 -> 503 keeping internal/pipeline/extract & blind_review anchors!) wakes Deferred -> Pending,
	//    valid deprecate creates ManualRequired Deprecate proposal, and skip on activeNorm corroborates atom!
	if err := st.WithWriteTx(context.Background(), func(tx *store.Tx) error {
		da, _ := extract.LoadDeletionAdmission(tx, []string{obs2.String(), obs3.String()})
		em := extract.NewProposalEmitter(tx, da, 7_000, extract.Kind, []string{digNew.String()})
		drafts := []extract.PreparedDraft{
			{Draft: makeAtomDraft(repo, model.AtomKindDecision, "EverTrace negative sampling",
				"EverTrace internal/pipeline/extract requires blind_review before admitting HTTP 503 rows", obs2.String()), SourceRefs: []string{obs2.String()}},
			{Draft: makeAtomDraft(repo, model.AtomKindFact, "EverTrace scheduler reload",
				"Reload alone does not retire jobs in internal/scheduler/tick.go; restart required", obs3.String()), SourceRefs: []string{obs3.String()}},
			{Draft: makeAtomDraft(repo, model.AtomKindConstraint, "EverTrace WAL sync duplicate",
				"EverTrace internal/store/schema.go keeps PRAGMA synchronous=2", obs3.String()), SourceRefs: []string{obs3.String()}},
		}
		offered := [][]extract.RankedCandidate{
			{findCand(deferredProp.ProposalID.String())},
			{findCand(activeFact.AtomID.String())},
			{findCand(activeNorm.AtomID.String())},
		}
		ops := []llm.AssetReconcileOp{
			{DraftIdx: 0, Action: llm.ReconcileActionUpdate, TargetID: strPtr(deferredProp.ProposalID.String()),
				MergedValue: &llm.ProviderAtomValue{
					Subject:   "EverTrace negative sampling",
					Predicate: "requires",
					Text:      "EverTrace internal/pipeline/extract requires blind_review before admitting HTTP 503 rows",
				}},
			{DraftIdx: 1, Action: llm.ReconcileActionDeprecate, TargetID: strPtr(activeFact.AtomID.String()), Reason: strPtr("Replaced by restart requirement")},
			{DraftIdx: 2, Action: llm.ReconcileActionSkip, TargetID: strPtr(activeNorm.AtomID.String())},
		}
		res, err := extract.ApplyReconcilePlan(em, drafts, offered, ops, false, 7_000)
		if err != nil {
			return err
		}
		if res.AppliedCount != 2 {
			t.Fatalf("expected 2 applied proposals (wake+update, deprecate), got %d", res.AppliedCount)
		}
		if len(res.CorroboratedProposals) != 1 || res.CorroboratedProposals[0].ProposalID != deferredProp.ProposalID {
			t.Fatalf("expected deferred proposal corroboration, got %+v", res.CorroboratedProposals)
		}
		if len(res.CorroboratedAtoms) != 1 || res.CorroboratedAtoms[0] != activeNorm.AtomID {
			t.Fatalf("expected activeNorm atom corroboration, got %+v", res.CorroboratedAtoms)
		}

		// Verify woken proposal in store: Pending, waiting_on empty, ManualRequired, merged evidence + cohort refs.
		woken, err := extract.LoadCurrentProposal(tx, deferredProp.ProposalID)
		if err != nil || woken == nil {
			t.Fatalf("load woken proposal: %v", err)
		}
		if woken.Status != model.ProposalStatusPending || len(woken.WaitingOn) != 0 || woken.ReviewedAtUS != nil {
			t.Fatalf("deferred proposal was not woken cleanly: status=%s waiting=%v reviewed=%v", woken.Status, woken.WaitingOn, woken.ReviewedAtUS)
		}
		if woken.Eligibility != model.EligibilityManualRequired {
			t.Fatalf("expected ManualRequired, got %s", woken.Eligibility)
		}
		if woken.ParentProposalRevisionID == nil || *woken.ParentProposalRevisionID != deferredProp.ProposalRevisionID {
			t.Fatalf("expected parent lineage preserved")
		}
		if len(woken.EvidenceRefs) != 2 || len(woken.SourceCohortRefs) != 2 {
			t.Fatalf("expected merged evidence/cohort refs, got ev=%v cohort=%v", woken.EvidenceRefs, woken.SourceCohortRefs)
		}
		if !strings.Contains(woken.Payload.Atom.Draft.Value.Text, "HTTP 503") {
			t.Fatalf("expected merged text to contain HTTP 503, got %q", woken.Payload.Atom.Draft.Value.Text)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}

func TestExecuteV2SingleHopHybridVectorRetryableAbortAndSchemaFallback(t *testing.T) {
	vecIdx := vector.NewIndex()
	defer vecIdx.Close()
	st := openTestStore(t, store.WithVectorIndex(vecIdx))

	repo := model.NewRepositoryID()
	obs1 := makeObsID(0xA1)
	obs2 := makeObsID(0xA2)
	cfgHash := [32]byte{0x42}

	cfg := config.DefaultConfig()
	cfg.Llm.Enabled = true
	cfg.Llm.Model = "test-model"
	cfg.Embedding.Enabled = true
	cfg.Embedding.Model = "embed-test"
	cfg.Embedding.Dimensions = 64

	// Seed repo, surface snippets, 14 noise atoms + 1 zero-lexical Chinese atom indexed in SQ8 vector index,
	// plus a closed episode with a single-hop v2 digest containing 2 atom candidates.
	var cnAtom model.Atom
	var ep model.WorkEpisode
	var digest model.SemanticDigest
	if err := st.WithWriteTx(context.Background(), func(tx *store.Tx) error {
		if err := tx.UpsertRepository(store.Repository{
			RepositoryID:       repo.String(),
			RepositoryRevision: 1,
			ObjectFormat:       "sha1",
			CommonDirDev:       1,
			CommonDirIno:       1,
			CurrentPath:        "/workspace/EverTrace",
			RecordedAtUS:       1000,
			PayloadJSON:        `{}`,
		}); err != nil {
			return err
		}
		seedSourceSurface(t, tx, obs1, makeReceiptID(0xA1), repo, 10_000, "Kernel OOM killer terminated evertrace worker at 4GiB RSS", nil)
		seedSourceSurface(t, tx, obs2, makeReceiptID(0xA2), repo, 11_000, "Always enable busy_timeout=2000 on RO SQLite connections", nil)

		for i := 0; i < 14; i++ {
			seedActiveAtomWithPredicate(t, tx, repo, model.AtomKindFact, fmt.Sprintf("Sensor %d", i), "measures", fmt.Sprintf("Unrelated thermal sensor %d readout", i), 2_000, obs1)
		}
		cnAtom = seedActiveAtomWithPredicate(t, tx, repo, model.AtomKindFact, "内存溢出", "导致", "工作进程内存溢出被内核终止", 2_500, obs1)

		// Index cnAtom into search_docs + search_vectors so hybrid SQ8 vector search recalls it!
		repoStr := repo.String()
		srcRef := cnAtom.AtomID.String()
		objKind := "atom_revision"
		cur := "current"
		lc := "active"
		if _, err := tx.UpsertSearchDoc(store.SearchDoc{
			DocID:                cnAtom.RevisionID.String(),
			RowVariant:           "object",
			SourceRef:            &srcRef,
			ObjectKind:           &objKind,
			Currentness:          &cur,
			Lifecycle:            &lc,
			InstructionAuthority: "none",
			RepositoryID:         &repoStr,
			Text:                 cnAtom.Value.Text,
		}); err != nil {
			return err
		}
		vec64 := make([]float32, 64)
		vec64[0] = 1.0
		if err := tx.UpsertVectors("embed-test", 64, []vector.UpsertEntry{{
			DocID:       cnAtom.RevisionID.String(),
			ContentHash: "h-cn-oom",
			ObjectKind:  "atom_revision",
			RepoID:      repoStr,
			Embedding:   vec64,
		}}, 3_000); err != nil {
			return err
		}

		// Create single-hop v2 digest with 2 atom candidates:
		//   [0]: English OOM crash (0 lexical overlap with cnAtom, recalled ONLY via vector!)
		//   [1]: Distinct SQLite busy_timeout constraint
		d0 := makeAtomDraft(repo, model.AtomKindFact, "Worker OOM crash", "Out of memory kills worker process", obs1.String())
		d1 := makeAtomDraft(repo, model.AtomKindConstraint, "EverTrace SQLite RO busy_timeout", "Read-only connections must set PRAGMA busy_timeout=2000", obs2.String())
		ep = makeClosedEpisode(&repo)
		digest = makeDigest(ep, model.SingleHopSchemaVersion, u8Ptr(92), boolPtr(true), boolPtr(false),
			[]string{obs1.String(), obs2.String()},
			[]model.SemanticCandidate{
				{Kind: model.CandidateKindAtomProposal, AtomPayload: &model.AtomProposalPayload{Operation: model.ProposalOpCreate, Draft: &d0}},
				{Kind: model.CandidateKindAtomProposal, AtomPayload: &model.AtomProposalPayload{Operation: model.ProposalOpCreate, Draft: &d1}},
			},
		)
		seedEpisodeAndDigest(t, tx, ep, digest)
		return nil
	}); err != nil {
		t.Fatal(err)
	}

	embClient := &fakeEmbeddingClient{
		model: "embed-test",
		dim:   64,
		fn: func(_ context.Context, texts []string) ([][]float32, error) {
			out := make([][]float32, len(texts))
			for i := range texts {
				v := make([]float32, 64)
				if i == 0 {
					v[0] = 1.0 // matches cnAtom!
				} else {
					v[1] = 1.0 // orthogonal to cnAtom
				}
				out[i] = v
			}
			return out, nil
		},
	}

	// 1. PlanJobs finds exactly 1 job for the v2 digest.
	client := &fakeSemanticClient{}
	svc := extract.NewService(st, client, embClient, vecIdx, fixedClock(20_000))
	jobs, err := svc.PlanJobs(context.Background(), cfg, cfgHash, time.Minute, 4, 20_000)
	if err != nil || len(jobs) != 1 {
		t.Fatalf("PlanJobs: len=%d err=%v", len(jobs), err)
	}
	job := jobs[0]
	if cur, err := svc.IsCurrent(context.Background(), job); err != nil || !cur {
		t.Fatalf("expected job to be current: cur=%v err=%v", cur, err)
	}

	// 2. Retryable error during ReconcileAssets MUST abort writes (ErrBaseConflict) and leave 0 proposals!
	client.reconcileFn = func(context.Context, llm.AssetReconcileInput, uint64, llm.AdmissionFunc) (llm.AssetReconcileOutput, llm.Usage, error) {
		return llm.AssetReconcileOutput{}, llm.Usage{}, llm.ErrTransport
	}
	if _, err := svc.Execute(context.Background(), job, cfg, 20_000, nil); !errors.Is(err, extract.ErrBaseConflict) {
		t.Fatalf("expected ErrBaseConflict on retryable reconcile failure, got %v", err)
	}
	if client.extractCalls.Load() != 0 {
		t.Fatalf("v2 single-hop digest must make 0 ExtractAssets calls, got %d", client.extractCalls.Load())
	}
	// Verify grounded snippet + hybrid vector candidate reached ReconcileAssets prompt!
	if client.lastReconcileIn == nil || len(client.lastReconcileIn.Groups) != 1 {
		t.Fatalf("expected 1 reconcile group (vector-recalled cnAtom for draft 0), got %+v", client.lastReconcileIn)
	}
	grp0 := client.lastReconcileIn.Groups[0]
	if grp0.Draft.DraftIdx != 0 || len(grp0.Candidates) != 1 || grp0.Candidates[0].CandidateID != cnAtom.AtomID.String() {
		t.Fatalf("expected cnAtom recalled via SQ8 vector search, got %+v", grp0.Candidates)
	}
	if len(grp0.Candidates[0].EvidenceSnippets) != 1 || !strings.Contains(grp0.Candidates[0].EvidenceSnippets[0], "Kernel OOM killer") {
		t.Fatalf("expected grounded 2x320B snippet on candidate, got %+v", grp0.Candidates[0].EvidenceSnippets)
	}
	// Verify ZERO proposals were written after retryable abort!
	if err := st.WithReadTx(context.Background(), func(rx *store.ReadTx) error {
		items, _, err := rx.ListMemories(store.MemoryBrowseQuery{Filter: store.MemoryFilterReferences})
		if err != nil {
			return err
		}
		if len(items) != 0 {
			t.Fatalf("expected 0 proposals written after retryable error, got %d", len(items))
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}

	// 3. Schema error on ReconcileAssets triggers conservative fallback:
	//    draft[0] has top_score = sem_boost(rank=0) = 0.55 >= 0.55 -> SKIP (corroborates cnAtom!)
	//    draft[1] has no offered candidate (score 0.0 < 0.55) -> ADD (1 ManualRequired proposal!)
	client.reconcileFn = func(context.Context, llm.AssetReconcileInput, uint64, llm.AdmissionFunc) (llm.AssetReconcileOutput, llm.Usage, error) {
		return llm.AssetReconcileOutput{}, llm.Usage{}, llm.ErrSchema
	}
	outcome, err := svc.Execute(context.Background(), job, cfg, 21_000, nil)
	if err != nil {
		t.Fatalf("Execute with schema fallback failed: %v", err)
	}
	if outcome.CreatedProposals != 1 {
		t.Fatalf("expected 1 added proposal (draft[0] skipped at 0.55, draft[1] added), got %d", outcome.CreatedProposals)
	}
	if len(outcome.CorroboratedAtoms) != 1 || outcome.CorroboratedAtoms[0] != cnAtom.AtomID {
		t.Fatalf("expected cnAtom corroborated by 0.55 schema fallback skip, got %+v", outcome.CorroboratedAtoms)
	}

	// Verify terminal job succeeded in store and PlanJobs no longer re-plans the digest.
	if err := st.WithReadTx(context.Background(), func(rx *store.ReadTx) error {
		savedJob, err := rx.GetJob(job.JobID)
		if err != nil {
			return err
		}
		if savedJob.State != "succeeded" {
			t.Fatalf("expected job state=succeeded, got %s", savedJob.State)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	nextJobs, err := svc.PlanJobs(context.Background(), cfg, cfgHash, time.Minute, 4, 22_000)
	if err != nil || len(nextJobs) != 0 {
		t.Fatalf("expected 0 jobs after digest already covered, got %d err=%v", len(nextJobs), err)
	}
}

func TestIntraBatchDedupRejectionSuppressionAndDeletionAdmission(t *testing.T) {
	st := openTestStore(t)
	repo := model.NewRepositoryID()
	obs := makeObsID(0x77).String()
	dig := model.NewSemanticDigestID()

	// Test intra-batch >= 0.72 dedup: two nearly identical drafts emit only 1 proposal.
	if err := st.WithWriteTx(context.Background(), func(tx *store.Tx) error {
		da, _ := extract.LoadDeletionAdmission(tx, []string{obs})
		em := extract.NewProposalEmitter(tx, da, 10_000, extract.Kind, []string{dig.String()})
		drafts := []extract.PreparedDraft{
			{Draft: makeAtomDraft(repo, model.AtomKindFact, "EverTrace SQLite lock", "Acquire fence RLock before readerSem permit", obs), SourceRefs: []string{obs}},
			{Draft: makeAtomDraft(repo, model.AtomKindFact, "EverTrace SQLite lock", "Acquire fence RLock before readerSem permit always", obs), SourceRefs: []string{obs}},
		}
		res, err := extract.ApplyReconcilePlan(em, drafts, nil, nil, false, 10_000)
		if err != nil {
			return err
		}
		if res.AppliedCount != 1 {
			t.Fatalf("expected intra-batch >= 0.72 dedup to emit 1 proposal, got %d", res.AppliedCount)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}

	// Test permanent rejected suppression_key blocks re-submission of identical proposal.
	rejectedDraft := makeAtomDraft(repo, model.AtomKindFact, "Rejected rule", "Do not re-propose rejected finding in evertrace", obs)
	if err := st.WithWriteTx(context.Background(), func(tx *store.Tx) error {
		revAt := int64(11_000)
		rej := model.RevisionProposal{
			ProposalID:         model.NewRevisionProposalID(),
			ProposalRevisionID: model.NewRevisionID(),
			TargetKind:         model.ProposalTargetAtom,
			Operation:          model.ProposalOpCreate,
			Payload:            model.ProposalPayload{Kind: model.ProposalTargetAtom, Atom: &model.AtomProposalPayload{Operation: model.ProposalOpCreate, Draft: &rejectedDraft}},
			EvidenceRefs:       codec.NonNilSlice[string]{dig.String()},
			SourceCohortRefs:   codec.NonNilSlice[string]{obs},
			Eligibility:        model.EligibilityManualRequired,
			Status:             model.ProposalStatusRejected,
			WaitingOn:          codec.NonNilSlice[model.ProposalWaitingOn]{},
			CreatedBy:          model.ProposalCreatedByAgent,
			CreatedAtUS:        10_000,
			ReviewedAtUS:       &revAt,
		}
		if err := rej.Seal(); err != nil {
			return err
		}
		row, err := extract.StoreProposalFromModel(rej, 11_000)
		if err != nil {
			return err
		}
		if err := tx.UpsertProposal(row); err != nil {
			return err
		}

		da, _ := extract.LoadDeletionAdmission(tx, []string{obs})
		em := extract.NewProposalEmitter(tx, da, 12_000, extract.Kind, []string{model.NewSemanticDigestID().String()})
		ok, err := em.SubmitProposal(
			[]string{model.NewSemanticDigestID().String()},
			[]string{obs},
			model.ProposalTargetAtom,
			nil, nil,
			model.ProposalOpCreate,
			model.ProposalPayload{Kind: model.ProposalTargetAtom, Atom: &model.AtomProposalPayload{Operation: model.ProposalOpCreate, Draft: &rejectedDraft}},
		)
		if err != nil {
			return err
		}
		if ok {
			t.Fatal("expected rejected suppression_key to block re-submission")
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}

	// Test FixedSuppression via object_deletions blocks forgotten atom payload re-creation,
	// while HistoricalConflict (same kind+scope, different payload) stamps forgotten_object_historical_conflict.
	forgottenDraft := makeAtomDraft(repo, model.AtomKindFailure, "Forgotten secret crash", "Secret endpoint failed with code 502", obs)
	target := model.ObjectDeletionTarget{Kind: model.ProposalTargetAtom, AtomID: model.NewAtomID()}
	guards, err := model.DeriveAtomDeletionGuards(target.AtomID, forgottenDraft.Kind, forgottenDraft.Value, forgottenDraft.Scope, []string{obs})
	if err != nil {
		t.Fatal(err)
	}
	if err := st.WithWriteTx(context.Background(), func(tx *store.Tx) error {
		if _, err := tx.ForgetObject(store.ForgetObjectRequest{
			TargetKind:   "atom",
			TargetID:     target.AtomID.String(),
			Guards:       guards,
			RecordedAtUS: 13_000,
		}); err != nil {
			return err
		}
		da, err := extract.LoadDeletionAdmission(tx, []string{obs})
		if err != nil {
			return err
		}
		em := extract.NewProposalEmitter(tx, da, 14_000, extract.Kind, []string{dig.String()})

		// Exact forgotten payload -> FixedSuppression (blocked!).
		okExact, err := em.SubmitProposal(
			[]string{dig.String()}, []string{obs},
			model.ProposalTargetAtom, nil, nil, model.ProposalOpCreate,
			model.ProposalPayload{Kind: model.ProposalTargetAtom, Atom: &model.AtomProposalPayload{Operation: model.ProposalOpCreate, Draft: &forgottenDraft}},
		)
		if err != nil || okExact {
			t.Fatalf("expected FixedSuppression to block forgotten payload, ok=%v err=%v", okExact, err)
		}

		// Same kind+scope, different payload and different obs -> HistoricalConflict -> ManualRequired + review_reason!
		obsOther := makeObsID(0x88).String()
		otherFailure := makeAtomDraft(repo, model.AtomKindFailure, "New timeout failure", "RPC deadline exceeded in internal/ipc/client.go", obsOther)
		okConflict, err := em.SubmitProposal(
			[]string{dig.String()}, []string{obsOther},
			model.ProposalTargetAtom, nil, nil, model.ProposalOpCreate,
			model.ProposalPayload{Kind: model.ProposalTargetAtom, Atom: &model.AtomProposalPayload{Operation: model.ProposalOpCreate, Draft: &otherFailure}},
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

func TestExecuteConcurrentRaceSafety(t *testing.T) {
	st := openTestStore(t)
	cfgHash := [32]byte{0x99}
	cfg := config.DefaultConfig()
	cfg.Llm.Enabled = true
	cfg.Llm.Model = "test-model"

	repo1 := model.NewRepositoryID()
	repo2 := model.NewRepositoryID()
	obs1 := makeObsID(0xB1).String()
	obs2 := makeObsID(0xB2).String()

	if err := st.WithWriteTx(context.Background(), func(tx *store.Tx) error {
		for idx, repo := range []model.RepositoryID{repo1, repo2} {
			obs := obs1
			if idx == 1 {
				obs = obs2
			}
			d := makeAtomDraft(repo, model.AtomKindFact, fmt.Sprintf("Repo %d invariant", idx), fmt.Sprintf("Durable repo %d architecture invariant", idx), obs)
			ep := makeClosedEpisode(&repo)
			dig := makeDigest(ep, model.SingleHopSchemaVersion, u8Ptr(88), boolPtr(true), boolPtr(false), []string{obs}, []model.SemanticCandidate{{
				Kind:        model.CandidateKindAtomProposal,
				AtomPayload: &model.AtomProposalPayload{Operation: model.ProposalOpCreate, Draft: &d},
			}})
			seedEpisodeAndDigest(t, tx, ep, dig)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}

	client := &fakeSemanticClient{}
	svc := extract.NewService(st, client, nil, nil, fixedClock(30_000))
	jobs, err := svc.PlanJobs(context.Background(), cfg, cfgHash, time.Minute, 4, 30_000)
	if err != nil || len(jobs) != 2 {
		t.Fatalf("expected 2 jobs across 2 repos, got %d err=%v", len(jobs), err)
	}

	var wg sync.WaitGroup
	errs := make(chan error, len(jobs))
	for _, j := range jobs {
		wg.Add(1)
		go func(job store.Job) {
			defer wg.Done()
			out, err := svc.Execute(context.Background(), job, cfg, 31_000, nil)
			if err != nil {
				errs <- err
				return
			}
			if out.CreatedProposals != 1 {
				errs <- fmt.Errorf("expected 1 proposal, got %d", out.CreatedProposals)
			}
		}(j)
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatalf("concurrent Execute failed: %v", err)
	}
}

func TestExecuteLegacyV1AndPendingSkipCorroboration(t *testing.T) {
	st := openTestStore(t)
	repo := model.NewRepositoryID()
	obs1 := makeObsID(0xC1).String()
	obs2 := makeObsID(0xC2).String()
	digOld := model.NewSemanticDigestID()
	cfgHash := [32]byte{0xD1}
	cfg := config.DefaultConfig()
	cfg.Llm.Enabled = true
	cfg.Llm.Model = "test-model"

	var pendingProp model.RevisionProposal
	if err := st.WithWriteTx(context.Background(), func(tx *store.Tx) error {
		d := makeAtomDraft(repo, model.AtomKindFact, "WAL checkpoint interval", "SQLite WAL checkpoints every 1000 pages under go-sqlite3", obs1)
		pendingProp = model.RevisionProposal{
			ProposalID:         model.NewRevisionProposalID(),
			ProposalRevisionID: model.NewRevisionID(),
			TargetKind:         model.ProposalTargetAtom,
			Operation:          model.ProposalOpCreate,
			Payload:            model.ProposalPayload{Kind: model.ProposalTargetAtom, Atom: &model.AtomProposalPayload{Operation: model.ProposalOpCreate, Draft: &d}},
			EvidenceRefs:       codec.NonNilSlice[string]{digOld.String()},
			SourceCohortRefs:   codec.NonNilSlice[string]{obs1},
			Eligibility:        model.EligibilityManualRequired,
			Status:             model.ProposalStatusPending,
			WaitingOn:          codec.NonNilSlice[model.ProposalWaitingOn]{},
			CreatedBy:          model.ProposalCreatedByAgent,
			CreatedAtUS:        5_000,
		}
		if err := pendingProp.Seal(); err != nil {
			return err
		}
		row, err := extract.StoreProposalFromModel(pendingProp, 5_000)
		if err != nil {
			return err
		}
		if err := tx.UpsertProposal(row); err != nil {
			return err
		}

		// Seed legacy v1 digest (schema_version = 1) with signal -> calls ExtractAssets!
		ep := makeClosedEpisode(&repo)
		digV1 := makeDigest(ep, 1, u8Ptr(85), boolPtr(true), boolPtr(false), []string{obs2}, nil)
		seedEpisodeAndDigest(t, tx, ep, digV1)
		return nil
	}); err != nil {
		t.Fatal(err)
	}

	client := &fakeSemanticClient{
		extractFn: func(context.Context, llm.AssetExtractionInput, uint64, llm.AdmissionFunc) (llm.AssetExtractionOutput, llm.Usage, error) {
			return llm.AssetExtractionOutput{
				Atoms: []llm.ProviderExtractedAtom{
					{
						AtomKind:          model.AtomKindFact,
						Value:             llm.ProviderAtomValue{Subject: "WAL checkpoint interval", Predicate: "requires", Text: "SQLite WAL checkpoints every 1000 pages under go-sqlite3"},
						ApplicabilityExpr: model.ApplicabilityAlways(),
						SupportingRefs:    []string{obs2},
					},
					{
						AtomKind:          model.AtomKindConstraint,
						Value:             llm.ProviderAtomValue{Subject: "go-sqlite3 busy timeout", Predicate: "requires", Text: "Set busy_timeout=5000 on SQLite write connections"},
						ApplicabilityExpr: model.ApplicabilityAlways(),
						SupportingRefs:    []string{obs2},
					},
				},
			}, llm.Usage{InputTokens: 120, OutputTokens: 60, Calls: 1, WallTimeUS: 900}, nil
		},
		reconcileFn: func(_ context.Context, _ llm.AssetReconcileInput, _ uint64, _ llm.AdmissionFunc) (llm.AssetReconcileOutput, llm.Usage, error) {
			// Omit draft 0 (high similarity >= 0.72 -> auto-skip corroborates pendingProp!)
			// Explicitly Add draft 1.
			return llm.AssetReconcileOutput{
				Ops: []llm.AssetReconcileOp{
					{DraftIdx: 1, Action: llm.ReconcileActionAdd},
				},
			}, llm.Usage{InputTokens: 90, OutputTokens: 30, Calls: 1, WallTimeUS: 600}, nil
		},
	}

	svc := extract.NewService(st, client, nil, nil, fixedClock(20_000))
	jobs, err := svc.PlanJobs(context.Background(), cfg, cfgHash, time.Minute, 4, 20_000)
	if err != nil || len(jobs) != 1 {
		t.Fatalf("PlanJobs legacy v1: len=%d err=%v", len(jobs), err)
	}
	out, err := svc.Execute(context.Background(), jobs[0], cfg, 21_000, nil)
	if err != nil {
		t.Fatalf("Execute legacy v1: %v", err)
	}
	if client.extractCalls.Load() != 1 || client.reconcileCalls.Load() != 1 {
		t.Fatalf("expected 1 extract + 1 reconcile call on v1 digest, got extract=%d reconcile=%d", client.extractCalls.Load(), client.reconcileCalls.Load())
	}
	if out.CreatedProposals != 2 {
		t.Fatalf("expected 2 applied proposals (1 pending skip corroboration + 1 new Add), got %d", out.CreatedProposals)
	}
	if len(out.CorroboratedProposals) != 1 || out.CorroboratedProposals[0].ProposalID != pendingProp.ProposalID {
		t.Fatalf("expected pendingProp corroborated by >=0.72 omitted-op auto-skip, got %+v", out.CorroboratedProposals)
	}
	if err := st.WithReadTx(context.Background(), func(rx *store.ReadTx) error {
		cur, err := extract.LoadCurrentProposal(rx, pendingProp.ProposalID)
		if err != nil || cur == nil {
			t.Fatalf("load corroborated pending proposal: %v", err)
		}
		if len(cur.EvidenceRefs) != 2 || cur.ReviewReason == nil || *cur.ReviewReason != extract.Kind {
			t.Fatalf("expected merged evidence_refs=2 and review_reason=%s, got ev=%v reason=%v", extract.Kind, cur.EvidenceRefs, cur.ReviewReason)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}

func TestExecute_ContextCancelTimeoutAndStaleAttemptFencing(t *testing.T) {
	setupFixture := func(t *testing.T) (*store.Store, config.Config, [32]byte, store.Job) {
		t.Helper()
		st := openTestStore(t)
		repo := model.NewRepositoryID()
		obs2 := makeObsID(0xE2).String()
		cfgHash := [32]byte{0xE9}
		cfg := config.DefaultConfig()
		cfg.Llm.Enabled = true
		cfg.Llm.Model = "test-model"

		if err := st.WithWriteTx(context.Background(), func(tx *store.Tx) error {
			seedActiveAtomWithPredicate(t, tx, repo, model.AtomKindFact, "retry policy", "requires",
				"Use bounded exponential retry backoff on transient errors", 10_000, makeObsID(0xE1))

			ep := makeClosedEpisode(&repo)
			draft := makeAtomDraft(repo, model.AtomKindFact, "retry policy",
				"Use bounded exponential retry backoff on transient errors in workers", obs2)
			cands := []model.SemanticCandidate{{
				Kind:        model.CandidateKindAtomProposal,
				AtomPayload: &model.AtomProposalPayload{Operation: model.ProposalOpCreate, Draft: &draft},
			}}
			dig := makeDigest(ep, model.SingleHopSchemaVersion, u8Ptr(88), boolPtr(true), boolPtr(false), []string{obs2}, cands)
			seedEpisodeAndDigest(t, tx, ep, dig)
			return nil
		}); err != nil {
			t.Fatal(err)
		}

		svc := extract.NewService(st, &fakeSemanticClient{}, nil, nil, fixedClock(20_000))
		jobs, err := svc.PlanJobs(context.Background(), cfg, cfgHash, time.Minute, 4, 20_000)
		if err != nil || len(jobs) != 1 {
			t.Fatalf("PlanJobs: len=%d err=%v", len(jobs), err)
		}
		return st, cfg, cfgHash, jobs[0]
	}

	t.Run("MidHTTPCancelAndDeadlineExceededNeverWrapIntoBaseConflict", func(t *testing.T) {
		for _, wantErr := range []error{context.Canceled, context.DeadlineExceeded} {
			st, cfg, _, job := setupFixture(t)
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
				reconcileFn: func(ctx context.Context, _ llm.AssetReconcileInput, _ uint64, _ llm.AdmissionFunc) (llm.AssetReconcileOutput, llm.Usage, error) {
					if errors.Is(wantErr, context.Canceled) {
						cancel()
						return llm.AssetReconcileOutput{}, llm.Usage{}, context.Canceled
					}
					<-ctx.Done()
					return llm.AssetReconcileOutput{}, llm.Usage{}, llm.ErrTimeout
				},
			}
			svc := extract.NewService(st, client, nil, nil, fixedClock(20_000))
			_, err := svc.Execute(callCtx, job, cfg, 21_000, nil)
			if !errors.Is(err, wantErr) {
				t.Fatalf("expected %v, got %v", wantErr, err)
			}
			if errors.Is(err, extract.ErrBaseConflict) {
				t.Fatalf("%v must NOT be wrapped into ErrBaseConflict: %v", wantErr, err)
			}
		}
	})

	t.Run("PostHTTPAdmissionCancelReturnsContextCanceled", func(t *testing.T) {
		st, cfg, _, job := setupFixture(t)
		callCtx, cancel := context.WithCancel(context.Background())
		defer cancel()

		client := &fakeSemanticClient{
			reconcileFn: func(_ context.Context, _ llm.AssetReconcileInput, _ uint64, _ llm.AdmissionFunc) (llm.AssetReconcileOutput, llm.Usage, error) {
				cancel()
				return llm.AssetReconcileOutput{Ops: []llm.AssetReconcileOp{{DraftIdx: 0, Action: llm.ReconcileActionAdd}}}, llm.Usage{Calls: 1}, nil
			},
		}
		svc := extract.NewService(st, client, nil, nil, fixedClock(20_000))
		_, err := svc.Execute(callCtx, job, cfg, 21_000, func(ctx context.Context, _ []string) error { return ctx.Err() })
		if !errors.Is(err, context.Canceled) || errors.Is(err, extract.ErrBaseConflict) {
			t.Fatalf("expected raw context.Canceled on post-HTTP admission, got %v", err)
		}
	})

	t.Run("StaleAttemptCannotOverwriteReclaimedLiveJob", func(t *testing.T) {
		st, cfg, _, baseJob := setupFixture(t)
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
			reconcileFn: func(_ context.Context, _ llm.AssetReconcileInput, _ uint64, _ llm.AdmissionFunc) (llm.AssetReconcileOutput, llm.Usage, error) {
				if err := st.WithWriteTx(context.Background(), func(tx *store.Tx) error {
					return tx.UpsertJob(liveWorkerB)
				}); err != nil {
					t.Errorf("seed liveWorkerB: %v", err)
				}
				return llm.AssetReconcileOutput{
					Ops: []llm.AssetReconcileOp{{DraftIdx: 0, Action: llm.ReconcileActionAdd}},
				}, llm.Usage{InputTokens: 80, OutputTokens: 20, Calls: 1}, nil
			},
		}
		svc := extract.NewService(st, client, nil, nil, fixedClock(20_000))
		_, err := svc.Execute(context.Background(), workerA, cfg, 21_000, nil)
		if !errors.Is(err, extract.ErrBaseConflict) {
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
