//go:build linux

package procedures_and_semantics_test

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"testing"
	"time"

	"evertrace/internal/codec"
	"evertrace/internal/config"
	"evertrace/internal/dream"
	"evertrace/internal/forgetting"
	"evertrace/internal/llm"
	"evertrace/internal/model"
	"evertrace/internal/procedure"
	"evertrace/internal/store"
	"evertrace/internal/testkit"
)

func TestMain(m *testing.M) {
	code := m.Run()
	testkit.CleanupBinaries()
	os.Exit(code)
}

type psHarness struct {
	t       *testing.T
	env     *testkit.TestEnv
	st      *store.Store
	clk     *testkit.FakeClock
	procSvc *procedure.Service
	forget  *forgetting.Engine
	quota   *llm.FileQuotaLedger
	repoID  model.RepositoryID
	wtID    model.WorktreeID
	seqGen  int64
}

func newPSHarness(t *testing.T) *psHarness {
	t.Helper()
	env := testkit.NewEnv(t)
	clk := testkit.NewFakeClock(time.Now().UTC().Truncate(time.Second))

	st, err := store.Open(env.DataDir, store.WithClock(clk.Now))
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })

	forgetEng, err := forgetting.New(st, forgetting.WithClock(clk.Now))
	if err != nil {
		t.Fatalf("forgetting.New: %v", err)
	}

	quota, err := llm.NewQuotaLedger(env.DataDir, llm.WithQuotaClock(clk))
	if err != nil {
		t.Fatalf("llm.NewQuotaLedger: %v", err)
	}

	procSvc := procedure.NewService(st, procedure.WithClock(clk.NowUS))

	h := &psHarness{
		t:       t,
		env:     env,
		st:      st,
		clk:     clk,
		procSvc: procSvc,
		forget:  forgetEng,
		quota:   quota,
		repoID:  model.NewRepositoryID(),
		wtID:    model.NewWorktreeID(),
	}
	h.seedRepository(h.repoID, "/workspace/evertrace-ps", false, false)
	return h
}

func strPtr(s string) *string { return &s }

func sha256Hex(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])
}

func testObsID(seed string) model.SourceObservationID {
	sum := sha256.Sum256([]byte("obs:" + seed))
	return model.SourceObservationID("obs:" + hex.EncodeToString(sum[:]))
}

func testReceiptID(seed string) model.SourceReceiptID {
	sum := sha256.Sum256([]byte("src:" + seed))
	return model.SourceReceiptID("src:" + hex.EncodeToString(sum[:]))
}

func (h *psHarness) seedRepository(repoID model.RepositoryID, repoPath string, userDisabled, trustRevoked bool) {
	h.t.Helper()
	h.seqGen++
	err := h.st.WithWriteTx(context.Background(), func(tx *store.Tx) error {
		return tx.UpsertRepository(store.Repository{
			RepositoryID:       repoID.String(),
			RepositoryRevision: 1,
			ObjectFormat:       "sha1",
			CommonDirDev:       1,
			CommonDirIno:       100 + h.seqGen,
			CurrentPath:        repoPath,
			UserDisabled:       userDisabled,
			TrustRevoked:       trustRevoked,
			RecordedAtUS:       h.clk.NowUS(),
			PayloadJSON:        "{}",
		})
	})
	if err != nil {
		h.t.Fatalf("seedRepository: %v", err)
	}
}

type seededObs struct {
	ObsID              model.SourceObservationID
	ReceiptID          model.SourceReceiptID
	SessionRef         string
	SuppressionRefHash string
}

func (h *psHarness) seedObservation(
	repoID model.RepositoryID,
	sessionRef string,
	text string,
	eventTimeUS int64,
	role model.SourceRole,
	trust model.ContentTrust,
	suppressionHash string,
) seededObs {
	h.t.Helper()
	h.seqGen++
	obsID := testObsID(fmt.Sprintf("%s:%d:%s", sessionRef, h.seqGen, text))
	recID := testReceiptID(fmt.Sprintf("%s:%d:%s", sessionRef, h.seqGen, text))
	rid := repoID.String()
	surfText := text
	var supPtr *string
	if suppressionHash != "" {
		s := suppressionHash
		supPtr = &s
	}
	obsPayload, _ := json.Marshal(map[string]any{
		"source_observation_id": obsID.String(),
		"source_role":           role,
		"content_trust":         trust,
		"source_session_ref":    sessionRef,
	})
	recPayload, _ := json.Marshal(map[string]any{
		"source_receipt_id":   recID.String(),
		"source_session_ref":  sessionRef,
		"source_sequence":     h.seqGen,
		"capture_completeness": model.CaptureCompletenessComplete,
	})
	surfPayload, _ := json.Marshal(map[string]any{
		"text": text,
	})
	surfJSON := string(surfPayload)
	surfSeq := h.seqGen
	err := h.st.WithWriteTx(context.Background(), func(tx *store.Tx) error {
		return tx.UpsertSourceRecord(store.SourceRecord{
			SourceObservationID:  obsID.String(),
			SourceReceiptID:      recID.String(),
			SourceInstanceID:     "codex:" + sessionRef,
			SourceRevision:       "rev-1",
			SourceRecordIdentity: fmt.Sprintf("rec:%s:%d", sessionRef, h.seqGen),
			SourceSessionRef:     sessionRef,
			SourceKind:           string(model.EvidenceSourceCodexSessionJSONL),
			ObservationRole:      string(model.ObservationRoleMessage),
			ArchiveMode:          "external_indexed",
			SourceSequence:       h.seqGen,
			CasRef:               "cas:" + sha256Hex(obsID.String()),
			ProtectedLength:      int64(len(text)),
			OriginalLength:       int64(len(text)),
			EventTimeUS:          eventTimeUS,
			RecordedAtUS:         eventTimeUS,
			RepositoryID:         &rid,
			SurfaceText:          &surfText,
			SuppressionRefHash:   supPtr,
			SurfaceSeq:           &surfSeq,
			ReceiptJSON:          string(recPayload),
			ObservationJSON:      string(obsPayload),
			SurfaceJSON:          &surfJSON,
		})
	})
	if err != nil {
		h.t.Fatalf("seedObservation: %v", err)
	}
	return seededObs{
		ObsID:              obsID,
		ReceiptID:          recID,
		SessionRef:         sessionRef,
		SuppressionRefHash: suppressionHash,
	}
}

func (h *psHarness) seedDigest(
	repoID model.RepositoryID,
	keyInsight string,
	approach string,
	directRefs []string,
	createdAtUS int64,
	status model.SemanticDigestStatus,
) model.SemanticDigest {
	h.t.Helper()
	return h.seedRichDigest(repoID, "impl-phase", "implement feature", keyInsight, approach, directRefs, nil, createdAtUS, status, model.SingleHopSchemaVersion, true, false, 85)
}

func (h *psHarness) seedRichDigest(
	repoID model.RepositoryID,
	phaseLabel string,
	localGoal string,
	keyInsight string,
	approach string,
	directRefs []string,
	candidates []model.SemanticCandidate,
	createdAtUS int64,
	status model.SemanticDigestStatus,
	schemaVersion uint32,
	hasExploration bool,
	hasUserCorrection bool,
	outcomeScore uint8,
) model.SemanticDigest {
	h.t.Helper()
	epID := model.NewWorkEpisodeID()
	epRev := model.NewRevisionID()
	taskID := model.NewTaskID()
	wsID := model.NewWorkstreamID()
	digestID := model.NewSemanticDigestID()
	rid := repoID.String()

	ep := model.WorkEpisode{
		EpisodeID:            epID,
		RevisionID:           epRev,
		RevisionGeneration:   1,
		TaskID:               taskID,
		WorkstreamID:         wsID,
		RepositoryInstanceID: &repoID,
		PhaseContract: model.PhaseContract{
			LocalGoal:               localGoal,
			PhaseKind:               model.PhaseImplement,
			PhaseLabel:              phaseLabel,
			PrimaryTargets:          codec.NonNilSlice[string]{"pkg/core"},
			EntryConditions:         codec.NonNilSlice[string]{"open"},
			AcceptanceBoundary:      "boundary-v1",
			ExpectedStateTransition: "done",
		},
		LifecycleStatus:    model.EpisodeClosed,
		BoundaryStatus:     model.BoundaryConfirmed,
		SourceWatermark:    1,
		SemanticWatermark:  1,
		SemanticDigestRefs: codec.NonNilSlice[string]{digestID.String()},
		CaptureSummary:     model.DefaultCaptureSummary(),
	}
	epJSON, err := json.Marshal(ep)
	if err != nil {
		h.t.Fatalf("marshal ep: %v", err)
	}

	if candidates == nil {
		candidates = []model.SemanticCandidate{}
	}
	osCopy := outcomeScore
	expCopy := hasExploration
	corrCopy := hasUserCorrection
	toWM := uint64(10)
	confWM := uint64(10)
	var cfgHash [32]byte
	cfgHash[0] = 0x55
	cfgHash[31] = 0xAA

	refs := append([]string{}, directRefs...)
	if refs == nil {
		refs = []string{}
	}
	digest := model.SemanticDigest{
		SemanticDigestID:             digestID,
		EpisodeID:                    &epID,
		EpisodeRevisionID:            &epRev,
		TaskID:                       &taskID,
		RepositoryID:                 &repoID,
		FromWatermark:                1,
		ToWatermark:                  toWM,
		EpisodeSourceWatermark:       &toWM,
		EpisodeConfirmationWatermark: &confWM,
		Trigger:                      model.DigestTriggerEpisodeFinal,
		Status:                       status,
		SchemaVersion:                schemaVersion,
		AlgorithmRevision:            "semantic_synthesis_v1",
		ModelID:                      "test-model-v1",
		EffectiveConfigHash:          cfgHash,
		SelectedDirectRefs:           codec.NonNilSlice[string](refs),
		CreatedAtUS:                  createdAtUS,
		Application: model.SemanticDigestApplication{
			KeyInsight:        strPtr(keyInsight),
			Approach:          strPtr(approach),
			OutcomeScore:      &osCopy,
			HasExploration:    &expCopy,
			HasUserCorrection: &corrCopy,
			Completeness:      model.CompletenessComplete,
			Candidates:        codec.NonNilSlice[model.SemanticCandidate](candidates),
			ProgressDelta:     codec.NonNilSlice[model.SemanticStructuredDelta]{},
			DecisionDelta:     codec.NonNilSlice[model.SemanticStructuredDelta]{},
			FailedRoutes:      codec.NonNilSlice[model.SemanticStructuredDelta]{},
			ResolvedItems:     codec.NonNilSlice[model.SemanticStructuredDelta]{},
			OpenLoops:         codec.NonNilSlice[model.SemanticStructuredDelta]{},
			OutcomeDelta:      codec.NonNilSlice[model.SemanticStructuredDelta]{},
			Omissions:         codec.NonNilSlice[model.SemanticOmission]{},
		},
	}
	if fp, err := digest.RecomputeJobFingerprint(); err == nil {
		digest.JobFingerprint = fp
	}
	digJSON, err := json.Marshal(digest)
	if err != nil {
		h.t.Fatalf("marshal digest: %v", err)
	}

	epIDStr := epID.String()
	taskStr := taskID.String()
	err = h.st.WithWriteTx(context.Background(), func(tx *store.Tx) error {
		if err := tx.UpsertWorkEpisode(store.WorkEpisode{
			RevisionID:        epRev.String(),
			EpisodeID:         epIDStr,
			IsCurrent:         true,
			TaskID:            taskStr,
			WorkstreamID:      wsID.String(),
			RepositoryID:      &rid,
			LifecycleStatus:   string(model.EpisodeClosed),
			BoundaryStatus:    string(model.BoundaryConfirmed),
			SourceWatermark:   1,
			SemanticWatermark: 1,
			OccurredAtUS:      createdAtUS,
			IngestedAtUS:      createdAtUS,
			PayloadJSON:       string(epJSON),
		}); err != nil {
			return err
		}
		return tx.UpsertSemanticDigest(store.SemanticDigest{
			SemanticDigestID: digestID.String(),
			EpisodeID:        &epIDStr,
			Status:           string(status),
			TriggerKind:      string(digest.Trigger),
			FromWatermark:    int64(digest.FromWatermark),
			ToWatermark:      int64(digest.ToWatermark),
			RepositoryID:     &rid,
			TaskID:           &taskStr,
			CreatedAtUS:      createdAtUS,
			OccurredAtUS:     createdAtUS,
			IngestedAtUS:     createdAtUS,
			PayloadJSON:      string(digJSON),
		})
	})
	if err != nil {
		h.t.Fatalf("seedRichDigest: %v", err)
	}
	return digest
}

func makeAtomDraft(
	kind model.AtomKind,
	epistemic model.EpistemicStatus,
	scope model.Scope,
	subject, predicate, text string,
	obsRefs []model.SourceObservationID,
	evidenceRefs []string,
) model.AtomDraft {
	if obsRefs == nil {
		obsRefs = []model.SourceObservationID{}
	}
	if evidenceRefs == nil {
		evidenceRefs = []string{}
	}
	return model.AtomDraft{
		Kind:                    kind,
		EpistemicStatus:         epistemic,
		Scope:                   scope,
		Value:                   model.AtomValue{Subject: subject, Predicate: predicate, Text: text},
		Provenance:              codec.NonNilSlice[model.AtomProvenance]{model.ProvenanceAgentClaimed},
		ApplicabilityExpr:       model.ApplicabilityAlways(),
		ValidityInterval:        model.ValidityInterval{ValidFromUS: 0},
		EvidenceRefs:            codec.NonNilSlice[string](append([]string{}, evidenceRefs...)),
		SourceObservationRefs:   codec.NonNilSlice[model.SourceObservationID](append([]model.SourceObservationID{}, obsRefs...)),
		SupersedesRevisionRefs:  codec.NonNilSlice[model.RevisionID]{},
		SupportsRevisionRefs:    codec.NonNilSlice[model.RevisionID]{},
		ContradictsRevisionRefs: codec.NonNilSlice[model.RevisionID]{},
	}
}

func makeProcedureDraft(
	scope model.Scope,
	title, summary string,
	goals, stages, verify, evidenceRefs []string,
) model.ProcedureDraft {
	mainSteps := make(codec.NonNilSlice[model.ProcedureStepAlignment], len(stages))
	for i := range stages {
		mainSteps[i] = model.ProcedureStepAlignment{
			Entry:     model.ConstraintEq(model.FieldPhaseKind, model.TextValue(string(model.PhaseImplement))),
			Progress:  model.ConstraintEq(model.FieldPhaseKind, model.TextValue(string(model.PhaseImplement))),
			Completed: model.ConstraintEq(model.FieldPhaseKind, model.TextValue(string(model.PhaseVerify))),
		}
	}
	return model.ProcedureDraft{
		Kind:               model.ProcedureKindWorkflow,
		Scope:              scope,
		Title:              title,
		Summary:            summary,
		ConditionIRVersion: 1,
		When: model.ProcedureWhen{
			Goals:    codec.NonNilSlice[string](goals),
			Targets:  codec.NonNilSlice[string]{"repo"},
			Signals:  codec.NonNilSlice[string]{title},
			Stage:    "implement",
			Requires: codec.NonNilSlice[string]{},
			Excludes: codec.NonNilSlice[string]{},
		},
		ApplicabilityExpr: model.ConstraintEq(model.FieldPhaseKind, model.TextValue(string(model.PhaseImplement))),
		AvoidExpr:         model.ConstraintEq(model.FieldPhaseKind, model.TextValue(string(model.PhaseDeliver))),
		CompletionExpr:    model.ConstraintEq(model.FieldPhaseKind, model.TextValue(string(model.PhaseVerify))),
		StageAlignment: &model.ProcedureStageAlignment{
			Main:     mainSteps,
			Branches: codec.NonNilSlice[model.ProcedureBranchAlignment]{},
		},
		Actions: model.ProcedureActions{
			Stages:   codec.NonNilSlice[string](stages),
			Branches: codec.NonNilSlice[model.ProcedureBranch]{},
			Avoid:    codec.NonNilSlice[string]{},
		},
		Done: model.ProcedureDone{
			Success: codec.NonNilSlice[string]{"completed cleanly"},
			Abort:   codec.NonNilSlice[string]{"abort on error"},
			Verify:  codec.NonNilSlice[string](verify),
		},
		Pitfalls:            codec.NonNilSlice[string]{},
		EvidenceRefs:        codec.NonNilSlice[string](evidenceRefs),
		SupportRevisionRefs: codec.NonNilSlice[model.RevisionID]{},
	}
}

func (h *psHarness) seedActiveAtom(draft model.AtomDraft, authority model.AtomAuthority, createdAtUS int64) model.Atom {
	h.t.Helper()
	return h.seedActiveAtomWithTimes(draft, authority, createdAtUS, createdAtUS)
}

func (h *psHarness) seedActiveAtomWithTimes(draft model.AtomDraft, authority model.AtomAuthority, occurredAtUS, ingestedAtUS int64) model.Atom {
	h.t.Helper()
	atomID := model.NewAtomID()
	revID := model.NewRevisionID()
	atom := model.Atom{
		AtomID:                  atomID,
		RevisionID:              revID,
		Kind:                    draft.Kind,
		EpistemicStatus:         draft.EpistemicStatus,
		Authority:               authority,
		LifecycleStatus:         model.AtomLifecycleActive,
		Scope:                   draft.Scope,
		Value:                   draft.Value,
		ConditionIRVersion:      1,
		ApplicabilityExpr:       draft.ApplicabilityExpr,
		ValidityInterval:        draft.ValidityInterval,
		Provenance:              draft.Provenance,
		EvidenceRefs:            draft.EvidenceRefs,
		SourceObservationRefs:   draft.SourceObservationRefs,
		SupersedesRevisionRefs:  codec.NonNilSlice[model.RevisionID]{},
		SupportsRevisionRefs:    codec.NonNilSlice[model.RevisionID]{},
		ContradictsRevisionRefs: codec.NonNilSlice[model.RevisionID]{},
		CreatedAtUS:             ingestedAtUS,
	}
	raw, err := json.Marshal(atom)
	if err != nil {
		h.t.Fatalf("marshal atom: %v", err)
	}
	var repoPtr, wtPtr, taskPtr *string
	if draft.Scope.RepositoryID != "" {
		s := draft.Scope.RepositoryID.String()
		repoPtr = &s
	}
	if draft.Scope.WorktreeID != "" {
		s := draft.Scope.WorktreeID.String()
		wtPtr = &s
	}
	if draft.Scope.TaskID != "" {
		s := draft.Scope.TaskID.String()
		taskPtr = &s
	}
	err = h.st.WithWriteTx(context.Background(), func(tx *store.Tx) error {
		return tx.UpsertAtom(store.Atom{
			RevisionID:      revID.String(),
			AtomID:          atomID.String(),
			IsCurrent:       true,
			Kind:            string(draft.Kind),
			EpistemicStatus: string(draft.EpistemicStatus),
			Authority:       string(authority),
			LifecycleStatus: string(model.AtomLifecycleActive),
			ScopeKind:       string(draft.Scope.Kind),
			RepositoryID:    repoPtr,
			WorktreeID:      wtPtr,
			TaskID:          taskPtr,
			Subject:         draft.Value.Subject,
			Predicate:       draft.Value.Predicate,
			Text:            draft.Value.Text,
			CreatedAtUS:     ingestedAtUS,
			OccurredAtUS:    occurredAtUS,
			IngestedAtUS:    ingestedAtUS,
			PayloadJSON:     string(raw),
		})
	})
	if err != nil {
		h.t.Fatalf("seedActiveAtom: %v", err)
	}
	return atom
}

func (h *psHarness) seedActiveProcedure(draft model.ProcedureDraft, pub model.ProcedurePublicationState, createdAtUS int64) model.ProcedureRevision {
	h.t.Helper()
	rev := model.ProcedureRevision{
		ProcedureID:        model.NewProcedureID(),
		RevisionID:         model.NewRevisionID(),
		RevisionGeneration: 1,
		Draft:              draft,
		CreatedAtUS:        createdAtUS,
	}
	h.seedProcedureRevision(rev, pub)
	return rev
}

func (h *psHarness) seedProcedureRevision(rev model.ProcedureRevision, pub model.ProcedurePublicationState) {
	h.t.Helper()
	if rev.RevisionGeneration == 0 {
		rev.RevisionGeneration = 1
	}
	raw, err := json.Marshal(rev)
	if err != nil {
		h.t.Fatalf("marshal proc rev: %v", err)
	}
	var repoPtr *string
	if rev.Draft.Scope.RepositoryID != "" {
		s := rev.Draft.Scope.RepositoryID.String()
		repoPtr = &s
	}
	ev := model.ProcedureStateEvent{
		StateEventID:        model.NewRevisionID(),
		ProcedureRevisionID: rev.RevisionID,
		ToState:             model.ProcedureActiveProbationary,
		Reason:              model.ProcReasonAccepted,
		EvidenceRefs:        codec.NonNilSlice[string]{"obs:seed"},
		CreatedAtUS:         rev.CreatedAtUS,
	}
	if pub != model.ProcedureActiveProbationary {
		from := model.ProcedureActiveProbationary
		ev.FromState = &from
		ev.ToState = pub
		ev.Reason = model.ProcReasonManual
		if pub == model.ProcedureReviewHold {
			ev.ResumeState = &from
			ev.Reason = model.ProcReasonSuspectedHarm
		}
	}
	evJSON, _ := json.Marshal(ev)
	err = h.st.WithWriteTx(context.Background(), func(tx *store.Tx) error {
		if err := tx.UpsertProcedure(store.Procedure{
			RevisionID:       rev.RevisionID.String(),
			ProcedureID:      rev.ProcedureID.String(),
			IsCurrent:        true,
			ScopeKind:        string(rev.Draft.Scope.Kind),
			RepositoryID:     repoPtr,
			PublicationState: string(pub),
			Title:            rev.Draft.Title,
			Summary:          rev.Draft.Summary,
			CreatedAtUS:      rev.CreatedAtUS,
			OccurredAtUS:     rev.CreatedAtUS,
			IngestedAtUS:     rev.CreatedAtUS,
			PayloadJSON:      string(raw),
		}); err != nil {
			return err
		}
		var fromStr, resumeStr *string
		if ev.FromState != nil {
			v := string(*ev.FromState)
			fromStr = &v
		}
		if ev.ResumeState != nil {
			v := string(*ev.ResumeState)
			resumeStr = &v
		}
		return tx.UpsertProcedureStateEvent(store.ProcedureStateEvent{
			StateEventID:        ev.StateEventID.String(),
			ProcedureRevisionID: rev.RevisionID.String(),
			FromState:           fromStr,
			ToState:             string(ev.ToState),
			Reason:              string(ev.Reason),
			ResumeState:         resumeStr,
			IsCurrent:           true,
			CreatedAtUS:         ev.CreatedAtUS,
			PayloadJSON:         string(evJSON),
		})
	})
	if err != nil {
		h.t.Fatalf("seedProcedureRevision: %v", err)
	}
}

func (h *psHarness) seedAtomProposal(
	draft model.AtomDraft,
	createdBy model.ProposalCreatedBy,
	status model.ProposalStatus,
	evidenceRefs []string,
	cohortRefs []string,
	createdAtUS int64,
) model.RevisionProposal {
	h.t.Helper()
	propID := model.NewRevisionProposalID()
	revID := model.NewRevisionID()
	dCopy := draft
	payload := model.ProposalPayload{
		Kind: model.ProposalTargetAtom,
		Atom: &model.AtomProposalPayload{
			Operation: model.ProposalOpCreate,
			Draft:     &dCopy,
		},
	}
	return h.seedProposalRaw(propID, revID, model.ProposalTargetAtom, model.ProposalOpCreate, nil, nil, draft.Scope, payload, createdBy, status, evidenceRefs, cohortRefs, createdAtUS)
}

func (h *psHarness) seedAtomReplaceProposal(
	targetAtom model.Atom,
	draft model.AtomDraft,
	createdBy model.ProposalCreatedBy,
	evidenceRefs []string,
	cohortRefs []string,
	createdAtUS int64,
) model.RevisionProposal {
	h.t.Helper()
	propID := model.NewRevisionProposalID()
	revID := model.NewRevisionID()
	dCopy := draft
	tid := model.ProposalTargetID{Kind: model.ProposalTargetAtom, AtomID: targetAtom.AtomID}
	prevRev := targetAtom.RevisionID
	payload := model.ProposalPayload{
		Kind: model.ProposalTargetAtom,
		Atom: &model.AtomProposalPayload{
			Operation: model.ProposalOpReplace,
			Draft:     &dCopy,
		},
	}
	return h.seedProposalRaw(propID, revID, model.ProposalTargetAtom, model.ProposalOpReplace, &tid, &prevRev, draft.Scope, payload, createdBy, model.ProposalStatusPending, evidenceRefs, cohortRefs, createdAtUS)
}

func (h *psHarness) seedProcedureProposal(
	draft model.ProcedureDraft,
	op model.ProposalOperation,
	targetProc *model.ProcedureRevision,
	createdBy model.ProposalCreatedBy,
	status model.ProposalStatus,
	evidenceRefs []string,
	cohortRefs []string,
	createdAtUS int64,
) model.RevisionProposal {
	h.t.Helper()
	propID := model.NewRevisionProposalID()
	revID := model.NewRevisionID()
	dCopy := draft
	procPayload := &model.ProcedureProposalPayload{
		Operation: op,
		Draft:     &dCopy,
	}
	var tid *model.ProposalTargetID
	var baseRev *model.RevisionID
	if targetProc != nil {
		t := model.ProposalTargetID{Kind: model.ProposalTargetProcedure, ProcedureID: targetProc.ProcedureID}
		tid = &t
		r := targetProc.RevisionID
		baseRev = &r
	}
	payload := model.ProposalPayload{
		Kind:      model.ProposalTargetProcedure,
		Procedure: procPayload,
	}
	return h.seedProposalRaw(propID, revID, model.ProposalTargetProcedure, op, tid, baseRev, draft.Scope, payload, createdBy, status, evidenceRefs, cohortRefs, createdAtUS)
}

func (h *psHarness) seedProposalRaw(
	propID model.RevisionProposalID,
	revID model.RevisionID,
	targetKind model.ProposalTargetKind,
	op model.ProposalOperation,
	targetID *model.ProposalTargetID,
	baseRevID *model.RevisionID,
	scope model.Scope,
	payload model.ProposalPayload,
	createdBy model.ProposalCreatedBy,
	status model.ProposalStatus,
	evidenceRefs []string,
	cohortRefs []string,
	createdAtUS int64,
) model.RevisionProposal {
	h.t.Helper()
	var targetObjID *string
	if targetID != nil {
		switch targetID.Kind {
		case model.ProposalTargetAtom:
			s := targetID.AtomID.String()
			targetObjID = &s
		case model.ProposalTargetProcedure:
			s := targetID.ProcedureID.String()
			targetObjID = &s
		}
	}
	prop := model.RevisionProposal{
		ProposalID:         propID,
		ProposalRevisionID: revID,
		TargetKind:         targetKind,
		TargetID:           targetID,
		BaseRevisionID:     baseRevID,
		Operation:          op,
		Status:             model.ProposalStatusPending,
		Eligibility:        model.EligibilityManualRequired,
		CreatedBy:          createdBy,
		WaitingOn:          codec.NonNilSlice[model.ProposalWaitingOn]{},
		EvidenceRefs:       codec.NonNilSlice[string](append([]string{}, evidenceRefs...)),
		SourceCohortRefs:   codec.NonNilSlice[string](append([]string{}, cohortRefs...)),
		Payload:            payload,
		CreatedAtUS:        createdAtUS,
	}
	if err := prop.Seal(); err != nil {
		h.t.Fatalf("prop.Seal: %v", err)
	}
	if status == model.ProposalStatusDeferred {
		parent := prop.ProposalRevisionID
		def := prop
		def.ProposalRevisionID = model.NewRevisionID()
		def.ParentProposalRevisionID = &parent
		def.Status = model.ProposalStatusDeferred
		def.WaitingOn = codec.NonNilSlice[model.ProposalWaitingOn]{model.WaitingOnNewEvidence}
		r := "deep_dream_v1:wait for recurrence"
		def.ReviewReason = &r
		revAt := createdAtUS + 100
		def.ReviewedAtUS = &revAt
		def.CreatedAtUS = revAt
		prop = def
	}
	raw, err := json.Marshal(prop)
	if err != nil {
		h.t.Fatalf("marshal proposal: %v", err)
	}
	var repoPtr, wtPtr, taskPtr *string
	if scope.RepositoryID != "" {
		s := scope.RepositoryID.String()
		repoPtr = &s
	}
	if scope.WorktreeID != "" {
		s := scope.WorktreeID.String()
		wtPtr = &s
	}
	if scope.TaskID != "" {
		s := scope.TaskID.String()
		taskPtr = &s
	}
	scopeKindStr := string(scope.Kind)
	err = h.st.WithWriteTx(context.Background(), func(tx *store.Tx) error {
		return tx.UpsertProposal(store.Proposal{
			ProposalRevisionID: prop.ProposalRevisionID.String(),
			ProposalID:         prop.ProposalID.String(),
			IsCurrent:          true,
			TargetKind:         string(prop.TargetKind),
			TargetID:           targetObjID,
			Operation:          string(prop.Operation),
			Status:             string(prop.Status),
			CreatedBy:          string(prop.CreatedBy),
			ScopeKind:          &scopeKindStr,
			RepositoryID:       repoPtr,
			WorktreeID:         wtPtr,
			TaskID:             taskPtr,
			CreatedAtUS:        prop.CreatedAtUS,
			OccurredAtUS:       prop.CreatedAtUS,
			IngestedAtUS:       prop.CreatedAtUS,
			PayloadJSON:        string(raw),
		})
	})
	if err != nil {
		h.t.Fatalf("seedProposalRaw: %v", err)
	}
	return prop
}

func (h *psHarness) currentProposal(propID model.RevisionProposalID) model.RevisionProposal {
	h.t.Helper()
	var prop model.RevisionProposal
	err := h.st.WithReadTx(context.Background(), func(rx *store.ReadTx) error {
		stmt, _, err := rx.Conn().Prepare(`SELECT payload_json FROM proposals WHERE proposal_id = ? AND is_current = 1`)
		if err != nil {
			return err
		}
		defer stmt.Close()
		stmt.BindText(1, propID.String())
		if !stmt.Step() {
			return store.ErrNotFound
		}
		return json.Unmarshal([]byte(stmt.ColumnText(0)), &prop)
	})
	if err != nil {
		h.t.Fatalf("currentProposal(%s): %v", propID, err)
	}
	return prop
}

func (h *psHarness) currentProcedureState(procRevID model.RevisionID) model.ProcedurePublicationState {
	h.t.Helper()
	var pub model.ProcedurePublicationState
	err := h.st.WithReadTx(context.Background(), func(rx *store.ReadTx) error {
		stmt, _, err := rx.Conn().Prepare(`SELECT publication_state FROM procedures WHERE revision_id = ?`)
		if err != nil {
			return err
		}
		defer stmt.Close()
		stmt.BindText(1, procRevID.String())
		if !stmt.Step() {
			return store.ErrNotFound
		}
		pub = model.ProcedurePublicationState(stmt.ColumnText(0))
		return nil
	})
	if err != nil {
		h.t.Fatalf("currentProcedureState(%s): %v", procRevID, err)
	}
	return pub
}

func (h *psHarness) countProcedureStateEvents(procRevID model.RevisionID) int {
	h.t.Helper()
	var count int
	err := h.st.WithReadTx(context.Background(), func(rx *store.ReadTx) error {
		stmt, _, err := rx.Conn().Prepare(`SELECT COUNT(*) FROM procedure_state_events WHERE procedure_revision_id = ?`)
		if err != nil {
			return err
		}
		defer stmt.Close()
		stmt.BindText(1, procRevID.String())
		if stmt.Step() {
			count = stmt.ColumnInt(0)
		}
		return nil
	})
	if err != nil {
		h.t.Fatalf("countProcedureStateEvents: %v", err)
	}
	return count
}

func (h *psHarness) makeManualLeasedDreamJob(repoID model.RepositoryID, cfgHash [32]byte) store.Job {
	h.t.Helper()
	jobID := model.NewJobID()
	leaseUntil := h.clk.NowUS() + int64(5*time.Minute/time.Microsecond)
	job := store.Job{
		JobID:             jobID.String(),
		Kind:              dream.Kind,
		TargetRevision:    repoID.String(),
		IdempotencyKey:    fmt.Sprintf("%s%s:%s", dream.ManualKeyPrefix, repoID.String(), jobID.String()),
		Priority:          dream.ManualPriority,
		AlgorithmRevision: dream.Kind,
		ConfigHash:        cfgHash,
		State:             "leased",
		Attempt:           1,
		LeaseUntilUS:      &leaseUntil,
		OccurredAtUS:      h.clk.NowUS(),
	}
	if err := h.st.WithWriteTx(context.Background(), func(tx *store.Tx) error {
		return tx.UpsertJob(job)
	}); err != nil {
		h.t.Fatalf("makeManualLeasedDreamJob: %v", err)
	}
	return job
}

func (h *psHarness) seedTaskWorkstreamEpisode(
	contOf *model.TaskID,
	splitFrom *model.TaskID,
	rootRefs []string,
	phaseKind model.PhaseKind,
	phaseLabel string,
) (model.TaskID, model.WorkstreamID, model.WorkEpisode, procedure.WorkCheckpointRecord) {
	h.t.Helper()
	taskID := model.NewTaskID()
	taskRev := model.NewRevisionID()
	wsID := model.NewWorkstreamID()
	epID := model.NewWorkEpisodeID()
	epRev := model.NewRevisionID()

	taskRec := procedure.TaskRecord{
		TaskID:               taskID,
		RevisionID:           taskRev,
		Lifecycle:            procedure.TaskLifecycleActive,
		ContinuationOfTaskID: contOf,
		SplitFromTaskID:      splitFrom,
		RequestRootRefs:      rootRefs,
		SourceWatermark:      1,
	}
	taskJSON, _ := json.Marshal(taskRec)

	wsRec := procedure.WorkstreamRecord{
		WorkstreamID:    wsID,
		RevisionID:      model.NewRevisionID(),
		TaskID:          taskID,
		RepositoryID:    &h.repoID,
		WorktreeID:      &h.wtID,
		Status:          procedure.WorkstreamActive,
		ActiveEpisodeID: &epID,
		SourceWatermark: 1,
	}
	wsJSON, _ := json.Marshal(wsRec)

	pc := model.PhaseContract{
		LocalGoal:               "execute procedure",
		PhaseKind:               phaseKind,
		PhaseLabel:              phaseLabel,
		PrimaryTargets:          codec.NonNilSlice[string]{"pkg"},
		EntryConditions:         codec.NonNilSlice[string]{"open"},
		AcceptanceBoundary:      "boundary-v1",
		ExpectedStateTransition: "done",
	}
	cp := procedure.WorkCheckpointRecord{
		EpisodeID:         epID,
		EpisodeRevisionID: epRev,
		SourceWatermark:   1,
		PhaseContract:     pc,
		VerifierState:     model.VerifierUnverified,
		CreatedReason:     model.CheckpointManual,
		AlgorithmRevision: 1,
	}
	cpJSON, _ := json.Marshal(cp)

	ep := model.WorkEpisode{
		EpisodeID:            epID,
		RevisionID:           epRev,
		RevisionGeneration:   1,
		TaskID:               taskID,
		WorkstreamID:         wsID,
		RepositoryInstanceID: &h.repoID,
		WorktreeInstanceID:   &h.wtID,
		PhaseContract:        pc,
		LifecycleStatus:      model.EpisodeOpen,
		BoundaryStatus:       model.BoundaryProvisional,
		SourceWatermark:      1,
		SemanticWatermark:    1,
		CheckpointRefs:       codec.NonNilSlice[string]{cp.StableKey()},
		CaptureSummary:       model.DefaultCaptureSummary(),
	}
	epJSON, _ := json.Marshal(ep)
	rStr := h.repoID.String()
	wStr := h.wtID.String()

	if err := h.st.WithWriteTx(context.Background(), func(tx *store.Tx) error {
		if err := tx.UpsertTask(store.Task{
			RevisionID:    taskRev.String(),
			TaskID:        taskID.String(),
			IsCurrent:     true,
			Lifecycle:     "active",
			CanonicalGoal: "goal",
			CreatedAtUS:   h.clk.NowUS(),
			OccurredAtUS:  h.clk.NowUS(),
			IngestedAtUS:  h.clk.NowUS(),
			PayloadJSON:   string(taskJSON),
		}); err != nil {
			return err
		}
		if err := tx.UpsertWorkstream(store.Workstream{
			RevisionID:   wsRec.RevisionID.String(),
			WorkstreamID: wsID.String(),
			IsCurrent:    true,
			TaskID:       taskID.String(),
			RepositoryID: &rStr,
			WorktreeID:   &wStr,
			Status:       "active",
			PayloadJSON:  string(wsJSON),
		}); err != nil {
			return err
		}
		if err := tx.UpsertWorkEpisode(store.WorkEpisode{
			RevisionID:        epRev.String(),
			EpisodeID:         epID.String(),
			IsCurrent:         true,
			TaskID:            taskID.String(),
			WorkstreamID:      wsID.String(),
			RepositoryID:      &rStr,
			WorktreeID:        &wStr,
			LifecycleStatus:   "open",
			BoundaryStatus:    "provisional",
			SourceWatermark:   1,
			SemanticWatermark: 1,
			OccurredAtUS:      h.clk.NowUS(),
			IngestedAtUS:      h.clk.NowUS(),
			PayloadJSON:       string(epJSON),
		}); err != nil {
			return err
		}
		return tx.UpsertWorkCheckpoint(store.WorkCheckpoint{
			CheckpointKey:     cp.StableKey(),
			EpisodeRevisionID: epRev.String(),
			PayloadJSON:       string(cpJSON),
		})
	}); err != nil {
		h.t.Fatalf("seedTaskWorkstreamEpisode: %v", err)
	}
	return taskID, wsID, ep, cp
}

func (h *psHarness) seedAttemptAndResult(
	taskID model.TaskID,
	wsID model.WorkstreamID,
	ep model.WorkEpisode,
	procRevID model.RevisionID,
	verState model.CheckpointVerifierState,
	execStatus procedure.AttemptExecutionStatus,
	failSig *string,
	resStatus procedure.VerifierStatus,
	resFailure *model.ResultFailure,
) (procedure.AttemptRecord, procedure.ResultEvidenceRecord, uint64) {
	h.t.Helper()
	attID := model.NewAttemptID()
	resID := model.NewResultEvidenceID()
	resRev := model.NewRevisionID()
	policyRef := procRevID.String()

	att := procedure.AttemptRecord{
		AttemptID:              attID,
		RevisionID:             model.NewRevisionID(),
		RevisionGeneration:     1,
		TaskID:                 taskID,
		WorkstreamID:           wsID,
		EpisodeID:              &ep.EpisodeID,
		RepositoryID:           &h.repoID,
		WorktreeIDs:            []model.WorktreeID{h.wtID},
		ExecutionStatus:        execStatus,
		AdoptionStatus:         procedure.AdoptionSelected,
		Verification:           verState,
		LifecycleStatus:        procedure.AttemptLifecycleActive,
		StrategyContract:       procedure.StrategyContract{SearchPolicyRef: &policyRef, AcceptanceBoundaryRef: ep.PhaseContract.AcceptanceBoundary, ExpectedEffect: "tests pass"},
		ParentVerificationRefs: []string{resRev.String()},
		OutcomeRefs:            []string{resRev.String()},
		FailureSignature:       failSig,
		SourceWatermark:        1,
	}
	res := procedure.ResultEvidenceRecord{
		ResultEvidenceID: resID,
		RevisionID:       resRev,
		AttemptID:        attID,
		Completeness:     model.CaptureCompletenessComplete,
		ResultScope:      procedure.ResultScopeComplete,
		VerifierReceipt:  &procedure.VerifierReceipt{Status: resStatus},
		Failure:          resFailure,
		CreatedAtUS:      h.clk.NowUS(),
	}
	attJSON, _ := json.Marshal(att)
	resJSON, _ := json.Marshal(res)
	epIDStr := ep.EpisodeID.String()
	rStr := h.repoID.String()
	wStr := h.wtID.String()

	var resSeq uint64
	if err := h.st.WithWriteTx(context.Background(), func(tx *store.Tx) error {
		if err := tx.UpsertWorkAttempt(store.WorkAttempt{
			RevisionID:      att.RevisionID.String(),
			AttemptID:       att.AttemptID.String(),
			IsCurrent:       true,
			TaskID:          taskID.String(),
			WorkstreamID:    wsID.String(),
			EpisodeID:       &epIDStr,
			RepositoryID:    &rStr,
			WorktreeID:      &wStr,
			LifecycleStatus: "active",
			PayloadJSON:     string(attJSON),
		}); err != nil {
			return err
		}
		if err := tx.UpsertResultEvidence(store.ResultEvidence{
			RevisionID:       res.RevisionID.String(),
			ResultEvidenceID: res.ResultEvidenceID.String(),
			IsCurrent:        true,
			AttemptID:        att.AttemptID.String(),
			Completeness:     string(res.Completeness),
			CreatedAtUS:      h.clk.NowUS(),
			PayloadJSON:      string(resJSON),
		}); err != nil {
			return err
		}
		resSeq = uint64(tx.Seq())
		return nil
	}); err != nil {
		h.t.Fatalf("seedAttemptAndResult: %v", err)
	}
	return att, res, resSeq
}

func (h *psHarness) seedPostNegativeReplayResult(
	att procedure.AttemptRecord,
	resStatus procedure.VerifierStatus,
	resFailure *model.ResultFailure,
) procedure.ResultEvidenceRecord {
	h.t.Helper()
	resID := model.NewResultEvidenceID()
	resRev := model.NewRevisionID()
	res := procedure.ResultEvidenceRecord{
		ResultEvidenceID: resID,
		RevisionID:       resRev,
		AttemptID:        att.AttemptID,
		Completeness:     model.CaptureCompletenessComplete,
		ResultScope:      procedure.ResultScopeComplete,
		VerifierReceipt:  &procedure.VerifierReceipt{Status: resStatus},
		Failure:          resFailure,
		CreatedAtUS:      h.clk.NowUS(),
	}
	resJSON, _ := json.Marshal(res)
	if err := h.st.WithWriteTx(context.Background(), func(tx *store.Tx) error {
		return tx.UpsertResultEvidence(store.ResultEvidence{
			RevisionID:       res.RevisionID.String(),
			ResultEvidenceID: res.ResultEvidenceID.String(),
			IsCurrent:        true,
			AttemptID:        att.AttemptID.String(),
			Completeness:     string(res.Completeness),
			CreatedAtUS:      h.clk.NowUS(),
			PayloadJSON:      string(resJSON),
		})
	}); err != nil {
		h.t.Fatalf("seedPostNegativeReplayResult: %v", err)
	}
	return res
}

func (h *psHarness) buildAlignedPhysicalContext(
	taskID model.TaskID,
	wsID model.WorkstreamID,
	ep model.WorkEpisode,
	att procedure.AttemptRecord,
	res procedure.ResultEvidenceRecord,
	resSeq uint64,
	exposureWM uint64,
	firstReturnedUS int64,
	opSeqOffset uint64,
	normState string,
	dupGroup *model.DuplicateGroupID,
) (procedure.PhysicalContext, model.OperationID, model.OperationID, model.WorkBindingRevisionID, model.WorkBindingRevisionID, model.ScopeEffectID) {
	h.t.Helper()
	opAct := model.NewOperationID()
	opVer := model.NewOperationID()
	wbAct := model.NewWorkBindingRevisionID()
	wbVer := model.NewWorkBindingRevisionID()
	seAct := model.NewScopeEffectID()
	obsAct := testObsID("act-" + opAct.String())
	obsVer := testObsID("ver-" + opVer.String())

	opActSeq := exposureWM + opSeqOffset
	opVerSeq := exposureWM + opSeqOffset + 1
	receiptTime := firstReturnedUS + 500

	pctx := procedure.PhysicalContext{
		ExposureWatermark:   exposureWM,
		FirstReturnedTimeUS: firstReturnedUS,
		Operations: map[model.OperationID]procedure.OperationWithSeq{
			opAct: {
				Seq: opActSeq,
				Operation: procedure.OperationRecord{
					OperationID:                opAct,
					OperationRevision:          1,
					HostOccurrenceID:           model.HostOccurrenceIDFromDigest(sha256.Sum256([]byte(opAct.String()))),
					PairingState:               "paired",
					CorrelationStrength:        model.CorrelationExact,
					NormalizationState:         normState,
					PossibleDuplicateGroupID:   dupGroup,
					InputSourceObservationRefs: []model.SourceObservationID{obsAct},
					ScopeEffectIDs:             []model.ScopeEffectID{seAct},
				},
			},
			opVer: {
				Seq: opVerSeq,
				Operation: procedure.OperationRecord{
					OperationID:                opVer,
					OperationRevision:          1,
					HostOccurrenceID:           model.HostOccurrenceIDFromDigest(sha256.Sum256([]byte(opVer.String()))),
					PairingState:               "paired",
					CorrelationStrength:        model.CorrelationExact,
					NormalizationState:         normState,
					PossibleDuplicateGroupID:   dupGroup,
					InputSourceObservationRefs: []model.SourceObservationID{obsVer},
				},
			},
		},
		InputObsByOp: map[model.OperationID][]procedure.InputObsTiming{
			opAct: {{ObservationID: obsAct, ObsSeq: opActSeq, ReceiptRecordedAtUS: receiptTime}},
			opVer: {{ObservationID: obsVer, ObsSeq: opVerSeq, ReceiptRecordedAtUS: receiptTime}},
		},
		Bindings: map[model.WorkBindingRevisionID]procedure.WorkBindingRecord{
			wbAct: {
				WorkBindingRevisionID: wbAct,
				RevisionGeneration:    1,
				OperationID:           opAct,
				AssignmentStatus:      "resolved",
				PrimaryBinding: procedure.PrimaryWorkBinding{
					TaskID:       &taskID,
					WorkstreamID: &wsID,
					AttemptID:    &att.AttemptID,
					EpisodeID:    &ep.EpisodeID,
				},
				ScopeEffectRefs: []model.ScopeEffectID{seAct},
				RecordedAtUS:    receiptTime,
			},
			wbVer: {
				WorkBindingRevisionID: wbVer,
				RevisionGeneration:    1,
				OperationID:           opVer,
				AssignmentStatus:      "resolved",
				PrimaryBinding: procedure.PrimaryWorkBinding{
					TaskID:       &taskID,
					WorkstreamID: &wsID,
					AttemptID:    &att.AttemptID,
					EpisodeID:    &ep.EpisodeID,
				},
				RecordedAtUS: receiptTime,
			},
		},
		CurrentBindingByOperation: map[model.OperationID]model.WorkBindingRevisionID{
			opAct: wbAct,
			opVer: wbVer,
		},
		Attempts: map[model.AttemptID]procedure.AttemptRecord{
			att.AttemptID: att,
		},
		Episodes: map[model.RevisionID]model.WorkEpisode{
			ep.RevisionID: ep,
		},
		ScopeEffects: map[model.ScopeEffectID]procedure.ScopeEffectRecord{
			seAct: {
				ScopeEffectID: seAct,
				OperationID:   opAct,
				RepositoryID:  &h.repoID,
				WorktreeID:    &h.wtID,
			},
		},
		Results: map[model.RevisionID]procedure.ResultWithSeq{
			res.RevisionID: {Result: res, Seq: resSeq},
		},
	}
	return pctx, opAct, opVer, wbAct, wbVer, seAct
}

func (h *psHarness) latestUsageForTask(procRevID model.RevisionID, taskID model.TaskID) (model.ProcedureUsageRevision, bool) {
	h.t.Helper()
	var found bool
	var out model.ProcedureUsageRevision
	err := h.st.WithReadTx(context.Background(), func(rx *store.ReadTx) error {
		rows, _, err := rx.ListProcedureUsageRefs(procRevID.String(), "", 64)
		if err != nil {
			return err
		}
		for _, r := range rows {
			if r.IsCurrent && r.TaskID == taskID.String() {
				if err := json.Unmarshal([]byte(r.PayloadJSON), &out); err != nil {
					return err
				}
				found = true
				break
			}
		}
		return nil
	})
	if err != nil {
		h.t.Fatalf("latestUsageForTask: %v", err)
	}
	return out, found
}

func (h *psHarness) countProcedureUsages() int {
	h.t.Helper()
	var count int
	err := h.st.WithReadTx(context.Background(), func(rx *store.ReadTx) error {
		stmt, _, err := rx.Conn().Prepare(`SELECT COUNT(*) FROM procedure_usages`)
		if err != nil {
			return err
		}
		defer stmt.Close()
		if stmt.Step() {
			count = stmt.ColumnInt(0)
		}
		return nil
	})
	if err != nil {
		h.t.Fatalf("countProcedureUsages: %v", err)
	}
	return count
}

func (h *psHarness) defaultDreamConfig() (config.Config, [32]byte) {
	cfg := config.DefaultConfig()
	cfg.Llm.Enabled = true
	cfg.Llm.Model = "test-model-v1"
	cfg.Llm.DailyCallBudget = 20
	cfg.Llm.DailyInputTokenBudget = 500_000
	cfg.Llm.DailyOutputTokenBudget = 100_000
	cfg.Dreaming.DeepEnabled = true
	cfg.Dreaming.DeepAutoAcceptDescriptive = true
	cfg.Dreaming.DeepMaxClustersPerRun = 8
	cfg.Dreaming.DeepMinDelta = 1
	var hash [32]byte
	hash[0] = 0x55
	hash[31] = 0xAA
	return cfg, hash
}
