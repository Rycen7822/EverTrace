package governance

import (
	"context"
	"errors"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"evertrace/internal/codec"
	"evertrace/internal/model"
	"evertrace/internal/security"
	"evertrace/internal/store"
)

type revTestEnv struct {
	t      *testing.T
	store  *store.Store
	svc    *ReviewService
	clock  atomic.Int64
	repoID model.RepositoryID
	wtID   model.WorktreeID
	taskID model.TaskID
}

func newRevTestEnv(t *testing.T, opts ...ReviewOption) *revTestEnv {
	t.Helper()
	dataDir := filepath.Join(t.TempDir(), "data")
	st, err := store.Open(dataDir)
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })

	env := &revTestEnv{
		t:      t,
		store:  st,
		repoID: model.NewRepositoryID(),
		wtID:   model.NewWorktreeID(),
		taskID: model.NewTaskID(),
	}
	env.clock.Store(1_700_000_000_000_000)

	devKey, err := security.DeviceKeyFromBytes(1, revTestHash(0xde))
	if err != nil {
		t.Fatalf("DeviceKeyFromBytes: %v", err)
	}
	allOpts := append([]ReviewOption{
		WithReviewClock(func() time.Time { return time.UnixMicro(env.clock.Add(1000)) }),
		WithReviewDeviceKey(devKey),
		WithReviewConfigHash(revTestHash(0xcf)),
	}, opts...)
	env.svc = NewReviewService(st, allOpts...)

	ctx := context.Background()
	nowUS := env.clock.Load()
	err = st.WithWriteTx(ctx, func(tx *store.Tx) error {
		if err := tx.UpsertRepository(store.Repository{
			RepositoryID:       env.repoID.String(),
			RepositoryRevision: 1,
			ObjectFormat:       "sha1",
			CommonDirDev:       1,
			CommonDirIno:       1,
			CurrentPath:        "/tmp/evertrace-demo",
			RecordedAtUS:       nowUS,
			PayloadJSON:        `{}`,
		}); err != nil {
			return err
		}
		wtPath := "/tmp/evertrace-demo"
		if err := tx.UpsertWorktree(store.Worktree{
			WorktreeID:       env.wtID.String(),
			WorktreeRevision: 1,
			IsCurrent:        true,
			RepositoryID:     env.repoID.String(),
			Kind:             "main",
			Lifecycle:        "active",
			CurrentPath:      &wtPath,
			RecordedAtUS:     nowUS,
			PayloadJSON:      `{}`,
		}); err != nil {
			return err
		}
		return tx.UpsertTask(store.Task{
			RevisionID:    model.NewRevisionID().String(),
			TaskID:        env.taskID.String(),
			IsCurrent:     true,
			Lifecycle:     "active",
			CanonicalGoal: "Verify governance review service",
			CreatedAtUS:   nowUS,
			OccurredAtUS:  nowUS,
			IngestedAtUS:  nowUS,
			PayloadJSON:   `{}`,
		})
	})
	if err != nil {
		t.Fatalf("seed test env: %v", err)
	}
	return env
}

func (e *revTestEnv) repoScope() model.Scope { return model.RepositoryScope(e.repoID) }
func (e *revTestEnv) wtScope() model.Scope   { return model.WorktreeScope(e.repoID, e.wtID) }
func (e *revTestEnv) taskScope() model.Scope { return model.TaskScope(e.taskID) }

func (e *revTestEnv) atomDraft(kind model.AtomKind, scope model.Scope, subj, pred, text string, obs model.SourceObservationID) model.AtomDraft {
	ep := model.EpistemicUnverified
	if kind.IsNormative() {
		ep = model.EpistemicNotApplicable
	}
	return model.AtomDraft{
		Kind:            kind,
		EpistemicStatus: ep,
		Value: model.AtomValue{
			Text:                 text,
			Subject:              subj,
			Predicate:            pred,
			Qualifiers:           codec.NonNilSlice[model.SemanticQualifier]{},
			CriticalRevisionRefs: codec.NonNilSlice[model.RevisionID]{},
		},
		Scope:                   scope,
		ApplicabilityExpr:       model.ApplicabilityAlways(),
		ValidityInterval:        model.ValidityInterval{ValidFromUS: 1_000_000},
		Provenance:              codec.NonNilSlice[model.AtomProvenance]{model.ProvenanceAgentClaimed},
		SourceObservationRefs:   codec.NonNilSlice[model.SourceObservationID]{obs},
		EvidenceRefs:            codec.NonNilSlice[string]{obs.String()},
		SupersedesRevisionRefs:  codec.NonNilSlice[model.RevisionID]{},
		SupportsRevisionRefs:    codec.NonNilSlice[model.RevisionID]{},
		ContradictsRevisionRefs: codec.NonNilSlice[model.RevisionID]{},
	}
}

func (e *revTestEnv) procDraft(scope model.Scope, title, summary string, supportRefs []model.RevisionID, evRef string) model.ProcedureDraft {
	if supportRefs == nil {
		supportRefs = []model.RevisionID{}
	}
	return model.ProcedureDraft{
		Scope:   scope,
		Title:   title,
		Summary: summary,
		Kind:    model.ProcedureKindWorkflow,
		When: model.ProcedureWhen{
			Goals:    codec.NonNilSlice[string]{title},
			Targets:  codec.NonNilSlice[string]{},
			Signals:  codec.NonNilSlice[string]{},
			Stage:    "implement",
			Requires: codec.NonNilSlice[string]{},
			Excludes: codec.NonNilSlice[string]{},
		},
		ConditionIRVersion: 1,
		ApplicabilityExpr:  model.ConstraintEq(model.FieldRevisionActive, model.BoolValue(true)),
		AvoidExpr:          model.ConstraintEq(model.FieldRevisionActive, model.BoolValue(false)),
		CompletionExpr:     model.ConstraintEq(model.FieldRevisionActive, model.BoolValue(false)),
		Actions: model.ProcedureActions{
			Stages:   codec.NonNilSlice[string]{"Step 1: inspect", "Step 2: test"},
			Branches: codec.NonNilSlice[model.ProcedureBranch]{},
			Avoid:    codec.NonNilSlice[string]{},
		},
		Done: model.ProcedureDone{
			Success: codec.NonNilSlice[string]{"All tests pass"},
			Abort:   codec.NonNilSlice[string]{"Precondition failed"},
			Verify:  codec.NonNilSlice[string]{"go test -race ./..."},
		},
		Pitfalls:            codec.NonNilSlice[string]{},
		EvidenceRefs:        codec.NonNilSlice[string]{evRef},
		SupportRevisionRefs: revNormalizeRevisions(supportRefs),
	}
}

func (e *revTestEnv) submitAndAcceptAtom(draft model.AtomDraft) (model.Atom, model.RevisionProposal) {
	e.t.Helper()
	ctx := context.Background()
	sub, err := e.svc.SubmitProposal(ctx, SubmitProposalRequest{
		TargetKind:       model.ProposalTargetAtom,
		Operation:        model.ProposalOpCreate,
		Payload:          model.ProposalPayload{Kind: model.ProposalTargetAtom, Atom: &model.AtomProposalPayload{Operation: model.ProposalOpCreate, Draft: &draft}},
		EvidenceRefs:     draft.EvidenceRefs,
		SourceCohortRefs: draft.EvidenceRefs,
		Eligibility:      model.EligibilityManualRequired,
		CreatedBy:        model.ProposalCreatedByAgent,
	})
	if err != nil || sub.Kind != SubmitOutcomeRevision || sub.Proposal == nil {
		e.t.Fatalf("submitAndAcceptAtom submit failed: out=%+v err=%v", sub, err)
	}
	view, err := e.svc.ReadProposalReview(ctx, ProposalReviewQuery{
		ProposalID:         sub.Proposal.ProposalID,
		ExpectedRevisionID: sub.Proposal.ProposalRevisionID,
	})
	if err != nil || !view.WebAcceptAvailable {
		e.t.Fatalf("submitAndAcceptAtom review failed: view=%+v err=%v", view, err)
	}
	acc, err := e.svc.AcceptProposal(ctx, AcceptProposalReq{
		RequestID:          model.NewRequestID(),
		ReviewedFrontier:   view.Frontier,
		ProposalID:         sub.Proposal.ProposalID,
		ExpectedRevisionID: sub.Proposal.ProposalRevisionID,
		ExpectedDigest:     view.ConfirmationDigest,
	})
	if err != nil || acc.Status != ReviewStatusApplied {
		e.t.Fatalf("submitAndAcceptAtom accept failed: acc=%+v err=%v", acc, err)
	}
	var acceptedProp model.RevisionProposal
	var atom model.Atom
	err = e.store.WithReadTx(ctx, func(rx *store.ReadTx) error {
		p, _, err := revGetCurrentProposal(rx, sub.Proposal.ProposalID)
		if err != nil {
			return err
		}
		acceptedProp = *p
		a, _, err := revGetCurrentAtom(rx, p.Acceptance.AcceptedTarget.AtomID)
		if err != nil {
			return err
		}
		atom = *a
		return nil
	})
	if err != nil {
		e.t.Fatalf("read accepted atom: %v", err)
	}
	return atom, acceptedProp
}

func (e *revTestEnv) submitAndAcceptProcedure(draft model.ProcedureDraft) (revProcedureWithState, model.RevisionProposal) {
	e.t.Helper()
	ctx := context.Background()
	sub, err := e.svc.SubmitProposal(ctx, SubmitProposalRequest{
		TargetKind:       model.ProposalTargetProcedure,
		Operation:        model.ProposalOpCreate,
		Payload:          model.ProposalPayload{Kind: model.ProposalTargetProcedure, Procedure: &model.ProcedureProposalPayload{Operation: model.ProposalOpCreate, Draft: &draft}},
		EvidenceRefs:     draft.EvidenceRefs,
		SourceCohortRefs: draft.EvidenceRefs,
		Eligibility:      model.EligibilityManualRequired,
		CreatedBy:        model.ProposalCreatedByAgent,
	})
	if err != nil || sub.Kind != SubmitOutcomeRevision || sub.Proposal == nil {
		e.t.Fatalf("submitAndAcceptProcedure submit failed: out=%+v err=%v", sub, err)
	}
	view, err := e.svc.ReadProposalReview(ctx, ProposalReviewQuery{
		ProposalID:         sub.Proposal.ProposalID,
		ExpectedRevisionID: sub.Proposal.ProposalRevisionID,
	})
	if err != nil || !view.WebAcceptAvailable {
		e.t.Fatalf("submitAndAcceptProcedure review failed: view=%+v err=%v", view, err)
	}
	acc, err := e.svc.AcceptProposal(ctx, AcceptProposalReq{
		RequestID:          model.NewRequestID(),
		ReviewedFrontier:   view.Frontier,
		ProposalID:         sub.Proposal.ProposalID,
		ExpectedRevisionID: sub.Proposal.ProposalRevisionID,
		ExpectedDigest:     view.ConfirmationDigest,
	})
	if err != nil || acc.Status != ReviewStatusApplied {
		e.t.Fatalf("submitAndAcceptProcedure accept failed: acc=%+v err=%v", acc, err)
	}
	var acceptedProp model.RevisionProposal
	var proc revProcedureWithState
	err = e.store.WithReadTx(ctx, func(rx *store.ReadTx) error {
		p, _, err := revGetCurrentProposal(rx, sub.Proposal.ProposalID)
		if err != nil {
			return err
		}
		acceptedProp = *p
		pr, err := revGetCurrentProcedure(rx, p.Acceptance.AcceptedTarget.ProcedureID)
		if err != nil {
			return err
		}
		proc = *pr
		return nil
	})
	if err != nil {
		e.t.Fatalf("read accepted procedure: %v", err)
	}
	return proc, acceptedProp
}

func (e *revTestEnv) bumpBackgroundTick() uint64 {
	e.t.Helper()
	var seq uint64
	err := e.store.WithWriteTx(context.Background(), func(tx *store.Tx) error {
		seq = uint64(tx.Seq())
		return tx.UpsertJob(store.Job{
			JobID:             model.NewJobID().String(),
			IdempotencyKey:    "bg-tick:" + model.NewRevisionID().String(),
			Kind:              "background_tick_v1",
			TargetRevision:    model.NewRevisionID().String(),
			TargetWatermark:   tx.Seq(),
			TargetGeneration:  1,
			AlgorithmRevision: "bg_v1",
			State:             "succeeded",
			Attempt:           1,
			ConfigHash:        revTestHash(0xbb),
			BudgetJSON:        `{}`,
			OccurredAtUS:      e.clock.Add(100),
		})
	})
	if err != nil {
		e.t.Fatalf("bumpBackgroundTick: %v", err)
	}
	return seq
}

func TestSubmitProposalDedupAndSuppressionKey(t *testing.T) {
	env := newRevTestEnv(t)
	ctx := context.Background()
	obs1 := revTestObs(0x01)
	obs2 := revTestObs(0x02)
	obs3 := revTestObs(0x03)

	draft := env.atomDraft(model.AtomKindConstraint, env.repoScope(), "build", "requires", "Always run go vet.", obs1)
	req := SubmitProposalRequest{
		TargetKind:       model.ProposalTargetAtom,
		Operation:        model.ProposalOpCreate,
		Payload:          model.ProposalPayload{Kind: model.ProposalTargetAtom, Atom: &model.AtomProposalPayload{Operation: model.ProposalOpCreate, Draft: &draft}},
		EvidenceRefs:     []string{obs1.String()},
		SourceCohortRefs: []string{obs1.String()},
		Eligibility:      model.EligibilityManualRequired,
		CreatedBy:        model.ProposalCreatedByAgent,
	}

	// 1. Initial submit creates Pending proposal.
	first, err := env.svc.SubmitProposal(ctx, req)
	if err != nil || first.Kind != SubmitOutcomeRevision || first.Proposal == nil {
		t.Fatalf("first submit failed: out=%+v err=%v", first, err)
	}

	// 2. Identical resubmit -> NoDelta.
	dup, err := env.svc.SubmitProposal(ctx, req)
	if err != nil || dup.Kind != SubmitOutcomeNoDelta {
		t.Fatalf("duplicate submit should be NoDelta: out=%+v err=%v", dup, err)
	}

	// 3. Same fingerprint + new evidence_ref -> merges evidence_refs in successor revision.
	reqMoreEv := req
	reqMoreEv.EvidenceRefs = []string{obs1.String(), obs2.String()}
	merged, err := env.svc.SubmitProposal(ctx, reqMoreEv)
	if err != nil || merged.Kind != SubmitOutcomeRevision || merged.Proposal == nil {
		t.Fatalf("evidence merge submit failed: out=%+v err=%v", merged, err)
	}
	if merged.Proposal.ProposalID != first.Proposal.ProposalID || len(merged.Proposal.EvidenceRefs) != 2 {
		t.Fatalf("expected merged evidence on same proposal_id, got %+v", merged.Proposal)
	}

	// 4. Defer -> resubmit returns NoDelta leaving deferred intact.
	w := model.WaitingOnNewEvidence
	_, err = env.svc.ReviseProposalStatus(ctx, ReviseProposalStatusRequest{
		ProposalID:   first.Proposal.ProposalID,
		NextStatus:   model.ProposalStatusDeferred,
		WaitingOn:    []model.ProposalWaitingOn{w},
		ReviewReason: revStrPtr("web_deferred"),
	})
	if err != nil {
		t.Fatalf("defer failed: %v", err)
	}
	reqMoreEv.EvidenceRefs = []string{obs1.String(), obs2.String(), obs3.String()}
	defDup, err := env.svc.SubmitProposal(ctx, reqMoreEv)
	if err != nil || defDup.Kind != SubmitOutcomeNoDelta {
		t.Fatalf("resubmit against deferred proposal must be NoDelta: out=%+v err=%v", defDup, err)
	}

	// 5. Reject activates permanent suppression_key!
	draft2 := env.atomDraft(model.AtomKindFact, env.repoScope(), "db", "uses", "Uses sqlite.", obs2)
	req2 := SubmitProposalRequest{
		TargetKind:       model.ProposalTargetAtom,
		Operation:        model.ProposalOpCreate,
		Payload:          model.ProposalPayload{Kind: model.ProposalTargetAtom, Atom: &model.AtomProposalPayload{Operation: model.ProposalOpCreate, Draft: &draft2}},
		EvidenceRefs:     []string{obs2.String()},
		SourceCohortRefs: []string{obs2.String()},
		Eligibility:      model.EligibilityManualRequired,
		CreatedBy:        model.ProposalCreatedByAgent,
	}
	sub2, err := env.svc.SubmitProposal(ctx, req2)
	if err != nil || sub2.Kind != SubmitOutcomeRevision {
		t.Fatalf("sub2 failed: %+v %v", sub2, err)
	}
	if _, err := env.svc.ReviseProposalStatus(ctx, ReviseProposalStatusRequest{
		ProposalID:   sub2.Proposal.ProposalID,
		NextStatus:   model.ProposalStatusRejected,
		ReviewReason: revStrPtr("web_rejected"),
	}); err != nil {
		t.Fatalf("reject sub2 failed: %v", err)
	}

	// Identical (fingerprint, source_cohort_hash, base_revision_id) is permanently suppressed!
	suppressed, err := env.svc.SubmitProposal(ctx, req2)
	if err != nil || suppressed.Kind != SubmitOutcomeNoDelta {
		t.Fatalf("rejected suppression_key must block re-emission: out=%+v err=%v", suppressed, err)
	}

	// Different source cohort produces a different suppression_key and is allowed!
	req2NewCohort := req2
	req2NewCohort.SourceCohortRefs = []string{obs3.String()}
	req2NewCohort.EvidenceRefs = []string{obs3.String()}
	reemitted, err := env.svc.SubmitProposal(ctx, req2NewCohort)
	if err != nil || reemitted.Kind != SubmitOutcomeRevision {
		t.Fatalf("fresh source cohort should not be suppressed: out=%+v err=%v", reemitted, err)
	}
}

func TestBuildAcceptedProposalTransitionAndReconciledPending(t *testing.T) {
	env := newRevTestEnv(t)
	ctx := context.Background()
	obs1 := revTestObs(0x05)
	obs2 := revTestObs(0x06)

	draft := env.atomDraft(model.AtomKindFact, env.repoScope(), "ci", "runs", "Runs unit tests.", obs1)
	sub, err := env.svc.SubmitProposal(ctx, SubmitProposalRequest{
		TargetKind:       model.ProposalTargetAtom,
		Operation:        model.ProposalOpCreate,
		Payload:          model.ProposalPayload{Kind: model.ProposalTargetAtom, Atom: &model.AtomProposalPayload{Operation: model.ProposalOpCreate, Draft: &draft}},
		EvidenceRefs:     []string{obs1.String()},
		SourceCohortRefs: []string{obs1.String()},
		Eligibility:      model.EligibilityManualRequired,
		CreatedBy:        model.ProposalCreatedByAgent,
	})
	if err != nil {
		t.Fatal(err)
	}

	// Reconcile pending proposal in-place with review_reason = "asset_extraction_v1" (commit 3975be48).
	updatedDraft := draft
	updatedDraft.Value.Text = "Runs unit and race tests."
	reconciled, err := env.svc.UpdatePendingProposal(ctx, UpdatePendingProposalRequest{
		ProposalID:          sub.Proposal.ProposalID,
		ExpectedRevisionID:  &sub.Proposal.ProposalRevisionID,
		Payload:             model.ProposalPayload{Kind: model.ProposalTargetAtom, Atom: &model.AtomProposalPayload{Operation: model.ProposalOpCreate, Draft: &updatedDraft}},
		AddEvidenceRefs:     []string{obs2.String()},
		AddSourceCohortRefs: []string{obs2.String()},
		ReviewReason:        "asset_extraction_v1",
	})
	if err != nil {
		t.Fatalf("UpdatePendingProposal failed: %v", err)
	}
	if reconciled.ReviewReason == nil || *reconciled.ReviewReason != "asset_extraction_v1" {
		t.Fatalf("expected review_reason=asset_extraction_v1, got %v", reconciled.ReviewReason)
	}

	// Transition Pending(review_reason="asset_extraction_v1") -> Validating(reason=nil) -> Accepted!
	scope := env.repoScope()
	val, acc, err := BuildAcceptedProposalTransition(
		*reconciled,
		model.NewRevisionID(),
		model.AcceptedProposalTarget{
			Kind:           model.AcceptedTargetAtom,
			AtomID:         model.NewAtomID(),
			AtomRevisionID: model.NewRevisionID(),
			StructureHash:  revTestHash(0x99),
		},
		ProposalAcceptanceAudit{
			ReviewerIdentity:   "web_user",
			AcceptanceEventRef: "audit:test",
			AuthorityBasis: model.ProposalAcceptanceAuthority{
				Kind:                     model.AcceptanceAuthorityWebAcceptance,
				UserSourceObservationRef: obs1,
				AuthorizedScopeCeiling:   &scope,
				Intent:                   &model.WebAcceptanceIntent{ReviewedFrontier: 1, ReviewDigest: revTestHash(0xaa)},
			},
		},
		reconciled.CreatedAtUS+10,
	)
	if err != nil {
		t.Fatalf("BuildAcceptedProposalTransition failed: %v", err)
	}
	if val == nil || val.Status != model.ProposalStatusValidating || val.ReviewReason != nil {
		t.Fatalf("validating step must clear review_reason: %+v", val)
	}
	if acc.Status != model.ProposalStatusAccepted || *acc.ParentProposalRevisionID != val.ProposalRevisionID {
		t.Fatalf("accepted step must link to validating revision: %+v", acc)
	}
}

func TestUserProposalImmunity(t *testing.T) {
	env := newRevTestEnv(t)
	ctx := context.Background()
	obs1 := revTestObs(0x0a)
	obs2 := revTestObs(0x0b)

	// User-created proposal MUST be immune to deep_dream_* and dream_mechanical_*!
	userDraft := env.atomDraft(model.AtomKindConstraint, env.repoScope(), "deploy", "requires", "Require manual approval.", obs1)
	userSub, err := env.svc.SubmitProposal(ctx, SubmitProposalRequest{
		TargetKind:       model.ProposalTargetAtom,
		Operation:        model.ProposalOpCreate,
		Payload:          model.ProposalPayload{Kind: model.ProposalTargetAtom, Atom: &model.AtomProposalPayload{Operation: model.ProposalOpCreate, Draft: &userDraft}},
		EvidenceRefs:     []string{obs1.String()},
		SourceCohortRefs: []string{obs1.String()},
		Eligibility:      model.EligibilityManualRequired,
		CreatedBy:        model.ProposalCreatedByUser,
	})
	if err != nil {
		t.Fatal(err)
	}

	for _, immuneReason := range []string{"deep_dream_v1", "deep_dream_prune", "dream_mechanical_expired", "dream_mechanical_pruned"} {
		_, err := env.svc.ReviseProposalStatus(ctx, ReviseProposalStatusRequest{
			ProposalID:   userSub.Proposal.ProposalID,
			NextStatus:   model.ProposalStatusRejected,
			ReviewReason: revStrPtr(immuneReason),
		})
		var domErr *model.DomainError
		if !errors.As(err, &domErr) || domErr.Code != model.ErrorConflict {
			t.Fatalf("expected conflict for User proposal with reason %q, got %v", immuneReason, err)
		}
	}

	// UpdatePendingProposal MUST also reject User-created proposals!
	editedDraft := userDraft
	editedDraft.Value.Text = "Attempted overwrite."
	_, err = env.svc.UpdatePendingProposal(ctx, UpdatePendingProposalRequest{
		ProposalID:          userSub.Proposal.ProposalID,
		Payload:             model.ProposalPayload{Kind: model.ProposalTargetAtom, Atom: &model.AtomProposalPayload{Operation: model.ProposalOpCreate, Draft: &editedDraft}},
		AddEvidenceRefs:     []string{obs2.String()},
		AddSourceCohortRefs: []string{obs2.String()},
		ReviewReason:        "deep_dream_v1",
	})
	if err == nil {
		t.Fatal("UpdatePendingProposal must reject User-created proposal")
	}

	// Agent-created proposal ALLOWS mechanical expiry AND Deferred -> Pending resurrection!
	agentDraft := env.atomDraft(model.AtomKindClaim, env.repoScope(), "cache", "uses", "Uses LRU.", obs1)
	agentSub, err := env.svc.SubmitProposal(ctx, SubmitProposalRequest{
		TargetKind:       model.ProposalTargetAtom,
		Operation:        model.ProposalOpCreate,
		Payload:          model.ProposalPayload{Kind: model.ProposalTargetAtom, Atom: &model.AtomProposalPayload{Operation: model.ProposalOpCreate, Draft: &agentDraft}},
		EvidenceRefs:     []string{obs1.String()},
		SourceCohortRefs: []string{obs1.String()},
		Eligibility:      model.EligibilityManualRequired,
		CreatedBy:        model.ProposalCreatedByAgent,
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := env.svc.ReviseProposalStatus(ctx, ReviseProposalStatusRequest{
		ProposalID:   agentSub.Proposal.ProposalID,
		NextStatus:   model.ProposalStatusDeferred,
		WaitingOn:    []model.ProposalWaitingOn{model.WaitingOnNewEvidence},
		ReviewReason: revStrPtr("web_deferred"),
	}); err != nil {
		t.Fatal(err)
	}

	revived, err := env.svc.UpdatePendingProposal(ctx, UpdatePendingProposalRequest{
		ProposalID:            agentSub.Proposal.ProposalID,
		Payload:               model.ProposalPayload{Kind: model.ProposalTargetAtom, Atom: &model.AtomProposalPayload{Operation: model.ProposalOpCreate, Draft: &agentDraft}},
		AddEvidenceRefs:       []string{obs2.String()},
		AddSourceCohortRefs:   []string{obs2.String()},
		ReviewReason:          "asset_extraction_v1",
		WakeDeferredToPending: true,
	})
	if err != nil || revived.Status != model.ProposalStatusPending {
		t.Fatalf("expected agent deferred proposal to wake to pending, got %+v err=%v", revived, err)
	}

	res, err := env.svc.ReviseProposalStatus(ctx, ReviseProposalStatusRequest{
		ProposalID:   agentSub.Proposal.ProposalID,
		NextStatus:   model.ProposalStatusRejected,
		ReviewReason: revStrPtr("dream_mechanical_expired"),
	})
	if err != nil || res.Status != ReviewStatusApplied {
		t.Fatalf("agent proposal should allow dream_mechanical_expired: res=%+v err=%v", res, err)
	}
}

func TestDeletionAdmissionFixedSuppressionAndHistoricalConflict(t *testing.T) {
	env := newRevTestEnv(t)
	ctx := context.Background()
	obsOrig := revTestObs(0x1a)
	obsFresh := revTestObs(0x1b)

	// 1. Create and accept an atom, then hard-forget it via store.ForgetObject with matching guards.
	origDraft := env.atomDraft(model.AtomKindFact, env.repoScope(), "legacy_cache", "stores", "Legacy cache writes ephemeral tokens.", obsOrig)
	atom, _ := env.submitAndAcceptAtom(origDraft)

	guards, err := ComputeAtomDeletionGuards(atom.AtomID, atom.Kind, atom.Value, atom.Scope, []string{obsOrig.String()})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := env.store.ForgetObject(ctx, store.ForgetObjectRequest{
		TargetKind:   "atom",
		TargetID:     atom.AtomID.String(),
		Guards:       guards,
		RecordedAtUS: env.clock.Add(1000),
	}); err != nil {
		t.Fatalf("ForgetObject failed: %v", err)
	}

	// 2. Re-proposing exact same content (even from fresh evidence) -> FixedSuppression!
	samePayloadDraft := env.atomDraft(model.AtomKindFact, env.repoScope(), "legacy_cache", "stores", "Legacy cache writes ephemeral tokens.", obsFresh)
	sup1, err := env.svc.SubmitProposal(ctx, SubmitProposalRequest{
		TargetKind:             model.ProposalTargetAtom,
		Operation:              model.ProposalOpCreate,
		Payload:                model.ProposalPayload{Kind: model.ProposalTargetAtom, Atom: &model.AtomProposalPayload{Operation: model.ProposalOpCreate, Draft: &samePayloadDraft}},
		EvidenceRefs:           []string{obsFresh.String()},
		SourceCohortRefs:       []string{obsFresh.String()},
		Eligibility:            model.EligibilityAutoEligible,
		CreatedBy:              model.ProposalCreatedByAgent,
		CheckDeletionAdmission: true,
	})
	if err != nil || sup1.Kind != SubmitOutcomeFixedSuppression {
		t.Fatalf("expected FixedSuppression on exact forgotten payload, got %+v err=%v", sup1, err)
	}

	// 3. Re-proposing DIFFERENT payload from SAME forgotten source cohort -> FixedSuppression!
	sameSourceDraft := env.atomDraft(model.AtomKindFact, env.repoScope(), "legacy_cache", "stores", "Reworded text from same forgotten source.", obsOrig)
	sup2, err := env.svc.SubmitProposal(ctx, SubmitProposalRequest{
		TargetKind:             model.ProposalTargetAtom,
		Operation:              model.ProposalOpCreate,
		Payload:                model.ProposalPayload{Kind: model.ProposalTargetAtom, Atom: &model.AtomProposalPayload{Operation: model.ProposalOpCreate, Draft: &sameSourceDraft}},
		EvidenceRefs:           []string{obsOrig.String()},
		SourceCohortRefs:       []string{obsOrig.String()},
		Eligibility:            model.EligibilityAutoEligible,
		CreatedBy:              model.ProposalCreatedByAgent,
		CheckDeletionAdmission: true,
	})
	if err != nil || sup2.Kind != SubmitOutcomeFixedSuppression {
		t.Fatalf("expected FixedSuppression on same forgotten source cohort, got %+v err=%v", sup2, err)
	}

	// 4. Re-proposing DIFFERENT payload from FRESH source in same (kind, scope) -> HistoricalConflict!
	freshDraft := env.atomDraft(model.AtomKindFact, env.repoScope(), "new_cache", "stores", "Fresh cache stores encrypted sessions.", obsFresh)
	hc, err := env.svc.SubmitProposal(ctx, SubmitProposalRequest{
		TargetKind:             model.ProposalTargetAtom,
		Operation:              model.ProposalOpCreate,
		Payload:                model.ProposalPayload{Kind: model.ProposalTargetAtom, Atom: &model.AtomProposalPayload{Operation: model.ProposalOpCreate, Draft: &freshDraft}},
		EvidenceRefs:           []string{obsFresh.String()},
		SourceCohortRefs:       []string{obsFresh.String()},
		Eligibility:            model.EligibilityAutoEligible,
		CreatedBy:              model.ProposalCreatedByAgent,
		CheckDeletionAdmission: true,
	})
	if err != nil || hc.Kind != SubmitOutcomeRevision || !hc.HistoricalConflict {
		t.Fatalf("expected HistoricalConflict proposal, got %+v err=%v", hc, err)
	}
	if hc.Proposal.Eligibility != model.EligibilityManualRequired {
		t.Fatalf("historical conflict must downgrade eligibility to manual_required, got %s", hc.Proposal.Eligibility)
	}
	if hc.Proposal.ReviewReason == nil || *hc.Proposal.ReviewReason != "forgotten_object_historical_conflict" {
		t.Fatalf("expected review_reason=forgotten_object_historical_conflict, got %v", hc.Proposal.ReviewReason)
	}

	// 5. Web review detects Reauthorization requirement; Accept without Reauthorize fails; Accept with Reauthorize succeeds!
	view, err := env.svc.ReadProposalReview(ctx, ProposalReviewQuery{
		ProposalID:         hc.Proposal.ProposalID,
		ExpectedRevisionID: hc.Proposal.ProposalRevisionID,
	})
	if err != nil || view.Reauthorization == nil || !view.WebAcceptAvailable {
		t.Fatalf("expected Reauthorization view, got %+v err=%v", view, err)
	}
	noReauth, err := env.svc.AcceptProposal(ctx, AcceptProposalReq{
		RequestID:          model.NewRequestID(),
		ReviewedFrontier:   view.Frontier,
		ProposalID:         hc.Proposal.ProposalID,
		ExpectedRevisionID: hc.Proposal.ProposalRevisionID,
		ExpectedDigest:     view.ConfirmationDigest,
		Reauthorize:        false,
	})
	if err != nil || noReauth.Status != ReviewStatusUnavailable {
		t.Fatalf("accept without Reauthorize must be unavailable: %+v err=%v", noReauth, err)
	}
	withReauth, err := env.svc.AcceptProposal(ctx, AcceptProposalReq{
		RequestID:          model.NewRequestID(),
		ReviewedFrontier:   view.Frontier,
		ProposalID:         hc.Proposal.ProposalID,
		ExpectedRevisionID: hc.Proposal.ProposalRevisionID,
		ExpectedDigest:     view.ConfirmationDigest,
		Reauthorize:        true,
	})
	if err != nil || withReauth.Status != ReviewStatusApplied {
		t.Fatalf("accept with Reauthorize must succeed: %+v err=%v", withReauth, err)
	}
}
