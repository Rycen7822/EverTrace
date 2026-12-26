package governance

import (
	"context"
	"testing"

	"evertrace/core/model"
	"evertrace/storage/store"
)

func TestSubmitProposalDedupAndSuppressionKey(t *testing.T) {
	env := newRevTestEnv(t)
	ctx := context.Background()
	obs1, obs2, obs3 := revTestObs(0x01), revTestObs(0x02), revTestObs(0x03)

	draft := env.atomDraft(model.AtomKindConstraint, env.repoScope(), "build", "requires", "Always run go vet.", obs1)
	req := SubmitProposalRequest{
		TargetKind: model.ProposalTargetAtom, Operation: model.ProposalOpCreate,
		Payload: model.ProposalPayload{
			Kind: model.ProposalTargetAtom, Atom: &model.AtomProposalPayload{Operation: model.ProposalOpCreate, Draft: &draft},
		},
		EvidenceRefs:     []string{obs1.String()},
		SourceCohortRefs: []string{obs1.String()},
		Eligibility:      model.EligibilityManualRequired,
		CreatedBy:        model.ProposalCreatedByAgent,
	}

	first, err := env.svc.SubmitProposal(ctx, req)
	if err != nil || first.Kind != SubmitOutcomeRevision || first.Proposal == nil {
		t.Fatalf("first submit failed: out=%+v err=%v", first, err)
	}
	if dup, err := env.svc.SubmitProposal(ctx, req); err != nil || dup.Kind != SubmitOutcomeNoDelta {
		t.Fatalf("duplicate submit should be NoDelta: out=%+v err=%v", dup, err)
	}

	reqMoreEv := req
	reqMoreEv.EvidenceRefs = []string{obs1.String(), obs2.String()}
	merged, err := env.svc.SubmitProposal(ctx, reqMoreEv)
	if err != nil || merged.Kind != SubmitOutcomeRevision || merged.Proposal == nil ||
		merged.Proposal.ProposalID != first.Proposal.ProposalID || len(merged.Proposal.EvidenceRefs) != 2 {
		t.Fatalf("evidence merge submit failed: out=%+v err=%v", merged, err)
	}

	w := model.WaitingOnNewEvidence
	env.mustDisposeView(env.reviewProposal(merged.Proposal), &w)
	reqMoreEv.EvidenceRefs = []string{obs1.String(), obs2.String(), obs3.String()}
	if defDup, err := env.svc.SubmitProposal(ctx, reqMoreEv); err != nil || defDup.Kind != SubmitOutcomeNoDelta {
		t.Fatalf("resubmit against deferred proposal must be NoDelta: out=%+v err=%v", defDup, err)
	}

	draft2 := env.atomDraft(model.AtomKindFact, env.repoScope(), "db", "uses", "Uses sqlite.", obs2)
	req2 := SubmitProposalRequest{
		TargetKind: model.ProposalTargetAtom, Operation: model.ProposalOpCreate,
		Payload: model.ProposalPayload{
			Kind: model.ProposalTargetAtom, Atom: &model.AtomProposalPayload{Operation: model.ProposalOpCreate, Draft: &draft2},
		},
		EvidenceRefs:     []string{obs2.String()},
		SourceCohortRefs: []string{obs2.String()},
		Eligibility:      model.EligibilityManualRequired,
		CreatedBy:        model.ProposalCreatedByAgent,
	}
	sub2, err := env.svc.SubmitProposal(ctx, req2)
	if err != nil || sub2.Kind != SubmitOutcomeRevision {
		t.Fatalf("sub2 failed: %+v %v", sub2, err)
	}
	env.mustDisposeView(env.reviewProposal(sub2.Proposal), nil)

	if suppressed, err := env.svc.SubmitProposal(ctx, req2); err != nil || suppressed.Kind != SubmitOutcomeNoDelta {
		t.Fatalf("rejected suppression_key must block re-emission: out=%+v err=%v", suppressed, err)
	}

	req2NewCohort := req2
	req2NewCohort.SourceCohortRefs = []string{obs3.String()}
	req2NewCohort.EvidenceRefs = []string{obs3.String()}
	if reemitted, err := env.svc.SubmitProposal(ctx, req2NewCohort); err != nil || reemitted.Kind != SubmitOutcomeRevision {
		t.Fatalf("fresh source cohort should not be suppressed: out=%+v err=%v", reemitted, err)
	}
}

func TestBuildAcceptedProposalTransitionAndReconciledPending(t *testing.T) {
	env := newRevTestEnv(t)
	obs1 := revTestObs(0x05)
	prop := env.submitAtomCreate(env.atomDraft(model.AtomKindFact, env.repoScope(), "ci", "runs", "Runs unit tests.", obs1))

	scope := env.repoScope()
	val, acc, err := BuildAcceptedProposalTransition(
		*prop, model.NewRevisionID(),
		model.AcceptedProposalTarget{
			Kind: model.AcceptedTargetAtom, AtomID: model.NewAtomID(), AtomRevisionID: model.NewRevisionID(), StructureHash: revTestHash(0x99),
		},
		ProposalAcceptanceAudit{
			ReviewerIdentity: "web_user", AcceptanceEventRef: "audit:test",
			AuthorityBasis: model.ProposalAcceptanceAuthority{
				Kind: model.AcceptanceAuthorityWebAcceptance, UserSourceObservationRef: obs1,
				AuthorizedScopeCeiling: &scope, Intent: &model.WebAcceptanceIntent{},
			},
		},
		prop.CreatedAtUS+10,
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

func TestDeletionAdmissionFixedSuppressionAndHistoricalConflict(t *testing.T) {
	env := newRevTestEnv(t)
	ctx := context.Background()
	obsOrig, obsFresh := revTestObs(0x1a), revTestObs(0x1b)

	origDraft := env.atomDraft(model.AtomKindFact, env.repoScope(), "legacy_cache", "stores", "Legacy cache writes ephemeral tokens.", obsOrig)
	atom, _ := env.submitAndAcceptAtom(origDraft)

	guards, err := model.DeriveAtomDeletionGuards(atom.AtomID, atom.Kind, atom.Value, atom.Scope, []string{obsOrig.String()})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := env.store.ForgetObject(ctx, store.ForgetObjectRequest{
		TargetKind: "atom", TargetID: atom.AtomID.String(), Guards: guards, RecordedAtUS: env.clock.Add(1000),
	}); err != nil {
		t.Fatalf("ForgetObject failed: %v", err)
	}

	submitAtom := func(draft model.AtomDraft, obs model.SourceObservationID) (*SubmitProposalOutcome, error) {
		return env.svc.SubmitProposal(ctx, SubmitProposalRequest{
			TargetKind: model.ProposalTargetAtom, Operation: model.ProposalOpCreate,
			Payload: model.ProposalPayload{
				Kind: model.ProposalTargetAtom, Atom: &model.AtomProposalPayload{Operation: model.ProposalOpCreate, Draft: &draft},
			},
			EvidenceRefs:           []string{obs.String()},
			SourceCohortRefs:       []string{obs.String()},
			Eligibility:            model.EligibilityAutoEligible,
			CreatedBy:              model.ProposalCreatedByAgent,
			CheckDeletionAdmission: true,
		})
	}

	// Exact same forgotten payload + same derivation cohort -> FixedSuppression.
	sameAll := env.atomDraft(model.AtomKindFact, env.repoScope(), "legacy_cache", "stores", "Legacy cache writes ephemeral tokens.", obsOrig)
	if out, err := submitAtom(sameAll, obsOrig); err != nil || out.Kind != SubmitOutcomeFixedSuppression {
		t.Fatalf("expected FixedSuppression on exact forgotten payload+cohort, got %+v err=%v", out, err)
	}

	// Exact forgotten payload from fresh source -> HistoricalConflict requiring explicit Reauthorize.
	samePayloadFreshObs := env.atomDraft(
		model.AtomKindFact, env.repoScope(), "legacy_cache", "stores", "Legacy cache writes ephemeral tokens.", obsFresh,
	)
	hc, err := submitAtom(samePayloadFreshObs, obsFresh)
	if err != nil || hc.Kind != SubmitOutcomeRevision || !hc.HistoricalConflict {
		t.Fatalf("expected HistoricalConflict on forgotten payload from fresh cohort, got %+v err=%v", hc, err)
	}
	if hc.Proposal.Eligibility != model.EligibilityManualRequired ||
		hc.Proposal.ReviewReason == nil || *hc.Proposal.ReviewReason != "forgotten_object_historical_conflict" {
		t.Fatalf("unexpected historical conflict metadata: %+v", hc.Proposal)
	}

	view := env.reviewProposal(hc.Proposal)
	if view.Reauthorization == nil || view.Reauthorization.Target.AtomID != atom.AtomID || !view.WebAcceptAvailable {
		t.Fatalf("expected Reauthorization view pointing to forgotten atom %s, got %+v", atom.AtomID, view)
	}
	if noReauth := env.acceptView(view); noReauth.Status != ReviewStatusUnavailable {
		t.Fatalf("accept without Reauthorize must be unavailable: %+v", noReauth)
	}
	env.mustAcceptView(view, func(r *AcceptProposalReq) { r.Reauthorize = true })

	// Unrelated fresh payload in same scope -> clear (allowed without conflict).
	freshDraft := env.atomDraft(model.AtomKindFact, env.repoScope(), "new_cache", "stores", "Fresh cache stores encrypted sessions.", obsFresh)
	if clear, err := submitAtom(freshDraft, obsFresh); err != nil || clear.Kind != SubmitOutcomeRevision || clear.HistoricalConflict {
		t.Fatalf("expected clear submission for unrelated atom, got %+v err=%v", clear, err)
	}
}
