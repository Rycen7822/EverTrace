package governance

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"evertrace/core/codec"
	"evertrace/core/model"
	"evertrace/storage/store"
)

func revGetProposalByRevision(r store.Reader, revID model.RevisionID) (*model.RevisionProposal, int64, bool, error) {
	g, ok := govStoreReader(r)
	if !ok {
		return nil, 0, false, store.ErrNotFound
	}
	row, err := g.GetProposalByRef(revID.String())
	if err != nil {
		return nil, 0, false, err
	}
	if row.ProposalRevisionID != revID.String() {
		return nil, 0, false, store.ErrNotFound
	}
	prop, err := govDecodeStrict[model.RevisionProposal](row.PayloadJSON, "proposal rev "+revID.String())
	if err != nil {
		return nil, 0, false, err
	}
	return &prop, row.UpdatedSeq, row.IsCurrent, nil
}

func TestReadInboxOrderingAndFailedJob(t *testing.T) {
	env := newRevTestEnv(t)
	ctx := context.Background()
	obs1, obs2, obs3 := revTestObs(0x51), revTestObs(0x52), revTestObs(0x53)

	addProp := env.submitAtomCreate(
		env.atomDraft(model.AtomKindConstraint, env.repoScope(), "demo-repo: build", "requires", "Explicit add item.", obs1),
	)
	regDraft := env.atomDraft(model.AtomKindFact, env.repoScope(), "db", "uses", "Regular item.", obs2)
	regDraft.Provenance = codec.NonNilSlice[model.AtomProvenance]{model.ProvenanceUserAsserted}
	regProp := env.submitAtomCreate(regDraft, model.ProposalCreatedByUser)
	addProp2 := env.submitAtomCreate(
		env.atomDraft(model.AtomKindFailure, env.repoScope(), "demo-repo: ci", "warns", "Second explicit add.", obs3),
	)

	if err := env.store.WithWriteTx(ctx, func(tx *store.Tx) error {
		return tx.UpsertJob(store.Job{
			JobID:             model.NewJobID().String(),
			IdempotencyKey:    "fail-job:" + regProp.ProposalRevisionID.String(),
			Kind:              "validation_v1",
			TargetRevision:    regProp.ProposalRevisionID.String(),
			TargetWatermark:   tx.Seq(),
			TargetGeneration:  1,
			AlgorithmRevision: "v1",
			State:             "failed",
			Attempt:           1,
			ConfigHash:        revTestHash(0xcc),
			BudgetJSON:        `{}`,
			OccurredAtUS:      env.clock.Add(100),
		})
	}); err != nil {
		t.Fatal(err)
	}

	inbox, err := env.svc.ReadInbox(ctx, InboxQuery{})
	if err != nil {
		t.Fatal(err)
	}
	if len(inbox.Items) != 3 || !inbox.HasFailedJob {
		t.Fatalf("expected 3 items with HasFailedJob=true, got len=%d hasFailed=%v", len(inbox.Items), inbox.HasFailedJob)
	}
	want := []struct {
		id       model.RevisionProposalID
		explicit bool
	}{
		{addProp2.ProposalID, true},
		{addProp.ProposalID, true},
		{regProp.ProposalID, false},
	}
	for i, w := range want {
		if inbox.Items[i].Proposal.ProposalID != w.id || inbox.Items[i].ExplicitAdd != w.explicit {
			t.Fatalf("items[%d] got (%s, explicit=%v), want (%s, explicit=%v)",
				i, inbox.Items[i].Proposal.ProposalID, inbox.Items[i].ExplicitAdd, w.id, w.explicit)
		}
	}
}

func TestAcceptAtomAndProcedureLifecycleWithAuditAndNoSyntheticReceipt(t *testing.T) {
	env := newRevTestEnv(t)
	obs := revTestObs(0x61)

	atom, prop := env.submitAndAcceptAtom(
		env.atomDraft(model.AtomKindConstraint, env.repoScope(), "go", "requires", "Use GOTOOLCHAIN=local.", obs),
	)
	if atom.Authority != model.AuthorityUserExplicit ||
		atom.UserAuthorizationProvenance == nil ||
		atom.UserAuthorizationProvenance.Mode != model.UserAuthWebAcceptance {
		t.Fatalf("unexpected accepted atom authority: %+v", atom)
	}
	if prop.Status != model.ProposalStatusAccepted {
		t.Fatalf("expected accepted proposal, got %s", prop.Status)
	}
	if n := env.queryInt64(`SELECT COUNT(*) FROM source_records`); n != 0 {
		t.Fatalf("Web acceptance must NOT write synthetic source_records, got %d", n)
	}
	if n := env.queryInt64(`SELECT COUNT(*) FROM governance_audit_events WHERE action = 'accept'`); n != 1 {
		t.Fatalf("expected 1 governance_audit_events row, got %d", n)
	}

	compDraft := env.atomDraft(model.AtomKindConstraint, env.repoScope(), "go", "requires", "Competing replacement.", obs)
	compProp := env.submitAtomOp(atom, model.ProposalOpReplace, &model.AtomProposalPayload{
		Operation: model.ProposalOpReplace, Draft: &compDraft,
	}, obs)
	depProp := env.submitAtomOp(atom, model.ProposalOpDeprecate, &model.AtomProposalPayload{
		Operation: model.ProposalOpDeprecate, Reason: "Superseded policy",
	}, obs)
	depView := env.reviewProposal(depProp)
	if !depView.WebAcceptAvailable {
		t.Fatalf("depView unavailable: %+v", depView)
	}
	env.mustAcceptView(depView)

	if cur := env.readAtom(atom.AtomID); cur.LifecycleStatus != model.AtomLifecycleDeprecated {
		t.Fatalf("expected deprecated atom, got %s", cur.LifecycleStatus)
	}
	compCur := env.readProposal(compProp.ProposalID)
	if compCur.Status != model.ProposalStatusSuperseded || compCur.ReviewReason == nil || *compCur.ReviewReason != "base_revision_changed" {
		t.Fatalf("expected competing proposal cascaded to superseded(base_revision_changed), got %+v", compCur)
	}

	proc, _ := env.submitAndAcceptProcedure(env.procDraft(env.repoScope(), "Deploy flow", "Standard deploy", nil, obs.String()))
	if proc.PublicationState != model.ProcedureActiveProbationary || proc.Revision.RevisionGeneration != 1 {
		t.Fatalf("unexpected procedure after create: %+v", proc)
	}

	procDepProp := env.submitProcOp(proc, model.ProposalOpDeprecate, &model.ProcedureProposalPayload{
		Operation: model.ProposalOpDeprecate, Reason: "Obsolete workflow",
	}, obs)
	procDepView := env.reviewProposal(procDepProp)
	if !procDepView.IsProcedureDeprecateNoDraft || !procDepView.WebAcceptAvailable {
		t.Fatalf("procedure deprecate view failed: %+v", procDepView)
	}
	env.mustAcceptView(procDepView)
	if curP := env.readProc(proc.Revision.ProcedureID); curP.PublicationState != model.ProcedureSuperseded {
		t.Fatalf("expected superseded procedure, got %s", curP.PublicationState)
	}
}

func TestMergeAcceptAtomAndProcedure(t *testing.T) {
	obs := revTestObs(0x62)

	t.Run("atom_merge", func(t *testing.T) {
		env := newRevTestEnv(t)
		a1, _ := env.submitAndAcceptAtom(env.atomDraft(model.AtomKindFact, env.repoScope(), "db", "uses", "Uses WAL.", obs))
		a2, _ := env.submitAndAcceptAtom(env.atomDraft(model.AtomKindFact, env.repoScope(), "db", "uses", "Uses busy_timeout.", obs))

		mergedRefs := revNormalizeRevisions([]model.RevisionID{a1.RevisionID, a2.RevisionID})
		mergeDraft := env.atomDraft(model.AtomKindFact, env.repoScope(), "db", "uses", "Uses SQLite WAL with busy_timeout.", obs)
		mergeDraft.SupersedesRevisionRefs = mergedRefs

		prop := env.submitAtomOp(a1, model.ProposalOpMerge, &model.AtomProposalPayload{
			Operation: model.ProposalOpMerge, Draft: &mergeDraft, MergedRevisionRefs: mergedRefs,
		}, obs)
		view := env.reviewProposal(prop)
		if !view.MergeAndAcceptEligible || !view.WebAcceptAvailable {
			t.Fatalf("expected atom merge eligible, got %+v", view)
		}
		env.mustAcceptView(view)

		cur1 := env.readAtom(a1.AtomID)
		if cur1.LifecycleStatus != model.AtomLifecycleActive || cur1.Value.Text != "Uses SQLite WAL with busy_timeout." {
			t.Fatalf("unexpected merged base atom: %+v", cur1)
		}
		if cur2 := env.readAtom(a2.AtomID); cur2.LifecycleStatus != model.AtomLifecycleSuperseded {
			t.Fatalf("expected non-base merged atom superseded, got %s", cur2.LifecycleStatus)
		}
	})

	t.Run("procedure_merge", func(t *testing.T) {
		env := newRevTestEnv(t)
		p1, _ := env.submitAndAcceptProcedure(env.procDraft(env.repoScope(), "Build A", "Build step A", nil, obs.String()))
		p2, _ := env.submitAndAcceptProcedure(env.procDraft(env.repoScope(), "Build B", "Build step B", nil, obs.String()))

		mergedRefs := revNormalizeRevisions([]model.RevisionID{p1.Revision.RevisionID, p2.Revision.RevisionID})
		mergedDraft := env.procDraft(env.repoScope(), "Unified Build", "Merged build steps A+B", nil, obs.String())
		prop := env.submitProcOp(p1, model.ProposalOpMerge, &model.ProcedureProposalPayload{
			Operation: model.ProposalOpMerge, Draft: &mergedDraft, MergedRevisionRefs: mergedRefs,
		}, obs)
		view := env.reviewProposal(prop)
		if !view.MergeAndAcceptEligible || !view.WebAcceptAvailable {
			t.Fatalf("expected procedure merge eligible, got %+v", view)
		}
		env.mustAcceptView(view)

		curP1 := env.readProc(p1.Revision.ProcedureID)
		if curP1.PublicationState != model.ProcedureActiveProbationary || curP1.Revision.RevisionGeneration != 2 {
			t.Fatalf("expected merged base procedure gen 2 active_probationary, got %+v", curP1)
		}
		if curP2 := env.readProc(p2.Revision.ProcedureID); curP2.PublicationState != model.ProcedureSuperseded {
			t.Fatalf("expected merged secondary procedure superseded, got %s", curP2.PublicationState)
		}
	})

	t.Run("inaccessible_input_ineligible", func(t *testing.T) {
		env := newRevTestEnv(t)
		deniedWt := env.wtScope()
		env.svc.access = revTestDenyScopeChecker{denied: deniedWt}
		da1, _ := env.submitAndAcceptAtom(env.atomDraft(model.AtomKindFact, env.repoScope(), "m", "is", "Repo fact.", obs))
		da2 := revTestUserWebAtom(t, model.AtomKindFact, model.EpistemicUnverified, deniedWt, "m", "is", "Denied worktree fact.", nil, nil)
		if err := env.store.WithWriteTx(context.Background(), func(tx *store.Tx) error {
			return revUpsertAtomModel(tx, da2, nil)
		}); err != nil {
			t.Fatal(err)
		}
		deniedRefs := revNormalizeRevisions([]model.RevisionID{da1.RevisionID, da2.RevisionID})
		deniedDraft := env.atomDraft(model.AtomKindFact, env.repoScope(), "m", "is", "Merged denied.", obs)
		deniedDraft.SupersedesRevisionRefs = deniedRefs
		prop := env.submitAtomOp(da1, model.ProposalOpMerge, &model.AtomProposalPayload{
			Operation: model.ProposalOpMerge, Draft: &deniedDraft, MergedRevisionRefs: deniedRefs,
		}, obs)
		view := env.reviewProposal(prop)
		if view.MergeAndAcceptEligible || view.WebAcceptAvailable {
			t.Fatalf("merge with inaccessible input must be ineligible: %+v", view)
		}
	})
}

type revTestDenyScopeChecker struct{ denied model.Scope }

func (c revTestDenyScopeChecker) CanAccessRepositoryInTx(_ context.Context, _ store.Reader, _ model.RepositoryID) (bool, error) {
	return true, nil
}

func (c revTestDenyScopeChecker) CanAccessScopeInTx(_ context.Context, _ store.Reader, sc model.Scope) (bool, error) {
	return sc != c.denied, nil
}

func TestPreviewAndEditAndAccept(t *testing.T) {
	env := newRevTestEnv(t)
	ctx := context.Background()
	obs := revTestObs(0x63)

	draft := env.atomDraft(model.AtomKindConstraint, env.wtScope(), "build", "requires", "Run tests.", obs)
	draft.ApplicabilityExpr = model.ApplicabilityConstraint(model.ConstraintEq(model.FieldPhase, model.TextValue("go")))
	prop := env.submitAtomCreate(draft)

	obj := "go-v2"
	edit := model.WebAtomEdit{
		Text: "Always run go test -race on go-v2.", Subject: "build", Predicate: "requires", Object: &obj,
	}
	preview, err := env.svc.PreviewAtomEdit(ctx, AtomEditPreviewReq{
		ProposalID: prop.ProposalID, ExpectedRevisionID: prop.ProposalRevisionID, Edit: edit,
	})
	if err != nil || preview == nil || preview.EditedAtomDraft == nil {
		t.Fatalf("PreviewAtomEdit failed: %+v err=%v", preview, err)
	}
	if preview.EditedAtomDraft.Scope != env.wtScope() || !preview.EditedAtomDraft.ApplicabilityExpr.Equal(draft.ApplicabilityExpr) {
		t.Fatalf("edit preview must preserve scope and applicability_expr: %+v", preview.EditedAtomDraft)
	}

	acc, err := env.svc.AcceptProposal(ctx, AcceptProposalReq{
		RequestID:          model.NewRequestID(),
		ReviewedFrontier:   preview.Frontier,
		ProposalID:         prop.ProposalID,
		ExpectedRevisionID: prop.ProposalRevisionID,
		ExpectedDigest:     preview.ConfirmationDigest,
		AtomEdit:           &edit,
	})
	if err != nil || acc.Status != ReviewStatusApplied {
		t.Fatalf("Edit-and-Accept failed: %+v err=%v", acc, err)
	}

	orig := env.readProposal(prop.ProposalID)
	if orig.Status != model.ProposalStatusSuperseded || orig.ReviewReason == nil || *orig.ReviewReason != "human_edit_superseded" {
		t.Fatalf("original proposal must be superseded(human_edit_superseded), got %+v", orig)
	}
	if err := env.store.WithReadTx(ctx, func(rx *store.ReadTx) error {
		editedPropRev, _ := model.ParseRevisionID(acc.CurrentRevisionRef)
		editedProp, _, _, err := revGetProposalByRevision(rx, editedPropRev)
		if err != nil {
			return err
		}
		if editedProp.CreatedBy != model.ProposalCreatedByUser || editedProp.Status != model.ProposalStatusAccepted {
			t.Fatalf("edited proposal must be user-created and accepted: %+v", editedProp)
		}
		atom, _, err := revGetCurrentAtom(rx, editedProp.Acceptance.AcceptedTarget.AtomID)
		if err != nil {
			return err
		}
		if atom.Scope != env.wtScope() || !atom.ApplicabilityExpr.Equal(draft.ApplicabilityExpr) ||
			!slices.Contains(atom.SourceObservationRefs, obs) || atom.Value.Text != edit.Text {
			t.Fatalf("materialized edited atom lost scope/conditions/provenance: %+v", atom)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}

func TestDisposeRejectAndDeferAllWaitingReasons(t *testing.T) {
	env := newRevTestEnv(t)
	ctx := context.Background()

	reasons := []model.ProposalWaitingOn{
		model.WaitingOnNewEvidence,
		model.WaitingOnTargetRevisionChange,
		model.WaitingOnObjectiveVerifier,
		model.WaitingOnConflictResolution,
		model.WaitingOnManualReview,
	}
	for i, w := range reasons {
		t.Run("defer_"+string(w), func(t *testing.T) {
			obs := revTestObs(byte(0x70 + i))
			prop := env.submitAtomCreate(env.atomDraft(model.AtomKindFact, env.repoScope(), "defer_test", "is", "Defer case "+string(w), obs))
			waiting := w
			env.mustDisposeView(env.reviewProposal(prop), &waiting)
		})
	}

	t.Run("reject_permanent_suppression", func(t *testing.T) {
		obsRej := revTestObs(0x7f)
		rejDraft := env.atomDraft(model.AtomKindFact, env.repoScope(), "rej", "is", "Rejected claim.", obsRej)
		rejReq := SubmitProposalRequest{
			TargetKind: model.ProposalTargetAtom,
			Operation:  model.ProposalOpCreate,
			Payload: model.ProposalPayload{
				Kind: model.ProposalTargetAtom,
				Atom: &model.AtomProposalPayload{Operation: model.ProposalOpCreate, Draft: &rejDraft},
			},
			EvidenceRefs:     []string{obsRej.String()},
			SourceCohortRefs: []string{obsRej.String()},
			Eligibility:      model.EligibilityManualRequired,
			CreatedBy:        model.ProposalCreatedByAgent,
		}
		prop := env.submitProposal(rejReq)
		env.mustDisposeView(env.reviewProposal(prop), nil)
		reSub, err := env.svc.SubmitProposal(ctx, rejReq)
		if err != nil || reSub.Kind != SubmitOutcomeNoDelta {
			t.Fatalf("rejected proposal must remain permanently suppressed: %+v err=%v", reSub, err)
		}
	})
}

func TestMaxFrontierRetriesAndBackgroundTicks(t *testing.T) {
	env := newRevTestEnv(t)
	ctx := context.Background()

	t.Run("pre_commit_background_ticks", func(t *testing.T) {
		prop := env.submitAtomCreate(env.atomDraft(model.AtomKindFact, env.repoScope(), "tick", "case", "Pre-commit ticks.", revTestObs(0x81)))
		view := env.reviewProposal(prop)
		for range 5 {
			env.bumpBackgroundTick()
		}
		recheckReview, err := env.svc.ReadProposalReview(ctx, ProposalReviewQuery{
			ProposalID: prop.ProposalID, ExpectedRevisionID: prop.ProposalRevisionID,
			ExpectedFrontier: view.Frontier, ExpectedDigest: view.ConfirmationDigest,
		})
		if err != nil || recheckReview.Conflict || !recheckReview.WebAcceptAvailable {
			t.Fatalf("ReadProposalReview must tolerate unrelated background ticks: %+v err=%v", recheckReview, err)
		}
		rechecked := env.reviewProposal(prop)
		if rechecked.Conflict || !rechecked.WebAcceptAvailable || rechecked.Frontier <= view.Frontier {
			t.Fatalf("RecheckProposal must advance to latest frontier: %+v", rechecked)
		}
		env.mustAcceptView(view)
	})

	t.Run("retry_succeeds_on_3rd_attempt", func(t *testing.T) {
		prop := env.submitAtomCreate(env.atomDraft(model.AtomKindFact, env.repoScope(), "tick", "case", "Retry 2 succeeds on 3rd.", revTestObs(0x82)))
		view := env.reviewProposal(prop)
		var attempts int
		env.svc.revBeforeCommitHook = func(attempt int) {
			attempts = attempt + 1
			if attempt < 2 {
				env.bumpBackgroundTick()
			}
		}
		res := env.mustAcceptView(view)
		env.svc.revBeforeCommitHook = nil
		if attempts != 3 {
			t.Fatalf("expected 3 attempts (MaxFrontierRetries=3), got %d res=%+v", attempts, res)
		}
	})

	t.Run("exhaust_retries_then_dispose_succeeds_on_3rd", func(t *testing.T) {
		prop := env.submitAtomCreate(env.atomDraft(model.AtomKindFact, env.repoScope(), "tick", "case", "Exhaust 3 retries.", revTestObs(0x83)))
		view := env.reviewProposal(prop)
		var attemptsC int
		env.svc.revBeforeCommitHook = func(attempt int) {
			attemptsC = attempt + 1
			env.bumpBackgroundTick()
		}
		accC := env.acceptView(view)
		env.svc.revBeforeCommitHook = nil
		if accC.Status != ReviewStatusConflict || attemptsC != MaxFrontierRetries {
			t.Fatalf("expected conflict after %d retries, got acc=%+v attempts=%d", MaxFrontierRetries, accC, attemptsC)
		}

		var attemptsD int
		env.svc.revBeforeCommitHook = func(attempt int) {
			attemptsD = attempt + 1
			if attempt < 2 {
				env.bumpBackgroundTick()
			}
		}
		dispC := env.mustDisposeView(view, nil)
		env.svc.revBeforeCommitHook = nil
		if attemptsD != 3 {
			t.Fatalf("DisposeProposal expected 3 attempts, got %d res=%+v", attemptsD, dispC)
		}
	})
}

func TestRequestIDIdempotencyForAcceptAndDispose(t *testing.T) {
	env := newRevTestEnv(t)

	prop1 := env.submitAtomCreate(env.atomDraft(model.AtomKindFact, env.repoScope(), "idem", "is", "Idempotent accept.", revTestObs(0x88)))
	v1 := env.reviewProposal(prop1)
	reqID1 := model.NewRequestID()
	withReqID1 := func(r *AcceptProposalReq) { r.RequestID = reqID1 }

	first := env.mustAcceptView(v1, withReqID1)
	replay := env.acceptView(v1, withReqID1)
	if replay.Status != ReviewStatusNoDelta || replay.CurrentRevisionRef != first.CurrentRevisionRef || replay.AuditEventRef != first.AuditEventRef {
		t.Fatalf("accept replay failed: %+v", replay)
	}

	prop2 := env.submitAtomCreate(env.atomDraft(model.AtomKindFact, env.repoScope(), "idem", "is", "Second proposal.", revTestObs(0x89)))
	v2 := env.reviewProposal(prop2)
	badReplay := env.acceptView(v2, withReqID1)
	if badReplay.Status != ReviewStatusConflict || badReplay.Reason != "idempotency_conflict" {
		t.Fatalf("expected idempotency_conflict, got %+v", badReplay)
	}

	reqID2 := model.NewRequestID()
	w := model.WaitingOnManualReview
	withReqID2 := func(r *DisposeProposalReq) { r.RequestID = reqID2 }
	dFirst := env.mustDisposeView(v2, &w, withReqID2)
	dReplay := env.disposeView(v2, &w, withReqID2)
	if dReplay.Status != ReviewStatusNoDelta || dReplay.CurrentRevisionRef != dFirst.CurrentRevisionRef {
		t.Fatalf("dispose replay failed: %+v", dReplay)
	}
}

func TestCoreMembershipsAndSupportContractsFanout(t *testing.T) {
	env := newRevTestEnv(t)
	ctx := context.Background()
	obs := revTestObs(0x91)

	a1, _ := env.submitAndAcceptAtom(env.atomDraft(model.AtomKindConstraint, env.repoScope(), "deploy", "uses", "Deploy strategy A.", obs))
	a2, _ := env.submitAndAcceptAtom(env.atomDraft(model.AtomKindConstraint, env.repoScope(), "deploy", "uses", "Deploy strategy B.", obs))
	a3, _ := env.submitAndAcceptAtom(env.atomDraft(model.AtomKindFact, env.repoScope(), "deploy", "verified", "Surviving support atom a3.", obs))

	globalAtomDraft := env.atomDraft(model.AtomKindConstraint, model.GlobalScope(), "global_deploy", "requires", "Global rule backed by a1.", obs)
	globalAtomDraft.SupportsRevisionRefs = []model.RevisionID{a1.RevisionID}
	globalAtom, _ := env.submitAndAcceptAtom(globalAtomDraft)

	globalProc, _ := env.submitAndAcceptProcedure(
		env.procDraft(model.GlobalScope(), "Global Deploy", "Backed by a1", []model.RevisionID{a1.RevisionID}, obs.String()),
	)
	globalProcRed, _ := env.submitAndAcceptProcedure(env.procDraft(
		model.GlobalScope(), "Global Deploy Redundant", "Backed by a1 and a3",
		[]model.RevisionID{a1.RevisionID, a3.RevisionID}, obs.String(),
	))
	if globalProc.PublicationState != model.ProcedureActiveProbationary || globalProcRed.PublicationState != model.ProcedureActiveProbationary {
		t.Fatalf("expected global procedures active_probationary: %s %s", globalProc.PublicationState, globalProcRed.PublicationState)
	}

	repoCoreScope := model.CoreScopeIdentity{Kind: model.ScopeRepository, RepositoryID: env.repoID}
	createProp := env.submitCore(nil, nil, model.ProposalOpCreate, &model.CoreMembershipProposalPayload{
		Action: model.CoreActionCreate, AtomRevisionID: a1.RevisionID, ScopeIdentity: repoCoreScope,
	}, obs)
	ccView := env.reviewProposal(createProp)
	if !ccView.WebAcceptAvailable {
		t.Fatalf("core create review unavailable: %+v", ccView)
	}
	env.mustAcceptView(ccView)

	members := env.readCoreMemberships()
	if len(members) != 1 || !members[0].Active || members[0].AtomRevisionID != a1.RevisionID {
		t.Fatalf("unexpected core memberships: %+v", members)
	}
	cm1 := members[0]

	cmTarget := model.ProposalTargetID{Kind: model.ProposalTargetCoreMembership, CoreMembershipID: cm1.CoreMembershipID}
	cmBase := cm1.MembershipRevisionID
	repProp := env.submitCore(&cmTarget, &cmBase, model.ProposalOpReplace, &model.CoreMembershipProposalPayload{
		Action: model.CoreActionReplace, CurrentAtomRevisionID: a1.RevisionID,
		ReplacementAtomRevisionID: a2.RevisionID, ScopeIdentity: repoCoreScope, Reason: "Switch to strategy B",
	}, obs)
	crView := env.reviewProposal(repProp)
	if !crView.WebAcceptAvailable {
		t.Fatalf("core replace review unavailable: %+v", crView)
	}
	env.mustAcceptView(crView)

	if cur := env.readAtom(a1.AtomID); cur.LifecycleStatus != model.AtomLifecycleDeprecated {
		t.Fatalf("expected old core atom a1 deprecated, got %s", cur.LifecycleStatus)
	}
	if cur := env.readProc(globalProc.Revision.ProcedureID); cur.PublicationState != model.ProcedureReviewHold {
		t.Fatalf("expected dependent Global procedure in review_hold, got %s", cur.PublicationState)
	}
	if cur := env.readProc(globalProcRed.Revision.ProcedureID); cur.PublicationState != model.ProcedureReviewHold {
		t.Fatalf("expected redundant Global procedure in review_hold before reconcile, got %s", cur.PublicationState)
	}

	var globalAtomContractID, globalProcContractID, globalProcRedContractID model.RevisionID
	if err := env.store.WithReadTx(ctx, func(rx *store.ReadTx) error {
		contracts, err := revListSupportContracts(rx)
		if err != nil {
			return err
		}
		for _, c := range contracts {
			switch c.Contract.SuccessorRevisionOrMembershipRef {
			case globalAtom.RevisionID.String():
				globalAtomContractID = c.Contract.SupportContractRevisionID
				if c.Validation == nil || c.Validation.State != SupportStateRevalidationPending {
					t.Fatalf("expected globalAtom contract revalidation_pending, got %+v", c.Validation)
				}
			case globalProc.Revision.RevisionID.String():
				globalProcContractID = c.Contract.SupportContractRevisionID
				if c.Validation == nil || c.Validation.State != SupportStateRevalidationPending {
					t.Fatalf("expected globalProc contract revalidation_pending, got %+v", c.Validation)
				}
			case globalProcRed.Revision.RevisionID.String():
				globalProcRedContractID = c.Contract.SupportContractRevisionID
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if globalAtomContractID == "" || globalProcContractID == "" || globalProcRedContractID == "" {
		t.Fatalf("expected all three global support contracts to exist")
	}

	if val, err := env.svc.ReconcileSupportContract(ctx, globalAtomContractID); err != nil || val.State != SupportStateInsufficient {
		t.Fatalf("expected atom SupportStateInsufficient, got %+v err=%v", val, err)
	}
	if val, err := env.svc.ReconcileSupportContract(ctx, globalProcContractID); err != nil || val.State != SupportStateInsufficient {
		t.Fatalf("expected proc SupportStateInsufficient, got %+v err=%v", val, err)
	}
	valRed, err := env.svc.ReconcileSupportContract(ctx, globalProcRedContractID)
	if err != nil || valRed.State != SupportStateValid || !valRed.ProvenanceDegraded {
		t.Fatalf("expected redundant proc SupportStateValid(degraded), got %+v err=%v", valRed, err)
	}
	if cur := env.readProc(globalProcRed.Revision.ProcedureID); cur.PublicationState != model.ProcedureActiveProbationary {
		t.Fatalf("expected redundant Global procedure restored to active_probationary, got %s", cur.PublicationState)
	}

	cm2 := env.readCoreMemberships()[0]
	cm2Target := model.ProposalTargetID{Kind: model.ProposalTargetCoreMembership, CoreMembershipID: cm2.CoreMembershipID}
	cm2Base := cm2.MembershipRevisionID
	wdProp := env.submitCore(&cm2Target, &cm2Base, model.ProposalOpDeprecate, &model.CoreMembershipProposalPayload{
		Action: model.CoreActionDeprecate, AtomRevisionID: a2.RevisionID, ScopeIdentity: repoCoreScope, Reason: "Retire strategy B",
	}, obs)
	wdView := env.reviewProposal(wdProp)
	if !wdView.WebAcceptAvailable {
		t.Fatalf("core withdraw review unavailable: %+v", wdView)
	}
	env.mustAcceptView(wdView)
	if m := env.readCoreMemberships()[0]; m.Active {
		t.Fatalf("expected withdrawn core membership active=false, got %+v", m)
	}

	supA, _ := env.submitAndAcceptAtom(env.atomDraft(model.AtomKindFact, env.repoScope(), "sup", "is", "Live support atom.", obs))
	gLeftDraft := env.atomDraft(model.AtomKindConstraint, model.GlobalScope(), "style", "requires", "Use tabs globally.", obs)
	gLeftDraft.SupportsRevisionRefs = []model.RevisionID{supA.RevisionID}
	gLeft, _ := env.submitAndAcceptAtom(gLeftDraft)

	gRightDraft := env.atomDraft(model.AtomKindConstraint, model.GlobalScope(), "style", "requires", "Use spaces globally.", obs)
	gRightDraft.SupportsRevisionRefs = []model.RevisionID{supA.RevisionID}
	gRight, _ := env.submitAndAcceptAtom(gRightDraft)

	leftRev, rightRev := gLeft.RevisionID, gRight.RevisionID
	if leftRev > rightRev {
		leftRev, rightRev = rightRev, leftRev
	}
	declProp := env.submitCore(nil, nil, model.ProposalOpCreate, &model.CoreMembershipProposalPayload{
		Action: model.CoreActionDeclareConflict, LeftAtomRevisionID: leftRev, RightAtomRevisionID: rightRev,
		ScopeIdentity: model.CoreScopeIdentity{Kind: model.ScopeGlobal},
	}, obs)
	declView := env.reviewProposal(declProp)
	if !declView.WebAcceptAvailable || declView.CoreConflictPair == nil {
		t.Fatalf("declare conflict review failed: %+v", declView)
	}
	env.mustAcceptView(declView)

	inbox, err := env.svc.ReadInbox(ctx, InboxQuery{})
	if err != nil {
		t.Fatal(err)
	}
	var resolveProp *model.RevisionProposal
	for i := range inbox.Items {
		p := &inbox.Items[i].Proposal
		if p.TargetKind == model.ProposalTargetCoreMembership &&
			p.Payload.CoreMembership != nil &&
			p.Payload.CoreMembership.Action == model.CoreActionResolveConflict {
			resolveProp = p
			break
		}
	}
	if resolveProp == nil {
		t.Fatalf("expected ResolveConflict proposal to be enqueued after DeclareConflict")
	}
	resView := env.reviewProposal(resolveProp)
	if !resView.CanKeepCoreAtom || !resView.WebAcceptAvailable {
		t.Fatalf("resolve conflict review failed: %+v", resView)
	}
	keep := leftRev
	env.mustAcceptView(resView, func(r *AcceptProposalReq) { r.KeepCoreAtom = &keep })

	if err := env.store.WithReadTx(ctx, func(rx *store.ReadTx) error {
		loser, _, err := revGetAtomByRevision(rx, rightRev)
		if err != nil {
			return err
		}
		curLoser, _, err := revGetCurrentAtom(rx, loser.AtomID)
		if err != nil {
			return err
		}
		if curLoser.LifecycleStatus != model.AtomLifecycleDeprecated {
			t.Fatalf("expected conflict loser deprecated, got %s", curLoser.LifecycleStatus)
		}
		winner, _, err := revGetAtomByRevision(rx, leftRev)
		if err != nil {
			return err
		}
		curWinner, _, err := revGetCurrentAtom(rx, winner.AtomID)
		if err != nil {
			return err
		}
		if curWinner.LifecycleStatus != model.AtomLifecycleActive {
			t.Fatalf("expected conflict winner active, got %s", curWinner.LifecycleStatus)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}

func TestSuspendProcedure(t *testing.T) {
	env := newRevTestEnv(t)
	ctx := context.Background()
	obs := revTestObs(0x95)

	proc1, _ := env.submitAndAcceptProcedure(env.procDraft(env.repoScope(), "Proc Suspend", "Will be suspended", nil, obs.String()))
	suspReq := SuspendProcedureReq{RequestID: model.NewRequestID(), ProcedureRevisionID: proc1.Revision.RevisionID}
	if res, err := env.svc.SuspendProcedure(ctx, suspReq); err != nil || res.Status != ReviewStatusApplied {
		t.Fatalf("SuspendProcedure failed: %+v err=%v", res, err)
	}
	if replay, err := env.svc.SuspendProcedure(ctx, suspReq); err != nil || replay.Status != ReviewStatusNoDelta {
		t.Fatalf("SuspendProcedure replay failed: %+v err=%v", replay, err)
	}
	if cur := env.readProc(proc1.Revision.ProcedureID); cur.PublicationState != model.ProcedureSuspended {
		t.Fatalf("expected proc1 suspended, got %s", cur.PublicationState)
	}
}

func TestConcurrentReviewActionsRace(t *testing.T) {
	env := newRevTestEnv(t)
	ctx := context.Background()

	prop := env.submitAtomCreate(env.atomDraft(model.AtomKindFact, env.repoScope(), "race", "is", "Concurrent accept safety.", revTestObs(0x9a)))
	view := env.reviewProposal(prop)

	var appliedCount, noDeltaCount, conflictCount atomic.Int32
	sharedReqID := model.NewRequestID()

	var wg sync.WaitGroup
	for i := range 8 {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			reqID := sharedReqID
			if idx >= 4 {
				reqID = model.NewRequestID()
			}
			res, err := env.svc.AcceptProposal(ctx, AcceptProposalReq{
				RequestID:          reqID,
				ReviewedFrontier:   view.Frontier,
				ProposalID:         prop.ProposalID,
				ExpectedRevisionID: prop.ProposalRevisionID,
				ExpectedDigest:     view.ConfirmationDigest,
			})
			if err != nil {
				t.Errorf("concurrent AcceptProposal error: %v", err)
				return
			}
			switch res.Status {
			case ReviewStatusApplied:
				appliedCount.Add(1)
			case ReviewStatusNoDelta:
				noDeltaCount.Add(1)
			case ReviewStatusConflict, ReviewStatusUnavailable:
				conflictCount.Add(1)
			}
		}(i)
	}
	for range 2 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			env.bumpBackgroundTick()
		}()
	}
	wg.Wait()

	if appliedCount.Load() != 1 {
		t.Fatalf("exactly 1 concurrent accept must apply, got applied=%d noDelta=%d conflict=%d",
			appliedCount.Load(), noDeltaCount.Load(), conflictCount.Load())
	}
}

func TestProposalReviewFrontierDigestConsistencyUnderBackgroundWrites(t *testing.T) {
	env := newRevTestEnv(t)
	ctx := context.Background()

	submitAtom := func(seed byte, text string) *model.RevisionProposal {
		return env.submitAtomCreate(env.atomDraft(model.AtomKindFact, env.repoScope(), "frontier_consistency", "is", text, revTestObs(seed)))
	}
	submitProc := func(seed byte, title string) *model.RevisionProposal {
		return env.submitProcCreate(env.procDraft(env.repoScope(), title, "Procedure for frontier consistency check", nil, revTestObs(seed).String()))
	}

	pAccept := submitAtom(0xb1, "Accept after inbox frontier advance.")
	pDefer := submitAtom(0xb2, "Defer after inbox frontier advance.")
	pReject := submitAtom(0xb3, "Reject after inbox frontier advance.")
	pAtomEdit := submitAtom(0xb4, "Edit atom after inbox frontier advance.")
	pProcEdit := submitProc(0xb5, "Edit proc after inbox frontier advance")
	pRecheck := submitAtom(0xb6, "Recheck after inbox frontier advance.")

	inbox, err := env.svc.ReadInbox(ctx, InboxQuery{})
	if err != nil {
		t.Fatalf("ReadInbox: %v", err)
	}
	f1 := inbox.Frontier
	for range 3 {
		env.bumpBackgroundTick()
	}
	f2 := env.frontier()
	if f2 <= f1 {
		t.Fatalf("expected f2 (%d) > f1 (%d)", f2, f1)
	}

	viewAccept := env.reviewProposal(pAccept, f1)
	if viewAccept.Conflict || !viewAccept.WebAcceptAvailable || viewAccept.Frontier != f2 {
		t.Fatalf("ReadProposalReview(F1) failed: %+v want f2=%d", viewAccept, f2)
	}
	wantDigest, _, err := ComputeReviewDigest(viewAccept.Frontier, *viewAccept.Proposal, ReviewDigestOptions{ActionKind: "review"})
	if err != nil || viewAccept.ConfirmationDigest != wantDigest {
		t.Fatalf("ConfirmationDigest mismatch: got %s want %s err=%v", viewAccept.ConfirmationDigest, wantDigest, err)
	}

	for range 2 {
		env.bumpBackgroundTick()
	}
	f3 := env.frontier()

	conf, err := env.svc.ReadProposalReview(ctx, ProposalReviewQuery{
		ProposalID: pAccept.ProposalID, ExpectedRevisionID: pAccept.ProposalRevisionID,
		ExpectedFrontier: viewAccept.Frontier, ExpectedDigest: viewAccept.ConfirmationDigest,
	})
	if err != nil || conf.Conflict || !conf.WebAcceptAvailable ||
		conf.Frontier != viewAccept.Frontier || conf.ConfirmationDigest != viewAccept.ConfirmationDigest {
		t.Fatalf("confirmation ReadProposalReview mismatch: %+v err=%v", conf, err)
	}

	var acceptAttempts int
	env.svc.revBeforeCommitHook = func(attempt int) {
		acceptAttempts = attempt + 1
		if attempt < 2 {
			env.bumpBackgroundTick()
		}
	}
	env.mustAcceptView(viewAccept)
	env.svc.revBeforeCommitHook = nil
	if acceptAttempts != MaxFrontierRetries {
		t.Fatalf("expected %d attempts, got %d", MaxFrontierRetries, acceptAttempts)
	}
	accepted := env.readProposal(pAccept.ProposalID)
	if accepted.Acceptance == nil || accepted.Acceptance.AuthorityBasis.Intent == nil {
		t.Fatalf("missing acceptance intent: %+v", accepted)
	}
	intent := accepted.Acceptance.AuthorityBasis.Intent
	if intent.ReviewedFrontier != viewAccept.Frontier || hex.EncodeToString(intent.ReviewDigest[:]) != viewAccept.ConfirmationDigest {
		t.Fatalf("persisted intent mismatch: frontier=%d (want %d) digest=%x (want %s)",
			intent.ReviewedFrontier, viewAccept.Frontier, intent.ReviewDigest, viewAccept.ConfirmationDigest)
	}

	viewDefer := env.reviewProposal(pDefer, f1)
	viewReject := env.reviewProposal(pReject, f1)
	if viewDefer.Conflict || !viewDefer.WebDispositionAvailable || viewReject.Conflict || !viewReject.WebDispositionAvailable {
		t.Fatalf("defer/reject review unavailable: defer=%+v reject=%+v", viewDefer, viewReject)
	}
	env.bumpBackgroundTick()
	waitReason := model.WaitingOnManualReview
	env.mustDisposeView(viewDefer, &waitReason)
	env.mustDisposeView(viewReject, nil)

	viewAtomEdit := env.reviewProposal(pAtomEdit, f1)
	if viewAtomEdit.Conflict || !viewAtomEdit.WebEditAvailable {
		t.Fatalf("ReadProposalReview(pAtomEdit, F1) failed: %+v", viewAtomEdit)
	}
	env.bumpBackgroundTick()
	fBeforeAtomPreview := env.frontier()
	atomEdit := model.WebAtomEdit{Text: "Edited atom text after background writes.", Subject: "frontier_consistency", Predicate: "is"}
	atomPrev, err := env.svc.PreviewAtomEdit(ctx, AtomEditPreviewReq{
		ProposalID: pAtomEdit.ProposalID, ExpectedRevisionID: pAtomEdit.ProposalRevisionID,
		ExpectedFrontier: viewAtomEdit.Frontier, Edit: atomEdit,
	})
	if err != nil || atomPrev == nil || atomPrev.Frontier != fBeforeAtomPreview {
		t.Fatalf("PreviewAtomEdit must bind to frontier %d: prev=%+v err=%v", fBeforeAtomPreview, atomPrev, err)
	}
	env.bumpBackgroundTick()
	if res, err := env.svc.AcceptProposal(ctx, AcceptProposalReq{
		RequestID: model.NewRequestID(), ReviewedFrontier: atomPrev.Frontier,
		ProposalID: pAtomEdit.ProposalID, ExpectedRevisionID: pAtomEdit.ProposalRevisionID,
		ExpectedDigest: atomPrev.ConfirmationDigest, AtomEdit: &atomEdit,
	}); err != nil || res.Status != ReviewStatusApplied {
		t.Fatalf("Edit-and-Accept (atom) failed: %+v err=%v", res, err)
	}

	viewProcEdit := env.reviewProposal(pProcEdit, f1)
	if viewProcEdit.Conflict || !viewProcEdit.WebEditAvailable {
		t.Fatalf("ReadProposalReview(pProcEdit, F1) failed: %+v", viewProcEdit)
	}
	env.bumpBackgroundTick()
	fBeforeProcPreview := env.frontier()
	procEdit := model.WebProcedureEdit{
		Title: "Edited proc title after background writes", Summary: "Updated summary",
		Stages: codec.NonNilSlice[string]{"step1", "step2"},
		Done: model.ProcedureDone{
			Success: codec.NonNilSlice[string]{"ok"},
			Abort:   codec.NonNilSlice[string]{"abort"},
			Verify:  codec.NonNilSlice[string]{"go test"},
		},
	}
	procPrev, err := env.svc.PreviewProcedureEdit(ctx, ProcedureEditPreviewReq{
		ProposalID: pProcEdit.ProposalID, ExpectedRevisionID: pProcEdit.ProposalRevisionID,
		ExpectedFrontier: viewProcEdit.Frontier, Edit: procEdit,
	})
	if err != nil || procPrev == nil || procPrev.Frontier != fBeforeProcPreview {
		t.Fatalf("PreviewProcedureEdit must bind to frontier %d: prev=%+v err=%v", fBeforeProcPreview, procPrev, err)
	}
	env.bumpBackgroundTick()
	if res, err := env.svc.AcceptProposal(ctx, AcceptProposalReq{
		RequestID: model.NewRequestID(), ReviewedFrontier: procPrev.Frontier,
		ProposalID: pProcEdit.ProposalID, ExpectedRevisionID: pProcEdit.ProposalRevisionID,
		ExpectedDigest: procPrev.ConfirmationDigest, ProcedureEdit: &procEdit,
	}); err != nil || res.Status != ReviewStatusApplied {
		t.Fatalf("Edit-and-Accept (procedure) failed: %+v err=%v", res, err)
	}

	viewRecheck := env.reviewProposal(pRecheck, f1)
	if viewRecheck.Conflict {
		t.Fatalf("ReadProposalReview(pRecheck, F1) failed: %+v", viewRecheck)
	}
	env.bumpBackgroundTick()
	fLatest := env.frontier()
	if fLatest <= viewRecheck.Frontier {
		t.Fatalf("expected fLatest (%d) > viewRecheck.Frontier (%d)", fLatest, viewRecheck.Frontier)
	}
	mismatch, err := env.svc.ReadProposalReview(ctx, ProposalReviewQuery{
		ProposalID: pRecheck.ProposalID, ExpectedRevisionID: pRecheck.ProposalRevisionID,
		ExpectedFrontier: fLatest, ExpectedDigest: viewRecheck.ConfirmationDigest,
	})
	if err != nil || !mismatch.Conflict {
		t.Fatalf("mismatched (newer frontier + older digest) must conflict: %+v err=%v", mismatch, err)
	}
	rechecked := env.reviewProposal(pRecheck)
	if rechecked.Conflict || rechecked.Frontier != fLatest || rechecked.Frontier <= f3 {
		t.Fatalf("RecheckProposal must advance to latest frontier %d: %+v", fLatest, rechecked)
	}
	env.mustAcceptView(rechecked)
}

func TestSuspendProcedureOptimisticConcurrency(t *testing.T) {
	env := newRevTestEnv(t)
	ctx := context.Background()

	proc1, _ := env.submitAndAcceptProcedure(
		env.procDraft(env.repoScope(), "Proc Suspend Concurrency", "Check exact frontier", nil, revTestObs(0x9e).String()),
	)
	fProc1 := env.frontier()
	if fProc1 < 2 {
		t.Fatalf("expected frontier >= 2 after procedure creation, got %d", fProc1)
	}

	for _, tc := range []struct {
		name     string
		frontier uint64
	}{
		{"future_frontier", fProc1 + 999},
		{"stale_frontier", fProc1 - 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			res, err := env.svc.SuspendProcedure(ctx, SuspendProcedureReq{
				RequestID: model.NewRequestID(), ExpectedFrontier: tc.frontier, ProcedureRevisionID: proc1.Revision.RevisionID,
			})
			if err != nil || res.Status != ReviewStatusConflict {
				t.Fatalf("expected conflict on %s, got %+v err=%v", tc.name, res, err)
			}
			if got := env.frontier(); got != fProc1 {
				t.Fatalf("%s must not advance frontier: got %d want %d", tc.name, got, fProc1)
			}
		})
	}

	suspReqID := model.NewRequestID()
	applied, err := env.svc.SuspendProcedure(ctx, SuspendProcedureReq{
		RequestID: suspReqID, ExpectedFrontier: fProc1, ProcedureRevisionID: proc1.Revision.RevisionID,
	})
	if err != nil || applied.Status != ReviewStatusApplied {
		t.Fatalf("expected exact-frontier suspend applied, got %+v err=%v", applied, err)
	}
	fAfter := env.frontier()
	if fAfter <= fProc1 {
		t.Fatalf("expected frontier advance after suspend: %d <= %d", fAfter, fProc1)
	}

	replay, err := env.svc.SuspendProcedure(ctx, SuspendProcedureReq{
		RequestID: suspReqID, ExpectedFrontier: fProc1, ProcedureRevisionID: proc1.Revision.RevisionID,
	})
	if err != nil || replay.Status != ReviewStatusNoDelta || replay.CurrentRevisionRef != applied.CurrentRevisionRef {
		t.Fatalf("expected idempotent replay NoDelta with same ref, got %+v err=%v", replay, err)
	}
	if got := env.frontier(); got != fAfter {
		t.Fatalf("replay suspend must not advance frontier: got %d want %d", got, fAfter)
	}

	badReplay, err := env.svc.SuspendProcedure(ctx, SuspendProcedureReq{
		RequestID: suspReqID, ExpectedFrontier: fAfter, ProcedureRevisionID: proc1.Revision.RevisionID,
	})
	if err != nil || badReplay.Status != ReviewStatusConflict || badReplay.Reason != "idempotency_conflict" {
		t.Fatalf("expected idempotency_conflict on mismatched replay frontier, got %+v err=%v", badReplay, err)
	}
	if got := env.frontier(); got != fAfter {
		t.Fatalf("idempotency conflict suspend must not advance frontier: got %d want %d", got, fAfter)
	}
}

func TestAcceptProposalConflictRollsBackCleanlyAndChecksGlobalProcedureSupport(t *testing.T) {
	ctx := context.Background()

	seedExpiringSupport := func(env *revTestEnv, obs model.SourceObservationID, subj string) (model.Atom, int64) {
		draft := env.atomDraft(model.AtomKindFact, env.repoScope(), subj, "verified", "Support atom for "+subj, obs)
		validUntil := env.clock.Load() + 5_000_000
		draft.ValidityInterval.ValidUntilUS = &validUntil
		atom, _ := env.submitAndAcceptAtom(draft)
		return atom, validUntil
	}

	assertExpiredConflict := func(env *revTestEnv, label string, view *ProposalReviewView, validUntil int64, modify ...func(*AcceptProposalReq)) {
		t.Helper()
		before := env.dbSnap()
		env.svc.revBeforeCommitHook = func(int) { env.clock.Store(validUntil + 10_000) }
		res := env.acceptView(view, modify...)
		env.svc.revBeforeCommitHook = nil
		if res == nil || res.Status != ReviewStatusConflict || res.Reason != "global_support_unavailable" {
			t.Fatalf("%s: expected Conflict(global_support_unavailable), got %+v", label, res)
		}
		env.assertSnapUnchanged(label, before)
	}

	t.Run("global_procedure_replace_support_check_and_conflict_rollback", func(t *testing.T) {
		env := newRevTestEnv(t)
		obs := revTestObs(0xb1)
		supAtom, validUntil := seedExpiringSupport(env, obs, "deploy")

		baseProc, _ := env.submitAndAcceptProcedure(env.procDraft(
			model.GlobalScope(), "Global Proc Base", "Original global runbook", []model.RevisionID{supAtom.RevisionID}, obs.String(),
		))
		repDraft := env.procDraft(
			model.GlobalScope(), "Global Proc Replaced", "Updated global runbook", []model.RevisionID{supAtom.RevisionID}, obs.String(),
		)
		repProp := env.submitProcOp(baseProc, model.ProposalOpReplace, &model.ProcedureProposalPayload{
			Operation: model.ProposalOpReplace, Draft: &repDraft,
		}, obs)

		view := env.reviewProposal(repProp)
		if !view.WebAcceptAvailable {
			t.Fatalf("expected WebAcceptAvailable while support is valid: %+v", view)
		}
		before := env.dbSnap()
		assertExpiredConflict(env, "global_proc_replace_conflict", view, validUntil)

		if curP := env.readProc(baseProc.Revision.ProcedureID); curP.Revision.RevisionID != baseProc.Revision.RevisionID ||
			curP.PublicationState != model.ProcedureActiveProbationary {
			t.Fatalf("live base procedure corrupted on Conflict: %+v", curP)
		}
		if curProp := env.readProposal(repProp.ProposalID); curProp.Status != model.ProposalStatusPending ||
			curProp.ProposalRevisionID != repProp.ProposalRevisionID {
			t.Fatalf("proposal mutated on Conflict: %+v", curProp)
		}

		staleView := env.reviewProposal(repProp)
		if staleView.WebAcceptAvailable {
			t.Fatalf("expected ReadProposalReview to mark expired Global procedure unavailable: %+v", staleView)
		}
		if res := env.acceptView(staleView); res.Status != ReviewStatusUnavailable {
			t.Fatalf("expected ReviewStatusUnavailable when support already expired, got %+v", res)
		}
		env.assertSnapUnchanged("global_proc_replace_unavailable", before)
	})

	t.Run("global_procedure_merge_conflict_rollback", func(t *testing.T) {
		env := newRevTestEnv(t)
		obs := revTestObs(0xb2)
		supAtom, validUntil := seedExpiringSupport(env, obs, "merge")

		p1, _ := env.submitAndAcceptProcedure(env.procDraft(
			model.GlobalScope(), "Global Proc One", "First global runbook", []model.RevisionID{supAtom.RevisionID}, obs.String(),
		))
		p2, _ := env.submitAndAcceptProcedure(env.procDraft(
			model.GlobalScope(), "Global Proc Two", "Second global runbook", []model.RevisionID{supAtom.RevisionID}, obs.String(),
		))
		mergedRefs := revNormalizeRevisions([]model.RevisionID{p1.Revision.RevisionID, p2.Revision.RevisionID})
		mergedDraft := env.procDraft(
			model.GlobalScope(), "Global Proc Merged", "Combined global runbook", []model.RevisionID{supAtom.RevisionID}, obs.String(),
		)
		mergeProp := env.submitProcOp(p1, model.ProposalOpMerge, &model.ProcedureProposalPayload{
			Operation: model.ProposalOpMerge, Draft: &mergedDraft, MergedRevisionRefs: mergedRefs,
		}, obs)

		view := env.reviewProposal(mergeProp)
		if !view.MergeAndAcceptEligible || !view.WebAcceptAvailable {
			t.Fatalf("expected Global procedure merge eligible while support valid: %+v", view)
		}
		assertExpiredConflict(env, "global_proc_merge_conflict", view, validUntil)

		for _, pid := range []model.ProcedureID{p1.Revision.ProcedureID, p2.Revision.ProcedureID} {
			if curP := env.readProc(pid); curP.PublicationState != model.ProcedureActiveProbationary {
				t.Fatalf("merged procedure %s corrupted on Conflict: %+v", pid, curP)
			}
		}
		if staleView := env.reviewProposal(mergeProp); staleView.MergeAndAcceptEligible || staleView.WebAcceptAvailable {
			t.Fatalf("expected expired Global procedure merge ineligible: %+v", staleView)
		}
	})

	t.Run("global_atom_merge_conflict_rollback", func(t *testing.T) {
		env := newRevTestEnv(t)
		obs := revTestObs(0xb3)
		supAtom, validUntil := seedExpiringSupport(env, obs, "atom_merge")

		g1Draft := env.atomDraft(model.AtomKindConstraint, model.GlobalScope(), "style", "requires", "Global rule one.", obs)
		g1Draft.SupportsRevisionRefs = []model.RevisionID{supAtom.RevisionID}
		g1, _ := env.submitAndAcceptAtom(g1Draft)

		g2Draft := env.atomDraft(model.AtomKindConstraint, model.GlobalScope(), "style", "requires", "Global rule two.", obs)
		g2Draft.SupportsRevisionRefs = []model.RevisionID{supAtom.RevisionID}
		g2, _ := env.submitAndAcceptAtom(g2Draft)

		mergedRefs := revNormalizeRevisions([]model.RevisionID{g1.RevisionID, g2.RevisionID})
		mergedDraft := env.atomDraft(model.AtomKindConstraint, model.GlobalScope(), "style", "requires", "Combined global rule one and two.", obs)
		mergedDraft.SupportsRevisionRefs = []model.RevisionID{supAtom.RevisionID}
		mergedDraft.SupersedesRevisionRefs = mergedRefs
		mergeProp := env.submitAtomOp(g1, model.ProposalOpMerge, &model.AtomProposalPayload{
			Operation: model.ProposalOpMerge, Draft: &mergedDraft, MergedRevisionRefs: mergedRefs,
		}, obs)

		view := env.reviewProposal(mergeProp)
		if !view.MergeAndAcceptEligible || !view.WebAcceptAvailable {
			t.Fatalf("expected Global atom merge eligible while support valid: %+v", view)
		}
		assertExpiredConflict(env, "global_atom_merge_conflict", view, validUntil)

		for _, orig := range []model.Atom{g1, g2} {
			if cur := env.readAtom(orig.AtomID); cur.RevisionID != orig.RevisionID || cur.LifecycleStatus != model.AtomLifecycleActive {
				t.Fatalf("merged atom %s corrupted on Conflict: %+v", orig.AtomID, cur)
			}
		}
		if staleView := env.reviewProposal(mergeProp); staleView.MergeAndAcceptEligible || staleView.WebAcceptAvailable {
			t.Fatalf("expected expired Global atom merge ineligible: %+v", staleView)
		}
	})

	t.Run("edit_and_accept_conflict_rollback_zero_orphan_proposals", func(t *testing.T) {
		env := newRevTestEnv(t)
		obs := revTestObs(0xb4)
		supAtom, validUntil := seedExpiringSupport(env, obs, "edit_accept")

		baseProc, _ := env.submitAndAcceptProcedure(env.procDraft(
			model.GlobalScope(), "Global Edit Base", "Base summary", []model.RevisionID{supAtom.RevisionID}, obs.String(),
		))
		repDraft := env.procDraft(
			model.GlobalScope(), "Global Edit Candidate", "Candidate summary", []model.RevisionID{supAtom.RevisionID}, obs.String(),
		)
		repProp := env.submitProcOp(baseProc, model.ProposalOpReplace, &model.ProcedureProposalPayload{
			Operation: model.ProposalOpReplace, Draft: &repDraft,
		}, obs)

		procEdit := model.WebProcedureEdit{
			Title: "Global Edit Human Tweaked", Summary: "Human edited summary",
			Stages: []string{"Step 1: verify", "Step 2: deploy"}, Done: repDraft.Done,
		}
		preview, err := env.svc.PreviewProcedureEdit(ctx, ProcedureEditPreviewReq{
			ProposalID: repProp.ProposalID, ExpectedRevisionID: repProp.ProposalRevisionID, Edit: procEdit,
		})
		if err != nil {
			t.Fatal(err)
		}
		previewView := &ProposalReviewView{
			Frontier: preview.Frontier, Proposal: repProp, ConfirmationDigest: preview.ConfirmationDigest,
		}
		assertExpiredConflict(env, "edit_and_accept_global_proc_conflict", previewView, validUntil, func(r *AcceptProposalReq) {
			r.ProcedureEdit = &procEdit
		})
		if curProp := env.readProposal(repProp.ProposalID); curProp.Status != model.ProposalStatusPending ||
			curProp.ProposalRevisionID != repProp.ProposalRevisionID {
			t.Fatalf("original proposal superseded on Edit-and-Accept Conflict: %+v", curProp)
		}
		if curP := env.readProc(baseProc.Revision.ProcedureID); curP.PublicationState != model.ProcedureActiveProbationary {
			t.Fatalf("base procedure mutated on Edit-and-Accept Conflict: %+v", curP)
		}

		atom1, _ := env.submitAndAcceptAtom(env.atomDraft(model.AtomKindConstraint, env.repoScope(), "edit", "requires", "Original local atom.", obs))
		atomRepDraft := env.atomDraft(model.AtomKindConstraint, env.repoScope(), "edit", "requires", "Proposed replacement.", obs)
		atomRepProp := env.submitAtomOp(atom1, model.ProposalOpReplace, &model.AtomProposalPayload{
			Operation: model.ProposalOpReplace, Draft: &atomRepDraft,
		}, obs)

		if err := env.store.WithWriteTx(ctx, func(tx *store.Tx) error {
			newer, err := revAtomDeprecationSuccessor(atom1, model.NewRevisionID(), model.NewRevisionProposalID(), model.NewRevisionID(), env.clock.Add(10))
			if err != nil {
				return err
			}
			return revUpsertAtomModel(tx, newer, nil)
		}); err != nil {
			t.Fatal(err)
		}

		staleProp := *atomRepProp
		atomEdit := model.WebAtomEdit{Text: "Human edited local atom.", Subject: "edit", Predicate: "requires"}
		editedDraft, err := revApplyAtomEdit(staleProp, atomEdit)
		if err != nil {
			t.Fatal(err)
		}
		beforeAtomEdit := env.dbSnap()
		optRes, err := env.svc.revWithActionTx(ctx, func(tx *store.Tx) (*ReviewActionResult, error) {
			return env.svc.revExecuteAcceptTx(ctx, tx, staleProp, AcceptProposalReq{
				RequestID: model.NewRequestID(), ReviewedFrontier: beforeAtomEdit.frontier,
				ProposalID: staleProp.ProposalID, ExpectedRevisionID: staleProp.ProposalRevisionID, AtomEdit: &atomEdit,
			}, beforeAtomEdit.frontier, "deadbeef", [32]byte{}, editedDraft, nil, nil)
		})
		if err != nil || optRes == nil || optRes.Status != ReviewStatusConflict || optRes.Reason != "optimistic_conflict" {
			t.Fatalf("expected Edit-and-Accept optimistic_conflict, got %+v err=%v", optRes, err)
		}
		env.assertSnapUnchanged("edit_and_accept_atom_optimistic_conflict", beforeAtomEdit)

		beforeGuard := env.dbSnap()
		guardRes, err := env.svc.revWithActionTx(ctx, func(tx *store.Tx) (*ReviewActionResult, error) {
			if _, err := tx.InsertGovernanceAuditPayload(
				"audit:should-rollback", model.NewRequestID().String(), "web_user",
				"test", "atom", atom1.AtomID.String(), nil, env.clock.Add(10), map[string]any{"x": 1},
			); err != nil {
				return nil, err
			}
			return &ReviewActionResult{Status: ReviewStatusConflict, Reason: "forced_conflict"}, nil
		})
		if err != nil || guardRes == nil || guardRes.Status != ReviewStatusConflict {
			t.Fatalf("expected forced conflict result, got %+v err=%v", guardRes, err)
		}
		env.assertSnapUnchanged("revWithActionTx_structural_rollback", beforeGuard)
	})
}

type revTestStrictTxAccessChecker struct {
	inTxCalls atomic.Int64
	onInTx    func(r store.Reader)
}

func (c *revTestStrictTxAccessChecker) CanAccessRepositoryInTx(_ context.Context, r store.Reader, repoID model.RepositoryID) (bool, error) {
	if r == nil || r.Conn() == nil {
		return false, errors.New("CanAccessRepositoryInTx called without active store.Reader")
	}
	c.inTxCalls.Add(1)
	if c.onInTx != nil {
		c.onInTx(r)
	}
	st, err := store.LoadRepositoryGateState(r, repoID.String())
	if err != nil {
		return false, err
	}
	return !st.Purged, nil
}

func (c *revTestStrictTxAccessChecker) CanAccessScopeInTx(ctx context.Context, r store.Reader, scope model.Scope) (bool, error) {
	if r == nil || r.Conn() == nil {
		return false, errors.New("CanAccessScopeInTx called without active store.Reader")
	}
	c.inTxCalls.Add(1)
	if scope.RepositoryID != "" {
		return c.CanAccessRepositoryInTx(ctx, r, scope.RepositoryID)
	}
	return true, nil
}

func TestTxReviewAccessCheckerReusesActiveTxNoNestedReadTx(t *testing.T) {
	checker := &revTestStrictTxAccessChecker{}
	env := newRevTestEnv(t, WithReviewAccessChecker(checker))
	ctx := context.Background()
	obs := revTestObs(0xc1)

	atom, _ := env.submitAndAcceptAtom(env.atomDraft(model.AtomKindFact, env.repoScope(), "tx", "reuses", "Reuse active tx.", obs))
	proc, _ := env.submitAndAcceptProcedure(env.procDraft(env.repoScope(), "Tx Reuse Proc", "Verify tx reuse", nil, obs.String()))
	pendProp := env.submitAtomCreate(env.atomDraft(model.AtomKindConstraint, env.repoScope(), "tx", "requires", "No nested WithReadTx.", obs))

	if view := env.reviewProposal(pendProp); view.AccessDenied || view.Proposal == nil {
		t.Fatalf("ReadProposalReview failed: %+v", view)
	}
	if chk, err := env.svc.ReadCreationScope(ctx, env.repoScope()); err != nil || !chk.Available {
		t.Fatalf("ReadCreationScope failed: chk=%+v err=%v", chk, err)
	}
	if out := env.runMCPAdd(MCPAddRequest{
		RepositoryID: &env.repoID, Input: "Decision: always reuse active tx in revCanAccessScope.",
	}); out.Status != "ok" {
		t.Fatalf("MCPAdd failed: %+v", out)
	}
	if res, err := env.svc.CorrectAtom(ctx, CorrectAtomReq{
		RequestID: model.NewRequestID(), AtomID: atom.AtomID, BaseRevisionID: atom.RevisionID,
		Content: model.WebAtomEdit{Text: "Reuse active tx in CorrectAtom.", Subject: "tx", Predicate: "reuses"},
	}); err != nil || res.Status != ReviewStatusApplied {
		t.Fatalf("CorrectAtom failed: %+v err=%v", res, err)
	}
	if res, err := env.svc.SuspendProcedure(ctx, SuspendProcedureReq{
		RequestID: model.NewRequestID(), ProcedureRevisionID: proc.Revision.RevisionID,
	}); err != nil || res.Status != ReviewStatusApplied {
		t.Fatalf("SuspendProcedure failed: %+v err=%v", res, err)
	}
	if checker.inTxCalls.Load() == 0 {
		t.Fatalf("expected >0 in-tx access checker calls, got 0")
	}

	runCtx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()

	start := make(chan struct{})
	var wg sync.WaitGroup
	errCh := make(chan error, 32)
	for i := range 12 {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			<-start
			for range 8 {
				if idx%2 == 0 {
					v, err := env.svc.ReadProposalReview(runCtx, ProposalReviewQuery{
						ProposalID: pendProp.ProposalID, ExpectedRevisionID: pendProp.ProposalRevisionID,
					})
					if err != nil || v.AccessDenied || v.Proposal == nil {
						errCh <- errors.New("ReadProposalReview failed under burst")
						return
					}
				} else {
					chk, err := env.svc.ReadCreationScope(runCtx, env.repoScope())
					if err != nil || !chk.Available {
						errCh <- errors.New("ReadCreationScope failed under burst")
						return
					}
				}
			}
		}(i)
	}
	wg.Add(1)
	go func() {
		defer wg.Done()
		<-start
		for range 4 {
			_, err := env.store.QuiesceForBackup(runCtx, store.BackupOptions{SpaceReserveBytes: 1})
			if err != nil && !errors.Is(err, store.ErrBackupWALBusy) {
				errCh <- err
				return
			}
		}
	}()
	close(start)
	wg.Wait()
	close(errCh)
	for err := range errCh {
		t.Fatalf("concurrent burst error: %v", err)
	}
}

func TestGlobalPromotionProposalsAndReconcileEnforceSupportScopeAndHold(t *testing.T) {
	env := newRevTestEnv(t)
	ctx := context.Background()
	obs := revTestObs(0xd4)
	nowUS := env.clock.Add(500)

	const (
		repoDis   = model.RepositoryID("repo:01982000-0000-7000-8000-000000000001")
		repoRev   = model.RepositoryID("repo:01982000-0000-7000-8000-000000000002")
		repoPurge = model.RepositoryID("repo:01982000-0000-7000-8000-000000000003")
		repoFlip  = model.RepositoryID("repo:01982000-0000-7000-8000-000000000004")
		taskDis   = model.TaskID("task:01982000-0000-7000-8000-000000000011")
	)

	var supDis, supRev, supPurge, supTaskDis, supFlip, supExp model.Atom
	if err := env.store.WithWriteTx(ctx, func(tx *store.Tx) error {
		for i, r := range []struct {
			id       model.RepositoryID
			disabled bool
			revoked  bool
			ino      int64
		}{
			{repoDis, true, false, 41},
			{repoRev, false, true, 42},
			{repoPurge, false, false, 43},
			{repoFlip, false, false, 44},
		} {
			if err := tx.UpsertRepository(store.Repository{
				RepositoryID: r.id.String(), RepositoryRevision: 1, ObjectFormat: "sha1",
				CommonDirDev: 1, CommonDirIno: r.ino, CurrentPath: fmt.Sprintf("/sup/r-%d", i+1),
				UserDisabled: r.disabled, TrustRevoked: r.revoked, RecordedAtUS: nowUS, PayloadJSON: `{}`,
			}); err != nil {
				return err
			}
		}
		if err := opsExecSQL(tx.Conn(), `
			INSERT INTO scope_purges (
				repository_id, repository_revision, stage, confirmation_frontier,
				deletion_generation, next_ordinal, purge_job_id, recorded_at_us, updated_seq, payload_json
			) VALUES (?, 1, 'purged', 1, 1, 0, 'job:sup-purge-1', ?, 10, '{}')
		`, repoPurge.String(), nowUS); err != nil {
			return err
		}
		if err := tx.UpsertTask(store.Task{
			RevisionID: model.NewRevisionID().String(), TaskID: taskDis.String(), IsCurrent: true,
			Lifecycle: "active", CanonicalGoal: "blocked-support-task", CreatedAtUS: nowUS,
			OccurredAtUS: nowUS, IngestedAtUS: nowUS, PayloadJSON: `{}`,
		}); err != nil {
			return err
		}
		rDisStr, tDisStr := repoDis.String(), taskDis.String()
		if err := tx.UpsertWorkBinding(store.WorkBinding{
			RecordID: "wb:sup-dis", RecordKind: "work_binding", ObjectID: "wbobj:sup-dis",
			RevisionID: model.NewRevisionID().String(), Generation: 1, IsCurrent: true,
			PrimaryTaskID: &tDisStr, RepositoryID: &rDisStr, ResolutionState: "resolved",
			RecordedAtUS: nowUS, PayloadJSON: `{}`,
		}); err != nil {
			return err
		}

		mkSup := func(sc model.Scope, text string) model.Atom {
			return revTestUserWebAtom(t, model.AtomKindFact, model.EpistemicSupported, sc, "sup", "is", text, nil, nil)
		}
		supDis = mkSup(model.RepositoryScope(repoDis), "disabled")
		supRev = mkSup(model.RepositoryScope(repoRev), "revoked")
		supPurge = mkSup(model.RepositoryScope(repoPurge), "purged")
		supTaskDis = mkSup(model.TaskScope(taskDis), "task-disabled")
		supFlip = mkSup(model.RepositoryScope(repoFlip), "flippable")
		supExp = mkSup(env.repoScope(), "expiring")
		until := nowUS + 100_000
		supExp.ValidityInterval.ValidUntilUS = &until

		for _, a := range []model.Atom{supDis, supRev, supPurge, supTaskDis, supFlip, supExp} {
			if err := revUpsertAtomModel(tx, a, nil); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		t.Fatalf("seed support scope fixtures: %v", err)
	}

	for _, tc := range []struct {
		name string
		ref  model.RevisionID
	}{
		{"disabled_repo", supDis.RevisionID},
		{"revoked_repo", supRev.RevisionID},
		{"purged_repo", supPurge.RevisionID},
		{"disabled_task_binding", supTaskDis.RevisionID},
	} {
		t.Run("blocked_support_"+tc.name, func(t *testing.T) {
			gAtomDraft := env.atomDraft(model.AtomKindFact, model.GlobalScope(), "glob-"+tc.name, "states", "global atom "+tc.name, obs)
			gAtomDraft.SupportsRevisionRefs = codec.NonNilSlice[model.RevisionID]{tc.ref}
			propA := env.submitAtomCreate(gAtomDraft)
			vA := env.reviewProposal(propA)
			if vA.WebAcceptAvailable {
				t.Fatalf("global atom ReadProposalReview must report WebAcceptAvailable=false: %+v", vA)
			}
			if accA := env.acceptView(vA); accA.Status == ReviewStatusApplied {
				t.Fatalf("global atom AcceptProposal must refuse blocked support: %+v", accA)
			}

			propP := env.submitProcCreate(env.procDraft(
				model.GlobalScope(), "Global Proc "+tc.name, "summary", []model.RevisionID{tc.ref}, obs.String(),
			))
			vP := env.reviewProposal(propP)
			if vP.WebAcceptAvailable || vP.WebEditAvailable {
				t.Fatalf("global proc must have WebAcceptAvailable=false & WebEditAvailable=false: %+v", vP)
			}
			if accP := env.acceptView(vP); accP.Status == ReviewStatusApplied {
				t.Fatalf("global proc AcceptProposal must refuse blocked support: %+v", accP)
			}
		})
	}

	expProc, _ := env.submitAndAcceptProcedure(
		env.procDraft(model.GlobalScope(), "Expiring Support Global Proc", "summary", []model.RevisionID{supExp.RevisionID}, obs.String()),
	)
	flipProc, _ := env.submitAndAcceptProcedure(
		env.procDraft(model.GlobalScope(), "Flippable Support Global Proc", "summary", []model.RevisionID{supFlip.RevisionID}, obs.String()),
	)
	if err := env.store.WithWriteTx(ctx, func(tx *store.Tx) error {
		fromProb := model.ProcedureActiveProbationary
		_, err := revTransitionProcedureTx(
			tx, expProc.Revision, &fromProb, model.ProcedureActiveStable,
			model.ProcReasonManual, nil, expProc.SupportState, []string{obs.String()}, env.clock.Add(10),
		)
		return err
	}); err != nil {
		t.Fatalf("promote expProc: %v", err)
	}
	expContractID := env.findSupportContractID(expProc.Revision.RevisionID.String())
	flipContractID := env.findSupportContractID(flipProc.Revision.RevisionID.String())

	t.Run("expired_support_moves_active_stable_to_review_hold", func(t *testing.T) {
		env.clock.Add(200_000)
		if val, err := env.svc.ReconcileSupportContract(ctx, expContractID); err != nil || val.State != SupportStateInsufficient {
			t.Fatalf("expected SupportStateInsufficient on expired support, got %+v err=%v", val, err)
		}
		cur := env.readProc(expProc.Revision.ProcedureID)
		if cur.PublicationState != model.ProcedureReviewHold || cur.SupportState == nil || *cur.SupportState != string(SupportStateInsufficient) {
			t.Fatalf("expected review_hold + support_state=insufficient, got %+v", cur)
		}
		if err := env.store.WithReadTx(ctx, func(rx *store.ReadTx) error {
			ev, err := revGetCurrentProcedureStateEvent(rx, expProc.Revision.RevisionID)
			if err != nil {
				return err
			}
			if ev.ToState != model.ProcedureReviewHold || ev.Reason != model.ProcReasonSupportPending ||
				ev.ResumeState == nil || *ev.ResumeState != model.ProcedureActiveStable {
				t.Fatalf("unexpected review_hold state event: %+v", ev)
			}
			return nil
		}); err != nil {
			t.Fatal(err)
		}
	})

	t.Run("repo_disable_hold_and_reenable_restore", func(t *testing.T) {
		env.execSQL(`UPDATE repositories SET user_disabled = 1 WHERE repository_id = ?`, repoFlip.String())
		for i := range 2 {
			if val, err := env.svc.ReconcileSupportContract(ctx, flipContractID); err != nil || val.State != SupportStateInsufficient {
				t.Fatalf("reconcile #%d while disabled expected insufficient, got %+v err=%v", i+1, val, err)
			}
		}
		if cur := env.readProc(flipProc.Revision.ProcedureID); cur.PublicationState != model.ProcedureReviewHold {
			t.Fatalf("expected flipProc held in review_hold while repo disabled, got %s", cur.PublicationState)
		}

		env.execSQL(`UPDATE repositories SET user_disabled = 0 WHERE repository_id = ?`, repoFlip.String())
		if val, err := env.svc.ReconcileSupportContract(ctx, flipContractID); err != nil || val.State != SupportStateValid {
			t.Fatalf("expected SupportStateValid after re-enabling repoFlip, got %+v err=%v", val, err)
		}
		if cur := env.readProc(flipProc.Revision.ProcedureID); cur.PublicationState != model.ProcedureActiveProbationary {
			t.Fatalf("expected flipProc restored to active_probationary, got %s", cur.PublicationState)
		}
	})
}
