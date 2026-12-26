package governance

import (
	"context"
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

func TestReadInboxOrderingAndFailedJob(t *testing.T) {
	env := newRevTestEnv(t)
	ctx := context.Background()
	obs1, obs2, obs3 := revTestObs(0x51), revTestObs(0x52), revTestObs(0x53)

	addProp := env.submitAtomCreate(env.atomDraft(model.AtomKindConstraint, env.repoScope(), "demo-repo: build", "requires", "Explicit add item.", obs1))
	regDraft := env.atomDraft(model.AtomKindFact, env.repoScope(), "db", "uses", "Regular item.", obs2)
	regDraft.Provenance = codec.NonNilSlice[model.AtomProvenance]{model.ProvenanceUserAsserted}
	regProp := env.submitAtomCreate(regDraft, model.ProposalCreatedByUser)
	addProp2 := env.submitAtomCreate(env.atomDraft(model.AtomKindFailure, env.repoScope(), "demo-repo: ci", "warns", "Second explicit add.", obs3))

	if err := env.store.WithWriteTx(ctx, func(tx *store.Tx) error {
		return tx.UpsertJob(store.Job{
			JobID: model.NewJobID().String(), IdempotencyKey: "fail-job:" + regProp.ProposalRevisionID.String(),
			Kind: "validation_v1", TargetRevision: regProp.ProposalRevisionID.String(),
			TargetWatermark: tx.Seq(), TargetGeneration: 1, AlgorithmRevision: "v1",
			State: "failed", Attempt: 1, ConfigHash: revTestHash(0xcc), BudgetJSON: `{}`, OccurredAtUS: env.clock.Add(100),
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
	}{{addProp2.ProposalID, true}, {addProp.ProposalID, true}, {regProp.ProposalID, false}}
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

	atom, prop := env.submitAndAcceptAtom(env.atomDraft(model.AtomKindConstraint, env.repoScope(), "go", "requires", "Use GOTOOLCHAIN=local.", obs))
	if atom.Authority != model.AuthorityUserExplicit || atom.UserAuthorizationProvenance == nil ||
		atom.UserAuthorizationProvenance.Mode != model.UserAuthWebAcceptance || prop.Status != model.ProposalStatusAccepted {
		t.Fatalf("unexpected accepted atom/proposal: atom=%+v prop=%+v", atom, prop)
	}
	if n := env.queryInt64(`SELECT COUNT(*) FROM source_records`); n != 0 {
		t.Fatalf("Web acceptance must NOT write synthetic source_records, got %d", n)
	}
	if n := env.queryInt64(`SELECT COUNT(*) FROM governance_audit_events WHERE action = 'accept'`); n != 1 {
		t.Fatalf("expected 1 governance_audit_events row, got %d", n)
	}

	// Optimistic concurrency check: mismatched expected_revision_id returns Conflict.
	compDraft := env.atomDraft(model.AtomKindConstraint, env.repoScope(), "go", "requires", "Competing replacement.", obs)
	compProp := env.submitAtomOp(atom, model.ProposalOpReplace, &model.AtomProposalPayload{Operation: model.ProposalOpReplace, Draft: &compDraft}, obs)
	staleRes, err := env.svc.AcceptProposal(context.Background(), AcceptProposalReq{
		RequestID: model.NewRequestID(), ProposalID: compProp.ProposalID, ExpectedRevisionID: model.NewRevisionID(),
	})
	if err != nil || staleRes.Status != ReviewStatusConflict {
		t.Fatalf("expected optimistic conflict on stale expected_revision_id, got %+v err=%v", staleRes, err)
	}

	depProp := env.submitAtomOp(atom, model.ProposalOpDeprecate, &model.AtomProposalPayload{
		Operation: model.ProposalOpDeprecate, Reason: "Superseded policy",
	}, obs)
	env.mustAcceptView(env.reviewProposal(depProp))

	if cur := env.readAtom(atom.AtomID); cur.LifecycleStatus != model.AtomLifecycleDeprecated {
		t.Fatalf("expected deprecated atom, got %s", cur.LifecycleStatus)
	}
	if compCur := env.readProposal(compProp.ProposalID); compCur.Status != model.ProposalStatusSuperseded ||
		compCur.ReviewReason == nil || *compCur.ReviewReason != "base_revision_changed" {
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

func TestOneStepEditAndAccept(t *testing.T) {
	env := newRevTestEnv(t)
	ctx := context.Background()
	obs := revTestObs(0x63)

	draft := env.atomDraft(model.AtomKindConstraint, env.wtScope(), "build", "requires", "Run tests.", obs)
	draft.ApplicabilityExpr = model.ApplicabilityConstraint(model.ConstraintEq(model.FieldPhase, model.TextValue("go")))
	prop := env.submitAtomCreate(draft)

	obj := "go-v2"
	edit := model.WebAtomEdit{Text: "Always run go test -race on go-v2.", Subject: "build", Predicate: "requires", Object: &obj}
	acc, err := env.svc.AcceptProposal(ctx, AcceptProposalReq{
		RequestID: model.NewRequestID(), ProposalID: prop.ProposalID, ExpectedRevisionID: prop.ProposalRevisionID, AtomEdit: &edit,
	})
	if err != nil || acc.Status != ReviewStatusApplied {
		t.Fatalf("1-step Edit-and-Accept (atom) failed: %+v err=%v", acc, err)
	}

	orig := env.readProposal(prop.ProposalID)
	if orig.Status != model.ProposalStatusSuperseded || orig.ReviewReason == nil || *orig.ReviewReason != "human_edit_accepted" {
		t.Fatalf("original proposal must be superseded(human_edit_accepted), got %+v", orig)
	}
	if err := env.store.WithReadTx(ctx, func(rx *store.ReadTx) error {
		atoms, err := revListCurrentAtoms(rx)
		if err != nil {
			return err
		}
		if len(atoms) != 1 || atoms[0].Scope != env.wtScope() || !atoms[0].ApplicabilityExpr.Equal(draft.ApplicabilityExpr) ||
			!slices.Contains(atoms[0].SourceObservationRefs, obs) || atoms[0].Value.Text != edit.Text {
			t.Fatalf("materialized edited atom mismatch: %+v", atoms)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}

	procProp := env.submitProcCreate(env.procDraft(env.repoScope(), "Build v1", "Old summary", nil, obs.String()))
	procEdit := model.WebProcedureEdit{
		Title: "Build v2", Summary: "Updated summary", Stages: codec.NonNilSlice[string]{"step1", "step2"},
		Done: model.ProcedureDone{
			Success: codec.NonNilSlice[string]{"ok"}, Abort: codec.NonNilSlice[string]{"abort"}, Verify: codec.NonNilSlice[string]{"go test"},
		},
	}
	if res, err := env.svc.AcceptProposal(ctx, AcceptProposalReq{
		RequestID: model.NewRequestID(), ProposalID: procProp.ProposalID, ExpectedRevisionID: procProp.ProposalRevisionID, ProcedureEdit: &procEdit,
	}); err != nil || res.Status != ReviewStatusApplied {
		t.Fatalf("1-step Edit-and-Accept (procedure) failed: %+v err=%v", res, err)
	}
}

func TestDisposeRejectAndDeferAllWaitingReasons(t *testing.T) {
	env := newRevTestEnv(t)
	ctx := context.Background()

	for i, w := range []model.ProposalWaitingOn{
		model.WaitingOnNewEvidence, model.WaitingOnTargetRevisionChange, model.WaitingOnObjectiveVerifier,
		model.WaitingOnConflictResolution, model.WaitingOnManualReview,
	} {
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
			TargetKind: model.ProposalTargetAtom, Operation: model.ProposalOpCreate,
			Payload: model.ProposalPayload{
				Kind: model.ProposalTargetAtom, Atom: &model.AtomProposalPayload{Operation: model.ProposalOpCreate, Draft: &rejDraft},
			},
			EvidenceRefs:     []string{obsRej.String()},
			SourceCohortRefs: []string{obsRej.String()},
			Eligibility:      model.EligibilityManualRequired,
			CreatedBy:        model.ProposalCreatedByAgent,
		}
		prop := env.submitProposal(rejReq)
		env.mustDisposeView(env.reviewProposal(prop), nil)
		if reSub, err := env.svc.SubmitProposal(ctx, rejReq); err != nil || reSub.Kind != SubmitOutcomeNoDelta {
			t.Fatalf("rejected proposal must remain permanently suppressed: %+v err=%v", reSub, err)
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
	if replay := env.acceptView(v1, withReqID1); replay.Status != ReviewStatusNoDelta ||
		replay.CurrentRevisionRef != first.CurrentRevisionRef || replay.AuditEventRef != first.AuditEventRef {
		t.Fatalf("accept replay failed: %+v", replay)
	}

	prop2 := env.submitAtomCreate(env.atomDraft(model.AtomKindFact, env.repoScope(), "idem", "is", "Second proposal.", revTestObs(0x89)))
	v2 := env.reviewProposal(prop2)
	if badReplay := env.acceptView(v2, withReqID1); badReplay.Status != ReviewStatusConflict || badReplay.Reason != "idempotency_conflict" {
		t.Fatalf("expected idempotency_conflict, got %+v", badReplay)
	}

	reqID2 := model.NewRequestID()
	w := model.WaitingOnManualReview
	withReqID2 := func(r *DisposeProposalReq) { r.RequestID = reqID2 }
	dFirst := env.mustDisposeView(v2, &w, withReqID2)
	if dReplay := env.disposeView(v2, &w, withReqID2); dReplay.Status != ReviewStatusNoDelta || dReplay.CurrentRevisionRef != dFirst.CurrentRevisionRef {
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

	globalProc, _ := env.submitAndAcceptProcedure(env.procDraft(
		model.GlobalScope(), "Global Deploy", "Backed by a1", []model.RevisionID{a1.RevisionID}, obs.String(),
	))
	globalProcRed, _ := env.submitAndAcceptProcedure(env.procDraft(
		model.GlobalScope(), "Global Deploy Redundant", "Backed by a1 and a3", []model.RevisionID{a1.RevisionID, a3.RevisionID}, obs.String(),
	))

	repoCoreScope := model.CoreScopeIdentity{Kind: model.ScopeRepository, RepositoryID: env.repoID}
	createProp := env.submitCore(nil, nil, model.ProposalOpCreate, &model.CoreMembershipProposalPayload{
		Action: model.CoreActionCreate, AtomRevisionID: a1.RevisionID, ScopeIdentity: repoCoreScope,
	}, obs)
	env.mustAcceptView(env.reviewProposal(createProp))

	cm1 := env.readCoreMemberships()[0]
	cmTarget := model.ProposalTargetID{Kind: model.ProposalTargetCoreMembership, CoreMembershipID: cm1.CoreMembershipID}
	cmBase := cm1.MembershipRevisionID
	repProp := env.submitCore(&cmTarget, &cmBase, model.ProposalOpReplace, &model.CoreMembershipProposalPayload{
		Action: model.CoreActionReplace, CurrentAtomRevisionID: a1.RevisionID,
		ReplacementAtomRevisionID: a2.RevisionID, ScopeIdentity: repoCoreScope, Reason: "Switch to strategy B",
	}, obs)
	env.mustAcceptView(env.reviewProposal(repProp))

	if cur := env.readAtom(a1.AtomID); cur.LifecycleStatus != model.AtomLifecycleDeprecated {
		t.Fatalf("expected old core atom a1 deprecated, got %s", cur.LifecycleStatus)
	}
	if cur := env.readProc(globalProc.Revision.ProcedureID); cur.PublicationState != model.ProcedureReviewHold {
		t.Fatalf("expected dependent Global procedure in review_hold, got %s", cur.PublicationState)
	}
	if cur := env.readProc(globalProcRed.Revision.ProcedureID); cur.PublicationState != model.ProcedureReviewHold {
		t.Fatalf("expected redundant Global procedure in review_hold before reconcile, got %s", cur.PublicationState)
	}

	globalAtomContractID := env.findSupportContractID(globalAtom.RevisionID.String())
	globalProcContractID := env.findSupportContractID(globalProc.Revision.RevisionID.String())
	globalProcRedContractID := env.findSupportContractID(globalProcRed.Revision.RevisionID.String())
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
	env.mustAcceptView(env.reviewProposal(wdProp))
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
		if p := &inbox.Items[i].Proposal; p.TargetKind == model.ProposalTargetCoreMembership &&
			p.Payload.CoreMembership != nil && p.Payload.CoreMembership.Action == model.CoreActionResolveConflict {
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
		loser, _, _ := revGetAtomByRevision(rx, rightRev)
		curLoser, _, _ := revGetCurrentAtom(rx, loser.AtomID)
		winner, _, _ := revGetAtomByRevision(rx, leftRev)
		curWinner, _, _ := revGetCurrentAtom(rx, winner.AtomID)
		if curLoser.LifecycleStatus != model.AtomLifecycleDeprecated || curWinner.LifecycleStatus != model.AtomLifecycleActive {
			t.Fatalf("unexpected conflict resolution: loser=%s winner=%s", curLoser.LifecycleStatus, curWinner.LifecycleStatus)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}

func TestSuspendProcedureAndOptimisticConcurrency(t *testing.T) {
	env := newRevTestEnv(t)
	ctx := context.Background()

	proc1, _ := env.submitAndAcceptProcedure(env.procDraft(env.repoScope(), "Proc Suspend", "Check exact frontier", nil, revTestObs(0x9e).String()))
	fProc1 := env.frontier()

	for _, tc := range []struct {
		name     string
		frontier uint64
	}{{"future_frontier", fProc1 + 999}, {"stale_frontier", fProc1 - 1}} {
		res, err := env.svc.SuspendProcedure(ctx, SuspendProcedureReq{
			RequestID: model.NewRequestID(), ExpectedFrontier: tc.frontier, ProcedureRevisionID: proc1.Revision.RevisionID,
		})
		if err != nil || res.Status != ReviewStatusConflict || env.frontier() != fProc1 {
			t.Fatalf("%s: expected conflict without frontier bump, got %+v err=%v", tc.name, res, err)
		}
	}

	suspReqID := model.NewRequestID()
	applied, err := env.svc.SuspendProcedure(ctx, SuspendProcedureReq{
		RequestID: suspReqID, ExpectedFrontier: fProc1, ProcedureRevisionID: proc1.Revision.RevisionID,
	})
	if err != nil || applied.Status != ReviewStatusApplied {
		t.Fatalf("SuspendProcedure failed: %+v err=%v", applied, err)
	}
	fAfter := env.frontier()
	if cur := env.readProc(proc1.Revision.ProcedureID); cur.PublicationState != model.ProcedureSuspended {
		t.Fatalf("expected proc1 suspended, got %s", cur.PublicationState)
	}
	if replay, err := env.svc.SuspendProcedure(ctx, SuspendProcedureReq{
		RequestID: suspReqID, ExpectedFrontier: fProc1, ProcedureRevisionID: proc1.Revision.RevisionID,
	}); err != nil || replay.Status != ReviewStatusNoDelta || replay.CurrentRevisionRef != applied.CurrentRevisionRef || env.frontier() != fAfter {
		t.Fatalf("SuspendProcedure replay failed: %+v err=%v", replay, err)
	}
	if bad, err := env.svc.SuspendProcedure(ctx, SuspendProcedureReq{
		RequestID: suspReqID, ExpectedFrontier: fAfter, ProcedureRevisionID: proc1.Revision.RevisionID,
	}); err != nil || bad.Status != ReviewStatusConflict || bad.Reason != "idempotency_conflict" {
		t.Fatalf("expected idempotency_conflict, got %+v err=%v", bad, err)
	}
}

func TestConcurrentReviewActionsRace(t *testing.T) {
	env := newRevTestEnv(t)
	ctx := context.Background()

	prop := env.submitAtomCreate(env.atomDraft(model.AtomKindFact, env.repoScope(), "race", "is", "Concurrent accept safety.", revTestObs(0x9a)))
	var appliedCount atomic.Int32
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
				RequestID: reqID, ProposalID: prop.ProposalID, ExpectedRevisionID: prop.ProposalRevisionID,
			})
			if err != nil {
				t.Errorf("concurrent AcceptProposal error: %v", err)
				return
			}
			if res.Status == ReviewStatusApplied {
				appliedCount.Add(1)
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
		t.Fatalf("exactly 1 concurrent accept must apply, got %d", appliedCount.Load())
	}
}

func TestAcceptProposalConflictRollsBackCleanlyAndChecksGlobalProcedureSupport(t *testing.T) {
	env := newRevTestEnv(t)
	ctx := context.Background()
	obs := revTestObs(0xb1)

	draft := env.atomDraft(model.AtomKindFact, env.repoScope(), "deploy", "verified", "Support atom", obs)
	validUntil := env.clock.Load() + 5_000_000
	draft.ValidityInterval.ValidUntilUS = &validUntil
	supAtom, _ := env.submitAndAcceptAtom(draft)

	baseProc, _ := env.submitAndAcceptProcedure(env.procDraft(
		model.GlobalScope(), "Global Proc Base", "Original global runbook", []model.RevisionID{supAtom.RevisionID}, obs.String(),
	))
	repDraft := env.procDraft(
		model.GlobalScope(), "Global Proc Replaced", "Updated global runbook", []model.RevisionID{supAtom.RevisionID}, obs.String(),
	)
	repProp := env.submitProcOp(baseProc, model.ProposalOpReplace, &model.ProcedureProposalPayload{
		Operation: model.ProposalOpReplace, Draft: &repDraft,
	}, obs)

	env.clock.Store(validUntil + 10_000)
	before := env.dbSnap()
	if staleView := env.reviewProposal(repProp); staleView.WebAcceptAvailable {
		t.Fatalf("expected expired Global procedure unavailable: %+v", staleView)
	}
	if res := env.acceptView(&ProposalReviewView{Proposal: repProp}); res.Status != ReviewStatusUnavailable {
		t.Fatalf("expected ReviewStatusUnavailable when support expired, got %+v", res)
	}
	env.assertSnapUnchanged("expired_global_proc", before)

	// Structural rollback on revWithActionTx returning non-applied status.
	beforeGuard := env.dbSnap()
	guardRes, err := env.svc.revWithActionTx(ctx, func(tx *store.Tx) (*ReviewActionResult, error) {
		if _, err := tx.InsertGovernanceAuditPayload(
			"audit:should-rollback", model.NewRequestID().String(), "web_user",
			"test", "atom", supAtom.AtomID.String(), nil, env.clock.Add(10), map[string]any{"x": 1},
		); err != nil {
			return nil, err
		}
		return &ReviewActionResult{Status: ReviewStatusConflict, Reason: "forced_conflict"}, nil
	})
	if err != nil || guardRes == nil || guardRes.Status != ReviewStatusConflict {
		t.Fatalf("expected forced conflict result, got %+v err=%v", guardRes, err)
	}
	env.assertSnapUnchanged("revWithActionTx_structural_rollback", beforeGuard)
}

type revTestStrictTxAccessChecker struct{ inTxCalls atomic.Int64 }

func (c *revTestStrictTxAccessChecker) CanAccessRepositoryInTx(_ context.Context, r store.Reader, repoID model.RepositoryID) (bool, error) {
	if r == nil || r.Conn() == nil {
		return false, errors.New("CanAccessRepositoryInTx called without active store.Reader")
	}
	c.inTxCalls.Add(1)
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
	if out := env.runMCPAdd(MCPAddRequest{RepositoryID: &env.repoID, Input: "Decision: reuse active tx."}); out.Status != "ok" {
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
					if v, err := env.svc.ReadProposalReview(runCtx, ProposalReviewQuery{
						ProposalID: pendProp.ProposalID, ExpectedRevisionID: pendProp.ProposalRevisionID,
					}); err != nil || v.AccessDenied || v.Proposal == nil {
						errCh <- errors.New("ReadProposalReview failed under burst")
						return
					}
				} else if chk, err := env.svc.ReadCreationScope(runCtx, env.repoScope()); err != nil || !chk.Available {
					errCh <- errors.New("ReadCreationScope failed under burst")
					return
				}
			}
		}(i)
	}
	wg.Add(1)
	go func() {
		defer wg.Done()
		<-start
		for range 4 {
			if _, err := env.store.CreateBackup(runCtx, store.BackupOptions{}); err != nil && !errors.Is(err, store.ErrBackupWALBusy) {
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

	repos := env.seedBlockedRepos("sup", 41, false)
	repoFlip := repos.other
	taskDis := model.NewTaskID()
	env.seedTask(taskDis, "active", "blocked-support-task", `{}`)

	var supDis, supRev, supPurge, supTaskDis, supFlip, supExp model.Atom
	if err := env.store.WithWriteTx(ctx, func(tx *store.Tx) error {
		rDisStr, tDisStr := repos.disabled.String(), taskDis.String()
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
		supDis = mkSup(model.RepositoryScope(repos.disabled), "disabled")
		supRev = mkSup(model.RepositoryScope(repos.revoked), "revoked")
		supPurge = mkSup(model.RepositoryScope(repos.purged), "purged")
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
		{"disabled_repo", supDis.RevisionID}, {"revoked_repo", supRev.RevisionID},
		{"purged_repo", supPurge.RevisionID}, {"disabled_task_binding", supTaskDis.RevisionID},
	} {
		t.Run("blocked_support_"+tc.name, func(t *testing.T) {
			gAtomDraft := env.atomDraft(model.AtomKindFact, model.GlobalScope(), "glob-"+tc.name, "states", "global atom "+tc.name, obs)
			gAtomDraft.SupportsRevisionRefs = codec.NonNilSlice[model.RevisionID]{tc.ref}
			vA := env.reviewProposal(env.submitAtomCreate(gAtomDraft))
			if vA.WebAcceptAvailable || env.acceptView(vA).Status == ReviewStatusApplied {
				t.Fatalf("global atom must refuse blocked support: %+v", vA)
			}
			vP := env.reviewProposal(env.submitProcCreate(env.procDraft(
				model.GlobalScope(), "Global Proc "+tc.name, "summary", []model.RevisionID{tc.ref}, obs.String(),
			)))
			if vP.WebAcceptAvailable || vP.WebEditAvailable || env.acceptView(vP).Status == ReviewStatusApplied {
				t.Fatalf("global proc must refuse blocked support: %+v", vP)
			}
		})
	}

	expProc, _ := env.submitAndAcceptProcedure(env.procDraft(
		model.GlobalScope(), "Expiring Support Global Proc", "summary", []model.RevisionID{supExp.RevisionID}, obs.String(),
	))
	flipProc, _ := env.submitAndAcceptProcedure(env.procDraft(
		model.GlobalScope(), "Flippable Support Global Proc", "summary", []model.RevisionID{supFlip.RevisionID}, obs.String(),
	))
	if err := env.store.WithWriteTx(ctx, func(tx *store.Tx) error {
		fromProb := model.ProcedureActiveProbationary
		_, err := revTransitionProcedureTx(tx, expProc.Revision, &fromProb, model.ProcedureActiveStable,
			model.ProcReasonManual, nil, expProc.SupportState, []string{obs.String()}, env.clock.Add(10))
		return err
	}); err != nil {
		t.Fatalf("promote expProc: %v", err)
	}
	expContractID := env.findSupportContractID(expProc.Revision.RevisionID.String())
	flipContractID := env.findSupportContractID(flipProc.Revision.RevisionID.String())

	env.clock.Add(200_000)
	if val, err := env.svc.ReconcileSupportContract(ctx, expContractID); err != nil || val.State != SupportStateInsufficient {
		t.Fatalf("expected SupportStateInsufficient on expired support, got %+v err=%v", val, err)
	}
	if cur := env.readProc(expProc.Revision.ProcedureID); cur.PublicationState != model.ProcedureReviewHold ||
		cur.SupportState == nil || *cur.SupportState != string(SupportStateInsufficient) {
		t.Fatalf("expected review_hold + support_state=insufficient, got %+v", cur)
	}
	if err := env.store.WithReadTx(ctx, func(rx *store.ReadTx) error {
		ev, err := revGetCurrentProcedureStateEvent(rx, expProc.Revision.RevisionID)
		if err != nil {
			return err
		}
		if ev.ToState != model.ProcedureReviewHold || ev.Reason != model.ProcReasonSupportPending ||
			ev.ResumeState == nil || *ev.ResumeState != model.ProcedureActiveStable {
			return fmt.Errorf("unexpected review_hold state event: %+v", ev)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}

	env.execSQL(`UPDATE repositories SET user_disabled = 1 WHERE repository_id = ?`, repoFlip.String())
	if val, err := env.svc.ReconcileSupportContract(ctx, flipContractID); err != nil || val.State != SupportStateInsufficient {
		t.Fatalf("reconcile while disabled expected insufficient, got %+v err=%v", val, err)
	}
	if cur := env.readProc(flipProc.Revision.ProcedureID); cur.PublicationState != model.ProcedureReviewHold {
		t.Fatalf("expected flipProc in review_hold while disabled, got %s", cur.PublicationState)
	}
	env.execSQL(`UPDATE repositories SET user_disabled = 0 WHERE repository_id = ?`, repoFlip.String())
	if val, err := env.svc.ReconcileSupportContract(ctx, flipContractID); err != nil || val.State != SupportStateValid {
		t.Fatalf("expected SupportStateValid after re-enabling repoFlip, got %+v err=%v", val, err)
	}
	if cur := env.readProc(flipProc.Revision.ProcedureID); cur.PublicationState != model.ProcedureActiveProbationary {
		t.Fatalf("expected flipProc restored to active_probationary, got %s", cur.PublicationState)
	}
}
