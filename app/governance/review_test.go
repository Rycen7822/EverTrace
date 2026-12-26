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
	"github.com/ncruces/go-sqlite3"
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

	obs1 := revTestObs(0x51)
	obs2 := revTestObs(0x52)
	obs3 := revTestObs(0x53)

	addDraft := env.atomDraft(model.AtomKindConstraint, env.repoScope(), "demo-repo: build", "requires", "Explicit add item.", obs1)
	addSub, err := env.svc.SubmitProposal(ctx, SubmitProposalRequest{
		TargetKind:       model.ProposalTargetAtom,
		Operation:        model.ProposalOpCreate,
		Payload:          model.ProposalPayload{Kind: model.ProposalTargetAtom, Atom: &model.AtomProposalPayload{Operation: model.ProposalOpCreate, Draft: &addDraft}},
		EvidenceRefs:     []string{obs1.String()},
		SourceCohortRefs: []string{obs1.String()},
		Eligibility:      model.EligibilityManualRequired,
		CreatedBy:        model.ProposalCreatedByAgent,
	})
	if err != nil {
		t.Fatal(err)
	}

	regDraft := env.atomDraft(model.AtomKindFact, env.repoScope(), "db", "uses", "Regular item.", obs2)
	regDraft.Provenance = codec.NonNilSlice[model.AtomProvenance]{model.ProvenanceUserAsserted}
	regSub, err := env.svc.SubmitProposal(ctx, SubmitProposalRequest{
		TargetKind:       model.ProposalTargetAtom,
		Operation:        model.ProposalOpCreate,
		Payload:          model.ProposalPayload{Kind: model.ProposalTargetAtom, Atom: &model.AtomProposalPayload{Operation: model.ProposalOpCreate, Draft: &regDraft}},
		EvidenceRefs:     []string{obs2.String()},
		SourceCohortRefs: []string{obs2.String()},
		Eligibility:      model.EligibilityManualRequired,
		CreatedBy:        model.ProposalCreatedByUser,
	})
	if err != nil {
		t.Fatal(err)
	}

	addDraft2 := env.atomDraft(model.AtomKindFailure, env.repoScope(), "demo-repo: ci", "warns", "Second explicit add.", obs3)
	addSub2, err := env.svc.SubmitProposal(ctx, SubmitProposalRequest{
		TargetKind:       model.ProposalTargetAtom,
		Operation:        model.ProposalOpCreate,
		Payload:          model.ProposalPayload{Kind: model.ProposalTargetAtom, Atom: &model.AtomProposalPayload{Operation: model.ProposalOpCreate, Draft: &addDraft2}},
		EvidenceRefs:     []string{obs3.String()},
		SourceCohortRefs: []string{obs3.String()},
		Eligibility:      model.EligibilityManualRequired,
		CreatedBy:        model.ProposalCreatedByAgent,
	})
	if err != nil {
		t.Fatal(err)
	}

	if err := env.store.WithWriteTx(ctx, func(tx *store.Tx) error {
		return tx.UpsertJob(store.Job{
			JobID:             model.NewJobID().String(),
			IdempotencyKey:    "fail-job:" + regSub.Proposal.ProposalRevisionID.String(),
			Kind:              "validation_v1",
			TargetRevision:    regSub.Proposal.ProposalRevisionID.String(),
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
	if len(inbox.Items) != 3 {
		t.Fatalf("expected 3 pending items, got %d", len(inbox.Items))
	}
	if !inbox.HasFailedJob {
		t.Fatalf("expected inbox.HasFailedJob=true")
	}
	if inbox.Items[0].Proposal.ProposalID != addSub2.Proposal.ProposalID || !inbox.Items[0].ExplicitAdd {
		t.Fatalf("items[0] expected addSub2 (explicit_add), got %+v", inbox.Items[0])
	}
	if inbox.Items[1].Proposal.ProposalID != addSub.Proposal.ProposalID || !inbox.Items[1].ExplicitAdd {
		t.Fatalf("items[1] expected addSub (explicit_add), got %+v", inbox.Items[1])
	}
	if inbox.Items[2].Proposal.ProposalID != regSub.Proposal.ProposalID || inbox.Items[2].ExplicitAdd {
		t.Fatalf("items[2] expected regSub, got %+v", inbox.Items[2])
	}
}

func TestAcceptAtomAndProcedureLifecycleWithAuditAndNoSyntheticReceipt(t *testing.T) {
	env := newRevTestEnv(t)
	ctx := context.Background()
	obs := revTestObs(0x61)

	atom, prop := env.submitAndAcceptAtom(env.atomDraft(model.AtomKindConstraint, env.repoScope(), "go", "requires", "Use GOTOOLCHAIN=local.", obs))
	if atom.Authority != model.AuthorityUserExplicit || atom.UserAuthorizationProvenance == nil || atom.UserAuthorizationProvenance.Mode != model.UserAuthWebAcceptance {
		t.Fatalf("unexpected accepted atom authority: %+v", atom)
	}
	if prop.Status != model.ProposalStatusAccepted {
		t.Fatalf("expected accepted proposal, got %s", prop.Status)
	}

	var srcCount, auditCount int64
	if err := env.store.WithReadTx(ctx, func(rx *store.ReadTx) error {
		s1, _, err := rx.Conn().Prepare(`SELECT COUNT(*) FROM source_records`)
		if err != nil {
			return err
		}
		defer s1.Close()
		s1.Step()
		srcCount = s1.ColumnInt64(0)

		s2, _, err := rx.Conn().Prepare(`SELECT COUNT(*) FROM governance_audit_events WHERE action = 'accept'`)
		if err != nil {
			return err
		}
		defer s2.Close()
		s2.Step()
		auditCount = s2.ColumnInt64(0)
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if srcCount != 0 {
		t.Fatalf("Web acceptance must NOT write synthetic source_records, got %d", srcCount)
	}
	if auditCount != 1 {
		t.Fatalf("expected 1 governance_audit_events row, got %d", auditCount)
	}

	targetID := model.ProposalTargetID{Kind: model.ProposalTargetAtom, AtomID: atom.AtomID}
	baseRev := atom.RevisionID

	compDraft := env.atomDraft(model.AtomKindConstraint, env.repoScope(), "go", "requires", "Competing replacement.", obs)
	compSub, err := env.svc.SubmitProposal(ctx, SubmitProposalRequest{
		TargetKind:       model.ProposalTargetAtom,
		TargetID:         &targetID,
		BaseRevisionID:   &baseRev,
		Operation:        model.ProposalOpReplace,
		Payload:          model.ProposalPayload{Kind: model.ProposalTargetAtom, Atom: &model.AtomProposalPayload{Operation: model.ProposalOpReplace, Draft: &compDraft}},
		EvidenceRefs:     []string{obs.String()},
		SourceCohortRefs: []string{obs.String()},
		Eligibility:      model.EligibilityManualRequired,
		CreatedBy:        model.ProposalCreatedByAgent,
	})
	if err != nil {
		t.Fatal(err)
	}

	depSub, err := env.svc.SubmitProposal(ctx, SubmitProposalRequest{
		TargetKind:       model.ProposalTargetAtom,
		TargetID:         &targetID,
		BaseRevisionID:   &baseRev,
		Operation:        model.ProposalOpDeprecate,
		Payload:          model.ProposalPayload{Kind: model.ProposalTargetAtom, Atom: &model.AtomProposalPayload{Operation: model.ProposalOpDeprecate, Reason: "Superseded policy"}},
		EvidenceRefs:     []string{obs.String()},
		SourceCohortRefs: []string{obs.String()},
		Eligibility:      model.EligibilityManualRequired,
		CreatedBy:        model.ProposalCreatedByAgent,
	})
	if err != nil {
		t.Fatal(err)
	}
	depView, err := env.svc.ReadProposalReview(ctx, ProposalReviewQuery{
		ProposalID:         depSub.Proposal.ProposalID,
		ExpectedRevisionID: depSub.Proposal.ProposalRevisionID,
	})
	if err != nil || !depView.WebAcceptAvailable {
		t.Fatalf("depView failed: %+v err=%v", depView, err)
	}
	depRes, err := env.svc.AcceptProposal(ctx, AcceptProposalReq{
		RequestID:          model.NewRequestID(),
		ReviewedFrontier:   depView.Frontier,
		ProposalID:         depSub.Proposal.ProposalID,
		ExpectedRevisionID: depSub.Proposal.ProposalRevisionID,
		ExpectedDigest:     depView.ConfirmationDigest,
	})
	if err != nil || depRes.Status != ReviewStatusApplied {
		t.Fatalf("deprecate accept failed: %+v err=%v", depRes, err)
	}

	if err := env.store.WithReadTx(ctx, func(rx *store.ReadTx) error {
		curA, _, err := revGetCurrentAtom(rx, atom.AtomID)
		if err != nil {
			return err
		}
		if curA.LifecycleStatus != model.AtomLifecycleDeprecated {
			t.Fatalf("expected deprecated atom, got %s", curA.LifecycleStatus)
		}
		compCur, _, err := revGetCurrentProposal(rx, compSub.Proposal.ProposalID)
		if err != nil {
			return err
		}
		if compCur.Status != model.ProposalStatusSuperseded || compCur.ReviewReason == nil || *compCur.ReviewReason != "base_revision_changed" {
			t.Fatalf("expected competing proposal cascaded to superseded(base_revision_changed), got %+v", compCur)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}

	proc, _ := env.submitAndAcceptProcedure(env.procDraft(env.repoScope(), "Deploy flow", "Standard deploy", nil, obs.String()))
	if proc.PublicationState != model.ProcedureActiveProbationary || proc.Revision.RevisionGeneration != 1 {
		t.Fatalf("unexpected procedure after create: %+v", proc)
	}

	procTarget := model.ProposalTargetID{Kind: model.ProposalTargetProcedure, ProcedureID: proc.Revision.ProcedureID}
	procBase := proc.Revision.RevisionID
	procDepSub, err := env.svc.SubmitProposal(ctx, SubmitProposalRequest{
		TargetKind:       model.ProposalTargetProcedure,
		TargetID:         &procTarget,
		BaseRevisionID:   &procBase,
		Operation:        model.ProposalOpDeprecate,
		Payload:          model.ProposalPayload{Kind: model.ProposalTargetProcedure, Procedure: &model.ProcedureProposalPayload{Operation: model.ProposalOpDeprecate, Reason: "Obsolete workflow"}},
		EvidenceRefs:     []string{obs.String()},
		SourceCohortRefs: []string{obs.String()},
		Eligibility:      model.EligibilityManualRequired,
		CreatedBy:        model.ProposalCreatedByAgent,
	})
	if err != nil {
		t.Fatal(err)
	}
	procDepView, err := env.svc.ReadProposalReview(ctx, ProposalReviewQuery{
		ProposalID:         procDepSub.Proposal.ProposalID,
		ExpectedRevisionID: procDepSub.Proposal.ProposalRevisionID,
	})
	if err != nil || !procDepView.IsProcedureDeprecateNoDraft || !procDepView.WebAcceptAvailable {
		t.Fatalf("procedure deprecate view failed: %+v err=%v", procDepView, err)
	}
	procDepRes, err := env.svc.AcceptProposal(ctx, AcceptProposalReq{
		RequestID:          model.NewRequestID(),
		ReviewedFrontier:   procDepView.Frontier,
		ProposalID:         procDepSub.Proposal.ProposalID,
		ExpectedRevisionID: procDepSub.Proposal.ProposalRevisionID,
		ExpectedDigest:     procDepView.ConfirmationDigest,
	})
	if err != nil || procDepRes.Status != ReviewStatusApplied {
		t.Fatalf("procedure deprecate accept failed: %+v err=%v", procDepRes, err)
	}
	if err := env.store.WithReadTx(ctx, func(rx *store.ReadTx) error {
		curP, err := revGetCurrentProcedure(rx, proc.Revision.ProcedureID)
		if err != nil {
			return err
		}
		if curP.PublicationState != model.ProcedureSuperseded {
			t.Fatalf("expected superseded procedure, got %s", curP.PublicationState)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}

func TestMergeAcceptAtomAndProcedure(t *testing.T) {
	env := newRevTestEnv(t)
	ctx := context.Background()
	obs := revTestObs(0x62)

	a1, _ := env.submitAndAcceptAtom(env.atomDraft(model.AtomKindFact, env.repoScope(), "db", "uses", "Uses WAL.", obs))
	a2, _ := env.submitAndAcceptAtom(env.atomDraft(model.AtomKindFact, env.repoScope(), "db", "uses", "Uses busy_timeout.", obs))

	mergedRefs := revNormalizeRevisions([]model.RevisionID{a1.RevisionID, a2.RevisionID})
	mergeDraft := env.atomDraft(model.AtomKindFact, env.repoScope(), "db", "uses", "Uses SQLite WAL with busy_timeout.", obs)
	mergeDraft.SupersedesRevisionRefs = mergedRefs

	targetA := model.ProposalTargetID{Kind: model.ProposalTargetAtom, AtomID: a1.AtomID}
	baseA := a1.RevisionID
	mergeSub, err := env.svc.SubmitProposal(ctx, SubmitProposalRequest{
		TargetKind:     model.ProposalTargetAtom,
		TargetID:       &targetA,
		BaseRevisionID: &baseA,
		Operation:      model.ProposalOpMerge,
		Payload: model.ProposalPayload{
			Kind: model.ProposalTargetAtom,
			Atom: &model.AtomProposalPayload{
				Operation:          model.ProposalOpMerge,
				Draft:              &mergeDraft,
				MergedRevisionRefs: mergedRefs,
			},
		},
		EvidenceRefs:     []string{obs.String()},
		SourceCohortRefs: []string{obs.String()},
		Eligibility:      model.EligibilityManualRequired,
		CreatedBy:        model.ProposalCreatedByAgent,
	})
	if err != nil {
		t.Fatal(err)
	}
	view, err := env.svc.ReadProposalReview(ctx, ProposalReviewQuery{
		ProposalID:         mergeSub.Proposal.ProposalID,
		ExpectedRevisionID: mergeSub.Proposal.ProposalRevisionID,
	})
	if err != nil || !view.MergeAndAcceptEligible || !view.WebAcceptAvailable {
		t.Fatalf("expected atom merge eligible, got %+v err=%v", view, err)
	}
	acc, err := env.svc.AcceptProposal(ctx, AcceptProposalReq{
		RequestID:          model.NewRequestID(),
		ReviewedFrontier:   view.Frontier,
		ProposalID:         mergeSub.Proposal.ProposalID,
		ExpectedRevisionID: mergeSub.Proposal.ProposalRevisionID,
		ExpectedDigest:     view.ConfirmationDigest,
	})
	if err != nil || acc.Status != ReviewStatusApplied {
		t.Fatalf("atom merge accept failed: %+v err=%v", acc, err)
	}

	if err := env.store.WithReadTx(ctx, func(rx *store.ReadTx) error {
		cur1, _, err := revGetCurrentAtom(rx, a1.AtomID)
		if err != nil {
			return err
		}
		if cur1.LifecycleStatus != model.AtomLifecycleActive || cur1.Value.Text != "Uses SQLite WAL with busy_timeout." {
			t.Fatalf("unexpected merged base atom: %+v", cur1)
		}
		cur2, _, err := revGetCurrentAtom(rx, a2.AtomID)
		if err != nil {
			return err
		}
		if cur2.LifecycleStatus != model.AtomLifecycleSuperseded {
			t.Fatalf("expected non-base merged atom superseded, got %s", cur2.LifecycleStatus)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}

	p1, _ := env.submitAndAcceptProcedure(env.procDraft(env.repoScope(), "Build A", "Build step A", nil, obs.String()))
	p2, _ := env.submitAndAcceptProcedure(env.procDraft(env.repoScope(), "Build B", "Build step B", nil, obs.String()))

	procMergedRefs := revNormalizeRevisions([]model.RevisionID{p1.Revision.RevisionID, p2.Revision.RevisionID})
	mergedProcDraft := env.procDraft(env.repoScope(), "Unified Build", "Merged build steps A+B", nil, obs.String())
	targetP := model.ProposalTargetID{Kind: model.ProposalTargetProcedure, ProcedureID: p1.Revision.ProcedureID}
	baseP := p1.Revision.RevisionID
	procMergeSub, err := env.svc.SubmitProposal(ctx, SubmitProposalRequest{
		TargetKind:     model.ProposalTargetProcedure,
		TargetID:       &targetP,
		BaseRevisionID: &baseP,
		Operation:      model.ProposalOpMerge,
		Payload: model.ProposalPayload{
			Kind: model.ProposalTargetProcedure,
			Procedure: &model.ProcedureProposalPayload{
				Operation:          model.ProposalOpMerge,
				Draft:              &mergedProcDraft,
				MergedRevisionRefs: procMergedRefs,
			},
		},
		EvidenceRefs:     []string{obs.String()},
		SourceCohortRefs: []string{obs.String()},
		Eligibility:      model.EligibilityManualRequired,
		CreatedBy:        model.ProposalCreatedByAgent,
	})
	if err != nil {
		t.Fatal(err)
	}
	pView, err := env.svc.ReadProposalReview(ctx, ProposalReviewQuery{
		ProposalID:         procMergeSub.Proposal.ProposalID,
		ExpectedRevisionID: procMergeSub.Proposal.ProposalRevisionID,
	})
	if err != nil || !pView.MergeAndAcceptEligible || !pView.WebAcceptAvailable {
		t.Fatalf("expected procedure merge eligible: %+v err=%v", pView, err)
	}
	pAcc, err := env.svc.AcceptProposal(ctx, AcceptProposalReq{
		RequestID:          model.NewRequestID(),
		ReviewedFrontier:   pView.Frontier,
		ProposalID:         procMergeSub.Proposal.ProposalID,
		ExpectedRevisionID: procMergeSub.Proposal.ProposalRevisionID,
		ExpectedDigest:     pView.ConfirmationDigest,
	})
	if err != nil || pAcc.Status != ReviewStatusApplied {
		t.Fatalf("procedure merge accept failed: %+v err=%v", pAcc, err)
	}
	if err := env.store.WithReadTx(ctx, func(rx *store.ReadTx) error {
		curP1, err := revGetCurrentProcedure(rx, p1.Revision.ProcedureID)
		if err != nil {
			return err
		}
		if curP1.PublicationState != model.ProcedureActiveProbationary || curP1.Revision.RevisionGeneration != 2 {
			t.Fatalf("expected merged base procedure gen 2 active_probationary, got %+v", curP1)
		}
		curP2, err := revGetCurrentProcedure(rx, p2.Revision.ProcedureID)
		if err != nil {
			return err
		}
		if curP2.PublicationState != model.ProcedureSuperseded {
			t.Fatalf("expected merged secondary procedure superseded, got %s", curP2.PublicationState)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}

	deniedEnv := newRevTestEnv(t)
	deniedWt := deniedEnv.wtScope()
	deniedEnv.svc.access = revTestDenyScopeChecker{denied: deniedWt}
	da1, _ := deniedEnv.submitAndAcceptAtom(deniedEnv.atomDraft(model.AtomKindFact, deniedEnv.repoScope(), "m", "is", "Repo fact.", obs))
	da2 := revTestUserWebAtom(t, model.AtomKindFact, model.EpistemicUnverified, deniedWt, "m", "is", "Denied worktree fact.", nil, nil)
	if err := deniedEnv.store.WithWriteTx(ctx, func(tx *store.Tx) error {
		return revUpsertAtomModel(tx, da2, nil)
	}); err != nil {
		t.Fatal(err)
	}
	deniedRefs := revNormalizeRevisions([]model.RevisionID{da1.RevisionID, da2.RevisionID})
	deniedDraft := deniedEnv.atomDraft(model.AtomKindFact, deniedEnv.repoScope(), "m", "is", "Merged denied.", obs)
	deniedDraft.SupersedesRevisionRefs = deniedRefs
	deniedTarget := model.ProposalTargetID{Kind: model.ProposalTargetAtom, AtomID: da1.AtomID}
	deniedBase := da1.RevisionID
	deniedSub, err := deniedEnv.svc.SubmitProposal(ctx, SubmitProposalRequest{
		TargetKind:     model.ProposalTargetAtom,
		TargetID:       &deniedTarget,
		BaseRevisionID: &deniedBase,
		Operation:      model.ProposalOpMerge,
		Payload: model.ProposalPayload{
			Kind: model.ProposalTargetAtom,
			Atom: &model.AtomProposalPayload{
				Operation:          model.ProposalOpMerge,
				Draft:              &deniedDraft,
				MergedRevisionRefs: deniedRefs,
			},
		},
		EvidenceRefs:     []string{obs.String()},
		SourceCohortRefs: []string{obs.String()},
		Eligibility:      model.EligibilityManualRequired,
		CreatedBy:        model.ProposalCreatedByAgent,
	})
	if err != nil {
		t.Fatal(err)
	}
	deniedView, err := deniedEnv.svc.ReadProposalReview(ctx, ProposalReviewQuery{
		ProposalID:         deniedSub.Proposal.ProposalID,
		ExpectedRevisionID: deniedSub.Proposal.ProposalRevisionID,
	})
	if err != nil || deniedView.MergeAndAcceptEligible || deniedView.WebAcceptAvailable {
		t.Fatalf("merge with inaccessible input must be ineligible: %+v err=%v", deniedView, err)
	}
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
	draft.ApplicabilityExpr = model.ApplicabilityConstraint(model.ConstraintEq(model.FieldToolchain, model.TextValue("go")))
	sub, err := env.svc.SubmitProposal(ctx, SubmitProposalRequest{
		TargetKind:       model.ProposalTargetAtom,
		Operation:        model.ProposalOpCreate,
		Payload:          model.ProposalPayload{Kind: model.ProposalTargetAtom, Atom: &model.AtomProposalPayload{Operation: model.ProposalOpCreate, Draft: &draft}},
		EvidenceRefs:     []string{obs.String()},
		SourceCohortRefs: []string{obs.String()},
		Eligibility:      model.EligibilityManualRequired,
		CreatedBy:        model.ProposalCreatedByAgent,
	})
	if err != nil {
		t.Fatal(err)
	}

	obj := "go-v2"
	edit := model.WebAtomEdit{
		Text:      "Always run go test -race on go-v2.",
		Subject:   "build",
		Predicate: "requires",
		Object:    &obj,
	}
	preview, err := env.svc.PreviewAtomEdit(ctx, AtomEditPreviewReq{
		ProposalID:         sub.Proposal.ProposalID,
		ExpectedRevisionID: sub.Proposal.ProposalRevisionID,
		Edit:               edit,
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
		ProposalID:         sub.Proposal.ProposalID,
		ExpectedRevisionID: sub.Proposal.ProposalRevisionID,
		ExpectedDigest:     preview.ConfirmationDigest,
		AtomEdit:           &edit,
	})
	if err != nil || acc.Status != ReviewStatusApplied {
		t.Fatalf("Edit-and-Accept failed: %+v err=%v", acc, err)
	}

	if err := env.store.WithReadTx(ctx, func(rx *store.ReadTx) error {
		orig, _, err := revGetCurrentProposal(rx, sub.Proposal.ProposalID)
		if err != nil {
			return err
		}
		if orig.Status != model.ProposalStatusSuperseded || orig.ReviewReason == nil || *orig.ReviewReason != "human_edit_superseded" {
			t.Fatalf("original proposal must be superseded(human_edit_superseded), got %+v", orig)
		}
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

	procDraft := env.procDraft(env.repoScope(), "Aligned Proc", "Has stage alignment", nil, obs.String())
	stepAlign := model.ProcedureStepAlignment{
		Entry:     model.ConstraintEq(model.FieldRevisionActive, model.BoolValue(true)),
		Progress:  model.ConstraintEq(model.FieldRevisionActive, model.BoolValue(true)),
		Completed: model.ConstraintEq(model.FieldRevisionActive, model.BoolValue(false)),
	}
	procDraft.StageAlignment = &model.ProcedureStageAlignment{
		Main:     codec.NonNilSlice[model.ProcedureStepAlignment]{stepAlign, stepAlign},
		Branches: codec.NonNilSlice[model.ProcedureBranchAlignment]{},
	}
	pSub, err := env.svc.SubmitProposal(ctx, SubmitProposalRequest{
		TargetKind:       model.ProposalTargetProcedure,
		Operation:        model.ProposalOpCreate,
		Payload:          model.ProposalPayload{Kind: model.ProposalTargetProcedure, Procedure: &model.ProcedureProposalPayload{Operation: model.ProposalOpCreate, Draft: &procDraft}},
		EvidenceRefs:     []string{obs.String()},
		SourceCohortRefs: []string{obs.String()},
		Eligibility:      model.EligibilityManualRequired,
		CreatedBy:        model.ProposalCreatedByAgent,
	})
	if err != nil {
		t.Fatal(err)
	}
	_, badStageErr := env.svc.PreviewProcedureEdit(ctx, ProcedureEditPreviewReq{
		ProposalID:         pSub.Proposal.ProposalID,
		ExpectedRevisionID: pSub.Proposal.ProposalRevisionID,
		Edit: model.WebProcedureEdit{
			Title:   "Aligned Proc Edited",
			Summary: procDraft.Summary,
			Stages:  []string{"Changed stage!"},
			Done:    procDraft.Done,
		},
	})
	if badStageErr == nil {
		t.Fatalf("expected error when editing stages with stage_alignment set")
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
		obs := revTestObs(byte(0x70 + i))
		draft := env.atomDraft(model.AtomKindFact, env.repoScope(), "defer_test", "is", "Defer case "+string(w), obs)
		sub, err := env.svc.SubmitProposal(ctx, SubmitProposalRequest{
			TargetKind:       model.ProposalTargetAtom,
			Operation:        model.ProposalOpCreate,
			Payload:          model.ProposalPayload{Kind: model.ProposalTargetAtom, Atom: &model.AtomProposalPayload{Operation: model.ProposalOpCreate, Draft: &draft}},
			EvidenceRefs:     []string{obs.String()},
			SourceCohortRefs: []string{obs.String()},
			Eligibility:      model.EligibilityManualRequired,
			CreatedBy:        model.ProposalCreatedByAgent,
		})
		if err != nil {
			t.Fatal(err)
		}
		view, err := env.svc.ReadProposalReview(ctx, ProposalReviewQuery{
			ProposalID:         sub.Proposal.ProposalID,
			ExpectedRevisionID: sub.Proposal.ProposalRevisionID,
		})
		if err != nil {
			t.Fatal(err)
		}
		waiting := w
		res, err := env.svc.DisposeProposal(ctx, DisposeProposalReq{
			RequestID:          model.NewRequestID(),
			ReviewedFrontier:   view.Frontier,
			ProposalID:         sub.Proposal.ProposalID,
			ExpectedRevisionID: sub.Proposal.ProposalRevisionID,
			ExpectedDigest:     view.ConfirmationDigest,
			WaitingOn:          &waiting,
		})
		if err != nil || res.Status != ReviewStatusApplied {
			t.Fatalf("defer(%s) failed: %+v err=%v", w, res, err)
		}
	}

	obsRej := revTestObs(0x7f)
	rejDraft := env.atomDraft(model.AtomKindFact, env.repoScope(), "rej", "is", "Rejected claim.", obsRej)
	rejReq := SubmitProposalRequest{
		TargetKind:       model.ProposalTargetAtom,
		Operation:        model.ProposalOpCreate,
		Payload:          model.ProposalPayload{Kind: model.ProposalTargetAtom, Atom: &model.AtomProposalPayload{Operation: model.ProposalOpCreate, Draft: &rejDraft}},
		EvidenceRefs:     []string{obsRej.String()},
		SourceCohortRefs: []string{obsRej.String()},
		Eligibility:      model.EligibilityManualRequired,
		CreatedBy:        model.ProposalCreatedByAgent,
	}
	sub, err := env.svc.SubmitProposal(ctx, rejReq)
	if err != nil {
		t.Fatal(err)
	}
	view, err := env.svc.ReadProposalReview(ctx, ProposalReviewQuery{
		ProposalID:         sub.Proposal.ProposalID,
		ExpectedRevisionID: sub.Proposal.ProposalRevisionID,
	})
	if err != nil {
		t.Fatal(err)
	}
	rejRes, err := env.svc.DisposeProposal(ctx, DisposeProposalReq{
		RequestID:          model.NewRequestID(),
		ReviewedFrontier:   view.Frontier,
		ProposalID:         sub.Proposal.ProposalID,
		ExpectedRevisionID: sub.Proposal.ProposalRevisionID,
		ExpectedDigest:     view.ConfirmationDigest,
		WaitingOn:          nil,
	})
	if err != nil || rejRes.Status != ReviewStatusApplied {
		t.Fatalf("reject failed: %+v err=%v", rejRes, err)
	}
	reSub, err := env.svc.SubmitProposal(ctx, rejReq)
	if err != nil || reSub.Kind != SubmitOutcomeNoDelta {
		t.Fatalf("rejected proposal must remain permanently suppressed: %+v err=%v", reSub, err)
	}
}

func TestMaxFrontierRetriesAndBackgroundTicks(t *testing.T) {
	env := newRevTestEnv(t)
	ctx := context.Background()

	obsA := revTestObs(0x81)
	dA := env.atomDraft(model.AtomKindFact, env.repoScope(), "tick", "case", "Pre-commit ticks.", obsA)
	subA, err := env.svc.SubmitProposal(ctx, SubmitProposalRequest{
		TargetKind:       model.ProposalTargetAtom,
		Operation:        model.ProposalOpCreate,
		Payload:          model.ProposalPayload{Kind: model.ProposalTargetAtom, Atom: &model.AtomProposalPayload{Operation: model.ProposalOpCreate, Draft: &dA}},
		EvidenceRefs:     []string{obsA.String()},
		SourceCohortRefs: []string{obsA.String()},
		Eligibility:      model.EligibilityManualRequired,
		CreatedBy:        model.ProposalCreatedByAgent,
	})
	if err != nil {
		t.Fatal(err)
	}
	viewA, err := env.svc.ReadProposalReview(ctx, ProposalReviewQuery{
		ProposalID:         subA.Proposal.ProposalID,
		ExpectedRevisionID: subA.Proposal.ProposalRevisionID,
	})
	if err != nil {
		t.Fatal(err)
	}
	for range 5 {
		env.bumpBackgroundTick()
	}
	recheckReview, err := env.svc.ReadProposalReview(ctx, ProposalReviewQuery{
		ProposalID:         subA.Proposal.ProposalID,
		ExpectedRevisionID: subA.Proposal.ProposalRevisionID,
		ExpectedFrontier:   viewA.Frontier,
		ExpectedDigest:     viewA.ConfirmationDigest,
	})
	if err != nil || recheckReview.Conflict || !recheckReview.WebAcceptAvailable {
		t.Fatalf("ReadProposalReview must tolerate unrelated background ticks: %+v err=%v", recheckReview, err)
	}
	rechecked, err := env.svc.ReadProposalReview(ctx, ProposalReviewQuery{
		ProposalID:         subA.Proposal.ProposalID,
		ExpectedRevisionID: subA.Proposal.ProposalRevisionID,
	})
	if err != nil || rechecked.Conflict || !rechecked.WebAcceptAvailable || rechecked.Frontier <= viewA.Frontier {
		t.Fatalf("RecheckProposal must advance to latest frontier: %+v err=%v", rechecked, err)
	}
	accA, err := env.svc.AcceptProposal(ctx, AcceptProposalReq{
		RequestID:          model.NewRequestID(),
		ReviewedFrontier:   viewA.Frontier,
		ProposalID:         subA.Proposal.ProposalID,
		ExpectedRevisionID: subA.Proposal.ProposalRevisionID,
		ExpectedDigest:     viewA.ConfirmationDigest,
	})
	if err != nil || accA.Status != ReviewStatusApplied {
		t.Fatalf("AcceptProposal must tolerate pre-commit background ticks: %+v err=%v", accA, err)
	}

	obsB := revTestObs(0x82)
	dB := env.atomDraft(model.AtomKindFact, env.repoScope(), "tick", "case", "Retry 2 succeeds on 3rd.", obsB)
	subB, err := env.svc.SubmitProposal(ctx, SubmitProposalRequest{
		TargetKind:       model.ProposalTargetAtom,
		Operation:        model.ProposalOpCreate,
		Payload:          model.ProposalPayload{Kind: model.ProposalTargetAtom, Atom: &model.AtomProposalPayload{Operation: model.ProposalOpCreate, Draft: &dB}},
		EvidenceRefs:     []string{obsB.String()},
		SourceCohortRefs: []string{obsB.String()},
		Eligibility:      model.EligibilityManualRequired,
		CreatedBy:        model.ProposalCreatedByAgent,
	})
	if err != nil {
		t.Fatal(err)
	}
	viewB, err := env.svc.ReadProposalReview(ctx, ProposalReviewQuery{
		ProposalID:         subB.Proposal.ProposalID,
		ExpectedRevisionID: subB.Proposal.ProposalRevisionID,
	})
	if err != nil {
		t.Fatal(err)
	}
	var attemptsB int
	env.svc.revBeforeCommitHook = func(attempt int) {
		attemptsB = attempt + 1
		if attempt < 2 {
			env.bumpBackgroundTick()
		}
	}
	accB, err := env.svc.AcceptProposal(ctx, AcceptProposalReq{
		RequestID:          model.NewRequestID(),
		ReviewedFrontier:   viewB.Frontier,
		ProposalID:         subB.Proposal.ProposalID,
		ExpectedRevisionID: subB.Proposal.ProposalRevisionID,
		ExpectedDigest:     viewB.ConfirmationDigest,
	})
	env.svc.revBeforeCommitHook = nil
	if err != nil || accB.Status != ReviewStatusApplied || attemptsB != 3 {
		t.Fatalf("expected success on 3rd attempt (MaxFrontierRetries=3), got acc=%+v attempts=%d err=%v", accB, attemptsB, err)
	}

	obsC := revTestObs(0x83)
	dC := env.atomDraft(model.AtomKindFact, env.repoScope(), "tick", "case", "Exhaust 3 retries.", obsC)
	subC, err := env.svc.SubmitProposal(ctx, SubmitProposalRequest{
		TargetKind:       model.ProposalTargetAtom,
		Operation:        model.ProposalOpCreate,
		Payload:          model.ProposalPayload{Kind: model.ProposalTargetAtom, Atom: &model.AtomProposalPayload{Operation: model.ProposalOpCreate, Draft: &dC}},
		EvidenceRefs:     []string{obsC.String()},
		SourceCohortRefs: []string{obsC.String()},
		Eligibility:      model.EligibilityManualRequired,
		CreatedBy:        model.ProposalCreatedByAgent,
	})
	if err != nil {
		t.Fatal(err)
	}
	viewC, err := env.svc.ReadProposalReview(ctx, ProposalReviewQuery{
		ProposalID:         subC.Proposal.ProposalID,
		ExpectedRevisionID: subC.Proposal.ProposalRevisionID,
	})
	if err != nil {
		t.Fatal(err)
	}
	var attemptsC int
	env.svc.revBeforeCommitHook = func(attempt int) {
		attemptsC = attempt + 1
		env.bumpBackgroundTick()
	}
	accC, err := env.svc.AcceptProposal(ctx, AcceptProposalReq{
		RequestID:          model.NewRequestID(),
		ReviewedFrontier:   viewC.Frontier,
		ProposalID:         subC.Proposal.ProposalID,
		ExpectedRevisionID: subC.Proposal.ProposalRevisionID,
		ExpectedDigest:     viewC.ConfirmationDigest,
	})
	env.svc.revBeforeCommitHook = nil
	if err != nil || accC.Status != ReviewStatusConflict || attemptsC != MaxFrontierRetries {
		t.Fatalf("expected conflict after %d retries, got acc=%+v attempts=%d err=%v", MaxFrontierRetries, accC, attemptsC, err)
	}

	var attemptsD int
	env.svc.revBeforeCommitHook = func(attempt int) {
		attemptsD = attempt + 1
		if attempt < 2 {
			env.bumpBackgroundTick()
		}
	}
	dispC, err := env.svc.DisposeProposal(ctx, DisposeProposalReq{
		RequestID:          model.NewRequestID(),
		ReviewedFrontier:   viewC.Frontier,
		ProposalID:         subC.Proposal.ProposalID,
		ExpectedRevisionID: subC.Proposal.ProposalRevisionID,
		ExpectedDigest:     viewC.ConfirmationDigest,
	})
	env.svc.revBeforeCommitHook = nil
	if err != nil || dispC.Status != ReviewStatusApplied || attemptsD != 3 {
		t.Fatalf("DisposeProposal expected success on 3rd attempt, got res=%+v attempts=%d err=%v", dispC, attemptsD, err)
	}
}

func TestRequestIDIdempotencyForAcceptAndDispose(t *testing.T) {
	env := newRevTestEnv(t)
	ctx := context.Background()
	obs1 := revTestObs(0x88)
	obs2 := revTestObs(0x89)

	d1 := env.atomDraft(model.AtomKindFact, env.repoScope(), "idem", "is", "Idempotent accept.", obs1)
	sub1, err := env.svc.SubmitProposal(ctx, SubmitProposalRequest{
		TargetKind:       model.ProposalTargetAtom,
		Operation:        model.ProposalOpCreate,
		Payload:          model.ProposalPayload{Kind: model.ProposalTargetAtom, Atom: &model.AtomProposalPayload{Operation: model.ProposalOpCreate, Draft: &d1}},
		EvidenceRefs:     []string{obs1.String()},
		SourceCohortRefs: []string{obs1.String()},
		Eligibility:      model.EligibilityManualRequired,
		CreatedBy:        model.ProposalCreatedByAgent,
	})
	if err != nil {
		t.Fatal(err)
	}
	v1, err := env.svc.ReadProposalReview(ctx, ProposalReviewQuery{
		ProposalID:         sub1.Proposal.ProposalID,
		ExpectedRevisionID: sub1.Proposal.ProposalRevisionID,
	})
	if err != nil {
		t.Fatal(err)
	}
	reqID1 := model.NewRequestID()
	accReq := AcceptProposalReq{
		RequestID:          reqID1,
		ReviewedFrontier:   v1.Frontier,
		ProposalID:         sub1.Proposal.ProposalID,
		ExpectedRevisionID: sub1.Proposal.ProposalRevisionID,
		ExpectedDigest:     v1.ConfirmationDigest,
	}
	first, err := env.svc.AcceptProposal(ctx, accReq)
	if err != nil || first.Status != ReviewStatusApplied {
		t.Fatalf("first accept failed: %+v err=%v", first, err)
	}
	replay, err := env.svc.AcceptProposal(ctx, accReq)
	if err != nil || replay.Status != ReviewStatusNoDelta || replay.CurrentRevisionRef != first.CurrentRevisionRef || replay.AuditEventRef != first.AuditEventRef {
		t.Fatalf("accept replay failed: %+v err=%v", replay, err)
	}

	d2 := env.atomDraft(model.AtomKindFact, env.repoScope(), "idem", "is", "Second proposal.", obs2)
	sub2, err := env.svc.SubmitProposal(ctx, SubmitProposalRequest{
		TargetKind:       model.ProposalTargetAtom,
		Operation:        model.ProposalOpCreate,
		Payload:          model.ProposalPayload{Kind: model.ProposalTargetAtom, Atom: &model.AtomProposalPayload{Operation: model.ProposalOpCreate, Draft: &d2}},
		EvidenceRefs:     []string{obs2.String()},
		SourceCohortRefs: []string{obs2.String()},
		Eligibility:      model.EligibilityManualRequired,
		CreatedBy:        model.ProposalCreatedByAgent,
	})
	if err != nil {
		t.Fatal(err)
	}
	v2, err := env.svc.ReadProposalReview(ctx, ProposalReviewQuery{
		ProposalID:         sub2.Proposal.ProposalID,
		ExpectedRevisionID: sub2.Proposal.ProposalRevisionID,
	})
	if err != nil {
		t.Fatal(err)
	}
	badReplay, err := env.svc.AcceptProposal(ctx, AcceptProposalReq{
		RequestID:          reqID1,
		ReviewedFrontier:   v2.Frontier,
		ProposalID:         sub2.Proposal.ProposalID,
		ExpectedRevisionID: sub2.Proposal.ProposalRevisionID,
		ExpectedDigest:     v2.ConfirmationDigest,
	})
	if err != nil || badReplay.Status != ReviewStatusConflict || badReplay.Reason != "idempotency_conflict" {
		t.Fatalf("expected idempotency_conflict, got %+v err=%v", badReplay, err)
	}

	reqID2 := model.NewRequestID()
	w := model.WaitingOnManualReview
	dispReq := DisposeProposalReq{
		RequestID:          reqID2,
		ReviewedFrontier:   v2.Frontier,
		ProposalID:         sub2.Proposal.ProposalID,
		ExpectedRevisionID: sub2.Proposal.ProposalRevisionID,
		ExpectedDigest:     v2.ConfirmationDigest,
		WaitingOn:          &w,
	}
	dFirst, err := env.svc.DisposeProposal(ctx, dispReq)
	if err != nil || dFirst.Status != ReviewStatusApplied {
		t.Fatalf("first dispose failed: %+v err=%v", dFirst, err)
	}
	dReplay, err := env.svc.DisposeProposal(ctx, dispReq)
	if err != nil || dReplay.Status != ReviewStatusNoDelta || dReplay.CurrentRevisionRef != dFirst.CurrentRevisionRef {
		t.Fatalf("dispose replay failed: %+v err=%v", dReplay, err)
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

	globalProc, _ := env.submitAndAcceptProcedure(env.procDraft(model.GlobalScope(), "Global Deploy", "Backed by a1", []model.RevisionID{a1.RevisionID}, obs.String()))
	if globalProc.PublicationState != model.ProcedureActiveProbationary {
		t.Fatalf("expected global procedure active_probationary, got %s", globalProc.PublicationState)
	}

	globalProcRedundant, _ := env.submitAndAcceptProcedure(env.procDraft(model.GlobalScope(), "Global Deploy Redundant", "Backed by a1 and a3", []model.RevisionID{a1.RevisionID, a3.RevisionID}, obs.String()))
	if globalProcRedundant.PublicationState != model.ProcedureActiveProbationary {
		t.Fatalf("expected redundant global procedure active_probationary, got %s", globalProcRedundant.PublicationState)
	}

	repoCoreScope := model.CoreScopeIdentity{Kind: model.ScopeRepository, RepositoryID: env.repoID}
	coreCreateSub, err := env.svc.SubmitProposal(ctx, SubmitProposalRequest{
		TargetKind: model.ProposalTargetCoreMembership,
		Operation:  model.ProposalOpCreate,
		Payload: model.ProposalPayload{
			Kind: model.ProposalTargetCoreMembership,
			CoreMembership: &model.CoreMembershipProposalPayload{
				Action:         model.CoreActionCreate,
				AtomRevisionID: a1.RevisionID,
				ScopeIdentity:  repoCoreScope,
			},
		},
		EvidenceRefs:     []string{obs.String()},
		SourceCohortRefs: []string{obs.String()},
		Eligibility:      model.EligibilityManualRequired,
		CreatedBy:        model.ProposalCreatedByAgent,
	})
	if err != nil {
		t.Fatal(err)
	}
	ccView, err := env.svc.ReadProposalReview(ctx, ProposalReviewQuery{
		ProposalID:         coreCreateSub.Proposal.ProposalID,
		ExpectedRevisionID: coreCreateSub.Proposal.ProposalRevisionID,
	})
	if err != nil || !ccView.WebAcceptAvailable {
		t.Fatalf("core create review failed: %+v err=%v", ccView, err)
	}
	ccAcc, err := env.svc.AcceptProposal(ctx, AcceptProposalReq{
		RequestID:          model.NewRequestID(),
		ReviewedFrontier:   ccView.Frontier,
		ProposalID:         coreCreateSub.Proposal.ProposalID,
		ExpectedRevisionID: coreCreateSub.Proposal.ProposalRevisionID,
		ExpectedDigest:     ccView.ConfirmationDigest,
	})
	if err != nil || ccAcc.Status != ReviewStatusApplied {
		t.Fatalf("core create accept failed: %+v err=%v", ccAcc, err)
	}

	var cm1 ReviewCoreMembership
	if err := env.store.WithReadTx(ctx, func(rx *store.ReadTx) error {
		members, err := revListCurrentCoreMemberships(rx)
		if err != nil {
			return err
		}
		if len(members) != 1 || !members[0].Active || members[0].AtomRevisionID != a1.RevisionID {
			t.Fatalf("unexpected core memberships: %+v", members)
		}
		cm1 = members[0]
		return nil
	}); err != nil {
		t.Fatal(err)
	}

	cmTarget := model.ProposalTargetID{Kind: model.ProposalTargetCoreMembership, CoreMembershipID: cm1.CoreMembershipID}
	cmBase := cm1.MembershipRevisionID
	coreRepSub, err := env.svc.SubmitProposal(ctx, SubmitProposalRequest{
		TargetKind:     model.ProposalTargetCoreMembership,
		TargetID:       &cmTarget,
		BaseRevisionID: &cmBase,
		Operation:      model.ProposalOpReplace,
		Payload: model.ProposalPayload{
			Kind: model.ProposalTargetCoreMembership,
			CoreMembership: &model.CoreMembershipProposalPayload{
				Action:                    model.CoreActionReplace,
				CurrentAtomRevisionID:     a1.RevisionID,
				ReplacementAtomRevisionID: a2.RevisionID,
				ScopeIdentity:             repoCoreScope,
				Reason:                    "Switch to strategy B",
			},
		},
		EvidenceRefs:     []string{obs.String()},
		SourceCohortRefs: []string{obs.String()},
		Eligibility:      model.EligibilityManualRequired,
		CreatedBy:        model.ProposalCreatedByAgent,
	})
	if err != nil {
		t.Fatal(err)
	}
	crView, err := env.svc.ReadProposalReview(ctx, ProposalReviewQuery{
		ProposalID:         coreRepSub.Proposal.ProposalID,
		ExpectedRevisionID: coreRepSub.Proposal.ProposalRevisionID,
	})
	if err != nil || !crView.WebAcceptAvailable {
		t.Fatalf("core replace review failed: %+v err=%v", crView, err)
	}
	crAcc, err := env.svc.AcceptProposal(ctx, AcceptProposalReq{
		RequestID:          model.NewRequestID(),
		ReviewedFrontier:   crView.Frontier,
		ProposalID:         coreRepSub.Proposal.ProposalID,
		ExpectedRevisionID: coreRepSub.Proposal.ProposalRevisionID,
		ExpectedDigest:     crView.ConfirmationDigest,
	})
	if err != nil || crAcc.Status != ReviewStatusApplied {
		t.Fatalf("core replace accept failed: %+v err=%v", crAcc, err)
	}

	var globalAtomContractID, globalProcContractID, globalProcRedundantContractID model.RevisionID
	if err := env.store.WithReadTx(ctx, func(rx *store.ReadTx) error {
		curA1, _, err := revGetCurrentAtom(rx, a1.AtomID)
		if err != nil {
			return err
		}
		if curA1.LifecycleStatus != model.AtomLifecycleDeprecated {
			t.Fatalf("expected old core atom a1 deprecated, got %s", curA1.LifecycleStatus)
		}
		curP, err := revGetCurrentProcedure(rx, globalProc.Revision.ProcedureID)
		if err != nil {
			return err
		}
		if curP.PublicationState != model.ProcedureReviewHold {
			t.Fatalf("expected dependent Global procedure in review_hold, got %s", curP.PublicationState)
		}
		curPRed, err := revGetCurrentProcedure(rx, globalProcRedundant.Revision.ProcedureID)
		if err != nil {
			return err
		}
		if curPRed.PublicationState != model.ProcedureReviewHold {
			t.Fatalf("expected redundant Global procedure in review_hold before reconcile, got %s", curPRed.PublicationState)
		}
		contracts, err := revListSupportContracts(rx)
		if err != nil {
			return err
		}
		for _, c := range contracts {
			if c.Contract.SuccessorRevisionOrMembershipRef == globalAtom.RevisionID.String() {
				globalAtomContractID = c.Contract.SupportContractRevisionID
				if c.Validation == nil || c.Validation.State != SupportStateRevalidationPending {
					t.Fatalf("expected globalAtom support contract revalidation_pending, got %+v", c.Validation)
				}
			}
			if c.Contract.SuccessorRevisionOrMembershipRef == globalProc.Revision.RevisionID.String() {
				globalProcContractID = c.Contract.SupportContractRevisionID
				if c.Validation == nil || c.Validation.State != SupportStateRevalidationPending {
					t.Fatalf("expected globalProc support contract revalidation_pending, got %+v", c.Validation)
				}
			}
			if c.Contract.SuccessorRevisionOrMembershipRef == globalProcRedundant.Revision.RevisionID.String() {
				globalProcRedundantContractID = c.Contract.SupportContractRevisionID
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if globalAtomContractID == "" || globalProcContractID == "" || globalProcRedundantContractID == "" {
		t.Fatalf("expected all three global support contracts to exist")
	}

	valAtom, err := env.svc.ReconcileSupportContract(ctx, globalAtomContractID)
	if err != nil || valAtom.State != SupportStateInsufficient {
		t.Fatalf("expected SupportStateInsufficient after a1 withdrawn, got %+v err=%v", valAtom, err)
	}
	valProc, err := env.svc.ReconcileSupportContract(ctx, globalProcContractID)
	if err != nil || valProc.State != SupportStateInsufficient {
		t.Fatalf("expected proc SupportStateInsufficient, got %+v err=%v", valProc, err)
	}
	valRed, err := env.svc.ReconcileSupportContract(ctx, globalProcRedundantContractID)
	if err != nil || valRed.State != SupportStateValid || !valRed.ProvenanceDegraded {
		t.Fatalf("expected redundant proc SupportStateValid(degraded), got %+v err=%v", valRed, err)
	}
	if err := env.store.WithReadTx(ctx, func(rx *store.ReadTx) error {
		curPRed, err := revGetCurrentProcedure(rx, globalProcRedundant.Revision.ProcedureID)
		if err != nil {
			return err
		}
		if curPRed.PublicationState != model.ProcedureActiveProbationary {
			t.Fatalf("expected redundant Global procedure restored to active_probationary, got %s", curPRed.PublicationState)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}

	var cm2 ReviewCoreMembership
	if err := env.store.WithReadTx(ctx, func(rx *store.ReadTx) error {
		members, err := revListCurrentCoreMemberships(rx)
		if err != nil {
			return err
		}
		cm2 = members[0]
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	cm2Target := model.ProposalTargetID{Kind: model.ProposalTargetCoreMembership, CoreMembershipID: cm2.CoreMembershipID}
	cm2Base := cm2.MembershipRevisionID
	wdSub, err := env.svc.SubmitProposal(ctx, SubmitProposalRequest{
		TargetKind:     model.ProposalTargetCoreMembership,
		TargetID:       &cm2Target,
		BaseRevisionID: &cm2Base,
		Operation:      model.ProposalOpDeprecate,
		Payload: model.ProposalPayload{
			Kind: model.ProposalTargetCoreMembership,
			CoreMembership: &model.CoreMembershipProposalPayload{
				Action:         model.CoreActionDeprecate,
				AtomRevisionID: a2.RevisionID,
				ScopeIdentity:  repoCoreScope,
				Reason:         "Retire strategy B",
			},
		},
		EvidenceRefs:     []string{obs.String()},
		SourceCohortRefs: []string{obs.String()},
		Eligibility:      model.EligibilityManualRequired,
		CreatedBy:        model.ProposalCreatedByAgent,
	})
	if err != nil {
		t.Fatal(err)
	}
	wdView, err := env.svc.ReadProposalReview(ctx, ProposalReviewQuery{
		ProposalID:         wdSub.Proposal.ProposalID,
		ExpectedRevisionID: wdSub.Proposal.ProposalRevisionID,
	})
	if err != nil || !wdView.WebAcceptAvailable {
		t.Fatalf("core withdraw review failed: %+v err=%v", wdView, err)
	}
	wdAcc, err := env.svc.AcceptProposal(ctx, AcceptProposalReq{
		RequestID:          model.NewRequestID(),
		ReviewedFrontier:   wdView.Frontier,
		ProposalID:         wdSub.Proposal.ProposalID,
		ExpectedRevisionID: wdSub.Proposal.ProposalRevisionID,
		ExpectedDigest:     wdView.ConfirmationDigest,
	})
	if err != nil || wdAcc.Status != ReviewStatusApplied {
		t.Fatalf("core withdraw accept failed: %+v err=%v", wdAcc, err)
	}
	if err := env.store.WithReadTx(ctx, func(rx *store.ReadTx) error {
		members, err := revListCurrentCoreMemberships(rx)
		if err != nil {
			return err
		}
		if members[0].Active {
			t.Fatalf("expected withdrawn core membership active=false, got %+v", members[0])
		}
		return nil
	}); err != nil {
		t.Fatal(err)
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
	declSub, err := env.svc.SubmitProposal(ctx, SubmitProposalRequest{
		TargetKind: model.ProposalTargetCoreMembership,
		Operation:  model.ProposalOpCreate,
		Payload: model.ProposalPayload{
			Kind: model.ProposalTargetCoreMembership,
			CoreMembership: &model.CoreMembershipProposalPayload{
				Action:              model.CoreActionDeclareConflict,
				LeftAtomRevisionID:  leftRev,
				RightAtomRevisionID: rightRev,
				ScopeIdentity:       model.CoreScopeIdentity{Kind: model.ScopeGlobal},
			},
		},
		EvidenceRefs:     []string{obs.String()},
		SourceCohortRefs: []string{obs.String()},
		Eligibility:      model.EligibilityManualRequired,
		CreatedBy:        model.ProposalCreatedByAgent,
	})
	if err != nil {
		t.Fatal(err)
	}
	declView, err := env.svc.ReadProposalReview(ctx, ProposalReviewQuery{
		ProposalID:         declSub.Proposal.ProposalID,
		ExpectedRevisionID: declSub.Proposal.ProposalRevisionID,
	})
	if err != nil || !declView.WebAcceptAvailable || declView.CoreConflictPair == nil {
		t.Fatalf("declare conflict review failed: %+v err=%v", declView, err)
	}
	declAcc, err := env.svc.AcceptProposal(ctx, AcceptProposalReq{
		RequestID:          model.NewRequestID(),
		ReviewedFrontier:   declView.Frontier,
		ProposalID:         declSub.Proposal.ProposalID,
		ExpectedRevisionID: declSub.Proposal.ProposalRevisionID,
		ExpectedDigest:     declView.ConfirmationDigest,
	})
	if err != nil || declAcc.Status != ReviewStatusApplied {
		t.Fatalf("declare conflict accept failed: %+v err=%v", declAcc, err)
	}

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
	resView, err := env.svc.ReadProposalReview(ctx, ProposalReviewQuery{
		ProposalID:         resolveProp.ProposalID,
		ExpectedRevisionID: resolveProp.ProposalRevisionID,
	})
	if err != nil || !resView.CanKeepCoreAtom || !resView.WebAcceptAvailable {
		t.Fatalf("resolve conflict review failed: %+v err=%v", resView, err)
	}
	keep := leftRev
	resAcc, err := env.svc.AcceptProposal(ctx, AcceptProposalReq{
		RequestID:          model.NewRequestID(),
		ReviewedFrontier:   resView.Frontier,
		ProposalID:         resolveProp.ProposalID,
		ExpectedRevisionID: resolveProp.ProposalRevisionID,
		ExpectedDigest:     resView.ConfirmationDigest,
		KeepCoreAtom:       &keep,
	})
	if err != nil || resAcc.Status != ReviewStatusApplied {
		t.Fatalf("resolve conflict accept failed: %+v err=%v", resAcc, err)
	}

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
	suspReqID := model.NewRequestID()
	suspRes, err := env.svc.SuspendProcedure(ctx, SuspendProcedureReq{
		RequestID:           suspReqID,
		ProcedureRevisionID: proc1.Revision.RevisionID,
	})
	if err != nil || suspRes.Status != ReviewStatusApplied {
		t.Fatalf("SuspendProcedure failed: %+v err=%v", suspRes, err)
	}
	suspReplay, err := env.svc.SuspendProcedure(ctx, SuspendProcedureReq{
		RequestID:           suspReqID,
		ProcedureRevisionID: proc1.Revision.RevisionID,
	})
	if err != nil || suspReplay.Status != ReviewStatusNoDelta {
		t.Fatalf("SuspendProcedure replay failed: %+v err=%v", suspReplay, err)
	}
	if err := env.store.WithReadTx(ctx, func(rx *store.ReadTx) error {
		curP, err := revGetCurrentProcedure(rx, proc1.Revision.ProcedureID)
		if err != nil {
			return err
		}
		if curP.PublicationState != model.ProcedureSuspended {
			t.Fatalf("expected proc1 suspended, got %s", curP.PublicationState)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}

func TestConcurrentReviewActionsRace(t *testing.T) {
	env := newRevTestEnv(t)
	ctx := context.Background()
	obs := revTestObs(0x9a)

	d := env.atomDraft(model.AtomKindFact, env.repoScope(), "race", "is", "Concurrent accept safety.", obs)
	sub, err := env.svc.SubmitProposal(ctx, SubmitProposalRequest{
		TargetKind:       model.ProposalTargetAtom,
		Operation:        model.ProposalOpCreate,
		Payload:          model.ProposalPayload{Kind: model.ProposalTargetAtom, Atom: &model.AtomProposalPayload{Operation: model.ProposalOpCreate, Draft: &d}},
		EvidenceRefs:     []string{obs.String()},
		SourceCohortRefs: []string{obs.String()},
		Eligibility:      model.EligibilityManualRequired,
		CreatedBy:        model.ProposalCreatedByAgent,
	})
	if err != nil {
		t.Fatal(err)
	}
	view, err := env.svc.ReadProposalReview(ctx, ProposalReviewQuery{
		ProposalID:         sub.Proposal.ProposalID,
		ExpectedRevisionID: sub.Proposal.ProposalRevisionID,
	})
	if err != nil {
		t.Fatal(err)
	}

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
				ProposalID:         sub.Proposal.ProposalID,
				ExpectedRevisionID: sub.Proposal.ProposalRevisionID,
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
		t.Helper()
		obs := revTestObs(seed)
		draft := env.atomDraft(model.AtomKindFact, env.repoScope(), "frontier_consistency", "is", text, obs)
		sub, err := env.svc.SubmitProposal(ctx, SubmitProposalRequest{
			TargetKind:       model.ProposalTargetAtom,
			Operation:        model.ProposalOpCreate,
			Payload:          model.ProposalPayload{Kind: model.ProposalTargetAtom, Atom: &model.AtomProposalPayload{Operation: model.ProposalOpCreate, Draft: &draft}},
			EvidenceRefs:     []string{obs.String()},
			SourceCohortRefs: []string{obs.String()},
			Eligibility:      model.EligibilityManualRequired,
			CreatedBy:        model.ProposalCreatedByAgent,
		})
		if err != nil {
			t.Fatalf("submit atom proposal: %v", err)
		}
		return sub.Proposal
	}

	submitProc := func(seed byte, title string) *model.RevisionProposal {
		t.Helper()
		obs := revTestObs(seed)
		draft := env.procDraft(env.repoScope(), title, "Procedure for frontier consistency check", nil, obs.String())
		sub, err := env.svc.SubmitProposal(ctx, SubmitProposalRequest{
			TargetKind:       model.ProposalTargetProcedure,
			Operation:        model.ProposalOpCreate,
			Payload:          model.ProposalPayload{Kind: model.ProposalTargetProcedure, Procedure: &model.ProcedureProposalPayload{Operation: model.ProposalOpCreate, Draft: &draft}},
			EvidenceRefs:     []string{obs.String()},
			SourceCohortRefs: []string{obs.String()},
			Eligibility:      model.EligibilityManualRequired,
			CreatedBy:        model.ProposalCreatedByAgent,
		})
		if err != nil {
			t.Fatalf("submit procedure proposal: %v", err)
		}
		return sub.Proposal
	}

	curFrontier := func() uint64 {
		t.Helper()
		var f uint64
		if err := env.store.WithReadTx(ctx, func(rx *store.ReadTx) error {
			var err error
			f, err = revGetFrontier(rx)
			return err
		}); err != nil {
			t.Fatalf("read frontier: %v", err)
		}
		return f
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
	f2 := curFrontier()
	if f2 <= f1 {
		t.Fatalf("expected f2 (%d) > f1 (%d)", f2, f1)
	}

	viewAccept, err := env.svc.ReadProposalReview(ctx, ProposalReviewQuery{
		ProposalID:         pAccept.ProposalID,
		ExpectedRevisionID: pAccept.ProposalRevisionID,
		ExpectedFrontier:   f1,
	})
	if err != nil || viewAccept.Conflict || !viewAccept.WebAcceptAvailable {
		t.Fatalf("ReadProposalReview(ExpectedFrontier=F1) failed: %+v err=%v", viewAccept, err)
	}
	if viewAccept.Frontier != f2 {
		t.Fatalf("fresh ReadProposalReview must return current frontier f2=%d, got %d", f2, viewAccept.Frontier)
	}
	wantDigest, _, err := ComputeReviewDigest(viewAccept.Frontier, *viewAccept.Proposal, ReviewDigestOptions{ActionKind: "review"})
	if err != nil {
		t.Fatalf("ComputeReviewDigest: %v", err)
	}
	if viewAccept.ConfirmationDigest != wantDigest {
		t.Fatalf("ConfirmationDigest mismatch for returned Frontier=%d: got %s want %s", viewAccept.Frontier, viewAccept.ConfirmationDigest, wantDigest)
	}

	for range 2 {
		env.bumpBackgroundTick()
	}
	f3 := curFrontier()

	conf, err := env.svc.ReadProposalReview(ctx, ProposalReviewQuery{
		ProposalID:         pAccept.ProposalID,
		ExpectedRevisionID: pAccept.ProposalRevisionID,
		ExpectedFrontier:   viewAccept.Frontier,
		ExpectedDigest:     viewAccept.ConfirmationDigest,
	})
	if err != nil || conf.Conflict || !conf.WebAcceptAvailable {
		t.Fatalf("confirmation ReadProposalReview failed at F3: %+v err=%v", conf, err)
	}
	if conf.Frontier != viewAccept.Frontier || conf.ConfirmationDigest != viewAccept.ConfirmationDigest {
		t.Fatalf("confirmation view must keep Frontier (%d) and ConfirmationDigest consistent: got frontier=%d digest=%s",
			viewAccept.Frontier, conf.Frontier, conf.ConfirmationDigest)
	}

	var acceptAttempts int
	env.svc.revBeforeCommitHook = func(attempt int) {
		acceptAttempts = attempt + 1
		if attempt < 2 {
			env.bumpBackgroundTick()
		}
	}
	accRes, err := env.svc.AcceptProposal(ctx, AcceptProposalReq{
		RequestID:          model.NewRequestID(),
		ReviewedFrontier:   viewAccept.Frontier,
		ProposalID:         pAccept.ProposalID,
		ExpectedRevisionID: pAccept.ProposalRevisionID,
		ExpectedDigest:     viewAccept.ConfirmationDigest,
	})
	env.svc.revBeforeCommitHook = nil
	if err != nil || accRes.Status != ReviewStatusApplied || acceptAttempts != MaxFrontierRetries {
		t.Fatalf("AcceptProposal after F1->F2->F3 must succeed without optimistic_conflict: res=%+v attempts=%d err=%v", accRes, acceptAttempts, err)
	}
	if err := env.store.WithReadTx(ctx, func(rx *store.ReadTx) error {
		accepted, _, err := revGetCurrentProposal(rx, pAccept.ProposalID)
		if err != nil {
			return err
		}
		if accepted.Acceptance == nil || accepted.Acceptance.AuthorityBasis.Intent == nil {
			t.Fatalf("missing acceptance intent: %+v", accepted)
		}
		intent := accepted.Acceptance.AuthorityBasis.Intent
		if intent.ReviewedFrontier != viewAccept.Frontier || hex.EncodeToString(intent.ReviewDigest[:]) != viewAccept.ConfirmationDigest {
			t.Fatalf("persisted intent mismatch: frontier=%d (want %d) digest=%x (want %s)",
				intent.ReviewedFrontier, viewAccept.Frontier, intent.ReviewDigest, viewAccept.ConfirmationDigest)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}

	viewDefer, err := env.svc.ReadProposalReview(ctx, ProposalReviewQuery{
		ProposalID:         pDefer.ProposalID,
		ExpectedRevisionID: pDefer.ProposalRevisionID,
		ExpectedFrontier:   f1,
	})
	if err != nil || viewDefer.Conflict || !viewDefer.WebDispositionAvailable {
		t.Fatalf("ReadProposalReview(pDefer, F1) failed: %+v err=%v", viewDefer, err)
	}
	viewReject, err := env.svc.ReadProposalReview(ctx, ProposalReviewQuery{
		ProposalID:         pReject.ProposalID,
		ExpectedRevisionID: pReject.ProposalRevisionID,
		ExpectedFrontier:   f1,
	})
	if err != nil || viewReject.Conflict || !viewReject.WebDispositionAvailable {
		t.Fatalf("ReadProposalReview(pReject, F1) failed: %+v err=%v", viewReject, err)
	}
	env.bumpBackgroundTick()

	waitReason := model.WaitingOnManualReview
	deferRes, err := env.svc.DisposeProposal(ctx, DisposeProposalReq{
		RequestID:          model.NewRequestID(),
		ReviewedFrontier:   viewDefer.Frontier,
		ProposalID:         pDefer.ProposalID,
		ExpectedRevisionID: pDefer.ProposalRevisionID,
		ExpectedDigest:     viewDefer.ConfirmationDigest,
		WaitingOn:          &waitReason,
	})
	if err != nil || deferRes.Status != ReviewStatusApplied {
		t.Fatalf("DisposeProposal(defer) must succeed without optimistic_conflict: %+v err=%v", deferRes, err)
	}
	rejectRes, err := env.svc.DisposeProposal(ctx, DisposeProposalReq{
		RequestID:          model.NewRequestID(),
		ReviewedFrontier:   viewReject.Frontier,
		ProposalID:         pReject.ProposalID,
		ExpectedRevisionID: pReject.ProposalRevisionID,
		ExpectedDigest:     viewReject.ConfirmationDigest,
	})
	if err != nil || rejectRes.Status != ReviewStatusApplied {
		t.Fatalf("DisposeProposal(reject) must succeed without optimistic_conflict: %+v err=%v", rejectRes, err)
	}

	viewAtomEdit, err := env.svc.ReadProposalReview(ctx, ProposalReviewQuery{
		ProposalID:         pAtomEdit.ProposalID,
		ExpectedRevisionID: pAtomEdit.ProposalRevisionID,
		ExpectedFrontier:   f1,
	})
	if err != nil || viewAtomEdit.Conflict || !viewAtomEdit.WebEditAvailable {
		t.Fatalf("ReadProposalReview(pAtomEdit, F1) failed: %+v err=%v", viewAtomEdit, err)
	}
	env.bumpBackgroundTick()
	fBeforeAtomPreview := curFrontier()
	atomEdit := model.WebAtomEdit{
		Text:      "Edited atom text after background writes.",
		Subject:   "frontier_consistency",
		Predicate: "is",
	}
	atomPrev, err := env.svc.PreviewAtomEdit(ctx, AtomEditPreviewReq{
		ProposalID:         pAtomEdit.ProposalID,
		ExpectedRevisionID: pAtomEdit.ProposalRevisionID,
		ExpectedFrontier:   viewAtomEdit.Frontier,
		Edit:               atomEdit,
	})
	if err != nil || atomPrev == nil || atomPrev.Frontier != fBeforeAtomPreview {
		t.Fatalf("PreviewAtomEdit must bind to current frontier %d: prev=%+v err=%v", fBeforeAtomPreview, atomPrev, err)
	}
	env.bumpBackgroundTick()
	accAtomEdit, err := env.svc.AcceptProposal(ctx, AcceptProposalReq{
		RequestID:          model.NewRequestID(),
		ReviewedFrontier:   atomPrev.Frontier,
		ProposalID:         pAtomEdit.ProposalID,
		ExpectedRevisionID: pAtomEdit.ProposalRevisionID,
		ExpectedDigest:     atomPrev.ConfirmationDigest,
		AtomEdit:           &atomEdit,
	})
	if err != nil || accAtomEdit.Status != ReviewStatusApplied {
		t.Fatalf("Edit-and-Accept (atom) must succeed without optimistic_conflict: %+v err=%v", accAtomEdit, err)
	}

	viewProcEdit, err := env.svc.ReadProposalReview(ctx, ProposalReviewQuery{
		ProposalID:         pProcEdit.ProposalID,
		ExpectedRevisionID: pProcEdit.ProposalRevisionID,
		ExpectedFrontier:   f1,
	})
	if err != nil || viewProcEdit.Conflict || !viewProcEdit.WebEditAvailable {
		t.Fatalf("ReadProposalReview(pProcEdit, F1) failed: %+v err=%v", viewProcEdit, err)
	}
	env.bumpBackgroundTick()
	fBeforeProcPreview := curFrontier()
	procEdit := model.WebProcedureEdit{
		Title:   "Edited proc title after background writes",
		Summary: "Updated summary",
		Stages:  codec.NonNilSlice[string]{"step1", "step2"},
		Done: model.ProcedureDone{
			Success: codec.NonNilSlice[string]{"ok"},
			Abort:   codec.NonNilSlice[string]{"abort"},
			Verify:  codec.NonNilSlice[string]{"go test"},
		},
	}
	procPrev, err := env.svc.PreviewProcedureEdit(ctx, ProcedureEditPreviewReq{
		ProposalID:         pProcEdit.ProposalID,
		ExpectedRevisionID: pProcEdit.ProposalRevisionID,
		ExpectedFrontier:   viewProcEdit.Frontier,
		Edit:               procEdit,
	})
	if err != nil || procPrev == nil || procPrev.Frontier != fBeforeProcPreview {
		t.Fatalf("PreviewProcedureEdit must bind to current frontier %d: prev=%+v err=%v", fBeforeProcPreview, procPrev, err)
	}
	env.bumpBackgroundTick()
	accProcEdit, err := env.svc.AcceptProposal(ctx, AcceptProposalReq{
		RequestID:          model.NewRequestID(),
		ReviewedFrontier:   procPrev.Frontier,
		ProposalID:         pProcEdit.ProposalID,
		ExpectedRevisionID: pProcEdit.ProposalRevisionID,
		ExpectedDigest:     procPrev.ConfirmationDigest,
		ProcedureEdit:      &procEdit,
	})
	if err != nil || accProcEdit.Status != ReviewStatusApplied {
		t.Fatalf("Edit-and-Accept (procedure) must succeed without optimistic_conflict: %+v err=%v", accProcEdit, err)
	}

	viewRecheck, err := env.svc.ReadProposalReview(ctx, ProposalReviewQuery{
		ProposalID:         pRecheck.ProposalID,
		ExpectedRevisionID: pRecheck.ProposalRevisionID,
		ExpectedFrontier:   f1,
	})
	if err != nil || viewRecheck.Conflict {
		t.Fatalf("ReadProposalReview(pRecheck, F1) failed: %+v err=%v", viewRecheck, err)
	}
	env.bumpBackgroundTick()
	fLatest := curFrontier()
	if fLatest <= viewRecheck.Frontier {
		t.Fatalf("expected fLatest (%d) > viewRecheck.Frontier (%d)", fLatest, viewRecheck.Frontier)
	}
	mismatch, err := env.svc.ReadProposalReview(ctx, ProposalReviewQuery{
		ProposalID:         pRecheck.ProposalID,
		ExpectedRevisionID: pRecheck.ProposalRevisionID,
		ExpectedFrontier:   fLatest,
		ExpectedDigest:     viewRecheck.ConfirmationDigest,
	})
	if err != nil || !mismatch.Conflict {
		t.Fatalf("mismatched (newer frontier + older digest) must conflict: %+v err=%v", mismatch, err)
	}
	rechecked, err := env.svc.ReadProposalReview(ctx, ProposalReviewQuery{
		ProposalID:         pRecheck.ProposalID,
		ExpectedRevisionID: pRecheck.ProposalRevisionID,
	})
	if err != nil || rechecked.Conflict || rechecked.Frontier != fLatest || rechecked.Frontier <= f3 {
		t.Fatalf("RecheckProposal must advance to latest frontier %d: %+v err=%v", fLatest, rechecked, err)
	}
	accRecheck, err := env.svc.AcceptProposal(ctx, AcceptProposalReq{
		RequestID:          model.NewRequestID(),
		ReviewedFrontier:   rechecked.Frontier,
		ProposalID:         pRecheck.ProposalID,
		ExpectedRevisionID: pRecheck.ProposalRevisionID,
		ExpectedDigest:     rechecked.ConfirmationDigest,
	})
	if err != nil || accRecheck.Status != ReviewStatusApplied {
		t.Fatalf("AcceptProposal after RecheckProposal failed: %+v err=%v", accRecheck, err)
	}
}

func TestSuspendProcedureOptimisticConcurrency(t *testing.T) {
	env := newRevTestEnv(t)
	ctx := context.Background()
	obs := revTestObs(0x9e)

	curFrontier := func() uint64 {
		t.Helper()
		var f uint64
		if err := env.store.WithReadTx(ctx, func(rx *store.ReadTx) error {
			var err error
			f, err = revGetFrontier(rx)
			return err
		}); err != nil {
			t.Fatal(err)
		}
		return f
	}

	proc1, _ := env.submitAndAcceptProcedure(env.procDraft(env.repoScope(), "Proc Suspend Concurrency", "Check exact frontier", nil, obs.String()))
	fProc1 := curFrontier()
	if fProc1 < 2 {
		t.Fatalf("expected frontier >= 2 after procedure creation, got %d", fProc1)
	}

	futureSusp, err := env.svc.SuspendProcedure(ctx, SuspendProcedureReq{
		RequestID:           model.NewRequestID(),
		ExpectedFrontier:    fProc1 + 999,
		ProcedureRevisionID: proc1.Revision.RevisionID,
	})
	if err != nil || futureSusp.Status != ReviewStatusConflict {
		t.Fatalf("expected conflict on future frontier suspend, got %+v err=%v", futureSusp, err)
	}
	if got := curFrontier(); got != fProc1 {
		t.Fatalf("conflict suspend must not advance frontier: got %d want %d", got, fProc1)
	}

	staleSusp, err := env.svc.SuspendProcedure(ctx, SuspendProcedureReq{
		RequestID:           model.NewRequestID(),
		ExpectedFrontier:    fProc1 - 1,
		ProcedureRevisionID: proc1.Revision.RevisionID,
	})
	if err != nil || staleSusp.Status != ReviewStatusConflict {
		t.Fatalf("expected conflict on stale frontier suspend, got %+v err=%v", staleSusp, err)
	}
	if got := curFrontier(); got != fProc1 {
		t.Fatalf("stale suspend must not advance frontier: got %d want %d", got, fProc1)
	}

	suspReqID := model.NewRequestID()
	appliedSusp, err := env.svc.SuspendProcedure(ctx, SuspendProcedureReq{
		RequestID:           suspReqID,
		ExpectedFrontier:    fProc1,
		ProcedureRevisionID: proc1.Revision.RevisionID,
	})
	if err != nil || appliedSusp.Status != ReviewStatusApplied {
		t.Fatalf("expected exact-frontier suspend applied, got %+v err=%v", appliedSusp, err)
	}
	fAfterSusp := curFrontier()
	if fAfterSusp <= fProc1 {
		t.Fatalf("expected frontier advance after suspend: %d <= %d", fAfterSusp, fProc1)
	}

	replaySusp, err := env.svc.SuspendProcedure(ctx, SuspendProcedureReq{
		RequestID:           suspReqID,
		ExpectedFrontier:    fProc1,
		ProcedureRevisionID: proc1.Revision.RevisionID,
	})
	if err != nil || replaySusp.Status != ReviewStatusNoDelta || replaySusp.CurrentRevisionRef != appliedSusp.CurrentRevisionRef {
		t.Fatalf("expected idempotent replay NoDelta with same ref, got %+v err=%v", replaySusp, err)
	}
	if got := curFrontier(); got != fAfterSusp {
		t.Fatalf("replay suspend must not advance frontier: got %d want %d", got, fAfterSusp)
	}

	badReplaySusp, err := env.svc.SuspendProcedure(ctx, SuspendProcedureReq{
		RequestID:           suspReqID,
		ExpectedFrontier:    fAfterSusp,
		ProcedureRevisionID: proc1.Revision.RevisionID,
	})
	if err != nil || badReplaySusp.Status != ReviewStatusConflict || badReplaySusp.Reason != "idempotency_conflict" {
		t.Fatalf("expected idempotency_conflict on mismatched replay frontier, got %+v err=%v", badReplaySusp, err)
	}
	if got := curFrontier(); got != fAfterSusp {
		t.Fatalf("idempotency conflict suspend must not advance frontier: got %d want %d", got, fAfterSusp)
	}
}

func TestAcceptProposalConflictRollsBackCleanlyAndChecksGlobalProcedureSupport(t *testing.T) {
	ctx := context.Background()

	type rowSnapshot struct {
		frontier  uint64
		atoms     int64
		procs     int64
		procEvs   int64
		proposals int64
		audits    int64
	}
	snapshot := func(t *testing.T, st *store.Store) rowSnapshot {
		t.Helper()
		var s rowSnapshot
		count := func(rx *store.ReadTx, table string) int64 {
			n, err := govQueryRow(rx.Conn(), `SELECT COUNT(*) FROM `+table, func(stmt *sqlite3.Stmt) (int64, error) {
				return stmt.ColumnInt64(0), nil
			})
			if err != nil {
				t.Fatalf("count %s: %v", table, err)
			}
			return n
		}
		if err := st.WithReadTx(ctx, func(rx *store.ReadTx) error {
			f, err := revGetFrontier(rx)
			if err != nil {
				return err
			}
			s.frontier = f
			s.atoms = count(rx, "atoms")
			s.procs = count(rx, "procedures")
			s.procEvs = count(rx, "procedure_state_events")
			s.proposals = count(rx, "proposals")
			s.audits = count(rx, "governance_audit_events")
			return nil
		}); err != nil {
			t.Fatalf("snapshot: %v", err)
		}
		return s
	}

	assertUnchanged := func(t *testing.T, label string, before, after rowSnapshot) {
		t.Helper()
		if before != after {
			t.Fatalf("%s: expected 100%% rollback (no row or frontier drift), before=%+v after=%+v", label, before, after)
		}
	}

	t.Run("global_procedure_replace_support_check_and_conflict_rollback", func(t *testing.T) {
		env := newRevTestEnv(t)
		obs := revTestObs(0xb1)

		supDraft := env.atomDraft(model.AtomKindFact, env.repoScope(), "deploy", "verified", "Support atom for global proc replace.", obs)
		validUntil := env.clock.Load() + 5_000_000
		supDraft.ValidityInterval.ValidUntilUS = &validUntil
		supAtom, _ := env.submitAndAcceptAtom(supDraft)

		baseProc, _ := env.submitAndAcceptProcedure(env.procDraft(
			model.GlobalScope(), "Global Proc Base", "Original global runbook",
			[]model.RevisionID{supAtom.RevisionID}, obs.String(),
		))

		repDraft := env.procDraft(
			model.GlobalScope(), "Global Proc Replaced", "Updated global runbook",
			[]model.RevisionID{supAtom.RevisionID}, obs.String(),
		)
		target := model.ProposalTargetID{Kind: model.ProposalTargetProcedure, ProcedureID: baseProc.Revision.ProcedureID}
		baseRev := baseProc.Revision.RevisionID
		repSub, err := env.svc.SubmitProposal(ctx, SubmitProposalRequest{
			TargetKind:     model.ProposalTargetProcedure,
			TargetID:       &target,
			BaseRevisionID: &baseRev,
			Operation:      model.ProposalOpReplace,
			Payload: model.ProposalPayload{
				Kind: model.ProposalTargetProcedure,
				Procedure: &model.ProcedureProposalPayload{
					Operation: model.ProposalOpReplace,
					Draft:     &repDraft,
				},
			},
			EvidenceRefs:     []string{obs.String()},
			SourceCohortRefs: []string{obs.String()},
			Eligibility:      model.EligibilityManualRequired,
			CreatedBy:        model.ProposalCreatedByAgent,
		})
		if err != nil {
			t.Fatal(err)
		}

		view, err := env.svc.ReadProposalReview(ctx, ProposalReviewQuery{
			ProposalID:         repSub.Proposal.ProposalID,
			ExpectedRevisionID: repSub.Proposal.ProposalRevisionID,
		})
		if err != nil || !view.WebAcceptAvailable {
			t.Fatalf("expected WebAcceptAvailable while support is valid: view=%+v err=%v", view, err)
		}

		before := snapshot(t, env.store)
		env.svc.revBeforeCommitHook = func(int) {
			env.clock.Store(validUntil + 10_000)
		}
		res, err := env.svc.AcceptProposal(ctx, AcceptProposalReq{
			RequestID:          model.NewRequestID(),
			ReviewedFrontier:   view.Frontier,
			ProposalID:         repSub.Proposal.ProposalID,
			ExpectedRevisionID: repSub.Proposal.ProposalRevisionID,
			ExpectedDigest:     view.ConfirmationDigest,
		})
		env.svc.revBeforeCommitHook = nil
		if err != nil || res == nil || res.Status != ReviewStatusConflict || res.Reason != "global_support_unavailable" {
			t.Fatalf("expected Conflict(global_support_unavailable), got res=%+v err=%v", res, err)
		}
		assertUnchanged(t, "global_proc_replace_conflict", before, snapshot(t, env.store))

		if err := env.store.WithReadTx(ctx, func(rx *store.ReadTx) error {
			curP, err := revGetCurrentProcedure(rx, baseProc.Revision.ProcedureID)
			if err != nil {
				return err
			}
			if curP.Revision.RevisionID != baseProc.Revision.RevisionID || curP.PublicationState != model.ProcedureActiveProbationary {
				t.Fatalf("live base procedure corrupted on Conflict: %+v", curP)
			}
			curProp, _, err := revGetCurrentProposal(rx, repSub.Proposal.ProposalID)
			if err != nil {
				return err
			}
			if curProp.Status != model.ProposalStatusPending || curProp.ProposalRevisionID != repSub.Proposal.ProposalRevisionID {
				t.Fatalf("proposal mutated on Conflict: %+v", curProp)
			}
			return nil
		}); err != nil {
			t.Fatal(err)
		}

		staleView, err := env.svc.ReadProposalReview(ctx, ProposalReviewQuery{
			ProposalID:         repSub.Proposal.ProposalID,
			ExpectedRevisionID: repSub.Proposal.ProposalRevisionID,
		})
		if err != nil {
			t.Fatal(err)
		}
		if staleView.WebAcceptAvailable {
			t.Fatalf("expected ReadProposalReview to mark Global procedure with expired support unavailable: %+v", staleView)
		}
		unavailRes, err := env.svc.AcceptProposal(ctx, AcceptProposalReq{
			RequestID:          model.NewRequestID(),
			ReviewedFrontier:   staleView.Frontier,
			ProposalID:         repSub.Proposal.ProposalID,
			ExpectedRevisionID: repSub.Proposal.ProposalRevisionID,
			ExpectedDigest:     staleView.ConfirmationDigest,
		})
		if err != nil || unavailRes == nil || unavailRes.Status != ReviewStatusUnavailable {
			t.Fatalf("expected ReviewStatusUnavailable when support already expired at inspection, got %+v err=%v", unavailRes, err)
		}
		assertUnchanged(t, "global_proc_replace_unavailable", before, snapshot(t, env.store))
	})

	t.Run("global_procedure_merge_conflict_rollback", func(t *testing.T) {
		env := newRevTestEnv(t)
		obs := revTestObs(0xb2)

		supDraft := env.atomDraft(model.AtomKindFact, env.repoScope(), "merge", "verified", "Support atom for global proc merge.", obs)
		validUntil := env.clock.Load() + 5_000_000
		supDraft.ValidityInterval.ValidUntilUS = &validUntil
		supAtom, _ := env.submitAndAcceptAtom(supDraft)

		p1, _ := env.submitAndAcceptProcedure(env.procDraft(
			model.GlobalScope(), "Global Proc One", "First global runbook",
			[]model.RevisionID{supAtom.RevisionID}, obs.String(),
		))
		p2, _ := env.submitAndAcceptProcedure(env.procDraft(
			model.GlobalScope(), "Global Proc Two", "Second global runbook",
			[]model.RevisionID{supAtom.RevisionID}, obs.String(),
		))

		mergedRefs := revNormalizeRevisions([]model.RevisionID{p1.Revision.RevisionID, p2.Revision.RevisionID})
		mergedDraft := env.procDraft(
			model.GlobalScope(), "Global Proc Merged", "Combined global runbook",
			[]model.RevisionID{supAtom.RevisionID}, obs.String(),
		)
		target := model.ProposalTargetID{Kind: model.ProposalTargetProcedure, ProcedureID: p1.Revision.ProcedureID}
		baseRev := p1.Revision.RevisionID
		mergeSub, err := env.svc.SubmitProposal(ctx, SubmitProposalRequest{
			TargetKind:     model.ProposalTargetProcedure,
			TargetID:       &target,
			BaseRevisionID: &baseRev,
			Operation:      model.ProposalOpMerge,
			Payload: model.ProposalPayload{
				Kind: model.ProposalTargetProcedure,
				Procedure: &model.ProcedureProposalPayload{
					Operation:          model.ProposalOpMerge,
					Draft:              &mergedDraft,
					MergedRevisionRefs: mergedRefs,
				},
			},
			EvidenceRefs:     []string{obs.String()},
			SourceCohortRefs: []string{obs.String()},
			Eligibility:      model.EligibilityManualRequired,
			CreatedBy:        model.ProposalCreatedByAgent,
		})
		if err != nil {
			t.Fatal(err)
		}

		view, err := env.svc.ReadProposalReview(ctx, ProposalReviewQuery{
			ProposalID:         mergeSub.Proposal.ProposalID,
			ExpectedRevisionID: mergeSub.Proposal.ProposalRevisionID,
		})
		if err != nil || !view.MergeAndAcceptEligible || !view.WebAcceptAvailable {
			t.Fatalf("expected Global procedure merge eligible while support valid: %+v err=%v", view, err)
		}

		before := snapshot(t, env.store)
		env.svc.revBeforeCommitHook = func(int) {
			env.clock.Store(validUntil + 10_000)
		}
		res, err := env.svc.AcceptProposal(ctx, AcceptProposalReq{
			RequestID:          model.NewRequestID(),
			ReviewedFrontier:   view.Frontier,
			ProposalID:         mergeSub.Proposal.ProposalID,
			ExpectedRevisionID: mergeSub.Proposal.ProposalRevisionID,
			ExpectedDigest:     view.ConfirmationDigest,
		})
		env.svc.revBeforeCommitHook = nil
		if err != nil || res == nil || res.Status != ReviewStatusConflict || res.Reason != "global_support_unavailable" {
			t.Fatalf("expected Conflict(global_support_unavailable), got %+v err=%v", res, err)
		}
		assertUnchanged(t, "global_proc_merge_conflict", before, snapshot(t, env.store))

		if err := env.store.WithReadTx(ctx, func(rx *store.ReadTx) error {
			for _, pid := range []model.ProcedureID{p1.Revision.ProcedureID, p2.Revision.ProcedureID} {
				curP, err := revGetCurrentProcedure(rx, pid)
				if err != nil {
					return err
				}
				if curP.PublicationState != model.ProcedureActiveProbationary {
					t.Fatalf("merged procedure %s corrupted on Conflict: %+v", pid, curP)
				}
			}
			return nil
		}); err != nil {
			t.Fatal(err)
		}

		staleView, err := env.svc.ReadProposalReview(ctx, ProposalReviewQuery{
			ProposalID:         mergeSub.Proposal.ProposalID,
			ExpectedRevisionID: mergeSub.Proposal.ProposalRevisionID,
		})
		if err != nil || staleView.MergeAndAcceptEligible || staleView.WebAcceptAvailable {
			t.Fatalf("expected expired Global procedure merge ineligible in ReadProposalReview: %+v err=%v", staleView, err)
		}
	})

	t.Run("global_atom_merge_conflict_rollback", func(t *testing.T) {
		env := newRevTestEnv(t)
		obs := revTestObs(0xb3)

		supDraft := env.atomDraft(model.AtomKindFact, env.repoScope(), "atom_merge", "verified", "Support atom for global atom merge.", obs)
		validUntil := env.clock.Load() + 5_000_000
		supDraft.ValidityInterval.ValidUntilUS = &validUntil
		supAtom, _ := env.submitAndAcceptAtom(supDraft)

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
		target := model.ProposalTargetID{Kind: model.ProposalTargetAtom, AtomID: g1.AtomID}
		baseRev := g1.RevisionID
		mergeSub, err := env.svc.SubmitProposal(ctx, SubmitProposalRequest{
			TargetKind:     model.ProposalTargetAtom,
			TargetID:       &target,
			BaseRevisionID: &baseRev,
			Operation:      model.ProposalOpMerge,
			Payload: model.ProposalPayload{
				Kind: model.ProposalTargetAtom,
				Atom: &model.AtomProposalPayload{
					Operation:          model.ProposalOpMerge,
					Draft:              &mergedDraft,
					MergedRevisionRefs: mergedRefs,
				},
			},
			EvidenceRefs:     []string{obs.String()},
			SourceCohortRefs: []string{obs.String()},
			Eligibility:      model.EligibilityManualRequired,
			CreatedBy:        model.ProposalCreatedByAgent,
		})
		if err != nil {
			t.Fatal(err)
		}

		view, err := env.svc.ReadProposalReview(ctx, ProposalReviewQuery{
			ProposalID:         mergeSub.Proposal.ProposalID,
			ExpectedRevisionID: mergeSub.Proposal.ProposalRevisionID,
		})
		if err != nil || !view.MergeAndAcceptEligible || !view.WebAcceptAvailable {
			t.Fatalf("expected Global atom merge eligible while support valid: %+v err=%v", view, err)
		}

		before := snapshot(t, env.store)
		env.svc.revBeforeCommitHook = func(int) {
			env.clock.Store(validUntil + 10_000)
		}
		res, err := env.svc.AcceptProposal(ctx, AcceptProposalReq{
			RequestID:          model.NewRequestID(),
			ReviewedFrontier:   view.Frontier,
			ProposalID:         mergeSub.Proposal.ProposalID,
			ExpectedRevisionID: mergeSub.Proposal.ProposalRevisionID,
			ExpectedDigest:     view.ConfirmationDigest,
		})
		env.svc.revBeforeCommitHook = nil
		if err != nil || res == nil || res.Status != ReviewStatusConflict || res.Reason != "global_support_unavailable" {
			t.Fatalf("expected Conflict(global_support_unavailable), got %+v err=%v", res, err)
		}
		assertUnchanged(t, "global_atom_merge_conflict", before, snapshot(t, env.store))

		if err := env.store.WithReadTx(ctx, func(rx *store.ReadTx) error {
			for _, orig := range []model.Atom{g1, g2} {
				cur, _, err := revGetCurrentAtom(rx, orig.AtomID)
				if err != nil {
					return err
				}
				if cur.RevisionID != orig.RevisionID || cur.LifecycleStatus != model.AtomLifecycleActive {
					t.Fatalf("merged atom %s corrupted on Conflict: %+v", orig.AtomID, cur)
				}
			}
			return nil
		}); err != nil {
			t.Fatal(err)
		}

		staleView, err := env.svc.ReadProposalReview(ctx, ProposalReviewQuery{
			ProposalID:         mergeSub.Proposal.ProposalID,
			ExpectedRevisionID: mergeSub.Proposal.ProposalRevisionID,
		})
		if err != nil || staleView.MergeAndAcceptEligible || staleView.WebAcceptAvailable {
			t.Fatalf("expected expired Global atom merge ineligible in ReadProposalReview: %+v err=%v", staleView, err)
		}
	})

	t.Run("edit_and_accept_conflict_rollback_zero_orphan_proposals", func(t *testing.T) {
		env := newRevTestEnv(t)
		obs := revTestObs(0xb4)

		supDraft := env.atomDraft(model.AtomKindFact, env.repoScope(), "edit_accept", "verified", "Support atom for edit-and-accept.", obs)
		validUntil := env.clock.Load() + 5_000_000
		supDraft.ValidityInterval.ValidUntilUS = &validUntil
		supAtom, _ := env.submitAndAcceptAtom(supDraft)

		baseProc, _ := env.submitAndAcceptProcedure(env.procDraft(
			model.GlobalScope(), "Global Edit Base", "Base summary",
			[]model.RevisionID{supAtom.RevisionID}, obs.String(),
		))
		repDraft := env.procDraft(
			model.GlobalScope(), "Global Edit Candidate", "Candidate summary",
			[]model.RevisionID{supAtom.RevisionID}, obs.String(),
		)
		target := model.ProposalTargetID{Kind: model.ProposalTargetProcedure, ProcedureID: baseProc.Revision.ProcedureID}
		baseRev := baseProc.Revision.RevisionID
		repSub, err := env.svc.SubmitProposal(ctx, SubmitProposalRequest{
			TargetKind:     model.ProposalTargetProcedure,
			TargetID:       &target,
			BaseRevisionID: &baseRev,
			Operation:      model.ProposalOpReplace,
			Payload: model.ProposalPayload{
				Kind: model.ProposalTargetProcedure,
				Procedure: &model.ProcedureProposalPayload{
					Operation: model.ProposalOpReplace,
					Draft:     &repDraft,
				},
			},
			EvidenceRefs:     []string{obs.String()},
			SourceCohortRefs: []string{obs.String()},
			Eligibility:      model.EligibilityManualRequired,
			CreatedBy:        model.ProposalCreatedByAgent,
		})
		if err != nil {
			t.Fatal(err)
		}

		procEdit := model.WebProcedureEdit{
			Title:   "Global Edit Human Tweaked",
			Summary: "Human edited summary",
			Stages:  []string{"Step 1: verify", "Step 2: deploy"},
			Done:    repDraft.Done,
		}
		preview, err := env.svc.PreviewProcedureEdit(ctx, ProcedureEditPreviewReq{
			ProposalID:         repSub.Proposal.ProposalID,
			ExpectedRevisionID: repSub.Proposal.ProposalRevisionID,
			Edit:               procEdit,
		})
		if err != nil {
			t.Fatal(err)
		}

		beforeProcEdit := snapshot(t, env.store)
		env.svc.revBeforeCommitHook = func(int) {
			env.clock.Store(validUntil + 10_000)
		}
		res, err := env.svc.AcceptProposal(ctx, AcceptProposalReq{
			RequestID:          model.NewRequestID(),
			ReviewedFrontier:   preview.Frontier,
			ProposalID:         repSub.Proposal.ProposalID,
			ExpectedRevisionID: repSub.Proposal.ProposalRevisionID,
			ExpectedDigest:     preview.ConfirmationDigest,
			ProcedureEdit:      &procEdit,
		})
		env.svc.revBeforeCommitHook = nil
		if err != nil || res == nil || res.Status != ReviewStatusConflict || res.Reason != "global_support_unavailable" {
			t.Fatalf("expected Edit-and-Accept Conflict(global_support_unavailable), got %+v err=%v", res, err)
		}
		assertUnchanged(t, "edit_and_accept_global_proc_conflict", beforeProcEdit, snapshot(t, env.store))

		if err := env.store.WithReadTx(ctx, func(rx *store.ReadTx) error {
			curProp, _, err := revGetCurrentProposal(rx, repSub.Proposal.ProposalID)
			if err != nil {
				return err
			}
			if curProp.Status != model.ProposalStatusPending || curProp.ProposalRevisionID != repSub.Proposal.ProposalRevisionID {
				t.Fatalf("original proposal superseded on Edit-and-Accept Conflict: %+v", curProp)
			}
			curP, err := revGetCurrentProcedure(rx, baseProc.Revision.ProcedureID)
			if err != nil {
				return err
			}
			if curP.PublicationState != model.ProcedureActiveProbationary {
				t.Fatalf("base procedure mutated on Edit-and-Accept Conflict: %+v", curP)
			}
			return nil
		}); err != nil {
			t.Fatal(err)
		}

		atom1, _ := env.submitAndAcceptAtom(env.atomDraft(model.AtomKindConstraint, env.repoScope(), "edit", "requires", "Original local atom.", obs))
		atomRepDraft := env.atomDraft(model.AtomKindConstraint, env.repoScope(), "edit", "requires", "Proposed replacement.", obs)
		atomTarget := model.ProposalTargetID{Kind: model.ProposalTargetAtom, AtomID: atom1.AtomID}
		atomBaseRev := atom1.RevisionID
		atomRepSub, err := env.svc.SubmitProposal(ctx, SubmitProposalRequest{
			TargetKind:     model.ProposalTargetAtom,
			TargetID:       &atomTarget,
			BaseRevisionID: &atomBaseRev,
			Operation:      model.ProposalOpReplace,
			Payload: model.ProposalPayload{
				Kind: model.ProposalTargetAtom,
				Atom: &model.AtomProposalPayload{
					Operation: model.ProposalOpReplace,
					Draft:     &atomRepDraft,
				},
			},
			EvidenceRefs:     []string{obs.String()},
			SourceCohortRefs: []string{obs.String()},
			Eligibility:      model.EligibilityManualRequired,
			CreatedBy:        model.ProposalCreatedByAgent,
		})
		if err != nil {
			t.Fatal(err)
		}

		if err := env.store.WithWriteTx(ctx, func(tx *store.Tx) error {
			newer, err := revAtomDeprecationSuccessor(atom1, model.NewRevisionID(), model.NewRevisionProposalID(), model.NewRevisionID(), env.clock.Add(10))
			if err != nil {
				return err
			}
			return revUpsertAtomModel(tx, newer, nil)
		}); err != nil {
			t.Fatal(err)
		}

		staleProp := *atomRepSub.Proposal
		atomEdit := model.WebAtomEdit{Text: "Human edited local atom.", Subject: "edit", Predicate: "requires"}
		editedDraft, err := revApplyAtomEdit(staleProp, atomEdit)
		if err != nil {
			t.Fatal(err)
		}
		beforeAtomEdit := snapshot(t, env.store)
		optRes, err := env.svc.revWithActionTx(ctx, func(tx *store.Tx) (*ReviewActionResult, error) {
			return env.svc.revExecuteAcceptTx(ctx, tx, staleProp, AcceptProposalReq{
				RequestID:          model.NewRequestID(),
				ReviewedFrontier:   beforeAtomEdit.frontier,
				ProposalID:         staleProp.ProposalID,
				ExpectedRevisionID: staleProp.ProposalRevisionID,
				AtomEdit:           &atomEdit,
			}, beforeAtomEdit.frontier, "deadbeef", [32]byte{}, editedDraft, nil, nil)
		})
		if err != nil || optRes == nil || optRes.Status != ReviewStatusConflict || optRes.Reason != "optimistic_conflict" {
			t.Fatalf("expected Edit-and-Accept optimistic_conflict, got %+v err=%v", optRes, err)
		}
		assertUnchanged(t, "edit_and_accept_atom_optimistic_conflict", beforeAtomEdit, snapshot(t, env.store))

		beforeGuard := snapshot(t, env.store)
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
		assertUnchanged(t, "revWithActionTx_structural_rollback", beforeGuard, snapshot(t, env.store))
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
	states, err := store.GetRepositoryGateStates(r, []string{repoID.String()})
	if err != nil {
		return false, err
	}
	return !states[repoID.String()].Purged, nil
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

	pendDraft := env.atomDraft(model.AtomKindConstraint, env.repoScope(), "tx", "requires", "No nested WithReadTx.", obs)
	pendSub, err := env.svc.SubmitProposal(ctx, SubmitProposalRequest{
		TargetKind: model.ProposalTargetAtom,
		Operation:  model.ProposalOpCreate,
		Payload: model.ProposalPayload{
			Kind: model.ProposalTargetAtom,
			Atom: &model.AtomProposalPayload{
				Operation: model.ProposalOpCreate,
				Draft:     &pendDraft,
			},
		},
		EvidenceRefs:     []string{obs.String()},
		SourceCohortRefs: []string{obs.String()},
		Eligibility:      model.EligibilityManualRequired,
		CreatedBy:        model.ProposalCreatedByAgent,
	})
	if err != nil {
		t.Fatal(err)
	}

	if view, err := env.svc.ReadProposalReview(ctx, ProposalReviewQuery{
		ProposalID:         pendSub.Proposal.ProposalID,
		ExpectedRevisionID: pendSub.Proposal.ProposalRevisionID,
	}); err != nil || view.AccessDenied || view.Proposal == nil {
		t.Fatalf("ReadProposalReview failed: view=%+v err=%v", view, err)
	}
	if chk, err := env.svc.ReadCreationScope(ctx, env.repoScope()); err != nil || !chk.Available {
		t.Fatalf("ReadCreationScope failed: chk=%+v err=%v", chk, err)
	}
	if out, err := env.svc.MCPAdd(ctx, MCPAddRequest{
		RequestID:    model.NewRequestID(),
		RepositoryID: &env.repoID,
		Input:        "Decision: always reuse active tx in revCanAccessScope.",
	}); err != nil || out.Status != "ok" {
		t.Fatalf("MCPAdd failed: out=%+v err=%v", out, err)
	}
	if res, err := env.svc.CorrectAtom(ctx, CorrectAtomReq{
		RequestID:      model.NewRequestID(),
		AtomID:         atom.AtomID,
		BaseRevisionID: atom.RevisionID,
		Content:        model.WebAtomEdit{Text: "Reuse active tx in CorrectAtom.", Subject: "tx", Predicate: "reuses"},
	}); err != nil || res.Status != ReviewStatusApplied {
		t.Fatalf("CorrectAtom failed: res=%+v err=%v", res, err)
	}
	if res, err := env.svc.SuspendProcedure(ctx, SuspendProcedureReq{
		RequestID:           model.NewRequestID(),
		ProcedureRevisionID: proc.Revision.RevisionID,
	}); err != nil || res.Status != ReviewStatusApplied {
		t.Fatalf("SuspendProcedure failed: res=%+v err=%v", res, err)
	}

	if got := checker.inTxCalls.Load(); got == 0 {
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
						ProposalID:         pendSub.Proposal.ProposalID,
						ExpectedRevisionID: pendSub.Proposal.ProposalRevisionID,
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
		repos := []struct {
			id       model.RepositoryID
			disabled bool
			revoked  bool
			ino      int64
		}{
			{repoDis, true, false, 41},
			{repoRev, false, true, 42},
			{repoPurge, false, false, 43},
			{repoFlip, false, false, 44},
		}
		for i, r := range repos {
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

		supDis = revTestUserWebAtom(t, model.AtomKindFact, model.EpistemicSupported,
			model.RepositoryScope(repoDis), "sup", "is", "disabled", nil, nil)
		supRev = revTestUserWebAtom(t, model.AtomKindFact, model.EpistemicSupported,
			model.RepositoryScope(repoRev), "sup", "is", "revoked", nil, nil)
		supPurge = revTestUserWebAtom(t, model.AtomKindFact, model.EpistemicSupported,
			model.RepositoryScope(repoPurge), "sup", "is", "purged", nil, nil)
		supTaskDis = revTestUserWebAtom(t, model.AtomKindFact, model.EpistemicSupported,
			model.TaskScope(taskDis), "sup", "is", "task-disabled", nil, nil)
		supFlip = revTestUserWebAtom(t, model.AtomKindFact, model.EpistemicSupported,
			model.RepositoryScope(repoFlip), "sup", "is", "flippable", nil, nil)
		supExp = revTestUserWebAtom(t, model.AtomKindFact, model.EpistemicSupported,
			env.repoScope(), "sup", "is", "expiring", nil, nil)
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

	blockedSupports := []struct {
		name string
		ref  model.RevisionID
	}{
		{"disabled_repo", supDis.RevisionID},
		{"revoked_repo", supRev.RevisionID},
		{"purged_repo", supPurge.RevisionID},
		{"disabled_task_binding", supTaskDis.RevisionID},
	}
	for _, tc := range blockedSupports {
		gAtomDraft := env.atomDraft(model.AtomKindFact, model.GlobalScope(), "glob-"+tc.name, "states", "global atom "+tc.name, obs)
		gAtomDraft.SupportsRevisionRefs = codec.NonNilSlice[model.RevisionID]{tc.ref}
		subA, err := env.svc.SubmitProposal(ctx, SubmitProposalRequest{
			TargetKind: model.ProposalTargetAtom,
			Operation:  model.ProposalOpCreate,
			Payload: model.ProposalPayload{
				Kind: model.ProposalTargetAtom,
				Atom: &model.AtomProposalPayload{Operation: model.ProposalOpCreate, Draft: &gAtomDraft},
			},
			EvidenceRefs:     []string{obs.String()},
			SourceCohortRefs: []string{obs.String()},
			Eligibility:      model.EligibilityManualRequired,
			CreatedBy:        model.ProposalCreatedByAgent,
		})
		if err != nil {
			t.Fatalf("%s submit global atom: %v", tc.name, err)
		}
		vA, err := env.svc.ReadProposalReview(ctx, ProposalReviewQuery{
			ProposalID: subA.Proposal.ProposalID, ExpectedRevisionID: subA.Proposal.ProposalRevisionID,
		})
		if err != nil || vA.WebAcceptAvailable {
			t.Fatalf("%s global atom ReadProposalReview must report WebAcceptAvailable=false: %+v err=%v", tc.name, vA, err)
		}
		accA, err := env.svc.AcceptProposal(ctx, AcceptProposalReq{
			RequestID:          model.NewRequestID(),
			ReviewedFrontier:   vA.Frontier,
			ProposalID:         subA.Proposal.ProposalID,
			ExpectedRevisionID: subA.Proposal.ProposalRevisionID,
			ExpectedDigest:     vA.ConfirmationDigest,
		})
		if err != nil || accA.Status == ReviewStatusApplied {
			t.Fatalf("%s global atom AcceptProposal must refuse blocked support, got %+v err=%v", tc.name, accA, err)
		}

		gProcDraft := env.procDraft(model.GlobalScope(), "Global Proc "+tc.name, "summary", []model.RevisionID{tc.ref}, obs.String())
		subP, err := env.svc.SubmitProposal(ctx, SubmitProposalRequest{
			TargetKind: model.ProposalTargetProcedure,
			Operation:  model.ProposalOpCreate,
			Payload: model.ProposalPayload{
				Kind:      model.ProposalTargetProcedure,
				Procedure: &model.ProcedureProposalPayload{Operation: model.ProposalOpCreate, Draft: &gProcDraft},
			},
			EvidenceRefs:     []string{obs.String()},
			SourceCohortRefs: []string{obs.String()},
			Eligibility:      model.EligibilityManualRequired,
			CreatedBy:        model.ProposalCreatedByAgent,
		})
		if err != nil {
			t.Fatalf("%s submit global proc: %v", tc.name, err)
		}
		vP, err := env.svc.ReadProposalReview(ctx, ProposalReviewQuery{
			ProposalID: subP.Proposal.ProposalID, ExpectedRevisionID: subP.Proposal.ProposalRevisionID,
		})
		if err != nil || vP.WebAcceptAvailable || vP.WebEditAvailable {
			t.Fatalf("%s global proc must have WebAcceptAvailable=false & WebEditAvailable=false: %+v err=%v", tc.name, vP, err)
		}
		accP, err := env.svc.AcceptProposal(ctx, AcceptProposalReq{
			RequestID:          model.NewRequestID(),
			ReviewedFrontier:   vP.Frontier,
			ProposalID:         subP.Proposal.ProposalID,
			ExpectedRevisionID: subP.Proposal.ProposalRevisionID,
			ExpectedDigest:     vP.ConfirmationDigest,
		})
		if err != nil || accP.Status == ReviewStatusApplied {
			t.Fatalf("%s global proc AcceptProposal must refuse blocked support, got %+v err=%v", tc.name, accP, err)
		}
	}

	expProc, _ := env.submitAndAcceptProcedure(
		env.procDraft(model.GlobalScope(), "Expiring Support Global Proc", "summary", []model.RevisionID{supExp.RevisionID}, obs.String()),
	)
	flipProc, _ := env.submitAndAcceptProcedure(
		env.procDraft(model.GlobalScope(), "Flippable Support Global Proc", "summary", []model.RevisionID{supFlip.RevisionID}, obs.String()),
	)
	var expContractID, flipContractID model.RevisionID
	if err := env.store.WithWriteTx(ctx, func(tx *store.Tx) error {
		fromProb := model.ProcedureActiveProbationary
		if _, err := revTransitionProcedureTx(
			tx, expProc.Revision, &fromProb, model.ProcedureActiveStable,
			model.ProcReasonObjectiveSuccesses, nil, expProc.SupportState,
			[]string{obs.String()}, env.clock.Add(10),
		); err != nil {
			return err
		}
		contracts, err := revListSupportContracts(tx)
		if err != nil {
			return err
		}
		for _, c := range contracts {
			switch c.Contract.SuccessorRevisionOrMembershipRef {
			case expProc.Revision.RevisionID.String():
				expContractID = c.Contract.SupportContractRevisionID
			case flipProc.Revision.RevisionID.String():
				flipContractID = c.Contract.SupportContractRevisionID
			}
		}
		return nil
	}); err != nil {
		t.Fatalf("prepare global procedures: %v", err)
	}

	env.clock.Add(200_000)
	valExp, err := env.svc.ReconcileSupportContract(ctx, expContractID)
	if err != nil || valExp.State != SupportStateInsufficient {
		t.Fatalf("expected SupportStateInsufficient on expired support, got %+v err=%v", valExp, err)
	}
	if err := env.store.WithReadTx(ctx, func(rx *store.ReadTx) error {
		cur, err := revGetCurrentProcedure(rx, expProc.Revision.ProcedureID)
		if err != nil {
			return err
		}
		if cur.PublicationState != model.ProcedureReviewHold {
			t.Fatalf("expected active_stable proc moved to review_hold, got %s", cur.PublicationState)
		}
		if cur.SupportState == nil || *cur.SupportState != string(SupportStateInsufficient) {
			t.Fatalf("expected support_state=insufficient, got %v", cur.SupportState)
		}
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
		t.Fatalf("verify expired support hold: %v", err)
	}

	if err := env.store.WithWriteTx(ctx, func(tx *store.Tx) error {
		return opsExecSQL(tx.Conn(), `UPDATE repositories SET user_disabled = 1 WHERE repository_id = ?`, repoFlip.String())
	}); err != nil {
		t.Fatalf("disable repoFlip: %v", err)
	}
	valDis1, err := env.svc.ReconcileSupportContract(ctx, flipContractID)
	if err != nil || valDis1.State != SupportStateInsufficient {
		t.Fatalf("expected SupportStateInsufficient after disabling repoFlip, got %+v err=%v", valDis1, err)
	}
	valDis2, err := env.svc.ReconcileSupportContract(ctx, flipContractID)
	if err != nil || valDis2.State != SupportStateInsufficient {
		t.Fatalf("second reconcile while disabled must stay insufficient, got %+v err=%v", valDis2, err)
	}
	if err := env.store.WithReadTx(ctx, func(rx *store.ReadTx) error {
		cur, err := revGetCurrentProcedure(rx, flipProc.Revision.ProcedureID)
		if err != nil {
			return err
		}
		if cur.PublicationState != model.ProcedureReviewHold {
			t.Fatalf("expected flipProc held in review_hold while repo disabled, got %s", cur.PublicationState)
		}
		return nil
	}); err != nil {
		t.Fatalf("verify disabled support hold: %v", err)
	}

	if err := env.store.WithWriteTx(ctx, func(tx *store.Tx) error {
		return opsExecSQL(tx.Conn(), `UPDATE repositories SET user_disabled = 0 WHERE repository_id = ?`, repoFlip.String())
	}); err != nil {
		t.Fatalf("re-enable repoFlip: %v", err)
	}
	valRestored, err := env.svc.ReconcileSupportContract(ctx, flipContractID)
	if err != nil || valRestored.State != SupportStateValid {
		t.Fatalf("expected SupportStateValid after re-enabling repoFlip, got %+v err=%v", valRestored, err)
	}
	if err := env.store.WithReadTx(ctx, func(rx *store.ReadTx) error {
		cur, err := revGetCurrentProcedure(rx, flipProc.Revision.ProcedureID)
		if err != nil {
			return err
		}
		if cur.PublicationState != model.ProcedureActiveProbationary {
			t.Fatalf("expected flipProc restored to active_probationary, got %s", cur.PublicationState)
		}
		return nil
	}); err != nil {
		t.Fatalf("verify restored proc: %v", err)
	}
}
