package governance

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"evertrace/internal/codec"
	"evertrace/internal/model"
	"evertrace/internal/procedure"
	"evertrace/internal/store"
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

	// 1. Submit an explicit_add proposal (agent_claimed) first (lower seq).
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

	// 2. Submit a non-explicit_add proposal (user_asserted) later (higher seq).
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

	// 3. Submit a second explicit_add proposal even later (highest seq) + attach a failed job to regSub!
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
	// Both explicit_add items pinned first (newest-first: addSub2 then addSub), followed by regSub!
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

	// 1. Atom Create + verify governance_audit_events written AND zero source_records created!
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

	// 2. Atom Deprecate + cascade competing Replace proposal on same base!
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

	// Verify atom is deprecated AND competing proposal was cascaded to superseded!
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

	// 3. Procedure Create + Replace + Deprecate (no-draft)!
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

	// --- Atom Merge ---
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

	// Verify a1 updated & active, a2 superseded!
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

	// --- Procedure Merge ---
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

	// --- Merge Eligibility Rejection when an input scope is inaccessible ---
	deniedEnv := newRevTestEnv(t)
	deniedWt := deniedEnv.wtScope()
	deniedEnv.svc.access = revTestDenyScopeChecker{denied: deniedWt}
	da1, _ := deniedEnv.submitAndAcceptAtom(deniedEnv.atomDraft(model.AtomKindFact, deniedEnv.repoScope(), "m", "is", "Repo fact.", obs))
	// Seed a second active atom in denied worktree scope directly so merge spans repo + denied worktree.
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

func (c revTestDenyScopeChecker) CanAccessRepository(_ context.Context, _ model.RepositoryID) (bool, error) {
	return true, nil
}

func (c revTestDenyScopeChecker) CanAccessScope(_ context.Context, sc model.Scope) (bool, error) {
	return sc != c.denied, nil
}

func TestPreviewAndEditAndAccept(t *testing.T) {
	env := newRevTestEnv(t)
	ctx := context.Background()
	obs := revTestObs(0x63)

	// 1. Atom Preview + Edit-and-Accept preserves scope, provenance, conditions, evidence!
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

	// Verify original proposal superseded with "human_edit_superseded" & edited atom materialized with preserved scope/provenance!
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

	// 2. Procedure Preview rejects stage modification when StageAlignment != nil!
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

	// Reject activates permanent suppression_key!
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

	// Case A: Background ticks advance frontier BEFORE AcceptProposal starts -> succeeds on attempt 0!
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
	// Advance frontier with 5 unrelated background ticks!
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
	rechecked, err := env.svc.RecheckProposal(ctx, RecheckProposalReq{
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

	// Case B: 2 concurrent background ticks racing between read & write -> succeeds on 3rd attempt (MaxFrontierRetries=3)!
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

	// Case C: 3 consecutive concurrent writes exhaust MaxFrontierRetries=3 -> Conflict!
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

	// Case D: DisposeProposal also retries up to MaxFrontierRetries=3 on concurrent background ticks!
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

	// Accept idempotency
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

	// Reusing reqID1 for a different proposal returns idempotency_conflict!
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

	// Dispose idempotency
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

	// 1. Create two conflicting local normative atoms in same repo core scope.
	a1, _ := env.submitAndAcceptAtom(env.atomDraft(model.AtomKindConstraint, env.repoScope(), "deploy", "uses", "Deploy strategy A.", obs))
	a2, _ := env.submitAndAcceptAtom(env.atomDraft(model.AtomKindConstraint, env.repoScope(), "deploy", "uses", "Deploy strategy B.", obs))

	// 2. Create a Global Atom and a Global Procedure supported by a1, PLUS a
	// second Global Procedure backed by TWO supports (a1, a3) to verify support_restored!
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

	// 3. Create Core Membership for a1!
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

	// 4. Replace Core Membership a1 -> a2!
	// This MUST withdraw a1, replace membership to a2, fan out dependent support_contracts -> revalidation_pending,
	// AND place globalProc into review_hold!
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

	// 5. ReconcileSupportContract: a1-only contracts become insufficient, while (a1, a3)
	// stays valid (degraded) and restores globalProcRedundant from review_hold -> active_probationary!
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

	// 6. Core Withdraw (CoreActionDeprecate) retires cm2 & withdraws a2!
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

	// 7. Global Core DeclareConflict -> spawns ResolveConflict -> ResolveConflict(KeepCoreAtom) withdraws loser!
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

	// Find auto-enqueued ResolveConflict proposal and resolve keeping leftRev!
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

	// Verify loser (rightRev) is now deprecated while winner (leftRev) stays active!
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

func TestSuspendProcedureAndNegativeEvidence(t *testing.T) {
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
	// Replay idempotency
	suspReplay, err := env.svc.SuspendProcedure(ctx, SuspendProcedureReq{
		RequestID:           suspReqID,
		ProcedureRevisionID: proc1.Revision.RevisionID,
	})
	if err != nil || suspReplay.Status != ReviewStatusNoDelta {
		t.Fatalf("SuspendProcedure replay failed: %+v err=%v", suspReplay, err)
	}

	// Negative evidence review: dismiss first, then confirm harm suspending proc2!
	proc2, _ := env.submitAndAcceptProcedure(env.procDraft(env.repoScope(), "Proc Negative", "Will get negative evidence", nil, obs.String()))
	negID1 := model.NewProcedureNegativeEvidenceID()
	if err := env.store.WithWriteTx(ctx, func(tx *store.Tx) error {
		return tx.UpsertProcedureNegativeEvidence(store.ProcedureNegativeEvidence{
			NegativeEvidenceID:  negID1.String(),
			ProcedureRevisionID: proc2.Revision.RevisionID.String(),
			TaskID:              env.taskID.String(),
			RepositoryID:        opsPtr(env.repoID.String()),
			Level:               "ineffective",
			ReviewStatus:        string(model.ProcNegReviewPending),
			PayloadJSON:         `{"note":"transient flake"}`,
		})
	}); err != nil {
		t.Fatal(err)
	}

	// Dismiss keeps procedure active.
	dismissRes, err := env.svc.ReviewNegativeEvidence(ctx, NegativeReviewReq{
		RequestID:          model.NewRequestID(),
		NegativeEvidenceID: negID1,
		Decision:           NegativeDecisionDismissAttribution,
	})
	if err != nil || dismissRes.Status != ReviewStatusApplied {
		t.Fatalf("dismiss negative evidence failed: %+v err=%v", dismissRes, err)
	}

	// RecordNegativeRevision opens a User-created Replace proposal linked to negative evidence!
	revDraft := env.procDraft(env.repoScope(), "Proc Negative Fixed", "Safe updated procedure", nil, negID1.String())
	recRes, err := env.svc.RecordNegativeRevision(ctx, NegativeRevisionReq{
		RequestID:          model.NewRequestID(),
		NegativeEvidenceID: negID1,
		Draft:              revDraft,
	})
	if err != nil || recRes.Status != ReviewStatusApplied {
		t.Fatalf("RecordNegativeRevision failed: %+v err=%v", recRes, err)
	}

	// Confirm harm suspends proc2!
	negID2 := model.NewProcedureNegativeEvidenceID()
	if err := env.store.WithWriteTx(ctx, func(tx *store.Tx) error {
		return tx.UpsertProcedureNegativeEvidence(store.ProcedureNegativeEvidence{
			NegativeEvidenceID:  negID2.String(),
			ProcedureRevisionID: proc2.Revision.RevisionID.String(),
			TaskID:              env.taskID.String(),
			RepositoryID:        opsPtr(env.repoID.String()),
			Level:               "suspected_harm",
			ReviewStatus:        string(model.ProcNegReviewPending),
			PayloadJSON:         `{"note":"destructive flag"}`,
		})
	}); err != nil {
		t.Fatal(err)
	}
	harmReqID := model.NewRequestID()
	harmRes, err := env.svc.ReviewNegativeEvidence(ctx, NegativeReviewReq{
		RequestID:          harmReqID,
		NegativeEvidenceID: negID2,
		Decision:           NegativeDecisionConfirmHarm,
	})
	if err != nil || harmRes.Status != ReviewStatusApplied {
		t.Fatalf("confirm harm failed: %+v err=%v", harmRes, err)
	}
	if err := env.store.WithReadTx(ctx, func(rx *store.ReadTx) error {
		curP, err := revGetCurrentProcedure(rx, proc2.Revision.ProcedureID)
		if err != nil {
			return err
		}
		if curP.PublicationState != model.ProcedureSuspended {
			t.Fatalf("expected proc2 suspended after confirm_harm, got %s", curP.PublicationState)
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
	// 4 goroutines racing with the SAME request_id + 4 with distinct request_ids + 2 background ticks!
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

	// Regression for #570: load inbox at F1 -> background writes advance DB to F2 > F1 ->
	// inspect detail with ExpectedFrontier=F1 -> returned Frontier & ConfirmationDigest
	// must match each other and work cleanly for recheck, accept, defer, reject, and edit flows.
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

	// Advance DB frontier from F1 to F2 > F1 via unrelated background writes.
	for range 3 {
		env.bumpBackgroundTick()
	}
	f2 := curFrontier()
	if f2 <= f1 {
		t.Fatalf("expected f2 (%d) > f1 (%d)", f2, f1)
	}

	// 1. Inspect detail with ExpectedFrontier=F1 -> returns Frontier=F2 matching ConfirmationDigest@F2.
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

	// Advance DB frontier again to F3 > F2 before confirmation check and accept.
	for range 2 {
		env.bumpBackgroundTick()
	}
	f3 := curFrontier()

	// Confirmation check at (viewAccept.Frontier=F2, viewAccept.ConfirmationDigest) succeeds at DB F3
	// and keeps Frontier aligned with ConfirmationDigest.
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

	// Accept using returned (Frontier, ConfirmationDigest) succeeds even under 2 concurrent commit ticks (MaxFrontierRetries=3)!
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

	// 2. Defer and Reject using (Frontier, ConfirmationDigest) returned from ExpectedFrontier=F1 inspection.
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

	// 3. Edit-Preview + Edit-and-Accept (both Atom and Procedure) after inbox->detail->preview->accept ticks.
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

	// 4. RecheckProposal advances to latest frontier with matching digest, while mismatched
	// (newer frontier + older digest) continues to be rejected as Conflict.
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
	rechecked, err := env.svc.RecheckProposal(ctx, RecheckProposalReq{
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

func TestNegativeReviewRevisionAndSuspendOptimisticConcurrency(t *testing.T) {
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

	// 1. SuspendProcedure: rejects stale & future ExpectedFrontier without advancing frontier,
	// applies on exact frontier, and enforces exact-request idempotency replay.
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

	// 2. RecordNegativeRevision & ReviewNegativeEvidence: enforce ExpectedFrontier and ExpectedReviewRevisionID.
	proc2, _ := env.submitAndAcceptProcedure(
		env.procDraft(env.repoScope(), "Proc Neg Concurrency", "Enforce frontier and review_revision", nil, obs.String()),
	)
	negWithRev := model.NewProcedureNegativeEvidenceID()
	initialRev := model.NewRevisionID()
	initialRevStr := initialRev.String()
	negWithoutRev := model.NewProcedureNegativeEvidenceID()

	if err := env.store.WithWriteTx(ctx, func(tx *store.Tx) error {
		if err := tx.UpsertProcedureNegativeEvidence(store.ProcedureNegativeEvidence{
			NegativeEvidenceID:  negWithRev.String(),
			ProcedureRevisionID: proc2.Revision.RevisionID.String(),
			TaskID:              env.taskID.String(),
			RepositoryID:        opsPtr(env.repoID.String()),
			Level:               "suspected_harm",
			ReviewStatus:        string(model.ProcNegReviewPending),
			LatestReviewID:      &initialRevStr,
			PayloadJSON:         `{"note":"needs review"}`,
		}); err != nil {
			return err
		}
		return tx.UpsertProcedureNegativeEvidence(store.ProcedureNegativeEvidence{
			NegativeEvidenceID:  negWithoutRev.String(),
			ProcedureRevisionID: proc2.Revision.RevisionID.String(),
			TaskID:              env.taskID.String(),
			RepositoryID:        opsPtr(env.repoID.String()),
			Level:               "suspected_harm",
			ReviewStatus:        string(model.ProcNegReviewPending),
			LatestReviewID:      nil,
			PayloadJSON:         `{"note":"missing latest review id"}`,
		})
	}); err != nil {
		t.Fatal(err)
	}

	fNeg := curFrontier()
	wrongRev := model.NewRevisionID()

	// 2a. RecordNegativeRevision rejects future frontier, stale frontier, mismatched review_revision, and NULL latest_review_id.
	for _, tc := range []struct {
		name  string
		negID model.ProcedureNegativeEvidenceID
		f     uint64
		rev   model.RevisionID
	}{
		{"future_frontier", negWithRev, fNeg + 500, initialRev},
		{"stale_frontier", negWithRev, fNeg - 1, initialRev},
		{"wrong_review_revision", negWithRev, fNeg, wrongRev},
		{"null_latest_review_id", negWithoutRev, fNeg, wrongRev},
		{"missing_negative_with_rev", model.NewProcedureNegativeEvidenceID(), fNeg, wrongRev},
	} {
		res, err := env.svc.RecordNegativeRevision(ctx, NegativeRevisionReq{
			RequestID:                model.NewRequestID(),
			ExpectedFrontier:         tc.f,
			NegativeEvidenceID:       tc.negID,
			ExpectedReviewRevisionID: tc.rev,
			UseCurrentDraft:          true,
		})
		if err != nil || res.Status != ReviewStatusConflict {
			t.Fatalf("RecordNegativeRevision(%s): expected conflict, got %+v err=%v", tc.name, res, err)
		}
		if got := curFrontier(); got != fNeg {
			t.Fatalf("RecordNegativeRevision(%s) advanced frontier: got %d want %d", tc.name, got, fNeg)
		}
	}

	// Exact frontier + exact review_revision applies via UseCurrentDraft!
	negRevReqID := model.NewRequestID()
	appliedNegRev, err := env.svc.RecordNegativeRevision(ctx, NegativeRevisionReq{
		RequestID:                negRevReqID,
		ExpectedFrontier:         fNeg,
		NegativeEvidenceID:       negWithRev,
		ExpectedReviewRevisionID: initialRev,
		UseCurrentDraft:          true,
	})
	if err != nil || appliedNegRev.Status != ReviewStatusApplied {
		t.Fatalf("RecordNegativeRevision exact match failed: %+v err=%v", appliedNegRev, err)
	}
	fAfterNegRev := curFrontier()
	if fAfterNegRev <= fNeg {
		t.Fatalf("expected frontier advance after RecordNegativeRevision: %d <= %d", fAfterNegRev, fNeg)
	}

	// Replay with original coordinates returns NoDelta without advancing frontier.
	replayNegRev, err := env.svc.RecordNegativeRevision(ctx, NegativeRevisionReq{
		RequestID:                negRevReqID,
		ExpectedFrontier:         fNeg,
		NegativeEvidenceID:       negWithRev,
		ExpectedReviewRevisionID: initialRev,
		UseCurrentDraft:          true,
	})
	if err != nil || replayNegRev.Status != ReviewStatusNoDelta || replayNegRev.CurrentRevisionRef != appliedNegRev.CurrentRevisionRef {
		t.Fatalf("RecordNegativeRevision replay failed: %+v err=%v", replayNegRev, err)
	}
	if got := curFrontier(); got != fAfterNegRev {
		t.Fatalf("RecordNegativeRevision replay advanced frontier: got %d want %d", got, fAfterNegRev)
	}

	// Same RequestID with mismatched ExpectedReviewRevisionID returns idempotency_conflict.
	badReplayNegRev, err := env.svc.RecordNegativeRevision(ctx, NegativeRevisionReq{
		RequestID:                negRevReqID,
		ExpectedFrontier:         fNeg,
		NegativeEvidenceID:       negWithRev,
		ExpectedReviewRevisionID: wrongRev,
		UseCurrentDraft:          true,
	})
	if err != nil || badReplayNegRev.Status != ReviewStatusConflict || badReplayNegRev.Reason != "idempotency_conflict" {
		t.Fatalf("expected idempotency_conflict on RecordNegativeRevision replay mismatch, got %+v err=%v", badReplayNegRev, err)
	}

	// 2b. ReviewNegativeEvidence rejects future frontier, stale frontier, mismatched review_revision, and NULL latest_review_id.
	for _, tc := range []struct {
		name  string
		negID model.ProcedureNegativeEvidenceID
		f     uint64
		rev   model.RevisionID
	}{
		{"future_frontier", negWithRev, 999999999, initialRev},
		{"stale_frontier", negWithRev, fNeg, initialRev},
		{"wrong_review_revision", negWithRev, fAfterNegRev, wrongRev},
		{"null_latest_review_id", negWithoutRev, fAfterNegRev, wrongRev},
		{"missing_negative_with_rev", model.NewProcedureNegativeEvidenceID(), fAfterNegRev, wrongRev},
	} {
		res, err := env.svc.ReviewNegativeEvidence(ctx, NegativeReviewReq{
			RequestID:                model.NewRequestID(),
			ExpectedFrontier:         tc.f,
			NegativeEvidenceID:       tc.negID,
			ExpectedReviewRevisionID: tc.rev,
			Decision:                 NegativeDecisionConfirmHarm,
		})
		if err != nil || res.Status != ReviewStatusConflict {
			t.Fatalf("ReviewNegativeEvidence(%s): expected conflict, got %+v err=%v", tc.name, res, err)
		}
		if got := curFrontier(); got != fAfterNegRev {
			t.Fatalf("ReviewNegativeEvidence(%s) advanced frontier: got %d want %d", tc.name, got, fAfterNegRev)
		}
	}

	// Verify proc2 is still active (no conflict call mutated procedure state).
	if err := env.store.WithReadTx(ctx, func(rx *store.ReadTx) error {
		curP, err := revGetCurrentProcedure(rx, proc2.Revision.ProcedureID)
		if err != nil {
			return err
		}
		if curP.PublicationState == model.ProcedureSuspended {
			t.Fatalf("conflicted confirm_harm must not suspend procedure")
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}

	// Exact frontier + exact review_revision succeeds and suspends proc2 on confirm_harm.
	reviewReqID := model.NewRequestID()
	appliedReview, err := env.svc.ReviewNegativeEvidence(ctx, NegativeReviewReq{
		RequestID:                reviewReqID,
		ExpectedFrontier:         fAfterNegRev,
		NegativeEvidenceID:       negWithRev,
		ExpectedReviewRevisionID: initialRev,
		Decision:                 NegativeDecisionConfirmHarm,
	})
	if err != nil || appliedReview.Status != ReviewStatusApplied {
		t.Fatalf("ReviewNegativeEvidence exact match failed: %+v err=%v", appliedReview, err)
	}
	fAfterReview := curFrontier()
	if fAfterReview <= fAfterNegRev {
		t.Fatalf("expected frontier advance after ReviewNegativeEvidence: %d <= %d", fAfterReview, fAfterNegRev)
	}

	// Subsequent attempt with old review_revision at new frontier must conflict.
	staleRevAfterReview, err := env.svc.ReviewNegativeEvidence(ctx, NegativeReviewReq{
		RequestID:                model.NewRequestID(),
		ExpectedFrontier:         fAfterReview,
		NegativeEvidenceID:       negWithRev,
		ExpectedReviewRevisionID: initialRev,
		Decision:                 NegativeDecisionDismissAttribution,
	})
	if err != nil || staleRevAfterReview.Status != ReviewStatusConflict {
		t.Fatalf("expected conflict on stale review_revision after review, got %+v err=%v", staleRevAfterReview, err)
	}
	if got := curFrontier(); got != fAfterReview {
		t.Fatalf("stale review_revision attempt advanced frontier: got %d want %d", got, fAfterReview)
	}

	// Replay with original coordinates returns NoDelta without advancing frontier.
	replayReview, err := env.svc.ReviewNegativeEvidence(ctx, NegativeReviewReq{
		RequestID:                reviewReqID,
		ExpectedFrontier:         fAfterNegRev,
		NegativeEvidenceID:       negWithRev,
		ExpectedReviewRevisionID: initialRev,
		Decision:                 NegativeDecisionConfirmHarm,
	})
	if err != nil || replayReview.Status != ReviewStatusNoDelta || replayReview.CurrentRevisionRef != appliedReview.CurrentRevisionRef {
		t.Fatalf("ReviewNegativeEvidence replay failed: %+v err=%v", replayReview, err)
	}
	if got := curFrontier(); got != fAfterReview {
		t.Fatalf("ReviewNegativeEvidence replay advanced frontier: got %d want %d", got, fAfterReview)
	}

	// Same RequestID with different decision returns idempotency_conflict.
	badReplayReview, err := env.svc.ReviewNegativeEvidence(ctx, NegativeReviewReq{
		RequestID:                reviewReqID,
		ExpectedFrontier:         fAfterNegRev,
		NegativeEvidenceID:       negWithRev,
		ExpectedReviewRevisionID: initialRev,
		Decision:                 NegativeDecisionDismissAttribution,
	})
	if err != nil || badReplayReview.Status != ReviewStatusConflict || badReplayReview.Reason != "idempotency_conflict" {
		t.Fatalf("expected idempotency_conflict on mismatched review decision replay, got %+v err=%v", badReplayReview, err)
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

		// Support atom with bounded validity so revBeforeCommitHook can expire it
		// between revInspectProposalTx and revExecuteAcceptTx without bumping frontier.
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

		// Expire support right before entering WithWriteTx -> revExecuteAcceptTx returns Conflict("global_support_unavailable").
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

		// Base procedure must STILL be active_probationary (NOT superseded!) and proposal still pending.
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

		// Now that support is expired, revInspectProposalTx MUST also report WebAcceptAvailable=false!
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

		// Both g1 (base) AND g2 (non-base merged atom) MUST remain Active!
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

		// Part A: Global Procedure Edit-and-Accept returning Conflict("global_support_unavailable").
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

		// Part B: Local Atom Edit-and-Accept returning Conflict("optimistic_conflict") inside revExecuteAcceptTx.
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

		// Advance base atom to a newer revision directly so atomRepSub's real, validly sealed
		// BaseRevisionID becomes stale, causing revExecuteAcceptTx to return optimistic_conflict.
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

		// Part C: Structural revWithActionTx guard — even if a write occurs before returning non-applied status, it MUST roll back.
		beforeGuard := snapshot(t, env.store)
		guardRes, err := env.svc.revWithActionTx(ctx, func(tx *store.Tx) (*ReviewActionResult, error) {
			if _, err := govInsertAuditEvent(
				tx, "audit:should-rollback", model.NewRequestID().String(), "web_user",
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
	inTxCalls  atomic.Int64
	nonTxCalls atomic.Int64
	onInTx     func(r store.Reader)
}

func (c *revTestStrictTxAccessChecker) CanAccessRepository(_ context.Context, _ model.RepositoryID) (bool, error) {
	c.nonTxCalls.Add(1)
	return false, errors.New("unexpected non-tx CanAccessRepository call inside active transaction")
}

func (c *revTestStrictTxAccessChecker) CanAccessScope(_ context.Context, _ model.Scope) (bool, error) {
	c.nonTxCalls.Add(1)
	return false, errors.New("unexpected non-tx CanAccessScope call inside active transaction")
}

func (c *revTestStrictTxAccessChecker) CanAccessRepositoryInTx(_ context.Context, r store.Reader, repoID model.RepositoryID) (bool, error) {
	if r == nil || r.Conn() == nil {
		return false, errors.New("CanAccessRepositoryInTx called without active store.Reader")
	}
	c.inTxCalls.Add(1)
	if c.onInTx != nil {
		c.onInTx(r)
	}
	// Query directly on the caller's already-open transaction connection (ZERO nested WithReadTx).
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

	// Seed an active local atom, an active local procedure, and a pending proposal.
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

	// 1. Exercise ReadTx paths (ReadProposalReview, ReadCreationScope) AND WriteTx paths
	//    (MCPAdd, CorrectAtom, SuspendProcedure) — EVERY ONE MUST use InTx methods only.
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

	if got := checker.nonTxCalls.Load(); got != 0 {
		t.Fatalf("expected 0 non-tx access checker calls, got %d", got)
	}
	if got := checker.inTxCalls.Load(); got == 0 {
		t.Fatalf("expected >0 in-tx access checker calls, got 0")
	}

	// 2. Concurrent burst (>4-reader pool cap): 12 goroutines calling ReadProposalReview &
	//    ReadCreationScope while WriteTx paths + QuiesceForBackup contend on fence.Lock().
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
	if got := checker.nonTxCalls.Load(); got != 0 {
		t.Fatalf("expected 0 non-tx calls after concurrent burst, got %d", got)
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

	// 1. Global Atom & Procedure proposals backed by blocked support atoms must NOT be acceptable.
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

	// 2. ReconcileSupportContract: expired support moves active_stable Global proc -> ProcedureReviewHold.
	expProc, _ := env.submitAndAcceptProcedure(
		env.procDraft(model.GlobalScope(), "Expiring Support Global Proc", "summary", []model.RevisionID{supExp.RevisionID}, obs.String()),
	)
	flipProc, _ := env.submitAndAcceptProcedure(
		env.procDraft(model.GlobalScope(), "Flippable Support Global Proc", "summary", []model.RevisionID{supFlip.RevisionID}, obs.String()),
	)
	var expContractID, flipContractID model.RevisionID
	if err := env.store.WithWriteTx(ctx, func(tx *store.Tx) error {
		// Promote expProc to active_stable to verify active_stable -> review_hold transition.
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

	// Advance clock past supExp.ValidityInterval.ValidUntilUS and reconcile!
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

	// 3. Disable repoFlip -> ReconcileSupportContract marks insufficient, moves active_probationary -> review_hold,
	//    and repeated reconcile while disabled MUST NOT restore to active_probationary!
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

	// 4. Re-enable repoFlip -> ReconcileSupportContract restores flipProc -> active_probationary!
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

func TestNegativeEvidenceReviewAndRevisionScopeACLRedactionAndIdempotency(t *testing.T) {
	env := newRevTestEnv(t)
	ctx := context.Background()
	obs := revTestObs(0xe5)
	nowUS := env.clock.Add(500)

	const (
		repoDis  = model.RepositoryID("repo:01983000-0000-7000-8000-000000000001")
		repoRev  = model.RepositoryID("repo:01983000-0000-7000-8000-000000000002")
		wtDis    = model.WorktreeID("wt:01983000-0000-7000-8000-000000000001")
		wtRev    = model.WorktreeID("wt:01983000-0000-7000-8000-000000000002")
		taskDis  = model.TaskID("task:01983000-0000-7000-8000-000000000011")
		taskGood = model.TaskID("task:01983000-0000-7000-8000-000000000012")
	)

	// Seed a live Global procedure backed by an active repo support atom.
	supAtom, _ := env.submitAndAcceptAtom(
		env.atomDraft(model.AtomKindFact, env.repoScope(), "global-sup", "states", "active support", obs),
	)
	globalProc, _ := env.submitAndAcceptProcedure(
		env.procDraft(model.GlobalScope(), "Live Global Proc", "safe workflow", []model.RevisionID{supAtom.RevisionID}, obs.String()),
	)

	negRepoDis := model.NewProcedureNegativeEvidenceID()
	negWtRev := model.NewProcedureNegativeEvidenceID()
	negTaskDis := model.NewProcedureNegativeEvidenceID()
	negActive := model.NewProcedureNegativeEvidenceID()

	if err := env.store.WithWriteTx(ctx, func(tx *store.Tx) error {
		if err := tx.UpsertRepository(store.Repository{
			RepositoryID: repoDis.String(), RepositoryRevision: 1, ObjectFormat: "sha1",
			CommonDirDev: 1, CommonDirIno: 61, CurrentPath: "/neg/dis",
			UserDisabled: true, RecordedAtUS: nowUS, PayloadJSON: `{}`,
		}); err != nil {
			return err
		}
		if err := tx.UpsertRepository(store.Repository{
			RepositoryID: repoRev.String(), RepositoryRevision: 1, ObjectFormat: "sha1",
			CommonDirDev: 1, CommonDirIno: 62, CurrentPath: "/neg/rev",
			TrustRevoked: true, RecordedAtUS: nowUS, PayloadJSON: `{}`,
		}); err != nil {
			return err
		}
		pDis, pRev := "/neg/dis", "/neg/rev"
		if err := tx.UpsertWorktree(store.Worktree{
			WorktreeID: wtDis.String(), WorktreeRevision: 1, IsCurrent: true,
			RepositoryID: repoDis.String(), Kind: "main", Lifecycle: "active",
			CurrentPath: &pDis, RecordedAtUS: nowUS, PayloadJSON: `{}`,
		}); err != nil {
			return err
		}
		if err := tx.UpsertWorktree(store.Worktree{
			WorktreeID: wtRev.String(), WorktreeRevision: 1, IsCurrent: true,
			RepositoryID: repoRev.String(), Kind: "main", Lifecycle: "active",
			CurrentPath: &pRev, RecordedAtUS: nowUS, PayloadJSON: `{}`,
		}); err != nil {
			return err
		}
		for _, tid := range []model.TaskID{taskDis, taskGood} {
			if err := tx.UpsertTask(store.Task{
				RevisionID: model.NewRevisionID().String(), TaskID: tid.String(), IsCurrent: true,
				Lifecycle: "active", CanonicalGoal: "goal-" + tid.String(), CreatedAtUS: nowUS,
				OccurredAtUS: nowUS, IngestedAtUS: nowUS, PayloadJSON: `{}`,
			}); err != nil {
				return err
			}
		}
		rDisStr, tDisStr := repoDis.String(), taskDis.String()
		rActStr, tGoodStr := env.repoID.String(), taskGood.String()
		if err := tx.UpsertWorkstream(store.Workstream{
			RevisionID: model.NewRevisionID().String(), WorkstreamID: model.NewWorkstreamID().String(),
			IsCurrent: true, TaskID: tDisStr, RepositoryID: &rDisStr, Status: "active", PayloadJSON: `{}`,
		}); err != nil {
			return err
		}
		if err := tx.UpsertWorkstream(store.Workstream{
			RevisionID: model.NewRevisionID().String(), WorkstreamID: model.NewWorkstreamID().String(),
			IsCurrent: true, TaskID: tGoodStr, RepositoryID: &rActStr, Status: "active", PayloadJSON: `{}`,
		}); err != nil {
			return err
		}

		wRevStr := wtRev.String()
		rows := []store.ProcedureNegativeEvidence{
			// 1. Blocked via repository_id (task is active/good, procedure is Global)
			{
				NegativeEvidenceID: negRepoDis.String(), ProcedureRevisionID: globalProc.Revision.RevisionID.String(),
				TaskID: tGoodStr, RepositoryID: &rDisStr, Level: "suspected", ReviewStatus: "pending", PayloadJSON: `{}`,
			},
			// 2. Blocked via worktree_id only (repository_id=NULL, task is active/good, procedure is Global)
			{
				NegativeEvidenceID: negWtRev.String(), ProcedureRevisionID: globalProc.Revision.RevisionID.String(),
				TaskID: tGoodStr, WorktreeID: &wRevStr, Level: "suspected", ReviewStatus: "pending", PayloadJSON: `{}`,
			},
			// 3. Blocked via task_id closure (repository_id=NULL, worktree_id=NULL, procedure is Global)
			{
				NegativeEvidenceID: negTaskDis.String(), ProcedureRevisionID: globalProc.Revision.RevisionID.String(),
				TaskID: tDisStr, Level: "suspected", ReviewStatus: "pending", PayloadJSON: `{}`,
			},
			// 4. Accessible negative evidence on the active repo/task
			{
				NegativeEvidenceID: negActive.String(), ProcedureRevisionID: globalProc.Revision.RevisionID.String(),
				TaskID: tGoodStr, RepositoryID: &rActStr, Level: "suspected", ReviewStatus: "pending", PayloadJSON: `{}`,
			},
		}
		for _, row := range rows {
			if err := tx.UpsertProcedureNegativeEvidence(row); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		t.Fatalf("seed negative evidence fixtures: %v", err)
	}

	// 1. ReviewNegativeEvidence (ConfirmHarm & DismissAttribution) MUST fail closed on blocked repo/worktree/task
	//    and MUST NOT suspend the live Global procedure!
	for _, negID := range []model.ProcedureNegativeEvidenceID{negRepoDis, negWtRev, negTaskDis} {
		for _, dec := range []NegativeReviewDecision{NegativeDecisionConfirmHarm, NegativeDecisionDismissAttribution} {
			res, err := env.svc.ReviewNegativeEvidence(ctx, NegativeReviewReq{
				RequestID:          model.NewRequestID(),
				NegativeEvidenceID: negID,
				Decision:           dec,
			})
			if err != nil || res.Status != ReviewStatusUnavailable {
				t.Fatalf("ReviewNegativeEvidence(%s, %s) must fail closed, got %+v err=%v", negID, dec, res, err)
			}
		}
	}
	if err := env.store.WithReadTx(ctx, func(rx *store.ReadTx) error {
		cur, err := revGetCurrentProcedure(rx, globalProc.Revision.ProcedureID)
		if err != nil {
			return err
		}
		if cur.PublicationState != model.ProcedureActiveProbationary {
			t.Fatalf("live Global proc must NOT be suspended by blocked evidence, got %s", cur.PublicationState)
		}
		return nil
	}); err != nil {
		t.Fatalf("verify Global proc still active: %v", err)
	}

	// 2. RecordNegativeRevision MUST fail closed on blocked negative evidence (repo/worktree/task)
	//    AND when custom draft.Scope targets a blocked repo!
	cleanCustomDraft := env.procDraft(
		model.GlobalScope(), "Updated Global Proc", "improved steps",
		[]model.RevisionID{supAtom.RevisionID}, obs.String(),
	)
	for _, negID := range []model.ProcedureNegativeEvidenceID{negRepoDis, negWtRev, negTaskDis} {
		res, err := env.svc.RecordNegativeRevision(ctx, NegativeRevisionReq{
			RequestID:          model.NewRequestID(),
			NegativeEvidenceID: negID,
			Draft:              cleanCustomDraft,
		})
		if err != nil || res.Status != ReviewStatusUnavailable {
			t.Fatalf("RecordNegativeRevision(%s) must fail closed, got %+v err=%v", negID, res, err)
		}
	}
	blockedScopeDraft := env.procDraft(model.RepositoryScope(repoDis), "Blocked Scope Draft", "summary", nil, obs.String())
	resBlockedDraft, err := env.svc.RecordNegativeRevision(ctx, NegativeRevisionReq{
		RequestID:          model.NewRequestID(),
		NegativeEvidenceID: negActive,
		Draft:              blockedScopeDraft,
	})
	if err != nil || resBlockedDraft.Status != ReviewStatusUnavailable {
		t.Fatalf("RecordNegativeRevision(blocked draft scope) must fail closed, got %+v err=%v", resBlockedDraft, err)
	}

	// 3. RecordNegativeRevision with custom draft containing raw S04 secret MUST redact before persisting
	//    and MUST NOT mutate caller's Draft slices!
	const rawSecret = "sk-1234567890abcdef1234567890abcdef12345678"
	secretDraft := env.procDraft(
		model.GlobalScope(),
		"Fix auth token handling",
		"Use api_key="+rawSecret+" safely",
		[]model.RevisionID{supAtom.RevisionID},
		obs.String(),
	)
	secretDraft.Actions.Stages = codec.NonNilSlice[string]{"export api_key=" + rawSecret}
	origStage := secretDraft.Actions.Stages[0]

	reqID := model.NewRequestID()
	secRes, err := env.svc.RecordNegativeRevision(ctx, NegativeRevisionReq{
		RequestID:          reqID,
		NegativeEvidenceID: negActive,
		Draft:              secretDraft,
	})
	if err != nil || secRes.Status != ReviewStatusApplied {
		t.Fatalf("RecordNegativeRevision(secret draft) failed: %+v err=%v", secRes, err)
	}
	if secretDraft.Actions.Stages[0] != origStage {
		t.Fatalf("RecordNegativeRevision mutated caller draft slice in place")
	}
	if err := env.store.WithReadTx(ctx, func(rx *store.ReadTx) error {
		payloadJSON, err := govQueryRow(rx.Conn(), `
			SELECT payload_json FROM proposals WHERE proposal_revision_id = ?
		`, func(stmt *sqlite3.Stmt) (string, error) {
			return stmt.ColumnText(0), nil
		}, secRes.CurrentRevisionRef)
		if err != nil {
			return err
		}
		if strings.Contains(payloadJSON, rawSecret) {
			t.Fatalf("S04 leak: raw secret persisted verbatim in proposals.payload_json: %s", payloadJSON)
		}
		return nil
	}); err != nil {
		t.Fatalf("inspect proposal payload for S04 redaction: %v", err)
	}

	// 4. RecordNegativeRevision idempotency:
	//    - exact replay (same RequestID + same Draft) -> ReviewStatusNoDelta
	//    - same RequestID + DIFFERENT Draft -> ReviewStatusConflict ("idempotency_conflict")
	//    - same RequestID + flipped UseCurrentDraft -> ReviewStatusConflict ("idempotency_conflict")
	replaySame, err := env.svc.RecordNegativeRevision(ctx, NegativeRevisionReq{
		RequestID:          reqID,
		NegativeEvidenceID: negActive,
		Draft:              secretDraft,
	})
	if err != nil || replaySame.Status != ReviewStatusNoDelta || replaySame.CurrentRevisionRef != secRes.CurrentRevisionRef {
		t.Fatalf("exact replay must return NoDelta with same ref, got %+v err=%v", replaySame, err)
	}

	differentDraft := cleanCustomDraft
	differentDraft.Title = "Completely Different Title"
	replayDiff, err := env.svc.RecordNegativeRevision(ctx, NegativeRevisionReq{
		RequestID:          reqID,
		NegativeEvidenceID: negActive,
		Draft:              differentDraft,
	})
	if err != nil || replayDiff.Status != ReviewStatusConflict || replayDiff.Reason != "idempotency_conflict" {
		t.Fatalf("same RequestID with different Draft must return Conflict(idempotency_conflict), got %+v err=%v", replayDiff, err)
	}

	replayFlipped, err := env.svc.RecordNegativeRevision(ctx, NegativeRevisionReq{
		RequestID:          reqID,
		NegativeEvidenceID: negActive,
		UseCurrentDraft:    true,
	})
	if err != nil || replayFlipped.Status != ReviewStatusConflict || replayFlipped.Reason != "idempotency_conflict" {
		t.Fatalf("same RequestID with flipped UseCurrentDraft must return Conflict(idempotency_conflict), got %+v err=%v", replayFlipped, err)
	}
}

func TestUnifiedNegativeReviewCanonicalSchemaAndHoldLift(t *testing.T) {
	env := newRevTestEnv(t)
	ctx := context.Background()
	obs := revTestObs(0xf3)
	procSvc := procedure.NewService(env.store, procedure.WithClock(func() int64 { return env.clock.Load() }))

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

	assertCanonicalLatestReview := func(
		negID model.ProcedureNegativeEvidenceID,
		wantRevID string,
		wantPredID *model.RevisionID,
		wantGen uint32,
		wantStatus model.ProcedureNegativeReviewStatus,
		wantReason string,
	) procedure.ProcedureNegativeReviewEvent {
		t.Helper()
		var rawJSON string
		if err := env.store.WithReadTx(ctx, func(rx *store.ReadTx) error {
			s, err := govQueryRow(rx.Conn(), `
				SELECT COALESCE(latest_review_json, '') FROM procedure_negative_evidence WHERE negative_evidence_id = ?
			`, func(stmt *sqlite3.Stmt) (string, error) {
				return stmt.ColumnText(0), nil
			}, negID.String())
			rawJSON = s
			return err
		}); err != nil {
			t.Fatalf("query latest_review_json: %v", err)
		}
		var ev procedure.ProcedureNegativeReviewEvent
		if err := codec.UnmarshalStrict([]byte(rawJSON), &ev); err != nil {
			t.Fatalf("latest_review_json must strictly decode as canonical ProcedureNegativeReviewEvent: %v (raw=%s)", err, rawJSON)
		}
		if ev.ReviewEventID.String() != wantRevID ||
			ev.NegativeEvidenceID != negID ||
			ev.ReviewGeneration != wantGen ||
			ev.Status != wantStatus ||
			ev.Reason != wantReason ||
			len(ev.EvidenceRefs) == 0 ||
			ev.CreatedAtUS <= 0 {
			t.Fatalf("canonical review mismatch: got=%+v wantRev=%s wantGen=%d wantStatus=%s wantReason=%s",
				ev, wantRevID, wantGen, wantStatus, wantReason)
		}
		if wantPredID == nil && ev.PredecessorReviewEventID != nil {
			t.Fatalf("expected nil predecessor, got %s", *ev.PredecessorReviewEventID)
		}
		if wantPredID != nil && (ev.PredecessorReviewEventID == nil || *ev.PredecessorReviewEventID != *wantPredID) {
			t.Fatalf("expected predecessor %s, got %v", *wantPredID, ev.PredecessorReviewEventID)
		}
		return ev
	}

	assertProcLifecycle := func(procID model.ProcedureID, procRevID model.RevisionID, wantPub model.ProcedurePublicationState, wantLC string) {
		t.Helper()
		if err := env.store.WithReadTx(ctx, func(rx *store.ReadTx) error {
			cur, err := revGetCurrentProcedure(rx, procID)
			if err != nil {
				return err
			}
			if cur.PublicationState != wantPub {
				t.Fatalf("procedure %s state=%s, want %s", procID, cur.PublicationState, wantPub)
			}
			doc, err := rx.GetSearchDoc(procRevID.String())
			if err != nil {
				return err
			}
			if doc.Lifecycle == nil || *doc.Lifecycle != wantLC {
				t.Fatalf("search_docs lifecycle=%v, want %q", doc.Lifecycle, wantLC)
			}
			return nil
		}); err != nil {
			t.Fatal(err)
		}
	}

	seedTrackedFailure := func(
		procRev model.ProcedureRevision,
		verStatus model.CheckpointVerifierState,
		resStatus procedure.VerifierStatus,
		failSig *string,
		outcomeSupported model.ProcedureTruth,
	) (model.AttemptID, model.ProcedureUsageID, model.RevisionID, model.ResultEvidenceID) {
		t.Helper()
		nowUS := env.clock.Add(50)
		taskID := model.NewTaskID()
		wsID := model.NewWorkstreamID()
		epID := model.NewWorkEpisodeID()
		epRevID := model.NewRevisionID()
		attID := model.NewAttemptID()
		resID := model.NewResultEvidenceID()
		resRevID := model.NewRevisionID()
		usageID := model.NewProcedureUsageID()
		usageRevID := model.NewRevisionID()
		rStr, wStr := env.repoID.String(), env.wtID.String()

		procRevStr := procRev.RevisionID.String()
		taskRec := procedure.TaskRecord{
			TaskID: taskID, RevisionID: model.NewRevisionID(), Lifecycle: procedure.TaskLifecycleActive,
			RequestRootRefs: []string{"root:" + taskID.String()},
		}
		taskRaw, _ := json.Marshal(taskRec)
		attRec := procedure.AttemptRecord{
			AttemptID: attID, RevisionID: model.NewRevisionID(), TaskID: taskID, WorkstreamID: wsID,
			EpisodeID: &epID, Verification: verStatus, ExecutionStatus: procedure.ExecCompleted,
			AdoptionStatus:         procedure.AdoptionSelected,
			LifecycleStatus:        procedure.AttemptLifecycleClosed,
			FailureSignature:       failSig,
			ParentVerificationRefs: []string{resRevID.String()},
			OutcomeRefs:            []string{resRevID.String()},
			StrategyContract: procedure.StrategyContract{
				SearchPolicyRef:       &procRevStr,
				AcceptanceBoundaryRef: "boundary:test",
				ExpectedEffect:        "pass tests",
			},
		}
		if verStatus == model.VerifierFailed {
			attRec.ExecutionStatus = procedure.ExecFailed
		}
		attRaw, _ := json.Marshal(attRec)
		resRec := procedure.ResultEvidenceRecord{
			ResultEvidenceID: resID, RevisionID: resRevID, AttemptID: attID,
			Completeness: model.CaptureCompletenessComplete, ResultScope: procedure.ResultScopeComplete,
			VerifierReceipt: &procedure.VerifierReceipt{Status: resStatus},
			CreatedAtUS:     nowUS,
		}
		resRaw, _ := json.Marshal(resRec)

		var uRepo *model.RepositoryID
		var uWt *model.WorktreeID
		if procRev.Draft.Scope.Kind != model.ScopeGlobal {
			uRepo, uWt = &env.repoID, &env.wtID
		}
		usage := model.ProcedureUsageRevision{
			ProcedureUsageID:          usageID,
			UsageRevisionID:           usageRevID,
			RevisionGeneration:        1,
			ProcedureRevisionID:       procRev.RevisionID,
			TaskID:                    taskID,
			WorkstreamID:              wsID,
			ExposureEpisodeRevisionID: epRevID,
			DecisionBoundaryRef:       "boundary:test",
			RouteDecision:             model.RouteDecisionApply,
			Stage:                     model.UsageStageOutcome,
			AttemptIDs:                codec.NonNilSlice[model.AttemptID]{attID},
			ActionEpisodeRevisionIDs:  codec.NonNilSlice[model.RevisionID]{epRevID},
			VerificationEpisodeRevIDs: codec.NonNilSlice[model.RevisionID]{epRevID},
			ActionOperationRefs:       codec.NonNilSlice[model.OperationID]{model.NewOperationID()},
			VerificationOperationRefs: codec.NonNilSlice[model.OperationID]{model.NewOperationID()},
			WorkBindingRevisionRefs:   codec.NonNilSlice[model.WorkBindingRevisionID]{model.NewWorkBindingRevisionID()},
			ScopeEffectRefs:           codec.NonNilSlice[model.ScopeEffectID]{model.NewScopeEffectID()},
			CorrelationState:          model.ProcCorrelationResolved,
			Eligible:                  model.ProcTruthTrue,
			ActionAligned:             model.ProcTruthTrue,
			VerifierAligned:           model.ProcTruthTrue,
			OutcomeSupported:          outcomeSupported,
			LocalContext: model.ProcedureLocalContext{
				RepositoryID: uRepo,
				WorktreeID:   uWt,
				Phase:        model.UsagePhaseInProgress,
			},
			EvidenceRefs:    codec.NonNilSlice[string]{resRevID.String()},
			SourceWatermark: 1,
			CreatedAtUS:     nowUS,
		}
		usageRaw, _ := json.Marshal(usage)

		if err := env.store.WithWriteTx(ctx, func(tx *store.Tx) error {
			if err := tx.UpsertTask(store.Task{
				RevisionID: taskRec.RevisionID.String(), TaskID: taskID.String(), IsCurrent: true,
				Lifecycle: "open", CreatedAtUS: nowUS, OccurredAtUS: nowUS, IngestedAtUS: nowUS, PayloadJSON: string(taskRaw),
			}); err != nil {
				return err
			}
			if err := tx.UpsertWorkAttempt(store.WorkAttempt{
				RevisionID: attRec.RevisionID.String(), AttemptID: attID.String(), IsCurrent: true,
				TaskID: taskID.String(), WorkstreamID: wsID.String(), LifecycleStatus: "closed",
				PayloadJSON: string(attRaw),
			}); err != nil {
				return err
			}
			if err := tx.UpsertProcedureUsage(store.ProcedureUsage{
				UsageRevisionID: usageRevID.String(), ProcedureUsageID: usageID.String(),
				ProcedureRevisionID: procRev.RevisionID.String(), IsCurrent: true,
				TaskID: taskID.String(), WorkstreamID: wsID.String(),
				RepositoryID: &rStr, WorktreeID: &wStr,
				OutcomeSupported: string(outcomeSupported), PayloadJSON: string(usageRaw),
			}); err != nil {
				return err
			}
			return tx.UpsertResultEvidence(store.ResultEvidence{
				RevisionID: resRevID.String(), ResultEvidenceID: resID.String(),
				IsCurrent: true, AttemptID: attID.String(), Completeness: "complete",
				CreatedAtUS: nowUS, PayloadJSON: string(resRaw),
			})
		}); err != nil {
			t.Fatalf("seedTrackedFailure: %v", err)
		}
		return attID, usageID, resRevID, resID
	}

	seedReplayResult := func(
		attID model.AttemptID,
		resID model.ResultEvidenceID,
		st procedure.VerifierStatus,
		fail *model.ResultFailure,
	) model.RevisionID {
		t.Helper()
		nowUS := env.clock.Add(50)
		revID := model.NewRevisionID()
		rec := procedure.ResultEvidenceRecord{
			ResultEvidenceID: resID, RevisionID: revID, AttemptID: attID,
			Completeness: model.CaptureCompletenessComplete, ResultScope: procedure.ResultScopeComplete,
			VerifierReceipt: &procedure.VerifierReceipt{Status: st},
			Failure:         fail, CreatedAtUS: nowUS,
		}
		raw, _ := json.Marshal(rec)
		if err := env.store.WithWriteTx(ctx, func(tx *store.Tx) error {
			return tx.UpsertResultEvidence(store.ResultEvidence{
				RevisionID: revID.String(), ResultEvidenceID: resID.String(),
				IsCurrent: true, AttemptID: attID.String(), Completeness: "complete",
				CreatedAtUS: nowUS, PayloadJSON: string(raw),
			})
		}); err != nil {
			t.Fatalf("seedReplayResult: %v", err)
		}
		return revID
	}

	// --- Case 1: Telemetry-backed unbounded SuspectedHarm -> ReviewHold, unified WebUI adjudication ---
	procA, _ := env.submitAndAcceptProcedure(env.procDraft(env.repoScope(), "Unified Hold Proc", "Tests ReviewHold lift", nil, obs.String()))
	sigA := "err_unbounded_a"
	attA, usageA, resFailA, resIDA := seedTrackedFailure(
		procA.Revision, model.VerifierFailed, procedure.VerifierStatusFailed, &sigA, model.ProcTruthFalse,
	)
	negAOut, err := procSvc.RecordNegative(ctx, procedure.RecordNegativeRequest{
		ProcedureUsageID: usageA, SessionID: "sess-uni-a", ResultRevisionIDs: []model.RevisionID{resFailA}, NowUS: env.clock.Add(50),
	})
	if err != nil || negAOut.Negative == nil || negAOut.StateEvent == nil || negAOut.StateEvent.ToState != model.ProcedureReviewHold {
		t.Fatalf("RecordNegative A: err=%v out=%+v", err, negAOut)
	}
	negAID := negAOut.Negative.NegativeEvidenceID
	negAGen1 := negAOut.Review.ReviewEventID

	// Without replay proof: DismissAttribution & ConfirmHarm fail closed without advancing frontier.
	fBeforeProof := curFrontier()
	for _, dec := range []NegativeReviewDecision{NegativeDecisionDismissAttribution, NegativeDecisionConfirmHarm} {
		res, err := env.svc.ReviewNegativeEvidence(ctx, NegativeReviewReq{
			RequestID:                model.NewRequestID(),
			ExpectedFrontier:         fBeforeProof,
			NegativeEvidenceID:       negAID,
			ExpectedReviewRevisionID: negAGen1,
			Decision:                 dec,
		})
		if err != nil || res.Status != ReviewStatusUnavailable || res.Reason != "negative_review_proof_unavailable" {
			t.Fatalf("expected proof unavailable for %s before replay, got res=%+v err=%v", dec, res, err)
		}
		if got := curFrontier(); got != fBeforeProof {
			t.Fatalf("failed-closed %s advanced frontier: %d != %d", dec, got, fBeforeProof)
		}
	}

	// RequestRevision (RecordNegativeRevision UseCurrentDraft) does NOT require replay proof and attaches result+negative refs.
	revReqRes, err := env.svc.RecordNegativeRevision(ctx, NegativeRevisionReq{
		RequestID:                model.NewRequestID(),
		ExpectedFrontier:         fBeforeProof,
		NegativeEvidenceID:       negAID,
		ExpectedReviewRevisionID: negAGen1,
		UseCurrentDraft:          true,
	})
	if err != nil || revReqRes.Status != ReviewStatusApplied {
		t.Fatalf("RecordNegativeRevision without replay failed: res=%+v err=%v", revReqRes, err)
	}
	if err := env.store.WithReadTx(ctx, func(rx *store.ReadTx) error {
		propRevID, _ := model.ParseRevisionID(revReqRes.CurrentRevisionRef)
		prop, _, _, err := revGetProposalByRevision(rx, propRevID)
		if err != nil {
			return err
		}
		if !slices.Contains(prop.EvidenceRefs, negAID.String()) ||
			!slices.Contains(prop.EvidenceRefs, resIDA.String()) ||
			!slices.Contains(prop.SourceCohortRefs, resIDA.String()) {
			t.Fatalf("expected proposal refs to include negID=%s and resID=%s, got ev=%v cohort=%v",
				negAID, resIDA, prop.EvidenceRefs, prop.SourceCohortRefs)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}

	// Mixed replay (Passed + DeterministicReparseMismatch) -> still fails closed!
	replayPassID := model.NewResultEvidenceID()
	replayMismatchID := model.NewResultEvidenceID()
	replayPassRev := seedReplayResult(attA, replayPassID, procedure.VerifierStatusPassed, nil)
	seedReplayResult(attA, replayMismatchID, procedure.VerifierStatusFailed, &model.ResultFailure{
		Kind: model.ResultFailureVerifier, Code: string(model.VerifierFailureDeterministicReparseMismatch),
	})
	fMixed := curFrontier()
	mixedRes, err := env.svc.ReviewNegativeEvidence(ctx, NegativeReviewReq{
		RequestID:                model.NewRequestID(),
		ExpectedFrontier:         fMixed,
		NegativeEvidenceID:       negAID,
		ExpectedReviewRevisionID: negAGen1,
		Decision:                 NegativeDecisionDismissAttribution,
	})
	if err != nil || mixedRes.Status != ReviewStatusUnavailable || mixedRes.Reason != "negative_review_proof_unavailable" {
		t.Fatalf("mixed replay must fail closed, got res=%+v err=%v", mixedRes, err)
	}

	// Supersede mismatch with Passed -> uniform Passed replay -> DismissAttribution lifts ReviewHold -> ActiveProbationary!
	replayPass2Rev := seedReplayResult(attA, replayMismatchID, procedure.VerifierStatusPassed, nil)
	fUniformPass := curFrontier()
	dismissRes, err := env.svc.ReviewNegativeEvidence(ctx, NegativeReviewReq{
		RequestID:                model.NewRequestID(),
		ExpectedFrontier:         fUniformPass,
		NegativeEvidenceID:       negAID,
		ExpectedReviewRevisionID: negAGen1,
		Decision:                 NegativeDecisionDismissAttribution,
	})
	if err != nil || dismissRes.Status != ReviewStatusApplied {
		t.Fatalf("DismissAttribution with uniform passed replay failed: res=%+v err=%v", dismissRes, err)
	}
	evA := assertCanonicalLatestReview(negAID, dismissRes.CurrentRevisionRef, &negAGen1, 2, model.ProcNegReviewDismissed, "dismiss_attribution")
	if !slices.Contains(evA.EvidenceRefs, replayPassRev.String()) || !slices.Contains(evA.EvidenceRefs, replayPass2Rev.String()) {
		t.Fatalf("expected replay proof refs in canonical review event, got %v", evA.EvidenceRefs)
	}
	assertProcLifecycle(procA.Revision.ProcedureID, procA.Revision.RevisionID, model.ProcedureActiveProbationary, "active")

	// procedure.Service.SelectNegativeReview reads the exact review event written via governance!
	selAfter, err := procSvc.SelectNegativeReview(ctx, negAID)
	if err != nil || selAfter.ReviewRevisionID.String() != dismissRes.CurrentRevisionRef ||
		selAfter.ReviewStatus != model.ProcNegReviewDismissed || len(selAfter.AvailableDecisions) != 0 {
		t.Fatalf("SelectNegativeReview after governance write mismatch: sel=%+v err=%v", selAfter, err)
	}

	// --- Case 2: Multiple unbounded harms block ReviewHold lift until resolved; ConfirmHarm suspends ---
	procB, _ := env.submitAndAcceptProcedure(env.procDraft(env.repoScope(), "Two Harms Proc", "Holds until all cleared", nil, obs.String()))
	sigB1, sigB2 := "err_b1", "err_b2"
	attB1, usageB1, resB1, _ := seedTrackedFailure(procB.Revision, model.VerifierFailed, procedure.VerifierStatusFailed, &sigB1, model.ProcTruthFalse)
	attB2, usageB2, resB2, _ := seedTrackedFailure(procB.Revision, model.VerifierFailed, procedure.VerifierStatusFailed, &sigB2, model.ProcTruthFalse)
	negB1, err := procSvc.RecordNegative(ctx, procedure.RecordNegativeRequest{
		ProcedureUsageID: usageB1, SessionID: "sess-b1", ResultRevisionIDs: []model.RevisionID{resB1}, NowUS: env.clock.Add(50),
	})
	if err != nil || negB1.StateEvent == nil || negB1.StateEvent.ToState != model.ProcedureReviewHold {
		t.Fatalf("RecordNegative B1: err=%v out=%+v", err, negB1)
	}
	negB2, err := procSvc.RecordNegative(ctx, procedure.RecordNegativeRequest{
		ProcedureUsageID: usageB2, SessionID: "sess-b2", ResultRevisionIDs: []model.RevisionID{resB2}, NowUS: env.clock.Add(50),
	})
	if err != nil || negB2.Negative == nil {
		t.Fatalf("RecordNegative B2: err=%v out=%+v", err, negB2)
	}

	// Dismiss B1 with passed replay -> procB MUST stay in ReviewHold because B2 is still unresolved!
	seedReplayResult(attB1, model.NewResultEvidenceID(), procedure.VerifierStatusPassed, nil)
	b1Res, err := env.svc.ReviewNegativeEvidence(ctx, NegativeReviewReq{
		RequestID:                model.NewRequestID(),
		ExpectedFrontier:         curFrontier(),
		NegativeEvidenceID:       negB1.Negative.NegativeEvidenceID,
		ExpectedReviewRevisionID: negB1.Review.ReviewEventID,
		Decision:                 NegativeDecisionDismissAttribution,
	})
	if err != nil || b1Res.Status != ReviewStatusApplied {
		t.Fatalf("dismiss B1 failed: res=%+v err=%v", b1Res, err)
	}
	assertProcLifecycle(procB.Revision.ProcedureID, procB.Revision.RevisionID, model.ProcedureReviewHold, "active")

	// ConfirmHarm on B2 with uniform DeterministicReparseMismatch -> Suspended(ConfirmedHarm) + terminal search_doc!
	seedReplayResult(attB2, model.NewResultEvidenceID(), procedure.VerifierStatusFailed, &model.ResultFailure{
		Kind: model.ResultFailureVerifier, Code: string(model.VerifierFailureDeterministicReparseMismatch),
	})
	b2Res, err := env.svc.ReviewNegativeEvidence(ctx, NegativeReviewReq{
		RequestID:                model.NewRequestID(),
		ExpectedFrontier:         curFrontier(),
		NegativeEvidenceID:       negB2.Negative.NegativeEvidenceID,
		ExpectedReviewRevisionID: negB2.Review.ReviewEventID,
		Decision:                 NegativeDecisionConfirmHarm,
	})
	if err != nil || b2Res.Status != ReviewStatusApplied {
		t.Fatalf("confirm B2 failed: res=%+v err=%v", b2Res, err)
	}
	assertCanonicalLatestReview(
		negB2.Negative.NegativeEvidenceID, b2Res.CurrentRevisionRef,
		&negB2.Review.ReviewEventID, 2, model.ProcNegReviewUpheld, "confirm_harm",
	)
	assertProcLifecycle(procB.Revision.ProcedureID, procB.Revision.RevisionID, model.ProcedureSuspended, "terminal")

	// --- Case 3: Global procedure in ReviewHold is NOT lifted unilaterally on DismissAttribution ---
	supAtom, _ := env.submitAndAcceptAtom(env.atomDraft(model.AtomKindFact, env.repoScope(), "global-sup", "states", "support", obs))
	procG, _ := env.submitAndAcceptProcedure(
		env.procDraft(model.GlobalScope(), "Global Hold Proc", "Global stays held", []model.RevisionID{supAtom.RevisionID}, obs.String()),
	)
	sigG := "err_global"
	attG, usageG, resG, _ := seedTrackedFailure(procG.Revision, model.VerifierFailed, procedure.VerifierStatusFailed, &sigG, model.ProcTruthFalse)
	negG, err := procSvc.RecordNegative(ctx, procedure.RecordNegativeRequest{
		ProcedureUsageID: usageG, SessionID: "sess-g", ResultRevisionIDs: []model.RevisionID{resG}, NowUS: env.clock.Add(50),
	})
	if err != nil || negG.StateEvent == nil || negG.StateEvent.ToState != model.ProcedureReviewHold {
		t.Fatalf("RecordNegative G: err=%v out=%+v", err, negG)
	}
	seedReplayResult(attG, model.NewResultEvidenceID(), procedure.VerifierStatusPassed, nil)
	gRes, err := env.svc.ReviewNegativeEvidence(ctx, NegativeReviewReq{
		RequestID:                model.NewRequestID(),
		ExpectedFrontier:         curFrontier(),
		NegativeEvidenceID:       negG.Negative.NegativeEvidenceID,
		ExpectedReviewRevisionID: negG.Review.ReviewEventID,
		Decision:                 NegativeDecisionDismissAttribution,
	})
	if err != nil || gRes.Status != ReviewStatusApplied {
		t.Fatalf("dismiss G failed: res=%+v err=%v", gRes, err)
	}
	assertProcLifecycle(procG.Revision.ProcedureID, procG.Revision.RevisionID, model.ProcedureReviewHold, "active")

	// --- Case 4: Telemetry-backed Ineffective -> ResolveAsIneffective succeeds WITHOUT post-negative replay ---
	procI, _ := env.submitAndAcceptProcedure(env.procDraft(env.repoScope(), "Ineffective Proc", "Resolve without replay", nil, obs.String()))
	_, usageI, resI, _ := seedTrackedFailure(procI.Revision, model.VerifierPassed, procedure.VerifierStatusPassed, nil, model.ProcTruthFalse)
	negI, err := procSvc.RecordNegative(ctx, procedure.RecordNegativeRequest{
		ProcedureUsageID: usageI, SessionID: "sess-i", ResultRevisionIDs: []model.RevisionID{resI}, NowUS: env.clock.Add(50),
	})
	if err != nil || negI.Negative == nil || negI.Negative.Level != model.ProcNegativeIneffective {
		t.Fatalf("RecordNegative I: err=%v out=%+v", err, negI)
	}
	iRes, err := env.svc.ReviewNegativeEvidence(ctx, NegativeReviewReq{
		RequestID:                model.NewRequestID(),
		ExpectedFrontier:         curFrontier(),
		NegativeEvidenceID:       negI.Negative.NegativeEvidenceID,
		ExpectedReviewRevisionID: negI.Review.ReviewEventID,
		Decision:                 NegativeDecisionResolveAsIneffective,
	})
	if err != nil || iRes.Status != ReviewStatusApplied {
		t.Fatalf("ResolveAsIneffective failed: res=%+v err=%v", iRes, err)
	}
	assertCanonicalLatestReview(
		negI.Negative.NegativeEvidenceID, iRes.CurrentRevisionRef,
		&negI.Review.ReviewEventID, 2, model.ProcNegReviewDismissed, "resolve_as_ineffective",
	)
	assertProcLifecycle(procI.Revision.ProcedureID, procI.Revision.RevisionID, model.ProcedureActiveProbationary, "active")

	// --- Case 5: Unlinked direct negative row writes canonical ProcedureNegativeReviewEvent & lifts non-global ReviewHold ---
	procD, _ := env.submitAndAcceptProcedure(env.procDraft(env.repoScope(), "Direct Hold Proc", "Direct fallback lifts hold", nil, obs.String()))
	if _, err := procSvc.TransitionPublicationState(
		ctx, procD.Revision.RevisionID, model.ProcedureReviewHold, model.ProcReasonSuspectedHarm, []string{obs.String()}, env.clock.Add(50),
	); err != nil {
		t.Fatalf("TransitionPublicationState ReviewHold: %v", err)
	}
	negDirectID := model.NewProcedureNegativeEvidenceID()
	directInitRev := model.NewRevisionID()
	directInitRevStr := directInitRev.String()
	if err := env.store.WithWriteTx(ctx, func(tx *store.Tx) error {
		return tx.UpsertProcedureNegativeEvidence(store.ProcedureNegativeEvidence{
			NegativeEvidenceID:  negDirectID.String(),
			ProcedureRevisionID: procD.Revision.RevisionID.String(),
			TaskID:              env.taskID.String(),
			RepositoryID:        opsPtr(env.repoID.String()),
			Level:               string(model.ProcNegativeSuspectedHarm),
			ReviewStatus:        string(model.ProcNegReviewPending),
			LatestReviewID:      &directInitRevStr,
			PayloadJSON:         `{"note":"direct seeded hold"}`,
		})
	}); err != nil {
		t.Fatal(err)
	}
	dirRes, err := env.svc.ReviewNegativeEvidence(ctx, NegativeReviewReq{
		RequestID:                model.NewRequestID(),
		ExpectedFrontier:         curFrontier(),
		NegativeEvidenceID:       negDirectID,
		ExpectedReviewRevisionID: directInitRev,
		Decision:                 NegativeDecisionDismissAttribution,
	})
	if err != nil || dirRes.Status != ReviewStatusApplied {
		t.Fatalf("direct DismissAttribution failed: res=%+v err=%v", dirRes, err)
	}
	assertCanonicalLatestReview(negDirectID, dirRes.CurrentRevisionRef, &directInitRev, 2, model.ProcNegReviewDismissed, "dismiss_attribution")
	assertProcLifecycle(procD.Revision.ProcedureID, procD.Revision.RevisionID, model.ProcedureActiveProbationary, "active")
}
