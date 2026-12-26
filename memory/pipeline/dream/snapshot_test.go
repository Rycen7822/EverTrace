package dream

import (
	"context"
	"testing"
	"time"

	"evertrace/app/ops"
	"evertrace/core/codec"
	"evertrace/core/config"
	"evertrace/core/model"
	"evertrace/edge/ipc"
)

func makeDreamTestProcDraft(scope model.Scope, kind model.ProcedureKind, title, summary, evRef string) model.ProcedureDraft {
	d := makeProcedureDraft(scope, title, summary, []string{title},
		[]string{"Step 1: inspect", "Step 2: verify"}, []string{"go test ./..."}, []string{evRef})
	d.Kind = kind
	d.When.Targets, d.When.Signals = codec.NonNilSlice[string]{}, codec.NonNilSlice[string]{}
	d.ApplicabilityExpr = model.ConstraintEq(model.FieldRevisionActive, model.BoolValue(true))
	d.AvoidExpr = model.ConstraintEq(model.FieldRevisionActive, model.BoolValue(false))
	d.CompletionExpr = model.ConstraintEq(model.FieldRevisionActive, model.BoolValue(false))
	d.Done.Success, d.Done.Abort = codec.NonNilSlice[string]{"Checks pass"}, codec.NonNilSlice[string]{"Precondition fails"}
	return d
}

func TestDreamDeletionGuardsMatchForgetObjectAndReviewService(t *testing.T) {
	h, ctx := newDreamHarness(t), context.Background()
	ts, rs := h.clk.NowUS(), h.repoScope()

	cfg := config.DefaultConfig()
	cfg.Runtime.DataDir = h.st.DataDir()
	eff, err := config.NewEffectiveConfig(cfg)
	if err != nil {
		t.Fatalf("NewEffectiveConfig: %v", err)
	}
	opsSvc, err := ops.NewService(h.st, ops.Options{Config: eff, Clock: func() time.Time { return h.clk.Now() }})
	if err != nil {
		t.Fatalf("NewOpsService: %v", err)
	}

	oOrig, oFresh := newTestObsID("dream-guard-orig"), newTestObsID("dream-guard-fresh")
	atomDraft := makeAtomDraft(model.AtomKindClaim, model.EpistemicUnverified, rs,
		"dream_guard_target", "uses", "Dream guard canonical memory payload.",
		[]model.SourceObservationID{oOrig}, []string{oOrig.String()})
	atom := h.seedActiveAtom(atomDraft, model.AuthorityAgentInferred, ts)
	dreamAtomG, err := model.DeriveAtomDeletionGuards(atom.AtomID, atomDraft.Kind, atomDraft.Value, atomDraft.Scope, []string{oOrig.String()})
	if err != nil {
		t.Fatalf("DeriveAtomDeletionGuards: %v", err)
	}

	procDraft := makeDreamTestProcDraft(rs, model.ProcedureKindWorkflow, "Dream Guard Workflow",
		"Canonical dream workflow summary", oOrig.String())
	procRev := h.seedActiveProcedure(procDraft, model.ProcedureActiveProbationary, ts)

	for _, target := range []model.ObjectDeletionTarget{
		{Kind: model.ProposalTargetAtom, AtomID: atom.AtomID},
		{Kind: model.ProposalTargetProcedure, ProcedureID: procRev.ProcedureID},
	} {
		prev, err := opsSvc.ForgetPreview(ctx, target)
		if err != nil || prev.Status != ops.DeletionPreviewAvailable {
			t.Fatalf("ForgetPreview(%s): prev=%+v err=%v", target.ObjectRef(), prev, err)
		}
		if res, err := opsSvc.ForgetObject(ctx, ops.ForgetObjectRequest{
			RequestID: model.NewRequestID(), ExpectedFrontier: prev.Frontier, Target: target,
			ExpectedRevisionIDs: prev.Preview.ExactRevisionIDs, ExpectedDeletionGeneration: prev.Preview.DeletionGeneration,
		}); err != nil || res.Status != ipc.HumanActionApplied {
			t.Fatalf("ForgetObject(%s): res=%+v err=%v", target.ObjectRef(), res, err)
		}
	}

	wantProcG, err := model.DeriveProcedureDeletionGuards(procRev.ProcedureID, procDraft, []string{oOrig.String()})
	if err != nil {
		t.Fatal(err)
	}
	h.withRepoDB(func(db *repoDB) {
		var foundAtomRow, foundProcRow bool
		for _, del := range db.Deletions {
			if del.TargetKind == "atom" && del.TargetID == atom.AtomID.String() {
				foundAtomRow = true
				if del.SemanticKindHash != dreamAtomG.SemanticKindHash || del.CanonicalPayloadHash != dreamAtomG.CanonicalPayloadHash ||
					del.ScopeIdentityHash != dreamAtomG.ScopeIdentityHash || del.SourceDerivationGuardHash != dreamAtomG.SourceDerivationGuardHash {
					t.Fatalf("stored ForgetObject atom tombstone != model.DeriveAtomDeletionGuards:\n  row=%+v\ndream=%+v", del, dreamAtomG)
				}
			}
			if del.TargetKind == "procedure" && del.TargetID == procRev.ProcedureID.String() {
				foundProcRow = true
				if del.SemanticKindHash != wantProcG.SemanticKindHash || del.CanonicalPayloadHash != wantProcG.CanonicalPayloadHash ||
					del.ScopeIdentityHash != wantProcG.ScopeIdentityHash || del.SourceDerivationGuardHash != wantProcG.SourceDerivationGuardHash {
					t.Fatalf("stored ForgetObject proc tombstone != model.DeriveProcedureDeletionGuards:\n row=%+v\nwant=%+v", del, wantProcG)
				}
			}
		}
		if !foundAtomRow || !foundProcRow {
			t.Fatalf("expected both atom and procedure deletions in repoDB: atom=%v proc=%v", foundAtomRow, foundProcRow)
		}

		atomProp := func(d model.AtomDraft, cohort string) model.RevisionProposal {
			return model.RevisionProposal{
				TargetKind: model.ProposalTargetAtom, Operation: model.ProposalOpCreate,
				Payload: model.ProposalPayload{
					Kind: model.ProposalTargetAtom,
					Atom: &model.AtomProposalPayload{Operation: model.ProposalOpCreate, Draft: &d},
				},
				SourceCohortRefs: codec.NonNilSlice[string]{cohort},
			}
		}
		procProp := func(d model.ProcedureDraft, cohort string) model.RevisionProposal {
			return model.RevisionProposal{
				TargetKind: model.ProposalTargetProcedure, Operation: model.ProposalOpCreate,
				Payload: model.ProposalPayload{
					Kind:      model.ProposalTargetProcedure,
					Procedure: &model.ProcedureProposalPayload{Operation: model.ProposalOpCreate, Draft: &d},
				},
				SourceCohortRefs: codec.NonNilSlice[string]{cohort},
			}
		}

		sameAtom := makeAtomDraft(model.AtomKindClaim, model.EpistemicUnverified, rs,
			"dream_guard_target", "uses", "Dream guard canonical memory payload.",
			[]model.SourceObservationID{oFresh}, []string{oFresh.String()})
		sameAtom.ValidityInterval.ValidFromUS = ts + 10_000

		for _, tc := range []struct {
			name string
			prop model.RevisionProposal
			want deletionAdmissionKind
		}{
			{"atom_exact_payload", atomProp(sameAtom, oFresh.String()), deletionFixedSuppression},
			{"atom_same_cohort", atomProp(makeAtomDraft(model.AtomKindClaim, model.EpistemicUnverified, rs,
				"reworded_target", "uses", "Different text from forgotten source cohort.",
				[]model.SourceObservationID{oOrig}, []string{oOrig.String()}), oOrig.String()), deletionFixedSuppression},
			{"atom_historical_conflict", atomProp(makeAtomDraft(model.AtomKindClaim, model.EpistemicUnverified, rs,
				"unrelated_target", "uses", "Fresh unrelated claim in same kind+scope.",
				[]model.SourceObservationID{oFresh}, []string{oFresh.String()}), oFresh.String()), deletionHistoricalConflict},
			{"atom_different_kind", atomProp(makeAtomDraft(model.AtomKindFact, model.EpistemicUnverified, rs,
				"unrelated_target", "uses", "Fresh fact of different kind.",
				[]model.SourceObservationID{oFresh}, []string{oFresh.String()}), oFresh.String()), deletionClear},
			{"proc_exact_payload", procProp(makeDreamTestProcDraft(rs, model.ProcedureKindWorkflow, "Dream Guard Workflow",
				"Canonical dream workflow summary", oFresh.String()), oFresh.String()), deletionFixedSuppression},
			{"proc_same_cohort", procProp(makeDreamTestProcDraft(rs, model.ProcedureKindWorkflow, "Restated Workflow",
				"Reworded from same source", oOrig.String()), oOrig.String()), deletionFixedSuppression},
			{"proc_historical_conflict", procProp(makeDreamTestProcDraft(rs, model.ProcedureKindWorkflow, "Brand New Workflow",
				"Unrelated workflow in same kind+scope", oFresh.String()), oFresh.String()), deletionHistoricalConflict},
			{"proc_different_kind", procProp(makeDreamTestProcDraft(rs, model.ProcedureKindDiagnostic, "Diag Workflow",
				"Different kind", oFresh.String()), oFresh.String()), deletionClear},
		} {
			if got := classifyProposalDeletion(db, tc.prop); got != tc.want {
				t.Fatalf("%s: got %v want %v", tc.name, got, tc.want)
			}
		}
	})
}

func TestProposalSuppressionKeyDistinction(t *testing.T) {
	revA, revB := model.NewRevisionID(), model.NewRevisionID()
	fpA, fpB, chA, chB := [32]byte{1, 2, 3}, [32]byte{4, 5, 6}, [32]byte{7, 8, 9}, [32]byte{10, 11, 12}

	pCreate := model.RevisionProposal{Fingerprint: fpA, SourceCohortHash: chA}
	pBaseA := model.RevisionProposal{Fingerprint: fpA, SourceCohortHash: chA, BaseRevisionID: &revA}
	for _, tc := range []struct {
		name   string
		a, b   model.RevisionProposal
		wantEq bool
	}{
		{"same_base", pBaseA, model.RevisionProposal{Fingerprint: fpA, SourceCohortHash: chA, BaseRevisionID: &revA}, true},
		{"nil_vs_non_nil_base", pCreate, pBaseA, false},
		{"diff_base", pBaseA, model.RevisionProposal{Fingerprint: fpA, SourceCohortHash: chA, BaseRevisionID: &revB}, false},
		{"diff_fingerprint", pBaseA, model.RevisionProposal{Fingerprint: fpB, SourceCohortHash: chA, BaseRevisionID: &revA}, false},
		{"diff_cohort_hash", pBaseA, model.RevisionProposal{Fingerprint: fpA, SourceCohortHash: chB, BaseRevisionID: &revA}, false},
	} {
		if gotEq := tc.a.SuppressionKey() == tc.b.SuppressionKey(); gotEq != tc.wantEq {
			t.Fatalf("%s: SuppressionKey equality = %v, want %v", tc.name, gotEq, tc.wantEq)
		}
	}
}
