package extract_test

import (
	"context"
	"testing"
	"time"

	"evertrace/app/ops"
	"evertrace/core/codec"
	"evertrace/core/config"
	"evertrace/core/model"
	"evertrace/edge/ipc"
	"evertrace/memory/pipeline/extract"
	"evertrace/storage/store"
)

func makeProcDraftForGuardTest(scope model.Scope, kind model.ProcedureKind, title, summary, evRef string) model.ProcedureDraft {
	return model.ProcedureDraft{
		Scope: scope, Title: title, Summary: summary, Kind: kind,
		When: model.ProcedureWhen{
			Goals: codec.NonNilSlice[string]{title}, Targets: codec.NonNilSlice[string]{},
			Signals: codec.NonNilSlice[string]{}, Stage: "implement",
			Requires: codec.NonNilSlice[string]{}, Excludes: codec.NonNilSlice[string]{},
		},
		ConditionIRVersion: 1,
		ApplicabilityExpr:  model.ConstraintEq(model.FieldRevisionActive, model.BoolValue(true)),
		AvoidExpr:          model.ConstraintEq(model.FieldRevisionActive, model.BoolValue(false)),
		CompletionExpr:     model.ConstraintEq(model.FieldRevisionActive, model.BoolValue(false)),
		Actions: model.ProcedureActions{
			Stages:   codec.NonNilSlice[string]{"Step 1: inspect", "Step 2: verify"},
			Branches: codec.NonNilSlice[model.ProcedureBranch]{}, Avoid: codec.NonNilSlice[string]{},
		},
		Done: model.ProcedureDone{
			Success: codec.NonNilSlice[string]{"Verification succeeds"},
			Abort:   codec.NonNilSlice[string]{"Precondition fails"},
			Verify:  codec.NonNilSlice[string]{"go test ./..."},
		},
		Pitfalls: codec.NonNilSlice[string]{}, EvidenceRefs: codec.NonNilSlice[string]{evRef},
		SupportRevisionRefs: codec.NonNilSlice[model.RevisionID]{},
	}
}

func TestExtractDeletionAdmissionMatchesForgetObjectAndReviewService(t *testing.T) {
	ctx, st := context.Background(), openTestStore(t)
	cfg := config.DefaultConfig()
	cfg.Runtime.DataDir = st.DataDir()
	eff, err := config.NewEffectiveConfig(cfg)
	if err != nil {
		t.Fatalf("NewEffectiveConfig: %v", err)
	}
	now := time.Date(2026, 7, 1, 12, 0, 0, 0, time.UTC)
	opsSvc, err := ops.NewService(st, ops.Options{Config: eff, Clock: func() time.Time { return now }})
	if err != nil {
		t.Fatalf("NewOpsService: %v", err)
	}

	repoID, obsOrig, obsFresh := model.NewRepositoryID(), makeObsID(0xa1), makeObsID(0xa2)
	repoStr, scope := repoID.String(), model.RepositoryScope(repoID)
	procDraft := makeProcDraftForGuardTest(scope, model.ProcedureKindWorkflow, "Extract Guard Proc",
		"Canonical procedure summary", obsOrig.String())
	procRev := model.ProcedureRevision{
		ProcedureID: model.NewProcedureID(), RevisionID: model.NewRevisionID(),
		RevisionGeneration: 1, Draft: procDraft, SourceWatermark: 1, CreatedAtUS: now.UnixMicro(),
	}
	rawProc, err := codec.MarshalCanonical(procRev)
	if err != nil {
		t.Fatal(err)
	}

	var atomModel model.Atom
	if err := st.WithWriteTx(ctx, func(tx *store.Tx) error {
		seedRepoRow(t, tx, repoID, 7, false, false)
		atomModel = seedActiveAtom(t, tx, repoID, model.AtomKindFact, "extract_guard_subj",
			"Extract guard canonical text.", now.UnixMicro(), obsOrig)
		return tx.UpsertProcedure(store.Procedure{
			RevisionID: procRev.RevisionID.String(), ProcedureID: procRev.ProcedureID.String(), IsCurrent: true,
			ScopeKind: string(procRev.Draft.Scope.Kind), RepositoryID: &repoStr,
			PublicationState: string(model.ProcedureActiveProbationary),
			Title:            procRev.Draft.Title, Summary: procRev.Draft.Summary,
			CreatedAtUS: procRev.CreatedAtUS, OccurredAtUS: procRev.CreatedAtUS,
			IngestedAtUS: procRev.CreatedAtUS, PayloadJSON: string(rawProc),
		})
	}); err != nil {
		t.Fatalf("seed atom and procedure: %v", err)
	}

	for _, target := range []model.ObjectDeletionTarget{
		{Kind: model.ProposalTargetAtom, AtomID: atomModel.AtomID},
		{Kind: model.ProposalTargetProcedure, ProcedureID: procRev.ProcedureID},
	} {
		prev, err := opsSvc.ForgetPreview(ctx, target)
		if err != nil || prev.Status != ops.DeletionPreviewAvailable {
			t.Fatalf("ForgetPreview(%s): prev=%+v err=%v", target.ObjectRef(), prev, err)
		}
		res, err := opsSvc.ForgetObject(ctx, ops.ForgetObjectRequest{
			RequestID: model.NewRequestID(), ExpectedFrontier: prev.Frontier, Target: target,
			ExpectedRevisionIDs: prev.Preview.ExactRevisionIDs, ExpectedDeletionGeneration: prev.Preview.DeletionGeneration,
		})
		if err != nil || res.Status != ipc.HumanActionApplied {
			t.Fatalf("ForgetObject(%s): res=%+v err=%v", target.ObjectRef(), res, err)
		}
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

	sameAtom := makeAtomDraft(repoID, model.AtomKindFact, "extract_guard_subj", "Extract guard canonical text.", obsFresh.String())
	sameAtom.ValidityInterval.ValidFromUS = now.Add(time.Hour).UnixMicro()
	cases := []struct {
		name string
		prop model.RevisionProposal
		want extract.AdmissionDecision
	}{
		{"atom_exact_payload", atomProp(sameAtom, obsFresh.String()), extract.AdmissionFixedSuppression},
		{"atom_same_cohort", atomProp(makeAtomDraft(repoID, model.AtomKindFact, "reworded_subj",
			"Reworded from same source.", obsOrig.String()), obsOrig.String()), extract.AdmissionFixedSuppression},
		{"atom_historical_conflict", atomProp(makeAtomDraft(repoID, model.AtomKindFact, "fresh_subj",
			"Unrelated fact in same repo.", obsFresh.String()), obsFresh.String()), extract.AdmissionHistoricalConflict},
		{"atom_different_kind", atomProp(makeAtomDraft(repoID, model.AtomKindFailure, "fresh_subj",
			"Different kind failure.", obsFresh.String()), obsFresh.String()), extract.AdmissionClear},
		{"proc_exact_payload", procProp(makeProcDraftForGuardTest(scope, model.ProcedureKindWorkflow, "Extract Guard Proc",
			"Canonical procedure summary", obsFresh.String()), obsFresh.String()), extract.AdmissionFixedSuppression},
		{"proc_same_cohort", procProp(makeProcDraftForGuardTest(scope, model.ProcedureKindWorkflow, "Renamed Proc",
			"Different summary", obsOrig.String()), obsOrig.String()), extract.AdmissionFixedSuppression},
		{"proc_historical_conflict", procProp(makeProcDraftForGuardTest(scope, model.ProcedureKindWorkflow, "Fresh Proc",
			"Unrelated workflow", obsFresh.String()), obsFresh.String()), extract.AdmissionHistoricalConflict},
		{"proc_different_kind", procProp(makeProcDraftForGuardTest(scope, model.ProcedureKindDiagnostic, "Diag Proc",
			"Diagnostic procedure", obsFresh.String()), obsFresh.String()), extract.AdmissionClear},
	}

	if err := st.WithReadTx(ctx, func(rx *store.ReadTx) error {
		da, err := extract.LoadDeletionAdmission(rx, []string{obsOrig.String(), obsFresh.String()})
		if err != nil {
			return err
		}
		for _, tc := range cases {
			if dec, err := da.ClassifyProposal(tc.prop, nil); err != nil || dec != tc.want {
				t.Fatalf("%s: got (%v, %v), want %v", tc.name, dec, err, tc.want)
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}
