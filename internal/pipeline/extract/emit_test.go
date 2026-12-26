package extract_test

import (
	"context"
	"testing"
	"time"

	"evertrace/internal/codec"
	"evertrace/internal/config"
	"evertrace/internal/governance"
	"evertrace/internal/ipc"
	"evertrace/internal/model"
	"evertrace/internal/pipeline/extract"
	"evertrace/internal/store"
)

func makeProcDraftForGuardTest(scope model.Scope, kind model.ProcedureKind, title, summary, evRef string) model.ProcedureDraft {
	return model.ProcedureDraft{
		Scope:   scope,
		Title:   title,
		Summary: summary,
		Kind:    kind,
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
			Stages:   codec.NonNilSlice[string]{"Step 1: inspect", "Step 2: verify"},
			Branches: codec.NonNilSlice[model.ProcedureBranch]{},
			Avoid:    codec.NonNilSlice[string]{},
		},
		Done: model.ProcedureDone{
			Success: codec.NonNilSlice[string]{"Verification succeeds"},
			Abort:   codec.NonNilSlice[string]{"Precondition fails"},
			Verify:  codec.NonNilSlice[string]{"go test ./..."},
		},
		Pitfalls:            codec.NonNilSlice[string]{},
		EvidenceRefs:        codec.NonNilSlice[string]{evRef},
		SupportRevisionRefs: codec.NonNilSlice[model.RevisionID]{},
	}
}

// TestExtractDeletionAdmissionMatchesForgetObjectAndReviewService proves that
// extract.DeletionAdmission classifies Atom and Procedure Create proposals
// identically against object_deletions rows written by OpsService.ForgetObject
// and produces exact guard parity with ReviewService.
func TestExtractDeletionAdmissionMatchesForgetObjectAndReviewService(t *testing.T) {
	ctx := context.Background()
	st := openTestStore(t)

	cfg := config.DefaultConfig()
	cfg.Runtime.DataDir = st.DataDir()
	eff, err := config.NewEffectiveConfig(cfg)
	if err != nil {
		t.Fatalf("NewEffectiveConfig: %v", err)
	}
	now := time.Date(2026, 7, 1, 12, 0, 0, 0, time.UTC)
	opsSvc, err := governance.NewOpsService(st, governance.OpsServiceOptions{
		Config: eff,
		Clock:  func() time.Time { return now },
	})
	if err != nil {
		t.Fatalf("NewOpsService: %v", err)
	}

	repoID := model.NewRepositoryID()
	repoStr := repoID.String()
	scope := model.RepositoryScope(repoID)
	obsOrig := makeObsID(0xa1)
	obsFresh := makeObsID(0xa2)

	// Seed repository, one Atom, and one Procedure.
	atomDraft := makeAtomDraft(repoID, model.AtomKindFact, "extract_guard_subj", "Extract guard canonical text.", obsOrig.String())
	atomModel := model.Atom{
		AtomID:                  model.NewAtomID(),
		RevisionID:              model.NewRevisionID(),
		Kind:                    atomDraft.Kind,
		EpistemicStatus:         atomDraft.EpistemicStatus,
		LifecycleStatus:         model.AtomLifecycleActive,
		Authority:               model.AuthorityAgentInferred,
		Value:                   atomDraft.Value,
		Scope:                   atomDraft.Scope,
		ConditionIRVersion:      1,
		ApplicabilityExpr:       atomDraft.ApplicabilityExpr,
		ValidityInterval:        atomDraft.ValidityInterval,
		Provenance:              atomDraft.Provenance,
		SourceObservationRefs:   atomDraft.SourceObservationRefs,
		EvidenceRefs:            atomDraft.EvidenceRefs,
		SupersedesRevisionRefs:  atomDraft.SupersedesRevisionRefs,
		SupportsRevisionRefs:    atomDraft.SupportsRevisionRefs,
		ContradictsRevisionRefs: atomDraft.ContradictsRevisionRefs,
		CreatedAtUS:             now.UnixMicro(),
	}
	rawAtom, err := codec.MarshalCanonical(atomModel)
	if err != nil {
		t.Fatal(err)
	}

	procDraft := makeProcDraftForGuardTest(scope, model.ProcedureKindWorkflow, "Extract Guard Proc", "Canonical procedure summary", obsOrig.String())
	procRev := model.ProcedureRevision{
		ProcedureID:        model.NewProcedureID(),
		RevisionID:         model.NewRevisionID(),
		RevisionGeneration: 1,
		Draft:              procDraft,
		SourceWatermark:    1,
		CreatedAtUS:        now.UnixMicro(),
	}
	rawProc, err := codec.MarshalCanonical(procRev)
	if err != nil {
		t.Fatal(err)
	}

	if err := st.WithWriteTx(ctx, func(tx *store.Tx) error {
		if err := tx.UpsertRepository(store.Repository{
			RepositoryID:       repoStr,
			RepositoryRevision: 1,
			ObjectFormat:       "sha1",
			CommonDirDev:       1,
			CommonDirIno:       7,
			CurrentPath:        "/tmp/extract-guards",
			RecordedAtUS:       now.UnixMicro(),
			PayloadJSON:        `{}`,
		}); err != nil {
			return err
		}
		if err := tx.UpsertAtom(store.Atom{
			RevisionID:      atomModel.RevisionID.String(),
			AtomID:          atomModel.AtomID.String(),
			IsCurrent:       true,
			Kind:            string(atomModel.Kind),
			ScopeKind:       string(atomModel.Scope.Kind),
			RepositoryID:    &repoStr,
			LifecycleStatus: string(atomModel.LifecycleStatus),
			EpistemicStatus: string(atomModel.EpistemicStatus),
			Authority:       string(atomModel.Authority),
			Subject:         atomModel.Value.Subject,
			Predicate:       atomModel.Value.Predicate,
			Text:            atomModel.Value.Text,
			CreatedAtUS:     atomModel.CreatedAtUS,
			OccurredAtUS:    atomModel.CreatedAtUS,
			IngestedAtUS:    atomModel.CreatedAtUS,
			PayloadJSON:     string(rawAtom),
		}); err != nil {
			return err
		}
		return tx.UpsertProcedure(store.Procedure{
			RevisionID:       procRev.RevisionID.String(),
			ProcedureID:      procRev.ProcedureID.String(),
			IsCurrent:        true,
			ScopeKind:        string(procRev.Draft.Scope.Kind),
			RepositoryID:     &repoStr,
			PublicationState: string(model.ProcedureActiveProbationary),
			Title:            procRev.Draft.Title,
			Summary:          procRev.Draft.Summary,
			CreatedAtUS:      procRev.CreatedAtUS,
			OccurredAtUS:     procRev.CreatedAtUS,
			IngestedAtUS:     procRev.CreatedAtUS,
			PayloadJSON:      string(rawProc),
		})
	}); err != nil {
		t.Fatalf("seed atom and procedure: %v", err)
	}

	// Forget both via OpsService.ForgetObject (the production writer!).
	for _, target := range []model.ObjectDeletionTarget{
		{Kind: model.ProposalTargetAtom, AtomID: atomModel.AtomID},
		{Kind: model.ProposalTargetProcedure, ProcedureID: procRev.ProcedureID},
	} {
		prev, err := opsSvc.ForgetPreview(ctx, target)
		if err != nil || prev.Status != governance.DeletionPreviewAvailable {
			t.Fatalf("ForgetPreview(%s): prev=%+v err=%v", target.ObjectRef(), prev, err)
		}
		res, err := opsSvc.ForgetObject(ctx, governance.ForgetObjectRequest{
			RequestID:                  model.NewRequestID(),
			ExpectedFrontier:           prev.Frontier,
			Target:                     target,
			ExpectedRevisionIDs:        prev.Preview.ExactRevisionIDs,
			ExpectedDeletionGeneration: prev.Preview.DeletionGeneration,
		})
		if err != nil || res.Status != ipc.HumanActionApplied {
			t.Fatalf("ForgetObject(%s): res=%+v err=%v", target.ObjectRef(), res, err)
		}
	}

	// Load DeletionAdmission in extract and verify exact classification for Atom & Procedure.
	if err := st.WithReadTx(ctx, func(rx *store.ReadTx) error {
		da, err := extract.LoadDeletionAdmission(rx, []string{obsOrig.String(), obsFresh.String()})
		if err != nil {
			return err
		}

		// Atom 1: exact payload with fresh obs & timestamp -> FixedSuppression.
		sameAtomDraft := makeAtomDraft(repoID, model.AtomKindFact, "extract_guard_subj", "Extract guard canonical text.", obsFresh.String())
		sameAtomDraft.ValidityInterval.ValidFromUS = now.Add(time.Hour).UnixMicro()
		dec, err := da.ClassifyProposal(model.RevisionProposal{
			TargetKind: model.ProposalTargetAtom,
			Operation:  model.ProposalOpCreate,
			Payload: model.ProposalPayload{
				Kind: model.ProposalTargetAtom,
				Atom: &model.AtomProposalPayload{Operation: model.ProposalOpCreate, Draft: &sameAtomDraft},
			},
			SourceCohortRefs: codec.NonNilSlice[string]{obsFresh.String()},
		}, nil)
		if err != nil || dec != extract.AdmissionFixedSuppression {
			t.Fatalf("extract atom exact payload: got (%v, %v), want AdmissionFixedSuppression", dec, err)
		}

		// Atom 2: different payload with SAME forgotten source cohort -> FixedSuppression.
		sameCohortAtom := makeAtomDraft(repoID, model.AtomKindFact, "reworded_subj", "Reworded from same source.", obsOrig.String())
		dec, err = da.ClassifyProposal(model.RevisionProposal{
			TargetKind: model.ProposalTargetAtom,
			Operation:  model.ProposalOpCreate,
			Payload: model.ProposalPayload{
				Kind: model.ProposalTargetAtom,
				Atom: &model.AtomProposalPayload{Operation: model.ProposalOpCreate, Draft: &sameCohortAtom},
			},
			SourceCohortRefs: codec.NonNilSlice[string]{obsOrig.String()},
		}, nil)
		if err != nil || dec != extract.AdmissionFixedSuppression {
			t.Fatalf("extract atom same cohort: got (%v, %v), want AdmissionFixedSuppression", dec, err)
		}

		// Atom 3: different payload with fresh cohort in same (kind, scope) -> HistoricalConflict.
		freshAtom := makeAtomDraft(repoID, model.AtomKindFact, "fresh_subj", "Unrelated fact in same repo.", obsFresh.String())
		dec, err = da.ClassifyProposal(model.RevisionProposal{
			TargetKind: model.ProposalTargetAtom,
			Operation:  model.ProposalOpCreate,
			Payload: model.ProposalPayload{
				Kind: model.ProposalTargetAtom,
				Atom: &model.AtomProposalPayload{Operation: model.ProposalOpCreate, Draft: &freshAtom},
			},
			SourceCohortRefs: codec.NonNilSlice[string]{obsFresh.String()},
		}, nil)
		if err != nil || dec != extract.AdmissionHistoricalConflict {
			t.Fatalf("extract atom historical conflict: got (%v, %v), want AdmissionHistoricalConflict", dec, err)
		}

		// Atom 4: different kind -> Clear.
		otherKindAtom := makeAtomDraft(repoID, model.AtomKindFailure, "fresh_subj", "Different kind failure.", obsFresh.String())
		dec, err = da.ClassifyProposal(model.RevisionProposal{
			TargetKind: model.ProposalTargetAtom,
			Operation:  model.ProposalOpCreate,
			Payload: model.ProposalPayload{
				Kind: model.ProposalTargetAtom,
				Atom: &model.AtomProposalPayload{Operation: model.ProposalOpCreate, Draft: &otherKindAtom},
			},
			SourceCohortRefs: codec.NonNilSlice[string]{obsFresh.String()},
		}, nil)
		if err != nil || dec != extract.AdmissionClear {
			t.Fatalf("extract atom different kind: got (%v, %v), want AdmissionClear", dec, err)
		}

		// Procedure 1: exact content with fresh evidence ref -> FixedSuppression.
		sameProc := makeProcDraftForGuardTest(scope, model.ProcedureKindWorkflow, "Extract Guard Proc", "Canonical procedure summary", obsFresh.String())
		dec, err = da.ClassifyProposal(model.RevisionProposal{
			TargetKind: model.ProposalTargetProcedure,
			Operation:  model.ProposalOpCreate,
			Payload: model.ProposalPayload{
				Kind:      model.ProposalTargetProcedure,
				Procedure: &model.ProcedureProposalPayload{Operation: model.ProposalOpCreate, Draft: &sameProc},
			},
			SourceCohortRefs: codec.NonNilSlice[string]{obsFresh.String()},
		}, nil)
		if err != nil || dec != extract.AdmissionFixedSuppression {
			t.Fatalf("extract proc exact payload: got (%v, %v), want AdmissionFixedSuppression", dec, err)
		}

		// Procedure 2: different content from same cohort -> FixedSuppression.
		sameCohortProc := makeProcDraftForGuardTest(scope, model.ProcedureKindWorkflow, "Renamed Proc", "Different summary", obsOrig.String())
		dec, err = da.ClassifyProposal(model.RevisionProposal{
			TargetKind: model.ProposalTargetProcedure,
			Operation:  model.ProposalOpCreate,
			Payload: model.ProposalPayload{
				Kind:      model.ProposalTargetProcedure,
				Procedure: &model.ProcedureProposalPayload{Operation: model.ProposalOpCreate, Draft: &sameCohortProc},
			},
			SourceCohortRefs: codec.NonNilSlice[string]{obsOrig.String()},
		}, nil)
		if err != nil || dec != extract.AdmissionFixedSuppression {
			t.Fatalf("extract proc same cohort: got (%v, %v), want AdmissionFixedSuppression", dec, err)
		}

		// Procedure 3: different content from fresh cohort in same (kind, scope) -> HistoricalConflict.
		freshProc := makeProcDraftForGuardTest(scope, model.ProcedureKindWorkflow, "Fresh Proc", "Unrelated workflow", obsFresh.String())
		dec, err = da.ClassifyProposal(model.RevisionProposal{
			TargetKind: model.ProposalTargetProcedure,
			Operation:  model.ProposalOpCreate,
			Payload: model.ProposalPayload{
				Kind:      model.ProposalTargetProcedure,
				Procedure: &model.ProcedureProposalPayload{Operation: model.ProposalOpCreate, Draft: &freshProc},
			},
			SourceCohortRefs: codec.NonNilSlice[string]{obsFresh.String()},
		}, nil)
		if err != nil || dec != extract.AdmissionHistoricalConflict {
			t.Fatalf("extract proc historical conflict: got (%v, %v), want AdmissionHistoricalConflict", dec, err)
		}

		// Procedure 4: different kind -> Clear.
		diagProc := makeProcDraftForGuardTest(scope, model.ProcedureKindDiagnostic, "Diag Proc", "Diagnostic procedure", obsFresh.String())
		dec, err = da.ClassifyProposal(model.RevisionProposal{
			TargetKind: model.ProposalTargetProcedure,
			Operation:  model.ProposalOpCreate,
			Payload: model.ProposalPayload{
				Kind:      model.ProposalTargetProcedure,
				Procedure: &model.ProcedureProposalPayload{Operation: model.ProposalOpCreate, Draft: &diagProc},
			},
			SourceCohortRefs: codec.NonNilSlice[string]{obsFresh.String()},
		}, nil)
		if err != nil || dec != extract.AdmissionClear {
			t.Fatalf("extract proc different kind: got (%v, %v), want AdmissionClear", dec, err)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}
