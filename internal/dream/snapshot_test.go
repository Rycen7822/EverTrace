package dream

import (
	"context"
	"testing"
	"time"

	"evertrace/internal/codec"
	"evertrace/internal/config"
	"evertrace/internal/governance"
	"evertrace/internal/ipc"
	"evertrace/internal/model"
	"evertrace/internal/store"
)

func makeDreamTestProcDraft(scope model.Scope, kind model.ProcedureKind, title, summary, evRef string) model.ProcedureDraft {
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
			Success: codec.NonNilSlice[string]{"Checks pass"},
			Abort:   codec.NonNilSlice[string]{"Precondition fails"},
			Verify:  codec.NonNilSlice[string]{"go test ./..."},
		},
		Pitfalls:            codec.NonNilSlice[string]{},
		EvidenceRefs:        codec.NonNilSlice[string]{evRef},
		SupportRevisionRefs: codec.NonNilSlice[model.RevisionID]{},
	}
}

// TestDreamDeletionGuardsMatchForgetObjectAndReviewService proves that dream's
// AtomDeletionGuards and classifyProposalDeletion produce exact hash parity with
// OpsService.ForgetObject and governance.Compute*DeletionGuards for both Atom
// and Procedure targets.
func TestDreamDeletionGuardsMatchForgetObjectAndReviewService(t *testing.T) {
	h := newDreamHarness(t)
	ctx := context.Background()
	ts := h.clk.NowUS()
	rs := model.RepositoryScope(h.repoID)
	repoStr := h.repoID.String()

	cfg := config.DefaultConfig()
	cfg.Runtime.DataDir = h.st.DataDir()
	eff, err := config.NewEffectiveConfig(cfg)
	if err != nil {
		t.Fatalf("NewEffectiveConfig: %v", err)
	}
	opsSvc, err := governance.NewOpsService(h.st, governance.OpsServiceOptions{
		Config: eff,
		Clock:  func() time.Time { return h.clk.Now() },
	})
	if err != nil {
		t.Fatalf("NewOpsService: %v", err)
	}

	oOrig := newTestObsID("dream-guard-orig")
	oFresh := newTestObsID("dream-guard-fresh")

	// Seed an atom and a procedure, then forget both via OpsService.ForgetObject.
	atomDraft := makeAtomDraft(
		model.AtomKindClaim, model.EpistemicUnverified, rs,
		"dream_guard_target", "uses", "Dream guard canonical memory payload.",
		[]model.SourceObservationID{oOrig}, []string{oOrig.String()},
	)
	atom := h.seedActiveAtom(atomDraft, model.AuthorityAgentInferred, ts)

	// Verify model.DeriveAtomDeletionGuards == governance.ComputeAtomDeletionGuards.
	dreamAtomG, err := model.DeriveAtomDeletionGuards(
		atom.AtomID, atomDraft.Kind, atomDraft.Value, atomDraft.Scope, []string{oOrig.String()},
	)
	if err != nil {
		t.Fatalf("DeriveAtomDeletionGuards: %v", err)
	}
	govAtomG, err := governance.ComputeAtomDeletionGuards(atom.AtomID, atomDraft.Kind, atomDraft.Value, atomDraft.Scope, []string{oOrig.String()})
	if err != nil {
		t.Fatalf("ComputeAtomDeletionGuards: %v", err)
	}
	if dreamAtomG != govAtomG {
		t.Fatalf("dream.AtomDeletionGuards != governance.ComputeAtomDeletionGuards:\n dream=%+v\n   gov=%+v", dreamAtomG, govAtomG)
	}

	procDraft := makeDreamTestProcDraft(rs, model.ProcedureKindWorkflow, "Dream Guard Workflow", "Canonical dream workflow summary", oOrig.String())
	procRev := model.ProcedureRevision{
		ProcedureID:        model.NewProcedureID(),
		RevisionID:         model.NewRevisionID(),
		RevisionGeneration: 1,
		Draft:              procDraft,
		SourceWatermark:    1,
		CreatedAtUS:        ts,
	}
	rawProc, err := codec.MarshalCanonical(procRev)
	if err != nil {
		t.Fatal(err)
	}
	if err := h.st.WithWriteTx(ctx, func(tx *store.Tx) error {
		return tx.UpsertProcedure(store.Procedure{
			RevisionID:       procRev.RevisionID.String(),
			ProcedureID:      procRev.ProcedureID.String(),
			IsCurrent:        true,
			ScopeKind:        string(rs.Kind),
			RepositoryID:     &repoStr,
			PublicationState: string(model.ProcedureActiveProbationary),
			Title:            procDraft.Title,
			Summary:          procDraft.Summary,
			CreatedAtUS:      ts,
			OccurredAtUS:     ts,
			IngestedAtUS:     ts,
			PayloadJSON:      string(rawProc),
		})
	}); err != nil {
		t.Fatalf("seed procedure: %v", err)
	}

	for _, target := range []model.ObjectDeletionTarget{
		{Kind: model.ProposalTargetAtom, AtomID: atom.AtomID},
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

	// Load dream repoSnapshot and verify exact hash parity and classification.
	var snap *repoSnapshot
	if err := h.st.WithReadTx(ctx, func(rx *store.ReadTx) error {
		var loadErr error
		snap, loadErr = loadRepoSnapshot(ctx, rx, h.repoID, nil)
		return loadErr
	}); err != nil {
		t.Fatalf("loadRepoSnapshot: %v", err)
	}

	// Verify stored atom tombstone matches dream.AtomDeletionGuards bit-for-bit.
	var foundAtomRow, foundProcRow bool
	wantProcG, err := governance.ComputeProcedureDeletionGuards(procRev.ProcedureID, procDraft, []string{oOrig.String()})
	if err != nil {
		t.Fatal(err)
	}
	for _, del := range snap.Deletions {
		if del.TargetKind == "atom" && del.TargetID == atom.AtomID.String() {
			foundAtomRow = true
			if del.SemanticKindHash != dreamAtomG.SemanticKindHash ||
				del.CanonicalPayloadHash != dreamAtomG.CanonicalPayloadHash ||
				del.ScopeIdentityHash != dreamAtomG.ScopeIdentityHash ||
				del.SourceDerivationGuardHash != dreamAtomG.SourceDerivationGuardHash {
				t.Fatalf("stored ForgetObject atom tombstone != dream.AtomDeletionGuards:\n  row=%+v\ndream=%+v", del, dreamAtomG)
			}
		}
		if del.TargetKind == "procedure" && del.TargetID == procRev.ProcedureID.String() {
			foundProcRow = true
			if del.SemanticKindHash != wantProcG.SemanticKindHash ||
				del.CanonicalPayloadHash != wantProcG.CanonicalPayloadHash ||
				del.ScopeIdentityHash != wantProcG.ScopeIdentityHash ||
				del.SourceDerivationGuardHash != wantProcG.SourceDerivationGuardHash {
				t.Fatalf("stored ForgetObject proc tombstone != ComputeProcedureDeletionGuards:\n row=%+v\nwant=%+v", del, wantProcG)
			}
		}
	}
	if !foundAtomRow || !foundProcRow {
		t.Fatalf("expected both atom and procedure deletions in snapshot: atom=%v proc=%v", foundAtomRow, foundProcRow)
	}

	// Atom classifications against ForgetObject tombstone:
	sameAtomDraft := makeAtomDraft(
		model.AtomKindClaim, model.EpistemicUnverified, rs,
		"dream_guard_target", "uses", "Dream guard canonical memory payload.",
		[]model.SourceObservationID{oFresh}, []string{oFresh.String()},
	)
	sameAtomDraft.ValidityInterval.ValidFromUS = ts + 10_000
	if got := classifyProposalDeletion(snap, model.RevisionProposal{
		TargetKind: model.ProposalTargetAtom,
		Operation:  model.ProposalOpCreate,
		Payload: model.ProposalPayload{
			Kind: model.ProposalTargetAtom,
			Atom: &model.AtomProposalPayload{Operation: model.ProposalOpCreate, Draft: &sameAtomDraft},
		},
		SourceCohortRefs: codec.NonNilSlice[string]{oFresh.String()},
	}); got != deletionFixedSuppression {
		t.Fatalf("dream atom exact payload: got %v want deletionFixedSuppression", got)
	}

	sameCohortAtomDraft := makeAtomDraft(
		model.AtomKindClaim, model.EpistemicUnverified, rs,
		"reworded_target", "uses", "Different text from forgotten source cohort.",
		[]model.SourceObservationID{oOrig}, []string{oOrig.String()},
	)
	if got := classifyProposalDeletion(snap, model.RevisionProposal{
		TargetKind: model.ProposalTargetAtom,
		Operation:  model.ProposalOpCreate,
		Payload: model.ProposalPayload{
			Kind: model.ProposalTargetAtom,
			Atom: &model.AtomProposalPayload{Operation: model.ProposalOpCreate, Draft: &sameCohortAtomDraft},
		},
		SourceCohortRefs: codec.NonNilSlice[string]{oOrig.String()},
	}); got != deletionFixedSuppression {
		t.Fatalf("dream atom same cohort: got %v want deletionFixedSuppression", got)
	}

	freshAtomDraft := makeAtomDraft(
		model.AtomKindClaim, model.EpistemicUnverified, rs,
		"unrelated_target", "uses", "Fresh unrelated claim in same kind+scope.",
		[]model.SourceObservationID{oFresh}, []string{oFresh.String()},
	)
	if got := classifyProposalDeletion(snap, model.RevisionProposal{
		TargetKind: model.ProposalTargetAtom,
		Operation:  model.ProposalOpCreate,
		Payload: model.ProposalPayload{
			Kind: model.ProposalTargetAtom,
			Atom: &model.AtomProposalPayload{Operation: model.ProposalOpCreate, Draft: &freshAtomDraft},
		},
		SourceCohortRefs: codec.NonNilSlice[string]{oFresh.String()},
	}); got != deletionHistoricalConflict {
		t.Fatalf("dream atom historical conflict: got %v want deletionHistoricalConflict", got)
	}

	diffKindAtomDraft := makeAtomDraft(
		model.AtomKindFact, model.EpistemicUnverified, rs,
		"unrelated_target", "uses", "Fresh fact of different kind.",
		[]model.SourceObservationID{oFresh}, []string{oFresh.String()},
	)
	if got := classifyProposalDeletion(snap, model.RevisionProposal{
		TargetKind: model.ProposalTargetAtom,
		Operation:  model.ProposalOpCreate,
		Payload: model.ProposalPayload{
			Kind: model.ProposalTargetAtom,
			Atom: &model.AtomProposalPayload{Operation: model.ProposalOpCreate, Draft: &diffKindAtomDraft},
		},
		SourceCohortRefs: codec.NonNilSlice[string]{oFresh.String()},
	}); got != deletionClear {
		t.Fatalf("dream atom different kind: got %v want deletionClear", got)
	}

	// Procedure classifications against ForgetObject tombstone:
	sameProcDraft := makeDreamTestProcDraft(rs, model.ProcedureKindWorkflow, "Dream Guard Workflow", "Canonical dream workflow summary", oFresh.String())
	if got := classifyProposalDeletion(snap, model.RevisionProposal{
		TargetKind: model.ProposalTargetProcedure,
		Operation:  model.ProposalOpCreate,
		Payload: model.ProposalPayload{
			Kind:      model.ProposalTargetProcedure,
			Procedure: &model.ProcedureProposalPayload{Operation: model.ProposalOpCreate, Draft: &sameProcDraft},
		},
		SourceCohortRefs: codec.NonNilSlice[string]{oFresh.String()},
	}); got != deletionFixedSuppression {
		t.Fatalf("dream proc exact payload: got %v want deletionFixedSuppression", got)
	}

	sameCohortProcDraft := makeDreamTestProcDraft(rs, model.ProcedureKindWorkflow, "Restated Workflow", "Reworded from same source", oOrig.String())
	if got := classifyProposalDeletion(snap, model.RevisionProposal{
		TargetKind: model.ProposalTargetProcedure,
		Operation:  model.ProposalOpCreate,
		Payload: model.ProposalPayload{
			Kind:      model.ProposalTargetProcedure,
			Procedure: &model.ProcedureProposalPayload{Operation: model.ProposalOpCreate, Draft: &sameCohortProcDraft},
		},
		SourceCohortRefs: codec.NonNilSlice[string]{oOrig.String()},
	}); got != deletionFixedSuppression {
		t.Fatalf("dream proc same cohort: got %v want deletionFixedSuppression", got)
	}

	freshProcDraft := makeDreamTestProcDraft(
		rs, model.ProcedureKindWorkflow, "Brand New Workflow",
		"Unrelated workflow in same kind+scope", oFresh.String(),
	)
	if got := classifyProposalDeletion(snap, model.RevisionProposal{
		TargetKind: model.ProposalTargetProcedure,
		Operation:  model.ProposalOpCreate,
		Payload: model.ProposalPayload{
			Kind:      model.ProposalTargetProcedure,
			Procedure: &model.ProcedureProposalPayload{Operation: model.ProposalOpCreate, Draft: &freshProcDraft},
		},
		SourceCohortRefs: codec.NonNilSlice[string]{oFresh.String()},
	}); got != deletionHistoricalConflict {
		t.Fatalf("dream proc historical conflict: got %v want deletionHistoricalConflict", got)
	}

	diagProcDraft := makeDreamTestProcDraft(rs, model.ProcedureKindDiagnostic, "Diag Workflow", "Different kind", oFresh.String())
	if got := classifyProposalDeletion(snap, model.RevisionProposal{
		TargetKind: model.ProposalTargetProcedure,
		Operation:  model.ProposalOpCreate,
		Payload: model.ProposalPayload{
			Kind:      model.ProposalTargetProcedure,
			Procedure: &model.ProcedureProposalPayload{Operation: model.ProposalOpCreate, Draft: &diagProcDraft},
		},
		SourceCohortRefs: codec.NonNilSlice[string]{oFresh.String()},
	}); got != deletionClear {
		t.Fatalf("dream proc different kind: got %v want deletionClear", got)
	}
}

// TestProposalSuppressionKeyMatchesGovernance proves that dream's
// computeProposalSuppressionKey agrees with governance.ComputeSuppressionKey
// across both Create (nil BaseRevisionID) and non-Create (non-nil BaseRevisionID)
// proposals and distinguishes fingerprint, source_cohort_hash, and base_revision_id.
func TestProposalSuppressionKeyMatchesGovernance(t *testing.T) {
	revA := model.NewRevisionID()
	revB := model.NewRevisionID()
	fpA := [32]byte{1, 2, 3}
	fpB := [32]byte{4, 5, 6}
	chA := [32]byte{7, 8, 9}
	chB := [32]byte{10, 11, 12}

	pCreate := model.RevisionProposal{Fingerprint: fpA, SourceCohortHash: chA}
	pBaseA := model.RevisionProposal{Fingerprint: fpA, SourceCohortHash: chA, BaseRevisionID: &revA}
	pBaseACopy := model.RevisionProposal{Fingerprint: fpA, SourceCohortHash: chA, BaseRevisionID: &revA}
	pBaseB := model.RevisionProposal{Fingerprint: fpA, SourceCohortHash: chA, BaseRevisionID: &revB}
	pDiffFP := model.RevisionProposal{Fingerprint: fpB, SourceCohortHash: chA, BaseRevisionID: &revA}
	pDiffCH := model.RevisionProposal{Fingerprint: fpA, SourceCohortHash: chB, BaseRevisionID: &revA}

	pairs := []struct {
		name string
		a, b model.RevisionProposal
	}{
		{"same_base", pBaseA, pBaseACopy},
		{"nil_vs_non_nil_base", pCreate, pBaseA},
		{"diff_base", pBaseA, pBaseB},
		{"diff_fingerprint", pBaseA, pDiffFP},
		{"diff_cohort_hash", pBaseA, pDiffCH},
	}
	for _, tc := range pairs {
		dreamEq := tc.a.SuppressionKey() == tc.b.SuppressionKey()
		govEq := governance.ComputeSuppressionKey(tc.a).Equal(governance.ComputeSuppressionKey(tc.b))
		if dreamEq != govEq {
			t.Fatalf("%s: dreamEq=%v != govEq=%v", tc.name, dreamEq, govEq)
		}
	}
}
