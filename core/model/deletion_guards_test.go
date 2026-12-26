package model

import (
	"testing"

	"evertrace/core/codec"
)

func TestDeriveDeletionGuardsCanonicalEncodingAndProposalParity(t *testing.T) {
	repoID, wtID, taskID := NewRepositoryID(), NewWorktreeID(), NewTaskID()
	atomID1, atomID2 := NewAtomID(), NewAtomID()
	procID1, procID2 := NewProcedureID(), NewProcedureID()
	cmID, atomRev := NewCoreMembershipID(), NewRevisionID()
	obs1 := SourceObservationID("obs:0000000000000000000000000000000000000000000000000000000000000001")
	obs2 := SourceObservationID("obs:0000000000000000000000000000000000000000000000000000000000000002")

	val := AtomValue{
		Text: "Always verify canonical guard hashes.", Subject: "deletion_guards", Predicate: "requires",
		Qualifiers: codec.NonNilSlice[SemanticQualifier]{}, CriticalRevisionRefs: codec.NonNilSlice[RevisionID]{},
	}
	for _, sc := range []Scope{GlobalScope(), RepositoryScope(repoID), WorktreeScope(repoID, wtID), TaskScope(taskID)} {
		g1, err := DeriveAtomDeletionGuards(atomID1, AtomKindFact, val, sc, []string{obs2.String(), obs1.String(), obs1.String(), ""})
		if err != nil {
			t.Fatalf("DeriveAtomDeletionGuards(%s): %v", sc.Kind, err)
		}
		g2, err := DeriveAtomDeletionGuards(atomID2, AtomKindFact, val, sc, []string{obs1.String(), obs2.String()})
		if err != nil || g1 != g2 {
			t.Fatalf("scope %s: guard parity failed: %+v vs %+v (err=%v)", sc.Kind, g1, g2, err)
		}

		scJSON, err := codec.MarshalCanonical(sc)
		if err != nil {
			t.Fatal(err)
		}
		parity, err := DeriveObjectDeletionGuards(
			ObjectDeletionTarget{Kind: ProposalTargetAtom, AtomID: atomID1},
			`"fact"`, []string{"placeholder"}, string(scJSON), []string{obs1.String(), obs2.String()},
		)
		if err != nil || g1.SemanticKindHash != parity.SemanticKindHash ||
			g1.ScopeIdentityHash != parity.ScopeIdentityHash || g1.SourceDerivationGuardHash != parity.SourceDerivationGuardHash {
			t.Fatalf("scope %s: parity mismatch: got=%+v want=%+v err=%v", sc.Kind, g1, parity, err)
		}

		draft := AtomDraft{
			Kind: AtomKindFact, EpistemicStatus: EpistemicUnverified, Value: val, Scope: sc,
			ApplicabilityExpr: ApplicabilityAlways(), ValidityInterval: ValidityInterval{ValidFromUS: 9_999_999},
			Provenance:            codec.NonNilSlice[AtomProvenance]{ProvenanceAgentClaimed},
			SourceObservationRefs: codec.NonNilSlice[SourceObservationID]{obs2}, EvidenceRefs: codec.NonNilSlice[string]{obs2.String()},
			SupersedesRevisionRefs: codec.NonNilSlice[RevisionID]{}, SupportsRevisionRefs: codec.NonNilSlice[RevisionID]{},
			ContradictsRevisionRefs: codec.NonNilSlice[RevisionID]{},
		}
		prop := RevisionProposal{
			TargetKind: ProposalTargetAtom, Operation: ProposalOpCreate,
			Payload:          ProposalPayload{Kind: ProposalTargetAtom, Atom: &AtomProposalPayload{Operation: ProposalOpCreate, Draft: &draft}},
			SourceCohortRefs: codec.NonNilSlice[string]{obs1.String(), obs2.String()},
		}
		if fam, pg, ok, err := DeriveProposalDeletionGuards(prop); err != nil || !ok || fam != "atom" || pg != g1 {
			t.Fatalf("DeriveProposalDeletionGuards(atom/%s) = (%q, %+v, %v, %v)", sc.Kind, fam, pg, ok, err)
		}
	}

	tid, baseRev := ProposalTargetID{Kind: ProposalTargetAtom, AtomID: atomID1}, NewRevisionID()
	nonCreate := RevisionProposal{
		TargetKind: ProposalTargetAtom, TargetID: &tid, BaseRevisionID: &baseRev, Operation: ProposalOpReplace,
		Payload: ProposalPayload{Kind: ProposalTargetAtom, Atom: &AtomProposalPayload{Operation: ProposalOpReplace}},
	}
	if _, _, ok, err := DeriveProposalDeletionGuards(nonCreate); err != nil || ok {
		t.Fatalf("non-Create proposal = (ok=%v, err=%v), want (false, nil)", ok, err)
	}

	procDraft1 := ProcedureDraft{
		Scope: RepositoryScope(repoID), Title: "Deploy Release", Summary: "Safe release rollout", Kind: ProcedureKindWorkflow,
		When: ProcedureWhen{
			Goals: codec.NonNilSlice[string]{"release"}, Targets: codec.NonNilSlice[string]{}, Signals: codec.NonNilSlice[string]{},
			Stage: "deploy", Requires: codec.NonNilSlice[string]{}, Excludes: codec.NonNilSlice[string]{},
		},
		ConditionIRVersion: 1,
		ApplicabilityExpr:  ConstraintEq(FieldRevisionActive, BoolValue(true)),
		AvoidExpr:          ConstraintEq(FieldRevisionActive, BoolValue(false)),
		CompletionExpr:     ConstraintEq(FieldRevisionActive, BoolValue(false)),
		Actions: ProcedureActions{
			Stages: codec.NonNilSlice[string]{"Run tests", "Tag release"}, Branches: codec.NonNilSlice[ProcedureBranch]{}, Avoid: codec.NonNilSlice[string]{},
		},
		Done: ProcedureDone{
			Success: codec.NonNilSlice[string]{"Release live"}, Abort: codec.NonNilSlice[string]{"Rollback triggered"}, Verify: codec.NonNilSlice[string]{"Healthcheck green"},
		},
		Pitfalls: codec.NonNilSlice[string]{}, EvidenceRefs: codec.NonNilSlice[string]{obs1.String()}, SupportRevisionRefs: codec.NonNilSlice[RevisionID]{},
	}
	procDraftFreshEv := procDraft1
	procDraftFreshEv.EvidenceRefs = codec.NonNilSlice[string]{obs2.String()}

	pg1, err := DeriveProcedureDeletionGuards(procID1, procDraft1, []string{obs1.String()})
	pg2, err2 := DeriveProcedureDeletionGuards(procID2, procDraftFreshEv, []string{obs2.String()})
	if err != nil || err2 != nil || pg1.SemanticKindHash != pg2.SemanticKindHash ||
		pg1.ScopeIdentityHash != pg2.ScopeIdentityHash || pg1.CanonicalPayloadHash != pg2.CanonicalPayloadHash ||
		pg1.SourceDerivationGuardHash == pg2.SourceDerivationGuardHash {
		t.Fatalf("procedure guards invariant failed: pg1=%+v pg2=%+v errs=(%v,%v)", pg1, pg2, err, err2)
	}

	procProp := RevisionProposal{
		TargetKind: ProposalTargetProcedure, Operation: ProposalOpCreate,
		Payload:          ProposalPayload{Kind: ProposalTargetProcedure, Procedure: &ProcedureProposalPayload{Operation: ProposalOpCreate, Draft: &procDraft1}},
		SourceCohortRefs: codec.NonNilSlice[string]{obs1.String()},
	}
	if fam, g, ok, err := DeriveProposalDeletionGuards(procProp); err != nil || !ok || fam != "procedure" || g != pg1 {
		t.Fatalf("DeriveProposalDeletionGuards(procedure) = (%q, %+v, %v, %v)", fam, g, ok, err)
	}

	cmScope := RepositoryCoreScope(repoID)
	cmG, err := DeriveCoreMembershipDeletionGuards(cmID, atomRev, cmScope, []string{obs1.String()})
	if err != nil {
		t.Fatalf("DeriveCoreMembershipDeletionGuards: %v", err)
	}
	cmProp := RevisionProposal{
		TargetKind: ProposalTargetCoreMembership, Operation: ProposalOpCreate,
		Payload: ProposalPayload{
			Kind:           ProposalTargetCoreMembership,
			CoreMembership: &CoreMembershipProposalPayload{Action: CoreActionCreate, AtomRevisionID: atomRev, ScopeIdentity: cmScope},
		},
		SourceCohortRefs: codec.NonNilSlice[string]{obs1.String()},
	}
	if fam, g, ok, err := DeriveProposalDeletionGuards(cmProp); err != nil || !ok || fam != "core_membership" || g != cmG {
		t.Fatalf("DeriveProposalDeletionGuards(core_membership) = (%q, %+v, %v, %v)", fam, g, ok, err)
	}
}
