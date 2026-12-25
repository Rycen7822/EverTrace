package model

import (
	"testing"

	"evertrace/internal/codec"
)

func TestDeriveDeletionGuardsCanonicalEncodingAndProposalParity(t *testing.T) {
	repoID := NewRepositoryID()
	wtID := NewWorktreeID()
	taskID := NewTaskID()
	atomID1 := NewAtomID()
	atomID2 := NewAtomID()
	procID1 := NewProcedureID()
	procID2 := NewProcedureID()
	cmID := NewCoreMembershipID()
	atomRev := NewRevisionID()

	obs1 := SourceObservationID("obs:0000000000000000000000000000000000000000000000000000000000000001")
	obs2 := SourceObservationID("obs:0000000000000000000000000000000000000000000000000000000000000002")

	// 1. Atom guards: exact Rust-parity semantic_kind_hash ("\"fact\"") & scope_identity_hash,
	//    ID-independent, ref-order-independent, and content-identical across fresh evidence/timestamps.
	val := AtomValue{
		Text:                 "Always verify canonical guard hashes.",
		Subject:              "deletion_guards",
		Predicate:            "requires",
		Qualifiers:           codec.NonNilSlice[SemanticQualifier]{},
		CriticalRevisionRefs: codec.NonNilSlice[RevisionID]{},
	}
	scopes := []Scope{
		GlobalScope(),
		RepositoryScope(repoID),
		WorktreeScope(repoID, wtID),
		TaskScope(taskID),
	}
	for _, sc := range scopes {
		g1, err := DeriveAtomDeletionGuards(atomID1, AtomKindFact, val, sc, []string{obs2.String(), obs1.String(), obs1.String(), ""})
		if err != nil {
			t.Fatalf("DeriveAtomDeletionGuards(%s): %v", sc.Kind, err)
		}
		g2, err := DeriveAtomDeletionGuards(atomID2, AtomKindFact, val, sc, []string{obs1.String(), obs2.String()})
		if err != nil {
			t.Fatalf("DeriveAtomDeletionGuards(%s) #2: %v", sc.Kind, err)
		}
		if g1 != g2 {
			t.Fatalf("scope %s: guards must be identical across atom IDs and unsorted/dup refs: %+v vs %+v", sc.Kind, g1, g2)
		}

		// Verify semantic_kind_hash and scope_identity_hash match Rust serde_json encoding.
		scJSON, err := codec.MarshalCanonical(sc)
		if err != nil {
			t.Fatal(err)
		}
		rustParity, err := DeriveObjectDeletionGuards(
			ObjectDeletionTarget{Kind: ProposalTargetAtom, AtomID: atomID1},
			`"fact"`,
			[]string{"placeholder"},
			string(scJSON),
			[]string{obs1.String(), obs2.String()},
		)
		if err != nil {
			t.Fatal(err)
		}
		if g1.SemanticKindHash != rustParity.SemanticKindHash {
			t.Fatalf("scope %s: semantic_kind_hash mismatch: got %s want %s", sc.Kind, g1.SemanticKindHash, rustParity.SemanticKindHash)
		}
		if g1.ScopeIdentityHash != rustParity.ScopeIdentityHash {
			t.Fatalf("scope %s: scope_identity_hash mismatch: got %s want %s", sc.Kind, g1.ScopeIdentityHash, rustParity.ScopeIdentityHash)
		}
		if g1.SourceDerivationGuardHash != rustParity.SourceDerivationGuardHash {
			t.Fatalf(
				"scope %s: source_derivation_guard_hash mismatch: got %s want %s",
				sc.Kind, g1.SourceDerivationGuardHash, rustParity.SourceDerivationGuardHash,
			)
		}

		// Proposal helper must match bit-for-bit even with fresh source_observation_refs/validity_interval.
		draft := AtomDraft{
			Kind:                    AtomKindFact,
			EpistemicStatus:         EpistemicUnverified,
			Value:                   val,
			Scope:                   sc,
			ApplicabilityExpr:       ApplicabilityAlways(),
			ValidityInterval:        ValidityInterval{ValidFromUS: 9_999_999},
			Provenance:              codec.NonNilSlice[AtomProvenance]{ProvenanceAgentClaimed},
			SourceObservationRefs:   codec.NonNilSlice[SourceObservationID]{obs2},
			EvidenceRefs:            codec.NonNilSlice[string]{obs2.String()},
			SupersedesRevisionRefs:  codec.NonNilSlice[RevisionID]{},
			SupportsRevisionRefs:    codec.NonNilSlice[RevisionID]{},
			ContradictsRevisionRefs: codec.NonNilSlice[RevisionID]{},
		}
		prop := RevisionProposal{
			TargetKind:       ProposalTargetAtom,
			Operation:        ProposalOpCreate,
			Payload:          ProposalPayload{Kind: ProposalTargetAtom, Atom: &AtomProposalPayload{Operation: ProposalOpCreate, Draft: &draft}},
			SourceCohortRefs: codec.NonNilSlice[string]{obs1.String(), obs2.String()},
		}
		fam, pg, ok, err := DeriveProposalDeletionGuards(prop)
		if err != nil || !ok || fam != "atom" {
			t.Fatalf("DeriveProposalDeletionGuards(atom/%s): fam=%q ok=%v err=%v", sc.Kind, fam, ok, err)
		}
		if pg != g1 {
			t.Fatalf("proposal atom guards mismatch for %s: %+v vs %+v", sc.Kind, pg, g1)
		}
	}

	// Non-Create atom proposal returns ok=false.
	tid := ProposalTargetID{Kind: ProposalTargetAtom, AtomID: atomID1}
	baseRev := NewRevisionID()
	nonCreate := RevisionProposal{
		TargetKind:     ProposalTargetAtom,
		TargetID:       &tid,
		BaseRevisionID: &baseRev,
		Operation:      ProposalOpReplace,
		Payload:        ProposalPayload{Kind: ProposalTargetAtom, Atom: &AtomProposalPayload{Operation: ProposalOpReplace}},
	}
	if _, _, ok, err := DeriveProposalDeletionGuards(nonCreate); err != nil || ok {
		t.Fatalf("expected non-Create proposal to return ok=false, got ok=%v err=%v", ok, err)
	}

	// 2. Procedure guards: canonical payload ignores EvidenceRefs so re-proposing the exact same
	//    procedure from fresh evidence produces the exact same CanonicalPayloadHash!
	procDraft1 := ProcedureDraft{
		Scope:   RepositoryScope(repoID),
		Title:   "Deploy Release",
		Summary: "Safe release rollout",
		Kind:    ProcedureKindWorkflow,
		When: ProcedureWhen{
			Goals:    codec.NonNilSlice[string]{"release"},
			Targets:  codec.NonNilSlice[string]{},
			Signals:  codec.NonNilSlice[string]{},
			Stage:    "deploy",
			Requires: codec.NonNilSlice[string]{},
			Excludes: codec.NonNilSlice[string]{},
		},
		ConditionIRVersion: 1,
		ApplicabilityExpr:  ConstraintEq(FieldRevisionActive, BoolValue(true)),
		AvoidExpr:          ConstraintEq(FieldRevisionActive, BoolValue(false)),
		CompletionExpr:     ConstraintEq(FieldRevisionActive, BoolValue(false)),
		Actions: ProcedureActions{
			Stages:   codec.NonNilSlice[string]{"Run tests", "Tag release"},
			Branches: codec.NonNilSlice[ProcedureBranch]{},
			Avoid:    codec.NonNilSlice[string]{},
		},
		Done: ProcedureDone{
			Success: codec.NonNilSlice[string]{"Release live"},
			Abort:   codec.NonNilSlice[string]{"Rollback triggered"},
			Verify:  codec.NonNilSlice[string]{"Healthcheck green"},
		},
		Pitfalls:            codec.NonNilSlice[string]{},
		EvidenceRefs:        codec.NonNilSlice[string]{obs1.String()},
		SupportRevisionRefs: codec.NonNilSlice[RevisionID]{},
	}
	procDraftFreshEv := procDraft1
	procDraftFreshEv.EvidenceRefs = codec.NonNilSlice[string]{obs2.String()}

	pg1, err := DeriveProcedureDeletionGuards(procID1, procDraft1, []string{obs1.String()})
	if err != nil {
		t.Fatalf("DeriveProcedureDeletionGuards #1: %v", err)
	}
	pg2, err := DeriveProcedureDeletionGuards(procID2, procDraftFreshEv, []string{obs2.String()})
	if err != nil {
		t.Fatalf("DeriveProcedureDeletionGuards #2: %v", err)
	}
	if pg1.SemanticKindHash != pg2.SemanticKindHash || pg1.ScopeIdentityHash != pg2.ScopeIdentityHash {
		t.Fatalf("procedure kind/scope hash mismatch: %+v vs %+v", pg1, pg2)
	}
	if pg1.CanonicalPayloadHash != pg2.CanonicalPayloadHash {
		t.Fatalf(
			"procedure canonical_payload_hash must be invariant across fresh evidence_refs: %s vs %s",
			pg1.CanonicalPayloadHash, pg2.CanonicalPayloadHash,
		)
	}
	if pg1.SourceDerivationGuardHash == pg2.SourceDerivationGuardHash {
		t.Fatalf("procedure source_derivation_guard_hash must differ for different source cohorts")
	}

	procProp := RevisionProposal{
		TargetKind: ProposalTargetProcedure,
		Operation:  ProposalOpCreate,
		Payload: ProposalPayload{
			Kind:      ProposalTargetProcedure,
			Procedure: &ProcedureProposalPayload{Operation: ProposalOpCreate, Draft: &procDraft1},
		},
		SourceCohortRefs: codec.NonNilSlice[string]{obs1.String()},
	}
	fam, pPropGuards, ok, err := DeriveProposalDeletionGuards(procProp)
	if err != nil || !ok || fam != "procedure" || pPropGuards != pg1 {
		t.Fatalf("DeriveProposalDeletionGuards(procedure) mismatch: fam=%q ok=%v err=%v got=%+v want=%+v", fam, ok, err, pPropGuards, pg1)
	}

	// 3. CoreMembership guards match DeriveProposalDeletionGuards bit-for-bit.
	cmScope := RepositoryCoreScope(repoID)
	cmG, err := DeriveCoreMembershipDeletionGuards(cmID, atomRev, cmScope, []string{obs1.String()})
	if err != nil {
		t.Fatalf("DeriveCoreMembershipDeletionGuards: %v", err)
	}
	cmProp := RevisionProposal{
		TargetKind: ProposalTargetCoreMembership,
		Operation:  ProposalOpCreate,
		Payload: ProposalPayload{
			Kind: ProposalTargetCoreMembership,
			CoreMembership: &CoreMembershipProposalPayload{
				Action:         CoreActionCreate,
				AtomRevisionID: atomRev,
				ScopeIdentity:  cmScope,
			},
		},
		SourceCohortRefs: codec.NonNilSlice[string]{obs1.String()},
	}
	fam, cmPropG, ok, err := DeriveProposalDeletionGuards(cmProp)
	if err != nil || !ok || fam != "core_membership" || cmPropG != cmG {
		t.Fatalf("DeriveProposalDeletionGuards(core_membership) mismatch: fam=%q ok=%v err=%v got=%+v want=%+v", fam, ok, err, cmPropG, cmG)
	}
}
