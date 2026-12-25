package governance

import (
	"context"
	"testing"

	"evertrace/internal/codec"
	"evertrace/internal/model"
	"evertrace/internal/store"
)

func seedMigratedAtomWithLegacySearchDoc(
	t *testing.T,
	env *revTestEnv,
	subj, pred, text string,
	obs model.SourceObservationID,
) (model.Atom, string, int64) {
	t.Helper()
	ctx := context.Background()
	nowUS := env.clock.Add(1000)
	repoStr := env.repoID.String()
	atom := model.Atom{
		AtomID:          model.NewAtomID(),
		RevisionID:      model.NewRevisionID(),
		Kind:            model.AtomKindFact,
		EpistemicStatus: model.EpistemicUnverified,
		LifecycleStatus: model.AtomLifecycleActive,
		Authority:       model.AuthorityAgentInferred,
		Value: model.AtomValue{
			Text:                 text,
			Subject:              subj,
			Predicate:            pred,
			Qualifiers:           codec.NonNilSlice[model.SemanticQualifier]{},
			CriticalRevisionRefs: codec.NonNilSlice[model.RevisionID]{},
		},
		Scope:                   env.repoScope(),
		ConditionIRVersion:      1,
		ApplicabilityExpr:       model.ApplicabilityAlways(),
		ValidityInterval:        model.ValidityInterval{ValidFromUS: 1_000_000},
		Provenance:              codec.NonNilSlice[model.AtomProvenance]{model.ProvenanceUserAsserted},
		SourceObservationRefs:   codec.NonNilSlice[model.SourceObservationID]{obs},
		EvidenceRefs:            codec.NonNilSlice[string]{obs.String()},
		SupersedesRevisionRefs:  codec.NonNilSlice[model.RevisionID]{},
		SupportsRevisionRefs:    codec.NonNilSlice[model.RevisionID]{},
		ContradictsRevisionRefs: codec.NonNilSlice[model.RevisionID]{},
		CreatedAtUS:             nowUS,
	}
	if err := atom.Validate(); err != nil {
		t.Fatalf("seed migrated atom validate: %v", err)
	}
	raw, err := codec.MarshalCanonical(atom)
	if err != nil {
		t.Fatalf("marshal migrated atom: %v", err)
	}
	legacyDocID := "search:object:object:atom:atom_revision:" + atom.RevisionID.String()
	var seedSeq int64
	err = env.store.WithWriteTx(ctx, func(tx *store.Tx) error {
		if err := tx.UpsertAtom(store.Atom{
			RevisionID:      atom.RevisionID.String(),
			AtomID:          atom.AtomID.String(),
			IsCurrent:       true,
			Kind:            string(atom.Kind),
			ScopeKind:       string(atom.Scope.Kind),
			RepositoryID:    &repoStr,
			LifecycleStatus: string(atom.LifecycleStatus),
			EpistemicStatus: string(atom.EpistemicStatus),
			Authority:       string(atom.Authority),
			Subject:         atom.Value.Subject,
			Predicate:       atom.Value.Predicate,
			Text:            atom.Value.Text,
			CreatedAtUS:     atom.CreatedAtUS,
			OccurredAtUS:    atom.CreatedAtUS,
			IngestedAtUS:    atom.CreatedAtUS,
			PayloadJSON:     string(raw),
		}); err != nil {
			return err
		}
		seedSeq = tx.Seq()
		_, err := tx.UpsertSearchDoc(store.SearchDoc{
			DocID:                 legacyDocID,
			RowVariant:            "object",
			CandidateID:           revStrPtr(atom.RevisionID.String()),
			SourceRef:             revStrPtr(atom.AtomID.String()),
			SourceKind:            revStrPtr("object_projection"),
			ObjectKind:            revStrPtr("atom_revision"),
			Currentness:           revStrPtr("current"),
			Lifecycle:             revStrPtr("active"),
			Epistemic:             revStrPtr(string(atom.EpistemicStatus)),
			Authority:             revStrPtr(string(atom.Authority)),
			InstructionAuthority:  string(model.InstructionAuthorityNone),
			RepositoryID:          &repoStr,
			EventTimeUS:           atom.CreatedAtUS,
			TimeDomain:            "event_time",
			RetrievalCompleteness: "complete",
			Text:                  atom.AtomID.String() + " " + text + " " + subj + " " + pred,
			UpdatedSeq:            seedSeq,
		})
		return err
	})
	if err != nil {
		t.Fatalf("seed migrated atom tx: %v", err)
	}
	return atom, legacyDocID, seedSeq
}

func seedMigratedProcWithLegacySearchDoc(
	t *testing.T,
	env *revTestEnv,
	title, summary string,
	obs model.SourceObservationID,
) (model.ProcedureRevision, string, int64) {
	t.Helper()
	ctx := context.Background()
	nowUS := env.clock.Add(1000)
	repoStr := env.repoID.String()
	draft := env.procDraft(env.repoScope(), title, summary, nil, obs.String())
	pr := model.ProcedureRevision{
		ProcedureID:        model.NewProcedureID(),
		RevisionID:         model.NewRevisionID(),
		RevisionGeneration: 1,
		Draft:              draft,
		SourceWatermark:    1,
		CreatedAtUS:        nowUS,
	}
	if err := pr.Validate(); err != nil {
		t.Fatalf("seed migrated procedure validate: %v", err)
	}
	raw, err := codec.MarshalCanonical(pr)
	if err != nil {
		t.Fatalf("marshal migrated procedure: %v", err)
	}
	legacyDocID := "search:object:object:procedure:" + pr.ProcedureID.String() + ":" + pr.RevisionID.String()
	var seedSeq int64
	err = env.store.WithWriteTx(ctx, func(tx *store.Tx) error {
		if err := tx.UpsertProcedure(store.Procedure{
			RevisionID:       pr.RevisionID.String(),
			ProcedureID:      pr.ProcedureID.String(),
			IsCurrent:        true,
			ScopeKind:        string(pr.Draft.Scope.Kind),
			RepositoryID:     &repoStr,
			PublicationState: string(model.ProcedureActiveProbationary),
			Title:            pr.Draft.Title,
			Summary:          pr.Draft.Summary,
			CreatedAtUS:      pr.CreatedAtUS,
			OccurredAtUS:     pr.CreatedAtUS,
			IngestedAtUS:     pr.CreatedAtUS,
			PayloadJSON:      string(raw),
		}); err != nil {
			return err
		}
		ev := model.ProcedureStateEvent{
			StateEventID:        model.NewRevisionID(),
			ProcedureRevisionID: pr.RevisionID,
			ToState:             model.ProcedureActiveProbationary,
			Reason:              model.ProcReasonAccepted,
			EvidenceRefs:        codec.NonNilSlice[string]{obs.String()},
			CreatedAtUS:         nowUS,
		}
		if err := revUpsertProcedureStateEventModel(tx, ev); err != nil {
			return err
		}
		seedSeq = tx.Seq()
		_, err := tx.UpsertSearchDoc(store.SearchDoc{
			DocID:                 legacyDocID,
			RowVariant:            "object",
			CandidateID:           revStrPtr(pr.RevisionID.String()),
			SourceRef:             revStrPtr(pr.ProcedureID.String()),
			SourceKind:            revStrPtr("object_projection"),
			ObjectKind:            revStrPtr("procedure_revision"),
			Currentness:           revStrPtr("current"),
			Lifecycle:             revStrPtr("active"),
			InstructionAuthority:  string(model.InstructionAuthorityNone),
			RepositoryID:          &repoStr,
			EventTimeUS:           pr.CreatedAtUS,
			TimeDomain:            "event_time",
			RetrievalCompleteness: "complete",
			Text:                  pr.ProcedureID.String() + " " + title + " " + summary,
			UpdatedSeq:            seedSeq,
		})
		return err
	})
	if err != nil {
		t.Fatalf("seed migrated procedure tx: %v", err)
	}
	return pr, legacyDocID, seedSeq
}

func assertFTSParity(t *testing.T, st *store.Store) {
	t.Helper()
	err := st.WithReadTx(context.Background(), func(rx *store.ReadTx) error {
		docsCnt, ftsCnt, ok, err := rx.CheckFTSParity()
		if err != nil {
			return err
		}
		if !ok {
			t.Fatalf("FTS parity broken: search_docs=%d search_fts_docsize=%d", docsCnt, ftsCnt)
		}
		return nil
	})
	if err != nil {
		t.Fatalf("CheckFTSParity: %v", err)
	}
}

func countSearchDocsBySourceRef(t *testing.T, st *store.Store, sourceRef string) (total, current int) {
	t.Helper()
	err := st.WithReadTx(context.Background(), func(rx *store.ReadTx) error {
		tot, err := opsQuerySingleInt64(rx.Conn(),
			`SELECT COUNT(*) FROM search_docs WHERE source_ref = ?`, sourceRef)
		if err != nil {
			return err
		}
		cur, err := opsQuerySingleInt64(rx.Conn(),
			`SELECT COUNT(*) FROM search_docs WHERE source_ref = ? AND currentness = 'current'`, sourceRef)
		if err != nil {
			return err
		}
		total, current = int(tot), int(cur)
		return nil
	})
	if err != nil {
		t.Fatalf("countSearchDocsBySourceRef(%s): %v", sourceRef, err)
	}
	return total, current
}

func acceptProposalForTest(
	t *testing.T,
	env *revTestEnv,
	propID model.RevisionProposalID,
	propRevID model.RevisionID,
) *ReviewActionResult {
	t.Helper()
	ctx := context.Background()
	view, err := env.svc.ReadProposalReview(ctx, ProposalReviewQuery{
		ProposalID:         propID,
		ExpectedRevisionID: propRevID,
	})
	if err != nil || !view.WebAcceptAvailable {
		t.Fatalf("ReadProposalReview(%s): view=%+v err=%v", propID, view, err)
	}
	res, err := env.svc.AcceptProposal(ctx, AcceptProposalReq{
		RequestID:          model.NewRequestID(),
		ReviewedFrontier:   view.Frontier,
		ProposalID:         propID,
		ExpectedRevisionID: view.Proposal.ProposalRevisionID,
		ExpectedDigest:     view.ConfirmationDigest,
	})
	if err != nil || res.Status != ReviewStatusApplied {
		t.Fatalf("AcceptProposal(%s): res=%+v err=%v", propID, res, err)
	}
	return res
}

func TestMigratedAtomCorrectAndAcceptMarksLegacySearchDocHistorical(t *testing.T) {
	env := newRevTestEnv(t)
	ctx := context.Background()
	obs := revTestObs(0xa1)

	atom1, legacyDocID, seedSeq := seedMigratedAtomWithLegacySearchDoc(
		t, env, "migration-canary", "stores", "OBSOLETE_V1_MIGRATED_CANARY", obs,
	)

	// Confirm the legacy migrated row is searchable before correction.
	if err := env.store.WithReadTx(ctx, func(rx *store.ReadTx) error {
		hits, err := rx.SearchFTS(store.FTSSearchRequest{
			Query:       "OBSOLETE_V1_MIGRATED_CANARY",
			Limit:       10,
			CurrentOnly: true,
		})
		if err != nil {
			return err
		}
		if len(hits) != 1 || hits[0].Doc.DocID != legacyDocID {
			t.Fatalf("expected 1 pre-correction hit (%s), got %+v", legacyDocID, hits)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}

	// CorrectAtom + AcceptProposal replaces the migrated atom with fresh v2 text.
	corrReqID := model.NewRequestID()
	corrRes, err := env.svc.CorrectAtom(ctx, CorrectAtomReq{
		RequestID:      corrReqID,
		AtomID:         atom1.AtomID,
		BaseRevisionID: atom1.RevisionID,
		Content: model.WebAtomEdit{
			Subject:   "migration-canary",
			Predicate: "stores",
			Text:      "FRESH_V2_CORRECTED_CANARY",
		},
	})
	if err != nil {
		t.Fatalf("CorrectAtom: %v", err)
	}
	if corrRes.Status != ReviewStatusApplied {
		t.Fatalf("CorrectAtom status=%s reason=%s", corrRes.Status, corrRes.Reason)
	}
	propID, err := revAuthoredProposalID(corrReqID)
	if err != nil {
		t.Fatalf("derive authored proposal id: %v", err)
	}
	propRevID, err := model.ParseRevisionID(corrRes.CurrentRevisionRef)
	if err != nil {
		t.Fatalf("parse correction proposal rev: %v", err)
	}

	_ = acceptProposalForTest(t, env, propID, propRevID)
	var rev2ID string
	if err := env.store.WithReadTx(ctx, func(rx *store.ReadTx) error {
		curAtom, err := rx.GetCurrentAtom(atom1.AtomID.String())
		if err != nil {
			return err
		}
		rev2ID = curAtom.RevisionID
		return nil
	}); err != nil {
		t.Fatalf("GetCurrentAtom: %v", err)
	}
	if rev2ID == atom1.RevisionID.String() {
		t.Fatalf("expected new current atom revision after accept, still got %s", rev2ID)
	}

	total, curCount := countSearchDocsBySourceRef(t, env.store, atom1.AtomID.String())
	if total != 2 || curCount != 1 {
		t.Fatalf("expected 2 total / 1 current search_docs for atom, got total=%d current=%d", total, curCount)
	}
	assertFTSParity(t, env.store)

	if err := env.store.WithReadTx(ctx, func(rx *store.ReadTx) error {
		oldDoc, err := rx.GetSearchDoc(legacyDocID)
		if err != nil {
			return err
		}
		if oldDoc.Currentness == nil || *oldDoc.Currentness != "historical" {
			t.Fatalf("legacy migrated row currentness=%v, want historical", oldDoc.Currentness)
		}
		if oldDoc.UpdatedSeq <= seedSeq {
			t.Fatalf("legacy migrated row updated_seq=%d, want > %d", oldDoc.UpdatedSeq, seedSeq)
		}

		newDoc, err := rx.GetSearchDoc(rev2ID)
		if err != nil {
			return err
		}
		if newDoc.Currentness == nil || *newDoc.Currentness != "current" {
			t.Fatalf("new v2 row currentness=%v, want current", newDoc.Currentness)
		}

		obsHits, err := rx.SearchFTS(store.FTSSearchRequest{
			Query:       "OBSOLETE_V1_MIGRATED_CANARY",
			Limit:       10,
			CurrentOnly: true,
		})
		if err != nil {
			return err
		}
		if len(obsHits) != 0 {
			t.Fatalf("expected 0 current hits for obsolete v1 canary, got %+v", obsHits)
		}

		freshHits, err := rx.SearchFTS(store.FTSSearchRequest{
			Query:       "FRESH_V2_CORRECTED_CANARY",
			Limit:       10,
			CurrentOnly: true,
		})
		if err != nil {
			return err
		}
		if len(freshHits) != 1 || freshHits[0].Doc.DocID != rev2ID {
			t.Fatalf("expected 1 current hit (%s) for fresh v2 canary, got %+v", rev2ID, freshHits)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}

	// Also verify OpsService.Search (normal human search facade) never returns obsolete v1 text.
	opsSvc, err := NewOpsService(env.store, OpsServiceOptions{})
	if err != nil {
		t.Fatalf("NewOpsService: %v", err)
	}
	obsoleteResp, err := opsSvc.Search(ctx, HumanSearchRequest{
		Text:      "OBSOLETE_V1_MIGRATED_CANARY",
		Selection: MemoryScopeSelection{Kind: ScopeSelectionRepository, RepositoryID: &env.repoID},
		Facets:    HumanSearchFacets{TemporalMode: "current", LifecycleBoundary: "active"},
		Limit:     10,
	})
	if err != nil {
		t.Fatalf("OpsService.Search obsolete: %v", err)
	}
	if len(obsoleteResp.Result.Candidates) != 0 {
		t.Fatalf("OpsService.Search returned obsolete migrated atom: %+v", obsoleteResp.Result.Candidates)
	}
	freshResp, err := opsSvc.Search(ctx, HumanSearchRequest{
		Text:      "FRESH_V2_CORRECTED_CANARY",
		Selection: MemoryScopeSelection{Kind: ScopeSelectionRepository, RepositoryID: &env.repoID},
		Facets:    HumanSearchFacets{TemporalMode: "current", LifecycleBoundary: "active"},
		Limit:     10,
	})
	if err != nil {
		t.Fatalf("OpsService.Search fresh: %v", err)
	}
	if len(freshResp.Result.Candidates) != 1 {
		t.Fatalf("OpsService.Search expected 1 fresh result, got %+v", freshResp.Result.Candidates)
	}
}

func TestMigratedAtomDeprecateAndInPlaceUpdateKeepNoDuplicateCurrentDocs(t *testing.T) {
	env := newRevTestEnv(t)
	ctx := context.Background()

	// 1. Deprecating a migrated atom marks legacy rev1 historical and rev2 terminal.
	atom1, legacyDocID, _ := seedMigratedAtomWithLegacySearchDoc(
		t, env, "legacy-rule", "states", "OBSOLETE_V1_DEPRECATE_CANARY", revTestObs(0xa2),
	)
	target := model.ProposalTargetID{Kind: model.ProposalTargetAtom, AtomID: atom1.AtomID}
	baseRev := atom1.RevisionID
	sub, err := env.svc.SubmitProposal(ctx, SubmitProposalRequest{
		TargetKind:     model.ProposalTargetAtom,
		TargetID:       &target,
		BaseRevisionID: &baseRev,
		Operation:      model.ProposalOpDeprecate,
		Payload: model.ProposalPayload{
			Kind: model.ProposalTargetAtom,
			Atom: &model.AtomProposalPayload{
				Operation: model.ProposalOpDeprecate,
				Reason:    "obsolete migrated v1 atom",
			},
		},
		EvidenceRefs:     []string{revTestObs(0xa3).String()},
		SourceCohortRefs: []string{revTestObs(0xa3).String()},
		Eligibility:      model.EligibilityManualRequired,
		CreatedBy:        model.ProposalCreatedByUser,
	})
	if err != nil {
		t.Fatalf("SubmitProposal(deprecate atom): %v", err)
	}
	_ = acceptProposalForTest(t, env, sub.Proposal.ProposalID, sub.Proposal.ProposalRevisionID)

	assertFTSParity(t, env.store)
	if err := env.store.WithReadTx(ctx, func(rx *store.ReadTx) error {
		curAtom, err := rx.GetCurrentAtom(atom1.AtomID.String())
		if err != nil {
			return err
		}
		oldDoc, err := rx.GetSearchDoc(legacyDocID)
		if err != nil {
			return err
		}
		if oldDoc.Currentness == nil || *oldDoc.Currentness != "historical" {
			t.Fatalf("deprecated parent legacy doc currentness=%v, want historical", oldDoc.Currentness)
		}
		newDoc, err := rx.GetSearchDoc(curAtom.RevisionID)
		if err != nil {
			return err
		}
		if newDoc.Currentness == nil || *newDoc.Currentness != "current" ||
			newDoc.Lifecycle == nil || *newDoc.Lifecycle != "terminal" {
			t.Fatalf("deprecated atom new doc want (current, terminal), got (%v, %v)",
				newDoc.Currentness, newDoc.Lifecycle)
		}
		hits, err := rx.SearchFTS(store.FTSSearchRequest{
			Query:       "OBSOLETE_V1_DEPRECATE_CANARY",
			Limit:       10,
			CurrentOnly: true,
			Lifecycle:   "active",
		})
		if err != nil {
			return err
		}
		if len(hits) != 0 {
			t.Fatalf("deprecated migrated atom leaked in active search: %+v", hits)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}

	// 2. Updating an existing migrated atom in-place reuses legacy doc_id without duplicating.
	atom2, legacyDoc2, seq2 := seedMigratedAtomWithLegacySearchDoc(
		t, env, "global-rule", "states", "MIGRATED_INPLACE_ATOM_CANARY", revTestObs(0xa4),
	)
	pending := string(SupportStateRevalidationPending)
	if err := env.store.WithWriteTx(ctx, func(tx *store.Tx) error {
		return revUpsertAtomModel(tx, atom2, &pending)
	}); err != nil {
		t.Fatalf("in-place revUpsertAtomModel: %v", err)
	}
	total, curCount := countSearchDocsBySourceRef(t, env.store, atom2.AtomID.String())
	if total != 1 || curCount != 1 {
		t.Fatalf("in-place migrated atom update duplicated search_docs: total=%d current=%d", total, curCount)
	}
	assertFTSParity(t, env.store)
	if err := env.store.WithReadTx(ctx, func(rx *store.ReadTx) error {
		doc, err := rx.GetSearchDoc(legacyDoc2)
		if err != nil {
			return err
		}
		if doc.UpdatedSeq <= seq2 {
			t.Fatalf("in-place migrated atom updated_seq=%d, want > %d", doc.UpdatedSeq, seq2)
		}
		if doc.SourceKind == nil || *doc.SourceKind != "object_projection" {
			t.Fatalf("expected SourceKind preserved as object_projection, got %v", doc.SourceKind)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}

func TestMigratedProcedureReplaceDeprecateSuspendAndMergeSyncLegacySearchDocs(t *testing.T) {
	env := newRevTestEnv(t)
	ctx := context.Background()

	// 1. Replace migrated procedure P1 -> rev1 legacy row becomes (historical, terminal), rev2 is sole current/active.
	p1, legacyP1, _ := seedMigratedProcWithLegacySearchDoc(
		t, env, "OBSOLETE_V1_PROC_REPLACE_CANARY", "old migrated runbook", revTestObs(0xb1),
	)
	replDraft := env.procDraft(
		env.repoScope(), "FRESH_V2_PROC_REPLACE_CANARY", "fresh v2 runbook", nil, revTestObs(0xb2).String(),
	)
	p1Target := model.ProposalTargetID{Kind: model.ProposalTargetProcedure, ProcedureID: p1.ProcedureID}
	p1Base := p1.RevisionID
	subRepl, err := env.svc.SubmitProposal(ctx, SubmitProposalRequest{
		TargetKind:     model.ProposalTargetProcedure,
		TargetID:       &p1Target,
		BaseRevisionID: &p1Base,
		Operation:      model.ProposalOpReplace,
		Payload: model.ProposalPayload{
			Kind: model.ProposalTargetProcedure,
			Procedure: &model.ProcedureProposalPayload{
				Operation: model.ProposalOpReplace,
				Draft:     &replDraft,
			},
		},
		EvidenceRefs:     []string{revTestObs(0xb2).String()},
		SourceCohortRefs: []string{revTestObs(0xb2).String()},
		Eligibility:      model.EligibilityManualRequired,
		CreatedBy:        model.ProposalCreatedByUser,
	})
	if err != nil {
		t.Fatalf("SubmitProposal(replace proc): %v", err)
	}
	_ = acceptProposalForTest(t, env, subRepl.Proposal.ProposalID, subRepl.Proposal.ProposalRevisionID)
	totalP1, curP1 := countSearchDocsBySourceRef(t, env.store, p1.ProcedureID.String())
	if totalP1 != 2 || curP1 != 1 {
		t.Fatalf("replaced migrated proc want total=2 current=1, got total=%d current=%d", totalP1, curP1)
	}
	if err := env.store.WithReadTx(ctx, func(rx *store.ReadTx) error {
		curProc, err := rx.GetCurrentProcedure(p1.ProcedureID.String())
		if err != nil {
			return err
		}
		oldDoc, err := rx.GetSearchDoc(legacyP1)
		if err != nil {
			return err
		}
		if oldDoc.Currentness == nil || *oldDoc.Currentness != "historical" ||
			oldDoc.Lifecycle == nil || *oldDoc.Lifecycle != "terminal" {
			t.Fatalf("replaced migrated proc legacy row want (historical, terminal), got (%v, %v)",
				oldDoc.Currentness, oldDoc.Lifecycle)
		}
		obsHits, err := rx.SearchFTS(store.FTSSearchRequest{
			Query: "OBSOLETE_V1_PROC_REPLACE_CANARY", Limit: 10, CurrentOnly: true,
		})
		if err != nil {
			return err
		}
		if len(obsHits) != 0 {
			t.Fatalf("obsolete migrated procedure leaked in current search: %+v", obsHits)
		}
		freshHits, err := rx.SearchFTS(store.FTSSearchRequest{
			Query: "FRESH_V2_PROC_REPLACE_CANARY", Limit: 10, CurrentOnly: true, Lifecycle: "active",
		})
		if err != nil {
			return err
		}
		if len(freshHits) != 1 || freshHits[0].Doc.DocID != curProc.RevisionID {
			t.Fatalf("expected 1 fresh procedure hit (%s), got %+v", curProc.RevisionID, freshHits)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}

	// 2. Deprecate migrated procedure P2 in-place -> reuses legacy doc_id with lifecycle="terminal", zero duplicate.
	p2, legacyP2, _ := seedMigratedProcWithLegacySearchDoc(
		t, env, "OBSOLETE_V1_PROC_DEPRECATE_CANARY", "deprecated migrated runbook", revTestObs(0xb3),
	)
	p2Target := model.ProposalTargetID{Kind: model.ProposalTargetProcedure, ProcedureID: p2.ProcedureID}
	p2Base := p2.RevisionID
	subDep, err := env.svc.SubmitProposal(ctx, SubmitProposalRequest{
		TargetKind:     model.ProposalTargetProcedure,
		TargetID:       &p2Target,
		BaseRevisionID: &p2Base,
		Operation:      model.ProposalOpDeprecate,
		Payload: model.ProposalPayload{
			Kind: model.ProposalTargetProcedure,
			Procedure: &model.ProcedureProposalPayload{
				Operation: model.ProposalOpDeprecate,
				Reason:    "obsolete migrated v1 procedure",
			},
		},
		EvidenceRefs:     []string{revTestObs(0xb4).String()},
		SourceCohortRefs: []string{revTestObs(0xb4).String()},
		Eligibility:      model.EligibilityManualRequired,
		CreatedBy:        model.ProposalCreatedByUser,
	})
	if err != nil {
		t.Fatalf("SubmitProposal(deprecate proc): %v", err)
	}
	_ = acceptProposalForTest(t, env, subDep.Proposal.ProposalID, subDep.Proposal.ProposalRevisionID)
	totalP2, curP2 := countSearchDocsBySourceRef(t, env.store, p2.ProcedureID.String())
	if totalP2 != 1 || curP2 != 1 {
		t.Fatalf("deprecated migrated proc want total=1 current=1 (in-place), got total=%d current=%d", totalP2, curP2)
	}
	if err := env.store.WithReadTx(ctx, func(rx *store.ReadTx) error {
		doc, err := rx.GetSearchDoc(legacyP2)
		if err != nil {
			return err
		}
		if doc.Lifecycle == nil || *doc.Lifecycle != "terminal" {
			t.Fatalf("deprecated migrated proc legacy doc lifecycle=%v, want terminal", doc.Lifecycle)
		}
		hits, err := rx.SearchFTS(store.FTSSearchRequest{
			Query: "OBSOLETE_V1_PROC_DEPRECATE_CANARY", Limit: 10, CurrentOnly: true, Lifecycle: "active",
		})
		if err != nil {
			return err
		}
		if len(hits) != 0 {
			t.Fatalf("deprecated migrated proc leaked in active search: %+v", hits)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}

	// 3. Suspend migrated procedure P3 in-place -> reuses legacy doc_id with lifecycle="terminal", zero duplicate.
	p3, legacyP3, _ := seedMigratedProcWithLegacySearchDoc(
		t, env, "OBSOLETE_V1_PROC_SUSPEND_CANARY", "suspended migrated runbook", revTestObs(0xb5),
	)
	suspRes, err := env.svc.SuspendProcedure(ctx, SuspendProcedureReq{
		RequestID:           model.NewRequestID(),
		ProcedureRevisionID: p3.RevisionID,
	})
	if err != nil || suspRes.Status != ReviewStatusApplied {
		t.Fatalf("SuspendProcedure: res=%+v err=%v", suspRes, err)
	}
	totalP3, curP3 := countSearchDocsBySourceRef(t, env.store, p3.ProcedureID.String())
	if totalP3 != 1 || curP3 != 1 {
		t.Fatalf("suspended migrated proc want total=1 current=1 (in-place), got total=%d current=%d", totalP3, curP3)
	}
	if err := env.store.WithReadTx(ctx, func(rx *store.ReadTx) error {
		doc, err := rx.GetSearchDoc(legacyP3)
		if err != nil {
			return err
		}
		if doc.Lifecycle == nil || *doc.Lifecycle != "terminal" {
			t.Fatalf("suspended migrated proc legacy doc lifecycle=%v, want terminal", doc.Lifecycle)
		}
		hits, err := rx.SearchFTS(store.FTSSearchRequest{
			Query: "OBSOLETE_V1_PROC_SUSPEND_CANARY", Limit: 10, CurrentOnly: true, Lifecycle: "active",
		})
		if err != nil {
			return err
		}
		if len(hits) != 0 {
			t.Fatalf("suspended migrated proc leaked in active search: %+v", hits)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}

	// 4. Merge migrated procedures P4 + P5 -> P4 rev1 (historical, terminal), P5 rev1 (current, terminal), new P4 rev2 (current, active).
	p4, legacyP4, _ := seedMigratedProcWithLegacySearchDoc(
		t, env, "OBSOLETE_V1_PROC_MERGE_A_CANARY", "merge source A", revTestObs(0xb6),
	)
	p5, legacyP5, _ := seedMigratedProcWithLegacySearchDoc(
		t, env, "OBSOLETE_V1_PROC_MERGE_B_CANARY", "merge source B", revTestObs(0xb7),
	)
	mergeDraft := env.procDraft(
		env.repoScope(), "FRESH_V2_PROC_MERGED_CANARY", "merged v2 runbook", nil, revTestObs(0xb8).String(),
	)
	p4Target := model.ProposalTargetID{Kind: model.ProposalTargetProcedure, ProcedureID: p4.ProcedureID}
	p4Base := p4.RevisionID
	subMerge, err := env.svc.SubmitProposal(ctx, SubmitProposalRequest{
		TargetKind:     model.ProposalTargetProcedure,
		TargetID:       &p4Target,
		BaseRevisionID: &p4Base,
		Operation:      model.ProposalOpMerge,
		Payload: model.ProposalPayload{
			Kind: model.ProposalTargetProcedure,
			Procedure: &model.ProcedureProposalPayload{
				Operation:          model.ProposalOpMerge,
				Draft:              &mergeDraft,
				MergedRevisionRefs: revNormalizeRevisions([]model.RevisionID{p4.RevisionID, p5.RevisionID}),
			},
		},
		EvidenceRefs:     []string{revTestObs(0xb8).String()},
		SourceCohortRefs: []string{revTestObs(0xb8).String()},
		Eligibility:      model.EligibilityManualRequired,
		CreatedBy:        model.ProposalCreatedByUser,
	})
	if err != nil {
		t.Fatalf("SubmitProposal(merge procs): %v", err)
	}
	_ = acceptProposalForTest(t, env, subMerge.Proposal.ProposalID, subMerge.Proposal.ProposalRevisionID)
	totalP4, curP4 := countSearchDocsBySourceRef(t, env.store, p4.ProcedureID.String())
	totalP5, curP5 := countSearchDocsBySourceRef(t, env.store, p5.ProcedureID.String())
	if totalP4 != 2 || curP4 != 1 || totalP5 != 1 || curP5 != 1 {
		t.Fatalf("merged migrated procs counts unexpected: P4=(%d,%d) P5=(%d,%d)", totalP4, curP4, totalP5, curP5)
	}
	assertFTSParity(t, env.store)
	if err := env.store.WithReadTx(ctx, func(rx *store.ReadTx) error {
		doc4, err := rx.GetSearchDoc(legacyP4)
		if err != nil {
			return err
		}
		if doc4.Currentness == nil || *doc4.Currentness != "historical" ||
			doc4.Lifecycle == nil || *doc4.Lifecycle != "terminal" {
			t.Fatalf("merged P4 legacy doc want (historical, terminal), got (%v, %v)",
				doc4.Currentness, doc4.Lifecycle)
		}
		doc5, err := rx.GetSearchDoc(legacyP5)
		if err != nil {
			return err
		}
		if doc5.Currentness == nil || *doc5.Currentness != "current" ||
			doc5.Lifecycle == nil || *doc5.Lifecycle != "terminal" {
			t.Fatalf("merged P5 legacy doc want (current, terminal), got (%v, %v)",
				doc5.Currentness, doc5.Lifecycle)
		}
		for _, obsolete := range []string{"OBSOLETE_V1_PROC_MERGE_A_CANARY", "OBSOLETE_V1_PROC_MERGE_B_CANARY"} {
			hits, err := rx.SearchFTS(store.FTSSearchRequest{
				Query: obsolete, Limit: 10, CurrentOnly: true, Lifecycle: "active",
			})
			if err != nil {
				return err
			}
			if len(hits) != 0 {
				t.Fatalf("merged obsolete migrated proc %s leaked in active search: %+v", obsolete, hits)
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}
