package procedure_test

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"evertrace/internal/codec"
	"evertrace/internal/model"
	"evertrace/internal/procedure"
	"evertrace/internal/search"
	"evertrace/internal/store"
)

func (f *testFixture) seedProcedureWithSearchDoc(
	rev model.ProcedureRevision,
	pub model.ProcedurePublicationState,
	isCurrent bool,
	docID string,
	currentness string,
	lifecycle string,
) {
	f.t.Helper()
	raw, err := json.Marshal(rev)
	if err != nil {
		f.t.Fatal(err)
	}
	rStr := f.repoID.String()
	ev := model.ProcedureStateEvent{
		StateEventID:        model.NewRevisionID(),
		ProcedureRevisionID: rev.RevisionID,
		FromState:           nil,
		ToState:             model.ProcedureActiveProbationary,
		Reason:              model.ProcReasonAccepted,
		EvidenceRefs:        codec.NonNilSlice[string]{"obs:seed"},
		CreatedAtUS:         f.nowUS,
	}
	if pub != model.ProcedureActiveProbationary {
		from := model.ProcedureActiveProbationary
		ev.FromState = &from
		ev.ToState = pub
		ev.Reason = model.ProcReasonManual
		if pub == model.ProcedureReviewHold {
			ev.ResumeState = &from
			ev.Reason = model.ProcReasonSuspectedHarm
		}
	}
	evJSON, err := json.Marshal(ev)
	if err != nil {
		f.t.Fatal(err)
	}
	if docID == "" {
		docID = rev.RevisionID.String()
	}
	revIDStr := rev.RevisionID.String()
	procIDStr := rev.ProcedureID.String()
	objKind := "procedure_revision"
	parts := []string{rev.Draft.Title, rev.Draft.Summary}
	parts = append(parts, rev.Draft.Actions.Stages...)
	parts = append(parts, rev.Draft.When.Goals...)

	if err := f.st.WithWriteTx(context.Background(), func(tx *store.Tx) error {
		if err := tx.UpsertProcedure(store.Procedure{
			RevisionID:       revIDStr,
			ProcedureID:      procIDStr,
			IsCurrent:        isCurrent,
			ScopeKind:        string(rev.Draft.Scope.Kind),
			RepositoryID:     &rStr,
			PublicationState: string(pub),
			Title:            rev.Draft.Title,
			Summary:          rev.Draft.Summary,
			CreatedAtUS:      rev.CreatedAtUS,
			OccurredAtUS:     rev.CreatedAtUS,
			IngestedAtUS:     rev.CreatedAtUS,
			PayloadJSON:      string(raw),
		}); err != nil {
			return err
		}
		var fromStr, resumeStr *string
		if ev.FromState != nil {
			v := string(*ev.FromState)
			fromStr = &v
		}
		if ev.ResumeState != nil {
			v := string(*ev.ResumeState)
			resumeStr = &v
		}
		if err := tx.UpsertProcedureStateEvent(store.ProcedureStateEvent{
			StateEventID:        ev.StateEventID.String(),
			ProcedureRevisionID: revIDStr,
			FromState:           fromStr,
			ToState:             string(ev.ToState),
			Reason:              string(ev.Reason),
			ResumeState:         resumeStr,
			IsCurrent:           true,
			CreatedAtUS:         ev.CreatedAtUS,
			PayloadJSON:         string(evJSON),
		}); err != nil {
			return err
		}
		cur := currentness
		life := lifecycle
		_, err := tx.UpsertSearchDoc(store.SearchDoc{
			DocID:                 docID,
			RowVariant:            "object",
			CandidateID:           &revIDStr,
			SourceRef:             &procIDStr,
			ObjectKind:            &objKind,
			Currentness:           &cur,
			Lifecycle:             &life,
			InstructionAuthority:  string(model.InstructionAuthorityNone),
			RepositoryID:          &rStr,
			EventTimeUS:           rev.CreatedAtUS,
			RecordedAtUS:          rev.CreatedAtUS,
			TimeDomain:            "recorded",
			RetrievalCompleteness: "complete",
			Text:                  strings.Join(parts, "\n"),
		})
		return err
	}); err != nil {
		f.t.Fatal(err)
	}
}

func assertSearchDocState(t *testing.T, st *store.Store, docID, wantCur, wantLife string) {
	t.Helper()
	if err := st.WithReadTx(context.Background(), func(rx *store.ReadTx) error {
		doc, err := rx.GetSearchDoc(docID)
		if err != nil {
			return err
		}
		gotCur, gotLife := "", ""
		if doc.Currentness != nil {
			gotCur = *doc.Currentness
		}
		if doc.Lifecycle != nil {
			gotLife = *doc.Lifecycle
		}
		if gotCur != wantCur || gotLife != wantLife {
			t.Fatalf(
				"search_docs[%s] = (currentness=%q, lifecycle=%q), want (%q, %q)",
				docID, gotCur, gotLife, wantCur, wantLife,
			)
		}
		docsCount, ftsCount, ok, err := rx.CheckFTSParity()
		if err != nil {
			return err
		}
		if !ok {
			t.Fatalf("FTS parity broken: search_docs=%d search_fts_docsize=%d", docsCount, ftsCount)
		}
		return nil
	}); err != nil {
		t.Fatalf("assertSearchDocState(%s): %v", docID, err)
	}
}

func activeProcedureFTSHit(t *testing.T, st *store.Store, repoID model.RepositoryID, query, revID string) bool {
	t.Helper()
	var found bool
	if err := st.WithReadTx(context.Background(), func(rx *store.ReadTx) error {
		hits, err := rx.SearchFTS(store.FTSSearchRequest{
			Query:        query,
			Limit:        10,
			ObjectKinds:  []string{"procedure_revision"},
			CurrentOnly:  true,
			Lifecycle:    "active",
			RepositoryID: repoID.String(),
		})
		if err != nil {
			return err
		}
		for _, h := range hits {
			if h.Doc.CandidateID != nil && *h.Doc.CandidateID == revID {
				found = true
				break
			}
		}
		return nil
	}); err != nil {
		t.Fatalf("SearchFTS(%q): %v", query, err)
	}
	return found
}

func TestRollbackProcedureSyncsSearchDocsAndFTS(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()

	// Seed v1 (superseded, historical/terminal) and v2 (active_probationary, current/active).
	v1 := makeRev(model.RepositoryScope(f.repoID), "quasar-v1-runbook", f.nowUS)
	v1.Draft.Summary = "restore quasaralpha checklist before deploy"
	f.seedProcedureWithSearchDoc(v1, model.ProcedureSuperseded, false, "", "historical", "terminal")

	v2 := v1
	v2.RevisionID = model.NewRevisionID()
	pV1 := v1.RevisionID
	v2.ParentRevisionID = &pV1
	v2.RevisionGeneration = 2
	v2.Draft.Title = "quasar-v2-broken"
	v2.Draft.Summary = "broken quasarbeta steps"
	f.seedProcedureWithSearchDoc(v2, model.ProcedureActiveProbationary, true, "", "current", "active")

	// Before rollback: v2 is searchable, v1 is not.
	if activeProcedureFTSHit(t, f.st, f.repoID, "quasaralpha", v1.RevisionID.String()) {
		t.Fatalf("superseded v1 should not be active/current before rollback")
	}
	if !activeProcedureFTSHit(t, f.st, f.repoID, "quasarbeta", v2.RevisionID.String()) {
		t.Fatalf("active v2 should be searchable before rollback")
	}

	// Rollback v2 -> restore v1.
	rb, err := f.svc.RollbackProcedure(
		ctx,
		v2.RevisionID,
		&v1.RevisionID,
		[]string{"audit:rb-sync-1"},
		f.nowUS+100,
	)
	if err != nil {
		t.Fatalf("RollbackProcedure(v2 -> v1): %v", err)
	}
	if rb.RolledBackEvent.ToState != model.ProcedureRolledBack ||
		rb.RestoredEvent == nil ||
		rb.RestoredEvent.ToState != model.ProcedureActiveProbationary {
		t.Fatalf("unexpected rollback result: %+v", rb)
	}

	assertSearchDocState(t, f.st, v1.RevisionID.String(), "current", "active")
	assertSearchDocState(t, f.st, v2.RevisionID.String(), "historical", "terminal")

	if !activeProcedureFTSHit(t, f.st, f.repoID, "quasaralpha", v1.RevisionID.String()) {
		t.Fatalf("restored v1 must be searchable in FTS after rollback")
	}
	if activeProcedureFTSHit(t, f.st, f.repoID, "quasarbeta", v2.RevisionID.String()) {
		t.Fatalf("rolled-back v2 must not be returned as active/current after rollback")
	}

	// Verify search.Service.Search returns restored v1 and excludes rolled-back v2.
	searchSvc := &search.Service{Store: f.st}
	resV1, err := searchSvc.Search(ctx, search.SearchRequest{
		RequestID: model.NewRequestID().String(),
		Workspace: "@active",
		Input:     "quasaralpha",
		Anchor:    search.QueryAnchor{RepositoryID: &f.repoID},
	})
	if err != nil {
		t.Fatalf("search.Service.Search(v1): %v", err)
	}
	foundV1 := false
	for _, it := range resV1.Items {
		if it.ObjectRevisionRef == v1.RevisionID.String() {
			foundV1 = true
		}
	}
	if !foundV1 {
		t.Fatalf("search.Service.Search did not return restored v1 (%s); got items=%+v", v1.RevisionID, resV1.Items)
	}

	resV2, err := searchSvc.Search(ctx, search.SearchRequest{
		RequestID: model.NewRequestID().String(),
		Workspace: "@active",
		Input:     "quasarbeta",
		Anchor:    search.QueryAnchor{RepositoryID: &f.repoID},
	})
	if err != nil {
		t.Fatalf("search.Service.Search(v2): %v", err)
	}
	for _, it := range resV2.Items {
		if it.ObjectRevisionRef == v2.RevisionID.String() {
			t.Fatalf("search.Service.Search unexpectedly returned rolled-back v2 (%s)", v2.RevisionID)
		}
	}

	// Rollback v1 without a restore parent: remains current, lifecycle becomes terminal.
	if _, err := f.svc.RollbackProcedure(
		ctx,
		v1.RevisionID,
		nil,
		[]string{"audit:rb-sync-2"},
		f.nowUS+200,
	); err != nil {
		t.Fatalf("RollbackProcedure(v1, nil): %v", err)
	}
	assertSearchDocState(t, f.st, v1.RevisionID.String(), "current", "terminal")
	if activeProcedureFTSHit(t, f.st, f.repoID, "quasaralpha", v1.RevisionID.String()) {
		t.Fatalf("rolled-back v1 must not match active FTS search")
	}

	// Migrated-style doc_id ("search:object:object:procedure:<procID>:<revID>") syncs in-place without duplicates.
	m1 := makeRev(model.RepositoryScope(f.repoID), "migrated-v1", f.nowUS+300)
	m1.Draft.Summary = "migratedomega restore target"
	m1DocID := "search:object:object:procedure:" + m1.ProcedureID.String() + ":" + m1.RevisionID.String()
	f.seedProcedureWithSearchDoc(m1, model.ProcedureSuperseded, false, m1DocID, "historical", "terminal")

	m2 := m1
	m2.RevisionID = model.NewRevisionID()
	pM1 := m1.RevisionID
	m2.ParentRevisionID = &pM1
	m2.RevisionGeneration = 2
	m2.Draft.Title = "migrated-v2"
	m2DocID := "search:object:object:procedure:" + m2.ProcedureID.String() + ":" + m2.RevisionID.String()
	f.seedProcedureWithSearchDoc(m2, model.ProcedureActiveProbationary, true, m2DocID, "current", "active")

	if _, err := f.svc.RollbackProcedure(
		ctx,
		m2.RevisionID,
		&m1.RevisionID,
		[]string{"audit:rb-migrated"},
		f.nowUS+400,
	); err != nil {
		t.Fatalf("RollbackProcedure(migrated): %v", err)
	}
	assertSearchDocState(t, f.st, m1DocID, "current", "active")
	assertSearchDocState(t, f.st, m2DocID, "historical", "terminal")
	if !activeProcedureFTSHit(t, f.st, f.repoID, "migratedomega", m1.RevisionID.String()) {
		t.Fatalf("migrated restored m1 must be searchable after rollback")
	}
	if err := f.st.WithReadTx(ctx, func(rx *store.ReadTx) error {
		docsCount, ftsCount, ok, err := rx.CheckFTSParity()
		if err != nil {
			return err
		}
		if !ok || docsCount != 4 {
			t.Fatalf("expected 4 total search_docs with parity (no duplicate doc_id), got docs=%d fts=%d ok=%v",
				docsCount, ftsCount, ok)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}

func TestNegativeHarmAndDismissSyncSearchDocsLifecycle(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	rStr := f.repoID.String()
	wStr := f.wtID.String()

	// Helper to update a usage's AttemptIDs and OutcomeSupported for negative recording.
	attachAttempt := func(base model.ProcedureUsageRevision, attID model.AttemptID, failSig *string) model.ProcedureUsageRevision {
		u := base
		u.AttemptIDs = codec.NonNilSlice[model.AttemptID]{attID}
		u.OutcomeSupported = model.ProcTruthFalse
		u.LocalContext.FailureSignature = failSig
		u.UsageRevisionID = model.NewRevisionID()
		prev := base.UsageRevisionID
		u.PredecessorRevisionID = &prev
		u.RevisionGeneration++
		raw, err := json.Marshal(u)
		if err != nil {
			t.Fatal(err)
		}
		if err := f.st.WithWriteTx(ctx, func(tx *store.Tx) error {
			return tx.UpsertProcedureUsage(store.ProcedureUsage{
				UsageRevisionID:     u.UsageRevisionID.String(),
				ProcedureUsageID:    u.ProcedureUsageID.String(),
				ProcedureRevisionID: u.ProcedureRevisionID.String(),
				IsCurrent:           true,
				TaskID:              u.TaskID.String(),
				WorkstreamID:        u.WorkstreamID.String(),
				RepositoryID:        &rStr,
				WorktreeID:          &wStr,
				OutcomeSupported:    "false",
				PayloadJSON:         string(raw),
			})
		}); err != nil {
			t.Fatal(err)
		}
		return u
	}

	// --- Case 1: Unbounded SuspectedHarm -> ReviewHold, then DismissAttribution -> ActiveProbationary ---
	unbRev := makeRev(model.RepositoryScope(f.repoID), "dismiss-sync-skill", f.nowUS)
	unbRev.Draft.Summary = "zephyrdismiss checklist"
	unbRev.Draft.StageAlignment = &model.ProcedureStageAlignment{
		Main: codec.NonNilSlice[model.ProcedureStepAlignment]{
			alignStep("one", "two"),
			alignStep("two", "done"),
		},
		Branches: codec.NonNilSlice[model.ProcedureBranchAlignment]{},
	}
	f.seedProcedureWithSearchDoc(unbRev, model.ProcedureActiveProbationary, true, "", "current", "active")

	failSig := "err_sync_unb"
	t1, ws1, ep1, _ := f.seedTaskWorkstreamEpisode(nil, nil, []string{"root:sync-unb"})
	adv1, _, _ := f.routeConfirmAndCompleteUsage(unbRev, t1, ws1, ep1, false)
	att1, res1, _ := f.seedAttemptAndResult(
		t1, ws1, ep1, unbRev.RevisionID,
		model.VerifierFailed, procedure.ExecFailed, &failSig,
		procedure.VerifierStatusFailed, nil,
	)
	u1 := attachAttempt(adv1.Usage, att1.AttemptID, nil)

	negUnb, err := f.svc.RecordNegative(ctx, procedure.RecordNegativeRequest{
		ProcedureUsageID:  u1.ProcedureUsageID,
		SessionID:         "sess-sync-unb",
		ResultRevisionIDs: []model.RevisionID{res1.RevisionID},
		NowUS:             f.nowUS + 100,
	})
	if err != nil {
		t.Fatalf("RecordNegative unbounded: %v", err)
	}
	if negUnb.StateEvent == nil || negUnb.StateEvent.ToState != model.ProcedureReviewHold {
		t.Fatalf("expected ReviewHold, got %+v", negUnb)
	}
	assertSearchDocState(t, f.st, unbRev.RevisionID.String(), "current", "active")

	// Simulate stale terminal lifecycle before DismissAttribution to prove DismissAttribution restores "active".
	if err := f.st.WithWriteTx(ctx, func(tx *store.Tx) error {
		doc, err := tx.GetSearchDoc(unbRev.RevisionID.String())
		if err != nil {
			return err
		}
		term := "terminal"
		doc.Lifecycle = &term
		doc.UpdatedSeq = tx.Seq()
		_, err = tx.UpsertSearchDoc(*doc)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	assertSearchDocState(t, f.st, unbRev.RevisionID.String(), "current", "terminal")

	addReplayResult := func(
		attID model.AttemptID,
		st procedure.VerifierStatus,
		fail *model.ResultFailure,
		atUS int64,
	) model.RevisionID {
		resID := model.NewResultEvidenceID()
		revID := model.NewRevisionID()
		rec := procedure.ResultEvidenceRecord{
			ResultEvidenceID: resID,
			RevisionID:       revID,
			AttemptID:        attID,
			Completeness:     model.CaptureCompletenessComplete,
			ResultScope:      procedure.ResultScopeComplete,
			VerifierReceipt:  &procedure.VerifierReceipt{Status: st},
			Failure:          fail,
			CreatedAtUS:      atUS,
		}
		raw, err := json.Marshal(rec)
		if err != nil {
			t.Fatal(err)
		}
		if err := f.st.WithWriteTx(ctx, func(tx *store.Tx) error {
			return tx.UpsertResultEvidence(store.ResultEvidence{
				RevisionID:       revID.String(),
				ResultEvidenceID: resID.String(),
				IsCurrent:        true,
				AttemptID:        attID.String(),
				Completeness:     "complete",
				CreatedAtUS:      atUS,
				PayloadJSON:      string(raw),
			})
		}); err != nil {
			t.Fatal(err)
		}
		return revID
	}

	replayPassRev := addReplayResult(att1.AttemptID, procedure.VerifierStatusPassed, nil, f.nowUS+150)

	dismissOut, err := f.svc.ReviewNegative(ctx, procedure.ReviewNegativeRequest{
		NegativeEvidenceID: negUnb.Negative.NegativeEvidenceID,
		Decision:           procedure.ReviewDecisionDismissAttribution,
		ResultRevisionIDs:  []model.RevisionID{replayPassRev},
		NowUS:              f.nowUS + 200,
	})
	if err != nil {
		t.Fatalf("ReviewNegative DismissAttribution: %v", err)
	}
	if dismissOut.StateEvent == nil || dismissOut.StateEvent.ToState != model.ProcedureActiveProbationary {
		t.Fatalf("expected ActiveProbationary after DismissAttribution, got %+v", dismissOut)
	}
	assertSearchDocState(t, f.st, unbRev.RevisionID.String(), "current", "active")
	if !activeProcedureFTSHit(t, f.st, f.repoID, "zephyrdismiss", unbRev.RevisionID.String()) {
		t.Fatalf("restored procedure must match active FTS after DismissAttribution")
	}

	// --- Case 2: RecordNegative ConfirmedHarm -> auto-Suspended sets lifecycle="terminal" ---
	attHarm, resHarm, _ := f.seedAttemptAndResult(
		t1, ws1, ep1, unbRev.RevisionID,
		model.VerifierFailed, procedure.ExecFailed, nil,
		procedure.VerifierStatusFailed,
		&model.ResultFailure{
			Kind: model.ResultFailureVerifier,
			Code: string(model.VerifierFailureDeterministicReparseMismatch),
		},
	)
	uHarm := attachAttempt(u1, attHarm.AttemptID, nil)

	negHarm, err := f.svc.RecordNegative(ctx, procedure.RecordNegativeRequest{
		ProcedureUsageID:  uHarm.ProcedureUsageID,
		SessionID:         "sess-sync-harm",
		ResultRevisionIDs: []model.RevisionID{resHarm.RevisionID},
		NowUS:             f.nowUS + 300,
	})
	if err != nil {
		t.Fatalf("RecordNegative ConfirmedHarm: %v", err)
	}
	if negHarm.StateEvent == nil || negHarm.StateEvent.ToState != model.ProcedureSuspended {
		t.Fatalf("expected Suspended on ConfirmedHarm, got %+v", negHarm)
	}
	assertSearchDocState(t, f.st, unbRev.RevisionID.String(), "current", "terminal")
	if activeProcedureFTSHit(t, f.st, f.repoID, "zephyrdismiss", unbRev.RevisionID.String()) {
		t.Fatalf("auto-suspended procedure must not match active FTS")
	}

	// --- Case 3: ReviewNegative ConfirmHarm -> Suspended sets lifecycle="terminal" ---
	rev2 := makeRev(model.RepositoryScope(f.repoID), "confirm-harm-sync-skill", f.nowUS+400)
	rev2.Draft.Summary = "cobaltconfirm checklist"
	rev2.Draft.ApplicabilityExpr = unbRev.Draft.ApplicabilityExpr
	rev2.Draft.StageAlignment = unbRev.Draft.StageAlignment
	f.seedProcedureWithSearchDoc(rev2, model.ProcedureActiveProbationary, true, "", "current", "active")

	failSig2 := "err_sync_confirm"
	t2, ws2, ep2, _ := f.seedTaskWorkstreamEpisode(nil, nil, []string{"root:sync-confirm"})
	adv2, _, _ := f.routeConfirmAndCompleteUsage(rev2, t2, ws2, ep2, false)
	att2, res2, _ := f.seedAttemptAndResult(
		t2, ws2, ep2, rev2.RevisionID,
		model.VerifierFailed, procedure.ExecFailed, &failSig2,
		procedure.VerifierStatusFailed, nil,
	)
	u2 := attachAttempt(adv2.Usage, att2.AttemptID, nil)

	neg2, err := f.svc.RecordNegative(ctx, procedure.RecordNegativeRequest{
		ProcedureUsageID:  u2.ProcedureUsageID,
		SessionID:         "sess-sync-confirm",
		ResultRevisionIDs: []model.RevisionID{res2.RevisionID},
		NowUS:             f.nowUS + 500,
	})
	if err != nil {
		t.Fatalf("RecordNegative for ConfirmHarm: %v", err)
	}
	if neg2.StateEvent == nil || neg2.StateEvent.ToState != model.ProcedureReviewHold {
		t.Fatalf("expected ReviewHold before ConfirmHarm, got %+v", neg2)
	}

	mismatchRev := addReplayResult(
		att2.AttemptID,
		procedure.VerifierStatusFailed,
		&model.ResultFailure{
			Kind: model.ResultFailureVerifier,
			Code: string(model.VerifierFailureDeterministicReparseMismatch),
		},
		f.nowUS+550,
	)

	confirmOut, err := f.svc.ReviewNegative(ctx, procedure.ReviewNegativeRequest{
		NegativeEvidenceID: neg2.Negative.NegativeEvidenceID,
		Decision:           procedure.ReviewDecisionConfirmHarm,
		ResultRevisionIDs:  []model.RevisionID{mismatchRev},
		NowUS:              f.nowUS + 600,
	})
	if err != nil {
		t.Fatalf("ReviewNegative ConfirmHarm: %v", err)
	}
	if confirmOut.StateEvent == nil || confirmOut.StateEvent.ToState != model.ProcedureSuspended {
		t.Fatalf("expected Suspended on ConfirmHarm, got %+v", confirmOut)
	}
	assertSearchDocState(t, f.st, rev2.RevisionID.String(), "current", "terminal")
	if activeProcedureFTSHit(t, f.st, f.repoID, "cobaltconfirm", rev2.RevisionID.String()) {
		t.Fatalf("ConfirmHarm-suspended procedure must not match active FTS")
	}
}

func TestTransitionPublicationStateRejectsNonCurrentRevision(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()

	v1 := makeRev(model.RepositoryScope(f.repoID), "superseded-v1-guard", f.nowUS)
	v1.Draft.Summary = "noncurrentv1 sentinel"
	f.seedProcedureWithSearchDoc(v1, model.ProcedureSuperseded, false, "", "historical", "terminal")

	v2 := v1
	v2.RevisionID = model.NewRevisionID()
	pV1 := v1.RevisionID
	v2.ParentRevisionID = &pV1
	v2.RevisionGeneration = 2
	v2.Draft.Title = "live-v2-guard"
	v2.Draft.Summary = "currentv2 sentinel"
	f.seedProcedureWithSearchDoc(v2, model.ProcedureActiveProbationary, true, "", "current", "active")

	// Attempting to revive non-current Superseded v1 via TransitionPublicationState MUST fail with ErrConflict.
	_, err := f.svc.TransitionPublicationState(
		ctx,
		v1.RevisionID,
		model.ProcedureActiveProbationary,
		model.ProcReasonRollback,
		[]string{"audit:illegal-revive"},
		f.nowUS+100,
	)
	if !errors.Is(err, procedure.ErrConflict) {
		t.Fatalf("TransitionPublicationState on non-current v1 err = %v, want ErrConflict", err)
	}

	// Verify v1 stayed non-current/superseded and v2 stayed current/active_probationary.
	if err := f.st.WithReadTx(ctx, func(rx *store.ReadTx) error {
		cur, err := rx.GetCurrentProcedure(v1.ProcedureID.String())
		if err != nil {
			return err
		}
		if cur.RevisionID != v2.RevisionID.String() || cur.PublicationState != string(model.ProcedureActiveProbationary) {
			t.Fatalf("unexpected current procedure: rev=%s state=%s", cur.RevisionID, cur.PublicationState)
		}
		stmt, _, err := rx.Conn().Prepare(`SELECT is_current, publication_state FROM procedures WHERE revision_id = ?`)
		if err != nil {
			return err
		}
		defer stmt.Close()
		stmt.BindText(1, v1.RevisionID.String())
		if !stmt.Step() {
			t.Fatalf("missing v1 row")
		}
		if stmt.ColumnInt64(0) != 0 || stmt.ColumnText(1) != string(model.ProcedureSuperseded) {
			t.Fatalf("v1 mutated: is_current=%d state=%q", stmt.ColumnInt64(0), stmt.ColumnText(1))
		}
		return stmt.Err()
	}); err != nil {
		t.Fatal(err)
	}
	assertSearchDocState(t, f.st, v1.RevisionID.String(), "historical", "terminal")
	assertSearchDocState(t, f.st, v2.RevisionID.String(), "current", "active")

	// Valid transitions on current v2 succeed and keep search_docs synced.
	if _, err := f.svc.TransitionPublicationState(
		ctx,
		v2.RevisionID,
		model.ProcedureSuspended,
		model.ProcReasonManual,
		[]string{"audit:manual-suspend"},
		f.nowUS+200,
	); err != nil {
		t.Fatalf("TransitionPublicationState(v2 -> Suspended): %v", err)
	}
	assertSearchDocState(t, f.st, v2.RevisionID.String(), "current", "terminal")

	if _, err := f.svc.TransitionPublicationState(
		ctx,
		v2.RevisionID,
		model.ProcedureActiveProbationary,
		model.ProcReasonManual,
		[]string{"audit:manual-resume"},
		f.nowUS+300,
	); err != nil {
		t.Fatalf("TransitionPublicationState(v2 -> ActiveProbationary): %v", err)
	}
	assertSearchDocState(t, f.st, v2.RevisionID.String(), "current", "active")
}

func TestAdvanceUsageRejectsUnreturnedAndEnforcesPersistedBoundary(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()

	rev := makeRev(model.RepositoryScope(f.repoID), "return-gate-skill", f.nowUS)
	rev.Draft.StageAlignment = &model.ProcedureStageAlignment{
		Main: codec.NonNilSlice[model.ProcedureStepAlignment]{
			alignStep("one", "two"),
			alignStep("two", "done"),
		},
		Branches: codec.NonNilSlice[model.ProcedureBranchAlignment]{},
	}
	f.seedProcedureWithSearchDoc(rev, model.ProcedureActiveProbationary, true, "", "current", "active")

	taskID, wsID, ep, _ := f.seedTaskWorkstreamEpisode(nil, nil, []string{"root:unret"})
	reqID := model.NewRequestID()
	curState := model.ConstraintState{
		Bindings: []model.ConstraintBinding{
			{Field: model.FieldPhaseKind, Value: model.TextValue(string(model.PhaseImplement))},
			{Field: model.FieldRevisionActive, Value: model.BoolValue(true)},
			{Field: model.FieldPhase, Value: model.TextValue("one")},
		},
	}
	routeRes, err := f.svc.RouteTracked(ctx, procedure.TrackedRouteRequest{
		RequestID:          reqID,
		Context:            procedure.RouteContext{Intent: procedure.IntentStageAssistance, TaskID: &taskID, RepositoryID: &f.repoID, WorktreeID: &f.wtID},
		WorkstreamID:       wsID,
		EpisodeRevisionID:  ep.RevisionID,
		CandidateRevisions: []string{rev.RevisionID.String()},
		Constraints:        curState,
		ScenarioFresh:      true,
		RecordUsage:        true,
		NowUS:              f.nowUS,
	})
	if err != nil || len(routeRes.Items) != 1 {
		t.Fatalf("RouteTracked: err=%v res=%+v", err, routeRes)
	}

	loadCurrentUsage := func() model.ProcedureUsageRevision {
		t.Helper()
		var out model.ProcedureUsageRevision
		found := false
		if err := f.st.WithReadTx(ctx, func(rx *store.ReadTx) error {
			rows, _, err := rx.ListProcedureUsageRefs(rev.RevisionID.String(), "", 32)
			if err != nil {
				return err
			}
			for _, r := range rows {
				if r.IsCurrent && r.TaskID == taskID.String() {
					if err := json.Unmarshal([]byte(r.PayloadJSON), &out); err != nil {
						return err
					}
					found = true
					break
				}
			}
			return nil
		}); err != nil {
			t.Fatal(err)
		}
		if !found {
			t.Fatalf("missing current usage for task %s", taskID)
		}
		return out
	}

	routedUsage := loadCurrentUsage()
	if routedUsage.Stage != model.UsageStageRouted {
		t.Fatalf("initial usage stage = %s, want routed", routedUsage.Stage)
	}

	f.nowUS += 500
	att, res, resSeq := f.seedAttemptAndResult(
		taskID, wsID, ep, rev.RevisionID,
		model.VerifierPassed, procedure.ExecCompleted, nil,
		procedure.VerifierStatusPassed, nil,
	)

	makeAdvanceReq := func(
		stage model.ProcedureUsageStage,
		spoofWM uint64,
		spoofRetUS int64,
		opSeq uint64,
		obsTimeUS int64,
	) procedure.AdvanceUsageRequest {
		opAct := model.NewOperationID()
		opVer := model.NewOperationID()
		wbAct := model.NewWorkBindingRevisionID()
		wbVer := model.NewWorkBindingRevisionID()
		seAct := model.NewScopeEffectID()
		obsAct := model.SourceObservationIDFromDigest([32]byte{11})
		obsVer := model.SourceObservationIDFromDigest([32]byte{12})

		pctx := procedure.PhysicalContext{
			ExposureWatermark:   spoofWM,
			FirstReturnedTimeUS: spoofRetUS,
			Operations: map[model.OperationID]procedure.OperationWithSeq{
				opAct: {
					Seq: opSeq,
					Operation: procedure.OperationRecord{
						OperationID:                opAct,
						OperationRevision:          1,
						HostOccurrenceID:           model.HostOccurrenceIDFromDigest([32]byte{11}),
						PairingState:               "paired",
						CorrelationStrength:        model.CorrelationExact,
						NormalizationState:         "normalized",
						InputSourceObservationRefs: []model.SourceObservationID{obsAct},
						ScopeEffectIDs:             []model.ScopeEffectID{seAct},
					},
				},
				opVer: {
					Seq: opSeq + 1,
					Operation: procedure.OperationRecord{
						OperationID:                opVer,
						OperationRevision:          1,
						HostOccurrenceID:           model.HostOccurrenceIDFromDigest([32]byte{12}),
						PairingState:               "paired",
						CorrelationStrength:        model.CorrelationExact,
						NormalizationState:         "normalized",
						InputSourceObservationRefs: []model.SourceObservationID{obsVer},
					},
				},
			},
			InputObsByOp: map[model.OperationID][]procedure.InputObsTiming{
				opAct: {{ObservationID: obsAct, ObsSeq: opSeq, ReceiptRecordedAtUS: obsTimeUS}},
				opVer: {{ObservationID: obsVer, ObsSeq: opSeq + 1, ReceiptRecordedAtUS: obsTimeUS}},
			},
			Bindings: map[model.WorkBindingRevisionID]procedure.WorkBindingRecord{
				wbAct: {
					WorkBindingRevisionID: wbAct,
					RevisionGeneration:    1,
					OperationID:           opAct,
					AssignmentStatus:      "resolved",
					PrimaryBinding: procedure.PrimaryWorkBinding{
						TaskID:       &taskID,
						WorkstreamID: &wsID,
						AttemptID:    &att.AttemptID,
						EpisodeID:    &ep.EpisodeID,
					},
					ScopeEffectRefs: []model.ScopeEffectID{seAct},
					RecordedAtUS:    obsTimeUS,
				},
				wbVer: {
					WorkBindingRevisionID: wbVer,
					RevisionGeneration:    1,
					OperationID:           opVer,
					AssignmentStatus:      "resolved",
					PrimaryBinding: procedure.PrimaryWorkBinding{
						TaskID:       &taskID,
						WorkstreamID: &wsID,
						AttemptID:    &att.AttemptID,
						EpisodeID:    &ep.EpisodeID,
					},
					RecordedAtUS: obsTimeUS,
				},
			},
			CurrentBindingByOperation: map[model.OperationID]model.WorkBindingRevisionID{
				opAct: wbAct,
				opVer: wbVer,
			},
			Attempts: map[model.AttemptID]procedure.AttemptRecord{att.AttemptID: att},
			Episodes: map[model.RevisionID]model.WorkEpisode{ep.RevisionID: ep},
			ScopeEffects: map[model.ScopeEffectID]procedure.ScopeEffectRecord{
				seAct: {ScopeEffectID: seAct, OperationID: opAct, RepositoryID: &f.repoID, WorktreeID: &f.wtID},
			},
			Results: map[model.RevisionID]procedure.ResultWithSeq{
				res.RevisionID: {Result: res, Seq: resSeq},
			},
		}
		compState := model.ConstraintState{
			Bindings: []model.ConstraintBinding{
				{Field: model.FieldPhaseKind, Value: model.TextValue(string(model.PhaseDeliver))},
				{Field: model.FieldRevisionActive, Value: model.BoolValue(true)},
			},
		}
		return procedure.AdvanceUsageRequest{
			UsageID:                   routedUsage.ProcedureUsageID,
			Stage:                     stage,
			AttemptIDs:                []model.AttemptID{att.AttemptID},
			ActionEpisodeRevisionIDs:  []model.RevisionID{ep.RevisionID},
			VerificationEpisodeRevIDs: []model.RevisionID{ep.RevisionID},
			ActionOperationRefs:       []model.OperationID{opAct},
			VerificationOperationRefs: []model.OperationID{opVer},
			WorkBindingRevisionRefs:   []model.WorkBindingRevisionID{wbAct, wbVer},
			ScopeEffectRefs:           []model.ScopeEffectID{seAct},
			EvidenceRefs:              []string{res.RevisionID.String()},
			Constraints:               compState,
			Physical:                  pctx,
			NowUS:                     f.nowUS,
		}
	}

	// 1. Unreturned usage MUST be rejected even with caller-supplied non-zero Physical watermarks!
	_, err = f.svc.AdvanceUsage(ctx, makeAdvanceReq(
		model.UsageStageOutcome, 1, 1, routedUsage.SourceWatermark+10, f.nowUS,
	))
	if !errors.Is(err, procedure.ErrInvalidInput) {
		t.Fatalf("AdvanceUsage on unreturned usage (outcome) err = %v, want ErrInvalidInput", err)
	}
	_, err = f.svc.AdvanceUsage(ctx, makeAdvanceReq(
		model.UsageStageReturned, 1, 1, routedUsage.SourceWatermark+10, f.nowUS,
	))
	if !errors.Is(err, procedure.ErrInvalidInput) {
		t.Fatalf("AdvanceUsage on unreturned usage (returned) err = %v, want ErrInvalidInput", err)
	}
	afterReject := loadCurrentUsage()
	if afterReject.UsageRevisionID != routedUsage.UsageRevisionID ||
		afterReject.Stage != model.UsageStageRouted ||
		afterReject.OutcomeSupported != routedUsage.OutcomeSupported {
		t.Fatalf("unreturned usage mutated: rev=%s stage=%s outcome_supported=%s",
			afterReject.UsageRevisionID, afterReject.Stage, afterReject.OutcomeSupported)
	}

	// 2. ConfirmReturn establishes persisted return boundary.
	f.nowUS += 200
	if err := f.svc.ConfirmReturn(
		ctx,
		reqID.String(),
		model.NewRequestID().String(),
		[]string{rev.RevisionID.String()},
	); err != nil {
		t.Fatalf("ConfirmReturn: %v", err)
	}
	returnedUsage := loadCurrentUsage()
	if returnedUsage.Stage != model.UsageStageReturned {
		t.Fatalf("stage after ConfirmReturn = %s, want returned", returnedUsage.Stage)
	}

	// 3. Even after ConfirmReturn, caller cannot spoof a lower ExposureWatermark/FirstReturnedTimeUS
	// to admit pre-return operations!
	f.nowUS += 200
	_, err = f.svc.AdvanceUsage(ctx, makeAdvanceReq(
		model.UsageStageOutcome, 1, 1, returnedUsage.SourceWatermark, returnedUsage.CreatedAtUS,
	))
	if !errors.Is(err, procedure.ErrInvalidInput) {
		t.Fatalf("AdvanceUsage with spoofed lower watermark err = %v, want ErrInvalidInput", err)
	}

	// 4. Genuine post-return operations (with post-return result) succeed against persisted boundary.
	attPost, resPost, resPostSeq := f.seedAttemptAndResult(
		taskID, wsID, ep, rev.RevisionID,
		model.VerifierPassed, procedure.ExecCompleted, nil,
		procedure.VerifierStatusPassed, nil,
	)
	att, res, resSeq = attPost, resPost, resPostSeq
	advOK, err := f.svc.AdvanceUsage(ctx, makeAdvanceReq(
		model.UsageStageOutcome, 0, 0, returnedUsage.SourceWatermark+10, f.nowUS,
	))
	if err != nil {
		t.Fatalf("AdvanceUsage post-return failed: %v", err)
	}
	if advOK.Usage.Stage != model.UsageStageOutcome || advOK.Usage.OutcomeSupported != model.ProcTruthTrue {
		t.Fatalf("expected outcome + outcome_supported=true, got stage=%s outcome=%s",
			advOK.Usage.Stage, advOK.Usage.OutcomeSupported)
	}
}

func TestSyncProcedureSearchDocTxParentAndLegacyPreservation(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()

	parentRev := makeRev(model.RepositoryScope(f.repoID), "v1 title", f.nowUS)
	childRev := parentRev
	childRev.RevisionID = model.NewRevisionID()
	pID := parentRev.RevisionID
	childRev.ParentRevisionID = &pID
	childRev.RevisionGeneration = 2
	childRev.Draft.Title = "v2 title"

	legacyDocID := "search:object:" + parentRev.RevisionID.String()
	f.seedProcedureWithSearchDoc(parentRev, model.ProcedureActiveProbationary, true, legacyDocID, "current", "active")

	if err := f.st.WithWriteTx(ctx, func(tx *store.Tx) error {
		// Sync child current revision: marks parent search_doc historical and inserts child doc.
		if err := procedure.SyncProcedureSearchDocTx(tx, childRev, model.ProcedureActiveStable, true, f.nowUS+50); err != nil {
			return err
		}
		// Sync parent with suspended state while keeping legacy search:object: doc ID and text intact.
		return procedure.SyncProcedureSearchDocTx(tx, parentRev, model.ProcedureSuspended, false, f.nowUS+60)
	}); err != nil {
		t.Fatalf("SyncProcedureSearchDocTx: %v", err)
	}

	if err := f.st.WithReadTx(ctx, func(rx *store.ReadTx) error {
		pDoc, err := rx.GetSearchDoc(legacyDocID)
		if err != nil {
			return err
		}
		if pDoc.Currentness == nil || *pDoc.Currentness != "historical" ||
			pDoc.Lifecycle == nil || *pDoc.Lifecycle != "terminal" {
			t.Fatalf("parent doc state = (%v, %v), want (historical, terminal)", pDoc.Currentness, pDoc.Lifecycle)
		}
		cDoc, err := rx.GetSearchDoc(childRev.RevisionID.String())
		if err != nil {
			return err
		}
		if cDoc.Currentness == nil || *cDoc.Currentness != "current" ||
			cDoc.Lifecycle == nil || *cDoc.Lifecycle != "active" ||
			!strings.Contains(cDoc.Text, "v2 title") {
			t.Fatalf("child doc mismatch: %+v", cDoc)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}
