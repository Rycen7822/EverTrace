package governance

import (
	"context"
	"strings"
	"testing"

	"evertrace/internal/model"
	"evertrace/internal/security"
	"evertrace/internal/store"
)

func TestReadCreationScope(t *testing.T) {
	env := newRevTestEnv(t)
	ctx := context.Background()

	// Valid local scopes: Repository, Worktree, active Task.
	for name, sc := range map[string]model.Scope{
		"repo":     env.repoScope(),
		"worktree": env.wtScope(),
		"task":     env.taskScope(),
	} {
		chk, err := env.svc.ReadCreationScope(ctx, sc)
		if err != nil || !chk.Available {
			t.Fatalf("scope %s should be available: chk=%+v err=%v", name, chk, err)
		}
	}

	// Global scope is not directly authorable.
	chkGlobal, err := env.svc.ReadCreationScope(ctx, model.GlobalScope())
	if err != nil || chkGlobal.Available {
		t.Fatalf("global scope must not be authorable: %+v err=%v", chkGlobal, err)
	}

	// Terminal task and disabled repo are unavailable.
	termTaskID := model.NewTaskID()
	disabledRepoID := model.NewRepositoryID()
	if err := env.store.WithWriteTx(ctx, func(tx *store.Tx) error {
		nowUS := env.clock.Add(100)
		if err := tx.UpsertTask(store.Task{
			RevisionID:    model.NewRevisionID().String(),
			TaskID:        termTaskID.String(),
			IsCurrent:     true,
			Lifecycle:     "completed",
			CanonicalGoal: "Done task",
			CreatedAtUS:   nowUS,
			OccurredAtUS:  nowUS,
			IngestedAtUS:  nowUS,
			PayloadJSON:   `{}`,
		}); err != nil {
			return err
		}
		return tx.UpsertRepository(store.Repository{
			RepositoryID:       disabledRepoID.String(),
			RepositoryRevision: 1,
			ObjectFormat:       "sha1",
			CommonDirDev:       1,
			CommonDirIno:       2,
			CurrentPath:        "/tmp/disabled-repo",
			UserDisabled:       true,
			RecordedAtUS:       nowUS,
			PayloadJSON:        `{}`,
		})
	}); err != nil {
		t.Fatal(err)
	}

	if chk, err := env.svc.ReadCreationScope(ctx, model.TaskScope(termTaskID)); err != nil || chk.Available {
		t.Fatalf("completed task must not be authorable: %+v err=%v", chk, err)
	}
	if chk, err := env.svc.ReadCreationScope(ctx, model.RepositoryScope(disabledRepoID)); err != nil || chk.Available {
		t.Fatalf("disabled repo must not be authorable: %+v err=%v", chk, err)
	}
}

func TestCreateAtomAuthoringAndIdempotency(t *testing.T) {
	env := newRevTestEnv(t)
	ctx := context.Background()

	reqID := model.NewRequestID()
	req := CreateAtomReq{
		RequestID: reqID,
		Scope:     env.repoScope(),
		Kind:      HumanCreateConstraint,
		Content: model.WebAtomEdit{
			Text:      "Never merge with squash unless explicitly requested.",
			Subject:   "git",
			Predicate: "forbids",
		},
	}

	res, err := env.svc.CreateAtom(ctx, req)
	if err != nil || res.Status != ReviewStatusApplied || res.AuditEventRef == "" {
		t.Fatalf("CreateAtom failed: res=%+v err=%v", res, err)
	}

	// Deterministic proposal_id derived from request_id UUIDv7.
	wantPropID, err := revAuthoredProposalID(reqID)
	if err != nil {
		t.Fatal(err)
	}
	var prop model.RevisionProposal
	if err := env.store.WithReadTx(ctx, func(rx *store.ReadTx) error {
		p, _, err := revGetCurrentProposal(rx, wantPropID)
		if err != nil {
			return err
		}
		prop = *p
		return nil
	}); err != nil {
		t.Fatalf("expected deterministic proposal %s: %v", wantPropID, err)
	}
	if prop.CreatedBy != model.ProposalCreatedByUser || prop.Eligibility != model.EligibilityManualRequired {
		t.Fatalf("unexpected authored proposal metadata: %+v", prop)
	}

	// Exact retry with same request_id returns ReviewStatusNoDelta with same revision & audit ref!
	replay, err := env.svc.CreateAtom(ctx, req)
	if err != nil || replay.Status != ReviewStatusNoDelta || replay.CurrentRevisionRef != res.CurrentRevisionRef || replay.AuditEventRef != res.AuditEventRef {
		t.Fatalf("expected idempotent NoDelta replay, got %+v err=%v", replay, err)
	}

	// Same request_id with mutated payload returns idempotency_conflict!
	badReq := req
	badReq.Content.Text = "Different constraint text"
	conflict, err := env.svc.CreateAtom(ctx, badReq)
	if err != nil || conflict.Status != ReviewStatusConflict || conflict.Reason != "idempotency_conflict" {
		t.Fatalf("expected idempotency_conflict, got %+v err=%v", conflict, err)
	}

	// Claim authoring also succeeds and can be Web-accepted end-to-end.
	claimReqID := model.NewRequestID()
	claimRes, err := env.svc.CreateAtom(ctx, CreateAtomReq{
		RequestID: claimReqID,
		Scope:     env.wtScope(),
		Kind:      HumanCreateClaim,
		Content: model.WebAtomEdit{
			Text:      "Integration tests require CGO_ENABLED=1 for -race.",
			Subject:   "tests",
			Predicate: "notes",
		},
	})
	if err != nil || claimRes.Status != ReviewStatusApplied {
		t.Fatalf("claim authoring failed: %+v err=%v", claimRes, err)
	}
	claimPropID, _ := revAuthoredProposalID(claimReqID)
	claimPropRevID, _ := model.ParseRevisionID(claimRes.CurrentRevisionRef)
	view, err := env.svc.ReadProposalReview(ctx, ProposalReviewQuery{
		ProposalID:         claimPropID,
		ExpectedRevisionID: claimPropRevID,
	})
	if err != nil || !view.WebAcceptAvailable {
		t.Fatalf("review authored claim failed: %+v err=%v", view, err)
	}
	acc, err := env.svc.AcceptProposal(ctx, AcceptProposalReq{
		RequestID:          model.NewRequestID(),
		ReviewedFrontier:   view.Frontier,
		ProposalID:         claimPropID,
		ExpectedRevisionID: view.Proposal.ProposalRevisionID,
		ExpectedDigest:     view.ConfirmationDigest,
	})
	if err != nil || acc.Status != ReviewStatusApplied {
		t.Fatalf("accept authored claim failed: %+v err=%v", acc, err)
	}
}

func TestCorrectAtomAuthoringAndVitality(t *testing.T) {
	env := newRevTestEnv(t)
	ctx := context.Background()

	obs := revTestObs(0x41)
	atom, _ := env.submitAndAcceptAtom(env.atomDraft(model.AtomKindFact, env.repoScope(), "db", "uses", "Uses WAL mode.", obs))

	reqID := model.NewRequestID()
	corrReq := CorrectAtomReq{
		RequestID:      reqID,
		AtomID:         atom.AtomID,
		BaseRevisionID: atom.RevisionID,
		Content: model.WebAtomEdit{
			Text:      "Uses SQLite WAL mode with busy_timeout=5000.",
			Subject:   "db",
			Predicate: "uses",
		},
	}
	var syncedVitalities []store.MemoryVitality
	env.svc.SetVitalitySyncHook(func(v store.MemoryVitality) {
		// ReadTx inside the hook confirms execution is strictly post-commit (outside WriteTx).
		if err := env.store.WithReadTx(ctx, func(rx *store.ReadTx) error {
			persisted, err := rx.GetMemoryVitality(v.ObjectKind, v.ObjectID)
			if err != nil {
				return err
			}
			if persisted.StrongUseCount != v.StrongUseCount {
				t.Errorf("hook saw uncommitted vitality: hook=%+v db=%+v", v, persisted)
			}
			return nil
		}); err != nil {
			t.Errorf("post-commit ReadTx inside VitalitySyncHook failed: %v", err)
		}
		syncedVitalities = append(syncedVitalities, v)
	})

	res, err := env.svc.CorrectAtom(ctx, corrReq)
	if err != nil || res.Status != ReviewStatusApplied {
		t.Fatalf("CorrectAtom failed: %+v err=%v", res, err)
	}
	if len(syncedVitalities) != 1 || syncedVitalities[0].ObjectKind != "atom" ||
		syncedVitalities[0].ObjectID != atom.AtomID.String() || syncedVitalities[0].StrongUseCount != 1 {
		t.Fatalf("expected 1 post-commit vitality sync callback for CorrectAtom, got %+v", syncedVitalities)
	}

	// Verify strong use was recorded in memory_vitality!
	var strongUses int64
	if err := env.store.WithReadTx(ctx, func(rx *store.ReadTx) error {
		stmt, _, err := rx.Conn().Prepare(`SELECT strong_use_count FROM memory_vitality WHERE object_kind = 'atom' AND object_id = ?`)
		if err != nil {
			return err
		}
		defer stmt.Close()
		stmt.BindText(1, atom.AtomID.String())
		if !stmt.Step() {
			t.Fatal("expected memory_vitality row for corrected atom")
		}
		strongUses = stmt.ColumnInt64(0)
		return stmt.Err()
	}); err != nil {
		t.Fatal(err)
	}
	if strongUses < 1 {
		t.Fatalf("expected strong_use_count >= 1, got %d", strongUses)
	}

	// Idempotent replay -> NoDelta (MUST NOT re-invoke VitalitySyncHook)!
	replay, err := env.svc.CorrectAtom(ctx, corrReq)
	if err != nil || replay.Status != ReviewStatusNoDelta || replay.CurrentRevisionRef != res.CurrentRevisionRef {
		t.Fatalf("expected CorrectAtom replay NoDelta, got %+v err=%v", replay, err)
	}
	if len(syncedVitalities) != 1 {
		t.Fatalf("expected VitalitySyncHook NOT called on CorrectAtom replay, got %d calls", len(syncedVitalities))
	}

	// Global atom cannot be directly corrected via CorrectAtom (MUST NOT invoke VitalitySyncHook).
	globalDraft := env.atomDraft(model.AtomKindConstraint, model.GlobalScope(), "global_rule", "requires", "Global rule.", obs)
	globalDraft.SupportsRevisionRefs = []model.RevisionID{atom.RevisionID}
	globalAtom, _ := env.submitAndAcceptAtom(globalDraft)

	badGlobal, err := env.svc.CorrectAtom(ctx, CorrectAtomReq{
		RequestID:      model.NewRequestID(),
		AtomID:         globalAtom.AtomID,
		BaseRevisionID: globalAtom.RevisionID,
		Content:        model.WebAtomEdit{Text: "Edited global.", Subject: "global_rule", Predicate: "requires"},
	})
	if err != nil || badGlobal.Status != ReviewStatusConflict || badGlobal.Reason != "atom_not_correctable" {
		t.Fatalf("expected atom_not_correctable for Global atom, got %+v err=%v", badGlobal, err)
	}
	if len(syncedVitalities) != 1 {
		t.Fatalf("expected VitalitySyncHook NOT called on rejected CorrectAtom, got %d calls", len(syncedVitalities))
	}
}

func TestCreateProcedureSeedAuthoring(t *testing.T) {
	env := newRevTestEnv(t)
	ctx := context.Background()

	reqID := model.NewRequestID()
	req := CreateProcedureSeedReq{
		RequestID:    reqID,
		RepositoryID: env.repoID,
		Kind:         model.ProcedureKindWorkflow,
		Title:        "Release verification runbook",
		Description:  "Verify go vet and race tests before tagging.",
		Stage:        "verify",
		Goals:        []string{"Release verification"},
		Stages:       []string{"Run go vet", "Run go test -race"},
	}
	res, err := env.svc.CreateProcedureSeed(ctx, req)
	if err != nil || res.Status != ReviewStatusApplied {
		t.Fatalf("CreateProcedureSeed failed: %+v err=%v", res, err)
	}

	// Idempotent replay -> NoDelta.
	replay, err := env.svc.CreateProcedureSeed(ctx, req)
	if err != nil || replay.Status != ReviewStatusNoDelta || replay.CurrentRevisionRef != res.CurrentRevisionRef {
		t.Fatalf("CreateProcedureSeed replay failed: %+v err=%v", replay, err)
	}

	// Accept seeded runbook end-to-end!
	propID, _ := revAuthoredProposalID(reqID)
	propRevID, _ := model.ParseRevisionID(res.CurrentRevisionRef)
	view, err := env.svc.ReadProposalReview(ctx, ProposalReviewQuery{
		ProposalID:         propID,
		ExpectedRevisionID: propRevID,
	})
	if err != nil || !view.WebAcceptAvailable {
		t.Fatalf("review seeded runbook failed: %+v err=%v", view, err)
	}
	if view.Proposal.CreatedBy != model.ProposalCreatedByUser || view.Proposal.Eligibility != model.EligibilityManualRequired {
		t.Fatalf("unexpected seeded proposal metadata: %+v", view.Proposal)
	}
	acc, err := env.svc.AcceptProposal(ctx, AcceptProposalReq{
		RequestID:          model.NewRequestID(),
		ReviewedFrontier:   view.Frontier,
		ProposalID:         propID,
		ExpectedRevisionID: view.Proposal.ProposalRevisionID,
		ExpectedDigest:     view.ConfirmationDigest,
	})
	if err != nil || acc.Status != ReviewStatusApplied {
		t.Fatalf("accept seeded runbook failed: %+v err=%v", acc, err)
	}
}

func TestAuthoringS04SecretRedaction(t *testing.T) {
	env := newRevTestEnv(t)
	ctx := context.Background()

	const (
		cCreateText = "S04_AUTH_CREATE_TEXT_11111111"
		cCreatePEM  = "MIIEvQIBADANBgkqhkiG9w0S04AUTHPEM"
		cCreateSubj = "S04_AUTH_CREATE_SUBJ_22222222"
		cCreatePred = "S04_AUTH_CREATE_PRED_33333333"
		cCreateObj  = "S04_AUTH_CREATE_OBJ_44444444"
		cCorrText   = "S04_AUTH_CORR_TEXT_55555555"
		cCorrSubj   = "S04_AUTH_CORR_SUBJ_66666666"
		cCorrPred   = "S04_AUTH_CORR_PRED_77777777"
		cCorrObj    = "S04_AUTH_CORR_OBJ_88888888"
		cProcTitle  = "S04_AUTH_PROC_TITLE_99999999"
		cProcDesc   = "S04_AUTH_PROC_DESC_12121212"
		cProcStage  = "S04_AUTH_PROC_STAGE_34343434"
		cProcGoal   = "S04_AUTH_PROC_GOAL_56565656"
		cProcExcl   = "S04_AUTH_PROC_EXCL_78787878"
		cProcStep   = "S04_AUTH_PROC_STEP_90909090"
	)
	canaries := []string{
		cCreateText, cCreatePEM, cCreateSubj, cCreatePred, cCreateObj,
		cCorrText, cCorrSubj, cCorrPred, cCorrObj,
		cProcTitle, cProcDesc, cProcStage, cProcGoal, cProcExcl, cProcStep,
	}

	pemText := "-----BEGIN PRIVATE KEY-----\n" + cCreatePEM + "\n-----END PRIVATE KEY-----"

	// 1. CreateAtom redacts all WebAtomEdit fields across proposals, audit, atoms, and search_docs.
	createObj := `password="` + cCreateObj + `"`
	createReq := CreateAtomReq{
		RequestID: model.NewRequestID(),
		Scope:     env.repoScope(),
		Kind:      HumanCreateConstraint,
		Content: model.WebAtomEdit{
			Text:      `Never hardcode api_key = "` + cCreateText + `" or ` + pemText,
			Subject:   "Authorization: Bearer " + cCreateSubj,
			Predicate: "token=" + cCreatePred,
			Object:    &createObj,
		},
	}
	createRes, err := env.svc.CreateAtom(ctx, createReq)
	if err != nil || createRes.Status != ReviewStatusApplied {
		t.Fatalf("CreateAtom failed: %+v err=%v", createRes, err)
	}
	createReplay, err := env.svc.CreateAtom(ctx, createReq)
	if err != nil || createReplay.Status != ReviewStatusNoDelta {
		t.Fatalf("CreateAtom idempotent replay failed: %+v err=%v", createReplay, err)
	}
	createPropID, _ := revAuthoredProposalID(createReq.RequestID)
	acceptPendingProposal(t, env, createPropID.String())

	// 2. CorrectAtom redacts all WebAtomEdit fields across proposals, audit, atoms, and search_docs.
	obs := revTestObs(0xd2)
	baseAtom, _ := env.submitAndAcceptAtom(
		env.atomDraft(model.AtomKindFact, env.repoScope(), "auth", "records", "Original clean atom.", obs),
	)
	corrObj := "secret_key=" + cCorrObj
	corrReq := CorrectAtomReq{
		RequestID:      model.NewRequestID(),
		AtomID:         baseAtom.AtomID,
		BaseRevisionID: baseAtom.RevisionID,
		Content: model.WebAtomEdit{
			Text:      `Corrected api_key = "` + cCorrText + `"`,
			Subject:   "Authorization: Bearer " + cCorrSubj,
			Predicate: "credential=" + cCorrPred,
			Object:    &corrObj,
		},
	}
	corrRes, err := env.svc.CorrectAtom(ctx, corrReq)
	if err != nil || corrRes.Status != ReviewStatusApplied {
		t.Fatalf("CorrectAtom failed: %+v err=%v", corrRes, err)
	}
	corrReplay, err := env.svc.CorrectAtom(ctx, corrReq)
	if err != nil || corrReplay.Status != ReviewStatusNoDelta {
		t.Fatalf("CorrectAtom idempotent replay failed: %+v err=%v", corrReplay, err)
	}
	corrPropID, _ := revAuthoredProposalID(corrReq.RequestID)
	acceptPendingProposal(t, env, corrPropID.String())

	// 3. CreateProcedureSeed redacts Title, Description, Stage, Goals, Excludes, Stages across proposals,
	//    audit, procedures, and search_docs.
	seedReq := CreateProcedureSeedReq{
		RequestID:    model.NewRequestID(),
		RepositoryID: env.repoID,
		Kind:         model.ProcedureKindWorkflow,
		Title:        `Deploy api_key = "` + cProcTitle + `"`,
		Description:  "Use Authorization: Bearer " + cProcDesc,
		Stage:        "verify token=" + cProcStage,
		Goals:        []string{"goal password=" + cProcGoal},
		Excludes:     []string{"exclude secret_key=" + cProcExcl},
		Stages:       []string{"step credential=" + cProcStep},
	}
	seedRes, err := env.svc.CreateProcedureSeed(ctx, seedReq)
	if err != nil || seedRes.Status != ReviewStatusApplied {
		t.Fatalf("CreateProcedureSeed failed: %+v err=%v", seedRes, err)
	}
	seedReplay, err := env.svc.CreateProcedureSeed(ctx, seedReq)
	if err != nil || seedReplay.Status != ReviewStatusNoDelta {
		t.Fatalf("CreateProcedureSeed idempotent replay failed: %+v err=%v", seedReplay, err)
	}
	seedPropID, _ := revAuthoredProposalID(seedReq.RequestID)
	acceptPendingProposal(t, env, seedPropID.String())

	// Verify [REDACTED] is present in authored audit events and ZERO raw secrets leaked anywhere in SQLite!
	if err := env.store.WithReadTx(ctx, func(rx *store.ReadTx) error {
		ev, err := revFindAuditByRequestID(rx, createReq.RequestID.String())
		if err != nil {
			return err
		}
		if !strings.Contains(ev.PayloadJSON, security.RedactionToken) {
			t.Fatalf("expected [REDACTED] in create_atom audit payload: %s", ev.PayloadJSON)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	assertNoSecretLeaksInStore(t, ctx, env.store, canaries)
}

func TestAuthoringIdempotencyStrictPayloadComparison(t *testing.T) {
	env := newRevTestEnv(t)
	ctx := context.Background()

	assertIdempConflict := func(label string, res *ReviewActionResult, err error) {
		t.Helper()
		if err != nil || res == nil || res.Status != ReviewStatusConflict || res.Reason != "idempotency_conflict" {
			t.Fatalf("%s: expected idempotency_conflict, got res=%+v err=%v", label, res, err)
		}
	}

	// 1. CreateAtom: mutating Subject, Predicate, or Object with same RequestID must return idempotency_conflict.
	objA := "obj-a"
	objB := "obj-b"
	createReq := CreateAtomReq{
		RequestID: model.NewRequestID(),
		Scope:     env.repoScope(),
		Kind:      HumanCreateConstraint,
		Content: model.WebAtomEdit{
			Text:      "Canonical constraint text.",
			Subject:   "subj-x",
			Predicate: "requires",
			Object:    &objA,
		},
	}
	res, err := env.svc.CreateAtom(ctx, createReq)
	if err != nil || res.Status != ReviewStatusApplied {
		t.Fatalf("CreateAtom failed: res=%+v err=%v", res, err)
	}
	if replay, err := env.svc.CreateAtom(ctx, createReq); err != nil || replay.Status != ReviewStatusNoDelta {
		t.Fatalf("CreateAtom exact replay expected NoDelta, got %+v err=%v", replay, err)
	}

	diffSubj := createReq
	diffSubj.Content.Subject = "different-subj-x"
	r, err := env.svc.CreateAtom(ctx, diffSubj)
	assertIdempConflict("CreateAtom.Subject", r, err)

	diffPred := createReq
	diffPred.Content.Predicate = "forbids"
	r, err = env.svc.CreateAtom(ctx, diffPred)
	assertIdempConflict("CreateAtom.Predicate", r, err)

	diffObjVal := createReq
	diffObjVal.Content.Object = &objB
	r, err = env.svc.CreateAtom(ctx, diffObjVal)
	assertIdempConflict("CreateAtom.ObjectValue", r, err)

	diffObjNil := createReq
	diffObjNil.Content.Object = nil
	r, err = env.svc.CreateAtom(ctx, diffObjNil)
	assertIdempConflict("CreateAtom.ObjectNil", r, err)

	// 2. CorrectAtom: mutating Subject, Predicate, or Object with same RequestID must return idempotency_conflict.
	obs := revTestObs(0xf9)
	baseAtom, _ := env.submitAndAcceptAtom(
		env.atomDraft(model.AtomKindFact, env.repoScope(), "db", "uses", "Uses WAL.", obs),
	)
	corrReq := CorrectAtomReq{
		RequestID:      model.NewRequestID(),
		AtomID:         baseAtom.AtomID,
		BaseRevisionID: baseAtom.RevisionID,
		Content: model.WebAtomEdit{
			Text:      "Uses SQLite WAL mode.",
			Subject:   "db-orig",
			Predicate: "uses",
			Object:    &objA,
		},
	}
	corrRes, err := env.svc.CorrectAtom(ctx, corrReq)
	if err != nil || corrRes.Status != ReviewStatusApplied {
		t.Fatalf("CorrectAtom failed: %+v err=%v", corrRes, err)
	}
	if replay, err := env.svc.CorrectAtom(ctx, corrReq); err != nil || replay.Status != ReviewStatusNoDelta {
		t.Fatalf("CorrectAtom exact replay expected NoDelta, got %+v err=%v", replay, err)
	}

	cSubj := corrReq
	cSubj.Content.Subject = "db-different"
	r, err = env.svc.CorrectAtom(ctx, cSubj)
	assertIdempConflict("CorrectAtom.Subject", r, err)

	cPred := corrReq
	cPred.Content.Predicate = "requires"
	r, err = env.svc.CorrectAtom(ctx, cPred)
	assertIdempConflict("CorrectAtom.Predicate", r, err)

	cObj := corrReq
	cObj.Content.Object = &objB
	r, err = env.svc.CorrectAtom(ctx, cObj)
	assertIdempConflict("CorrectAtom.Object", r, err)

	cObjNil := corrReq
	cObjNil.Content.Object = nil
	r, err = env.svc.CorrectAtom(ctx, cObjNil)
	assertIdempConflict("CorrectAtom.ObjectNil", r, err)

	// 3. CreateProcedureSeed: mutating Description, Stage, Goals, Excludes, or Stages must return idempotency_conflict.
	seedReq := CreateProcedureSeedReq{
		RequestID:    model.NewRequestID(),
		RepositoryID: env.repoID,
		Kind:         model.ProcedureKindWorkflow,
		Title:        "Release runbook",
		Description:  "Original description",
		Stage:        "verify",
		Goals:        []string{"Ship clean release"},
		Excludes:     []string{"Dirty tree"},
		Stages:       []string{"Run vet", "Run race tests"},
	}
	seedRes, err := env.svc.CreateProcedureSeed(ctx, seedReq)
	if err != nil || seedRes.Status != ReviewStatusApplied {
		t.Fatalf("CreateProcedureSeed failed: %+v err=%v", seedRes, err)
	}
	if replay, err := env.svc.CreateProcedureSeed(ctx, seedReq); err != nil || replay.Status != ReviewStatusNoDelta {
		t.Fatalf("CreateProcedureSeed exact replay expected NoDelta, got %+v err=%v", replay, err)
	}

	sDesc := seedReq
	sDesc.Description = "Mutated description"
	r, err = env.svc.CreateProcedureSeed(ctx, sDesc)
	assertIdempConflict("CreateProcedureSeed.Description", r, err)

	sStage := seedReq
	sStage.Stage = "implement"
	r, err = env.svc.CreateProcedureSeed(ctx, sStage)
	assertIdempConflict("CreateProcedureSeed.Stage", r, err)

	sGoals := seedReq
	sGoals.Goals = []string{"Different goal"}
	r, err = env.svc.CreateProcedureSeed(ctx, sGoals)
	assertIdempConflict("CreateProcedureSeed.Goals", r, err)

	sExcl := seedReq
	sExcl.Excludes = []string{"Different exclude"}
	r, err = env.svc.CreateProcedureSeed(ctx, sExcl)
	assertIdempConflict("CreateProcedureSeed.Excludes", r, err)

	sStages := seedReq
	sStages.Stages = []string{"Run vet", "Skip tests"}
	r, err = env.svc.CreateProcedureSeed(ctx, sStages)
	assertIdempConflict("CreateProcedureSeed.Stages", r, err)
}
