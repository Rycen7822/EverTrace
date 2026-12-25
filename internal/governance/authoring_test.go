package governance

import (
	"context"
	"testing"

	"evertrace/internal/model"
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
	res, err := env.svc.CorrectAtom(ctx, corrReq)
	if err != nil || res.Status != ReviewStatusApplied {
		t.Fatalf("CorrectAtom failed: %+v err=%v", res, err)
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

	// Idempotent replay -> NoDelta!
	replay, err := env.svc.CorrectAtom(ctx, corrReq)
	if err != nil || replay.Status != ReviewStatusNoDelta || replay.CurrentRevisionRef != res.CurrentRevisionRef {
		t.Fatalf("expected CorrectAtom replay NoDelta, got %+v err=%v", replay, err)
	}

	// Global atom cannot be directly corrected via CorrectAtom.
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
