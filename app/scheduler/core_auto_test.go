package scheduler

import (
	"context"
	"testing"
	"time"

	"evertrace/app/governance"
	"evertrace/core/codec"
	"evertrace/core/config"
	"evertrace/core/model"
	"evertrace/core/security"
	"evertrace/storage/sqlite"
	"evertrace/storage/store"
)

func TestSchedulerCoreAutomaticJobEndToEnd(t *testing.T) {
	clk := newFakeClock(time.Date(2026, 12, 26, 10, 0, 0, 0, time.UTC))
	st := openTestStore(t, clk)
	ctx := context.Background()

	cfg := config.DefaultConfig()
	cfg.GlobalPromotion.CoreMembership = config.PromotionFullAuto
	effCfg, err := config.NewEffectiveConfig(cfg)
	if err != nil {
		t.Fatalf("NewEffectiveConfig: %v", err)
	}

	var keyBytes [32]byte
	for i := range keyBytes {
		keyBytes[i] = 0xab
	}
	devKey, err := security.DeviceKeyFromBytes(1, keyBytes)
	if err != nil {
		t.Fatalf("DeviceKeyFromBytes: %v", err)
	}

	reviewSvc := governance.NewReviewService(
		st,
		governance.WithReviewClock(clk.Now),
		governance.WithReviewDeviceKey(devKey),
		governance.WithReviewConfigHash(effCfg.Hash()),
		governance.WithReviewGlobalPromotion(cfg.GlobalPromotion),
	)

	sched, err := New(Options{
		Store:           st,
		Config:          effCfg,
		Clock:           clk,
		CoreAutoHandler: reviewSvc.ExecuteCoreAutomaticJob,
	})
	if err != nil {
		t.Fatalf("New scheduler: %v", err)
	}

	repoID := model.NewRepositoryID()
	taskID := model.NewTaskID()
	nowUS := clk.NowUS()
	if err := st.WithWriteTx(ctx, func(tx *store.Tx) error {
		if err := tx.UpsertRepository(store.Repository{
			RepositoryID:       repoID.String(),
			RepositoryRevision: 1,
			ObjectFormat:       "sha1",
			CommonDirDev:       1,
			CommonDirIno:       1,
			CurrentPath:        "/tmp/sched-core-auto",
			RecordedAtUS:       nowUS,
			PayloadJSON:        `{}`,
		}); err != nil {
			return err
		}
		return tx.UpsertTask(store.Task{
			RevisionID:    model.NewRevisionID().String(),
			TaskID:        taskID.String(),
			IsCurrent:     true,
			Lifecycle:     "active",
			CanonicalGoal: "Test scheduler core_automatic_v1",
			CreatedAtUS:   nowUS,
			OccurredAtUS:  nowUS,
			IngestedAtUS:  nowUS,
			PayloadJSON:   `{}`,
		})
	}); err != nil {
		t.Fatalf("seed repo/task: %v", err)
	}

	var digest [32]byte
	digest[0] = 0x42
	obs := model.SourceObservationIDFromDigest(digest)

	acceptAtom := func(draft model.AtomDraft) model.Atom {
		t.Helper()
		sub, err := reviewSvc.SubmitProposal(ctx, governance.SubmitProposalRequest{
			TargetKind: model.ProposalTargetAtom,
			Operation:  model.ProposalOpCreate,
			Payload: model.ProposalPayload{
				Kind: model.ProposalTargetAtom,
				Atom: &model.AtomProposalPayload{Operation: model.ProposalOpCreate, Draft: &draft},
			},
			EvidenceRefs:     []string{obs.String()},
			SourceCohortRefs: []string{obs.String()},
			Eligibility:      model.EligibilityManualRequired,
			CreatedBy:        model.ProposalCreatedByAgent,
		})
		if err != nil || sub.Proposal == nil {
			t.Fatalf("SubmitProposal: sub=%+v err=%v", sub, err)
		}
		view, err := reviewSvc.ReadProposalReview(ctx, governance.ProposalReviewQuery{
			ProposalID:         sub.Proposal.ProposalID,
			ExpectedRevisionID: sub.Proposal.ProposalRevisionID,
		})
		if err != nil || !view.WebAcceptAvailable {
			t.Fatalf("ReadProposalReview: view=%+v err=%v", view, err)
		}
		res, err := reviewSvc.AcceptProposal(ctx, governance.AcceptProposalReq{
			RequestID:          model.NewRequestID(),
			ReviewedFrontier:   view.Frontier,
			ProposalID:         sub.Proposal.ProposalID,
			ExpectedRevisionID: sub.Proposal.ProposalRevisionID,
			ExpectedDigest:     view.ConfirmationDigest,
		})
		if err != nil || res.Status != governance.ReviewStatusApplied {
			t.Fatalf("AcceptProposal: res=%+v err=%v", res, err)
		}
		var atom model.Atom
		if err := st.WithReadTx(ctx, func(rx *store.ReadTx) error {
			propRow, err := rx.GetProposalByRef(sub.Proposal.ProposalID.String())
			if err != nil {
				return err
			}
			var prop model.RevisionProposal
			if err := codec.UnmarshalStrict([]byte(propRow.PayloadJSON), &prop); err != nil {
				return err
			}
			atomRow, err := rx.GetAtomByRef(prop.Acceptance.AcceptedTarget.AtomRevisionID.String())
			if err != nil {
				return err
			}
			return codec.UnmarshalStrict([]byte(atomRow.PayloadJSON), &atom)
		}); err != nil {
			t.Fatalf("load accepted atom: %v", err)
		}
		return atom
	}

	makeDraft := func(kind model.AtomKind, scope model.Scope, subj, pred, text string, supports []model.RevisionID) model.AtomDraft {
		ep := model.EpistemicUnverified
		if kind.IsNormative() {
			ep = model.EpistemicNotApplicable
		}
		sup := codec.NonNilSlice[model.RevisionID]{}
		if len(supports) > 0 {
			sup = codec.NonNilSlice[model.RevisionID](supports)
		}
		return model.AtomDraft{
			Kind:            kind,
			EpistemicStatus: ep,
			Value: model.AtomValue{
				Text:                 text,
				Subject:              subj,
				Predicate:            pred,
				Qualifiers:           codec.NonNilSlice[model.SemanticQualifier]{},
				CriticalRevisionRefs: codec.NonNilSlice[model.RevisionID]{},
			},
			Scope:                   scope,
			ApplicabilityExpr:       model.ApplicabilityAlways(),
			ValidityInterval:        model.ValidityInterval{ValidFromUS: nowUS - 10_000},
			Provenance:              codec.NonNilSlice[model.AtomProvenance]{model.ProvenanceAgentClaimed},
			SourceObservationRefs:   codec.NonNilSlice[model.SourceObservationID]{obs},
			EvidenceRefs:            codec.NonNilSlice[string]{obs.String()},
			SupersedesRevisionRefs:  codec.NonNilSlice[model.RevisionID]{},
			SupportsRevisionRefs:    sup,
			ContradictsRevisionRefs: codec.NonNilSlice[model.RevisionID]{},
		}
	}

	supportAtom := acceptAtom(makeDraft(model.AtomKindFact, model.RepositoryScope(repoID), "policy", "states", "Repo support fact.", nil))
	globalAtom := acceptAtom(makeDraft(
		model.AtomKindConstraint, model.GlobalScope(), "security", "forbids", "Never leak production tokens.", []model.RevisionID{supportAtom.RevisionID},
	))

	coreInput, err := codec.MarshalCanonical(governance.MCPOrganizeInput{
		V:      1,
		Op:     "create",
		Target: "new",
		Patch: map[string]any{
			"action":           "create",
			"atom_revision_id": globalAtom.RevisionID.String(),
			"scope_identity":   map[string]any{"kind": "global"},
		},
		Reason: "Promote global token policy to core",
	})
	if err != nil {
		t.Fatal(err)
	}
	orgOut, err := reviewSvc.MCPOrganize(ctx, governance.MCPOrganizeRequest{
		RequestID:    model.NewRequestID(),
		TaskID:       &taskID,
		RepositoryID: &repoID,
		Refs:         []string{globalAtom.SourceObservationRefs[0].String()},
		Input:        string(coreInput),
	})
	if err != nil || orgOut.Status != "ok" {
		t.Fatalf("MCPOrganize failed: out=%+v err=%v", orgOut, err)
	}

	var jobID string
	if err := st.WithReadTx(ctx, func(rx *store.ReadTx) error {
		jobs, err := rx.ListJobsByStates("queued")
		if err != nil {
			return err
		}
		for _, j := range jobs {
			if j.Kind == JobKindCoreAutomatic {
				jobID = j.JobID
				break
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if jobID == "" {
		t.Fatalf("expected queued %s job", JobKindCoreAutomatic)
	}

	outcome, err := sched.RunOnce(ctx)
	if err != nil {
		t.Fatalf("RunOnce: %v", err)
	}
	if outcome.Progress.Completed < 1 {
		t.Fatalf("expected >=1 completed job, got %+v", outcome)
	}

	doneJob := mustGetJob(t, st, jobID)
	if doneJob.State != "succeeded" {
		t.Fatalf("expected core_automatic_v1 job succeeded, got state=%q terminal=%v", doneJob.State, doneJob.TerminalJSON)
	}
	audit, ok := store.DecodeTerminalAudit(doneJob.TerminalJSON)
	if !ok || audit.Outcome != "succeeded" || audit.Reason != "completed" || audit.ResultRef == nil || *audit.ResultRef == "" {
		t.Fatalf("unexpected terminal audit: ok=%v audit=%+v", ok, audit)
	}

	if err := st.WithReadTx(ctx, func(rx *store.ReadTx) error {
		cmCount, err := sqlite.QuerySingleInt64(rx.Conn(), `SELECT COUNT(*) FROM core_memberships WHERE is_current = 1 AND active = 1`)
		if err != nil {
			return err
		}
		if cmCount != 1 {
			t.Fatalf("expected 1 active core_membership, got %d", cmCount)
		}
		docCount, err := sqlite.QuerySingleInt64(
			rx.Conn(),
			`SELECT COUNT(*) FROM search_docs WHERE object_kind = 'core_membership' AND currentness = 'current'`,
		)
		if err != nil {
			return err
		}
		if docCount != 1 {
			t.Fatalf("expected 1 core_membership search_doc, got %d", docCount)
		}
		ev, err := rx.GetGovernanceAuditByRequestID("core_auto:" + jobID)
		if err != nil {
			return err
		}
		if ev.Actor != "system" || ev.Action != "core_auto_accept" {
			t.Fatalf("unexpected governance audit event: %+v", ev)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}

	globalAtom2 := acceptAtom(makeDraft(
		model.AtomKindConstraint, model.GlobalScope(), "security", "forbids", "Never skip signature check.", []model.RevisionID{supportAtom.RevisionID},
	))
	coreInput2, err := codec.MarshalCanonical(governance.MCPOrganizeInput{
		V:      1,
		Op:     "create",
		Target: "new",
		Patch: map[string]any{
			"action":           "create",
			"atom_revision_id": globalAtom2.RevisionID.String(),
			"scope_identity":   map[string]any{"kind": "global"},
		},
		Reason: "Second core promotion",
	})
	if err != nil {
		t.Fatal(err)
	}
	orgOut2, err := reviewSvc.MCPOrganize(ctx, governance.MCPOrganizeRequest{
		RequestID:    model.NewRequestID(),
		TaskID:       &taskID,
		RepositoryID: &repoID,
		Refs:         []string{globalAtom2.SourceObservationRefs[0].String()},
		Input:        string(coreInput2),
	})
	if err != nil || orgOut2.Status != "ok" || len(orgOut2.Items) == 0 {
		t.Fatalf("second MCPOrganize failed: out=%+v err=%v", orgOut2, err)
	}
	propRevRef2 := orgOut2.Items[0].ObjectRevisionRef

	var jobID2 string
	if err := st.WithReadTx(ctx, func(rx *store.ReadTx) error {
		jobs, err := rx.ListJobsByStates("queued")
		if err != nil {
			return err
		}
		for _, j := range jobs {
			if j.Kind == JobKindCoreAutomatic && j.TargetRevision == propRevRef2 {
				jobID2 = j.JobID
				break
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if jobID2 == "" {
		t.Fatalf("expected second queued %s job", JobKindCoreAutomatic)
	}

	reviewSvc.UpdateLiveConfig(effCfg.Hash(), config.GlobalPromotionConfig{
		Atom:           config.PromotionSemiAuto,
		Procedure:      config.PromotionSemiAuto,
		CoreMembership: config.PromotionManual,
	})

	if _, err := sched.RunOnce(ctx); err != nil {
		t.Fatalf("second RunOnce: %v", err)
	}
	failedJob := mustGetJob(t, st, jobID2)
	if failedJob.State != "failed" || failedJob.BackoffUntilUS != nil {
		t.Fatalf("expected terminal failed job without backoff, got state=%q backoff=%v", failedJob.State, failedJob.BackoffUntilUS)
	}
	audit2, ok := store.DecodeTerminalAudit(failedJob.TerminalJSON)
	if !ok || audit2.Outcome != "failed" || audit2.Reason != "policy_disabled" {
		t.Fatalf("expected policy_disabled terminal audit, got ok=%v audit=%+v", ok, audit2)
	}

	outcome3, err := sched.RunOnce(ctx)
	if err != nil {
		t.Fatalf("third RunOnce: %v", err)
	}
	if outcome3.Progress.Completed != 0 {
		t.Fatalf("expected terminal failed job not to retry, got %+v", outcome3)
	}
}
