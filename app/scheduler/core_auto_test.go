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
		t.Fatal(err)
	}
	var keyBytes [32]byte
	for i := range keyBytes {
		keyBytes[i] = 0xab
	}
	devKey, err := security.DeviceKeyFromBytes(1, keyBytes)
	if err != nil {
		t.Fatal(err)
	}

	reviewSvc := governance.NewReviewService(
		st,
		governance.WithReviewClock(clk.Now),
		governance.WithReviewDeviceKey(devKey),
		governance.WithReviewConfigHash(effCfg.Hash()),
		governance.WithReviewGlobalPromotion(cfg.GlobalPromotion),
	)
	sched, err := New(Options{Store: st, Config: effCfg, Clock: clk, CoreAutoHandler: reviewSvc.ExecuteCoreAutomaticJob})
	if err != nil {
		t.Fatal(err)
	}

	repoID, taskID, nowUS := model.NewRepositoryID(), model.NewTaskID(), clk.NowUS()
	if err := st.WithWriteTx(ctx, func(tx *store.Tx) error {
		seedRepoRow(t, tx, repoID.String(), 1, false, false, nowUS)
		return tx.UpsertTask(store.Task{
			RevisionID: model.NewRevisionID().String(), TaskID: taskID.String(), IsCurrent: true, Lifecycle: "active",
			CanonicalGoal: "Test scheduler core_automatic_v1", CreatedAtUS: nowUS, OccurredAtUS: nowUS, IngestedAtUS: nowUS, PayloadJSON: `{}`,
		})
	}); err != nil {
		t.Fatal(err)
	}

	obs := model.SourceObservationIDFromDigest([32]byte{0x42})
	acceptAtom := func(kind model.AtomKind, scope model.Scope, subj, pred, text string, supports []model.RevisionID) model.Atom {
		t.Helper()
		draft := makeAtomDraft(repoID, obs, kind, subj, text, nowUS-10_000)
		draft.Scope, draft.Value.Predicate = scope, pred
		draft.Provenance = codec.NonNilSlice[model.AtomProvenance]{model.ProvenanceAgentClaimed}
		if kind.IsNormative() {
			draft.EpistemicStatus = model.EpistemicNotApplicable
		}
		if len(supports) > 0 {
			draft.SupportsRevisionRefs = codec.NonNilSlice[model.RevisionID](supports)
		}
		sub, err := reviewSvc.SubmitProposal(ctx, governance.SubmitProposalRequest{
			TargetKind: model.ProposalTargetAtom, Operation: model.ProposalOpCreate,
			Payload: model.ProposalPayload{
				Kind: model.ProposalTargetAtom,
				Atom: &model.AtomProposalPayload{Operation: model.ProposalOpCreate, Draft: &draft},
			},
			EvidenceRefs: []string{obs.String()}, SourceCohortRefs: []string{obs.String()},
			Eligibility: model.EligibilityManualRequired, CreatedBy: model.ProposalCreatedByAgent,
		})
		if err != nil || sub.Proposal == nil {
			t.Fatalf("SubmitProposal: %+v %v", sub, err)
		}
		view, err := reviewSvc.ReadProposalReview(ctx, governance.ProposalReviewQuery{
			ProposalID: sub.Proposal.ProposalID, ExpectedRevisionID: sub.Proposal.ProposalRevisionID,
		})
		if err != nil || !view.WebAcceptAvailable {
			t.Fatalf("ReadProposalReview: %+v %v", view, err)
		}
		if res, err := reviewSvc.AcceptProposal(ctx, governance.AcceptProposalReq{
			RequestID: model.NewRequestID(), ReviewedFrontier: view.Frontier, ProposalID: sub.Proposal.ProposalID,
			ExpectedRevisionID: sub.Proposal.ProposalRevisionID, ExpectedDigest: view.ConfirmationDigest,
		}); err != nil || res.Status != governance.ReviewStatusApplied {
			t.Fatalf("AcceptProposal: %+v %v", res, err)
		}
		var atom model.Atom
		_ = st.WithReadTx(ctx, func(rx *store.ReadTx) error {
			propRow, _ := rx.GetProposalByRef(sub.Proposal.ProposalID.String())
			var prop model.RevisionProposal
			_ = codec.UnmarshalStrict([]byte(propRow.PayloadJSON), &prop)
			atomRow, _ := rx.GetAtomByRef(prop.Acceptance.AcceptedTarget.AtomRevisionID.String())
			return codec.UnmarshalStrict([]byte(atomRow.PayloadJSON), &atom)
		})
		return atom
	}

	enqueueCore := func(atom model.Atom, reason string) string {
		t.Helper()
		raw, _ := codec.MarshalCanonical(governance.MCPOrganizeInput{
			V: 1, Op: "create", Target: "new", Reason: reason,
			Patch: map[string]any{"action": "create", "atom_revision_id": atom.RevisionID.String(), "scope_identity": map[string]any{"kind": "global"}},
		})
		out, err := reviewSvc.MCPOrganize(ctx, governance.MCPOrganizeRequest{
			RequestID: model.NewRequestID(), TaskID: &taskID, RepositoryID: &repoID,
			Refs: []string{atom.SourceObservationRefs[0].String()}, Input: string(raw),
		})
		if err != nil || out.Status != "ok" || len(out.Items) == 0 {
			t.Fatalf("MCPOrganize: %+v %v", out, err)
		}
		var jobID string
		_ = st.WithReadTx(ctx, func(rx *store.ReadTx) error {
			jobs, _ := rx.ListJobsByStates("queued")
			for _, j := range jobs {
				if j.Kind == JobKindCoreAutomatic && j.TargetRevision == out.Items[0].ObjectRevisionRef {
					jobID = j.JobID
					break
				}
			}
			return nil
		})
		if jobID == "" {
			t.Fatalf("expected queued %s job", JobKindCoreAutomatic)
		}
		return jobID
	}

	supportAtom := acceptAtom(model.AtomKindFact, model.RepositoryScope(repoID), "policy", "states", "Repo support fact.", nil)
	globalAtom := acceptAtom(model.AtomKindConstraint, model.GlobalScope(), "security", "forbids",
		"Never leak production tokens.", []model.RevisionID{supportAtom.RevisionID})
	jobID := enqueueCore(globalAtom, "Promote global token policy to core")

	if outcome, err := sched.RunOnce(ctx); err != nil || outcome.Progress.Completed < 1 {
		t.Fatalf("RunOnce: %+v %v", outcome, err)
	}
	doneJob := mustGetJob(t, st, jobID)
	audit, ok := store.DecodeTerminalAudit(doneJob.TerminalJSON)
	if doneJob.State != "succeeded" || !ok || audit.Outcome != "succeeded" ||
		audit.Reason != "completed" || audit.ResultRef == nil || *audit.ResultRef == "" {
		t.Fatalf("unexpected terminal audit: job=%+v audit=%+v", doneJob, audit)
	}
	_ = st.WithReadTx(ctx, func(rx *store.ReadTx) error {
		cmCount, _ := sqlite.QuerySingleInt64(rx.Conn(), `SELECT COUNT(*) FROM core_memberships WHERE is_current = 1 AND active = 1`)
		docCount, _ := sqlite.QuerySingleInt64(rx.Conn(),
			`SELECT COUNT(*) FROM search_docs WHERE object_kind = 'core_membership' AND currentness = 'current'`)
		ev, err := rx.GetGovernanceAuditByRequestID("core_auto:" + jobID)
		if err != nil || cmCount != 1 || docCount != 1 || ev.Actor != "system" || ev.Action != "core_auto_accept" {
			t.Fatalf("unexpected core_membership state: cm=%d doc=%d ev=%+v err=%v", cmCount, docCount, ev, err)
		}
		return nil
	})

	globalAtom2 := acceptAtom(model.AtomKindConstraint, model.GlobalScope(), "security", "forbids",
		"Never skip signature check.", []model.RevisionID{supportAtom.RevisionID})
	jobID2 := enqueueCore(globalAtom2, "Second core promotion")
	reviewSvc.UpdateLiveConfig(effCfg.Hash(), config.GlobalPromotionConfig{CoreMembership: config.PromotionManual})

	if _, err := sched.RunOnce(ctx); err != nil {
		t.Fatal(err)
	}
	failedJob := mustGetJob(t, st, jobID2)
	audit2, ok := store.DecodeTerminalAudit(failedJob.TerminalJSON)
	if failedJob.State != "failed" || failedJob.BackoffUntilUS != nil || !ok || audit2.Reason != "policy_disabled" {
		t.Fatalf("expected failed/policy_disabled without backoff: job=%+v audit=%+v", failedJob, audit2)
	}
	if outcome3, err := sched.RunOnce(ctx); err != nil || outcome3.Progress.Completed != 0 {
		t.Fatalf("terminal failed job should not retry: %+v %v", outcome3, err)
	}
}
