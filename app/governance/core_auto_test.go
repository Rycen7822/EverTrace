package governance

import (
	"context"
	"testing"

	"evertrace/core/codec"
	"evertrace/core/config"
	"evertrace/core/model"
	"evertrace/storage/sqlite"
	"evertrace/storage/store"
)

type coreAutoDenyAccessChecker struct {
	denyGlobal bool
	denyRepo   model.RepositoryID
}

func (c coreAutoDenyAccessChecker) CanAccessRepositoryInTx(_ context.Context, _ store.Reader, repoID model.RepositoryID) (bool, error) {
	if c.denyRepo != "" && repoID == c.denyRepo {
		return false, nil
	}
	return true, nil
}

func (c coreAutoDenyAccessChecker) CanAccessScopeInTx(_ context.Context, _ store.Reader, scope model.Scope) (bool, error) {
	if c.denyGlobal && scope.Kind == model.ScopeGlobal {
		return false, nil
	}
	if c.denyRepo != "" && scope.RepositoryID == c.denyRepo {
		return false, nil
	}
	return true, nil
}

func seedGlobalCoreAutoProposal(t *testing.T, env *revTestEnv, obsByte byte, text string) (model.Atom, model.Atom, store.Job, string) {
	t.Helper()
	ctx := context.Background()
	obs := revTestObs(obsByte)
	supportAtom, _ := env.submitAndAcceptAtom(env.atomDraft(
		model.AtomKindFact, env.repoScope(), "repo-rule", "states", "Repository backing fact.", obs,
	))
	globalDraft := env.atomDraft(model.AtomKindConstraint, model.GlobalScope(), "security", "forbids", text, obs)
	globalDraft.SupportsRevisionRefs = []model.RevisionID{supportAtom.RevisionID}
	globalAtom, _ := env.submitAndAcceptAtom(globalDraft)

	coreInput, err := codec.MarshalCanonical(MCPOrganizeInput{
		V:      1,
		Op:     "create",
		Target: "new",
		Patch: map[string]any{
			"action":           "create",
			"atom_revision_id": globalAtom.RevisionID.String(),
			"scope_identity":   map[string]any{"kind": "global"},
		},
		Reason: "Promote global security rule to core",
	})
	if err != nil {
		t.Fatal(err)
	}
	out, err := env.svc.MCPOrganize(ctx, MCPOrganizeRequest{
		RequestID:    model.NewRequestID(),
		TaskID:       &env.taskID,
		RepositoryID: &env.repoID,
		Refs:         []string{globalAtom.SourceObservationRefs[0].String()},
		Input:        string(coreInput),
	})
	if err != nil || out.Status != "ok" || out.ProposalRef == "" || len(out.Items) == 0 {
		t.Fatalf("MCPOrganize global core create failed: out=%+v err=%v", out, err)
	}
	propRevRef := out.Items[0].ObjectRevisionRef

	var queued store.Job
	var found bool
	if err := env.store.WithReadTx(ctx, func(rx *store.ReadTx) error {
		jobs, err := rx.ListJobsByStates("queued")
		if err != nil {
			return err
		}
		for _, j := range jobs {
			if j.Kind == "core_automatic_v1" && j.TargetRevision == propRevRef {
				queued = j
				found = true
				break
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if !found {
		t.Fatalf("expected queued core_automatic_v1 job for target %s", propRevRef)
	}
	return supportAtom, globalAtom, queued, out.ProposalRef
}

func TestExecuteCoreAutomaticJob_FullAutoAcceptsGlobalCore(t *testing.T) {
	env := newRevTestEnv(t, WithReviewGlobalPromotion(config.GlobalPromotionConfig{
		Atom:           config.PromotionSemiAuto,
		Procedure:      config.PromotionSemiAuto,
		CoreMembership: config.PromotionFullAuto,
	}))
	ctx := context.Background()

	_, globalAtom, job, propRef := seedGlobalCoreAutoProposal(t, env, 0x71, "Never commit raw credentials.")

	resRef, termState, reason, err := env.svc.ExecuteCoreAutomaticJob(ctx, job)
	if err != nil {
		t.Fatalf("ExecuteCoreAutomaticJob error: %v", err)
	}
	if termState != "succeeded" || reason != "completed" || resRef == "" {
		t.Fatalf("unexpected outcome: ref=%q state=%q reason=%q", resRef, termState, reason)
	}

	if err := env.store.WithReadTx(ctx, func(rx *store.ReadTx) error {
		members, err := revListCurrentCoreMemberships(rx)
		if err != nil {
			return err
		}
		if len(members) != 1 || !members[0].Active || members[0].AtomRevisionID != globalAtom.RevisionID {
			t.Fatalf("unexpected core memberships: %+v", members)
		}
		if members[0].ScopeIdentity.Kind != model.ScopeGlobal {
			t.Fatalf("expected global scope membership, got %+v", members[0].ScopeIdentity)
		}
		cm := members[0]

		doc, err := rx.GetSearchDoc(cm.MembershipRevisionID.String())
		if err != nil {
			t.Fatalf("GetSearchDoc(%s): %v", cm.MembershipRevisionID, err)
		}
		if doc.ObjectKind == nil || *doc.ObjectKind != "core_membership" {
			t.Fatalf("unexpected search_doc object_kind: %+v", doc.ObjectKind)
		}
		if doc.SourceRef == nil || *doc.SourceRef != cm.CoreMembershipID.String() {
			t.Fatalf("unexpected search_doc source_ref: %+v", doc.SourceRef)
		}

		propID, err := model.ParseRevisionProposalID(propRef)
		if err != nil {
			t.Fatalf("parse proposal id: %v", err)
		}
		curProp, _, err := revGetCurrentProposal(rx, propID)
		if err != nil {
			t.Fatalf("revGetCurrentProposal: %v", err)
		}
		if curProp.Status != model.ProposalStatusAccepted || curProp.ProposalRevisionID.String() != resRef {
			t.Fatalf("expected accepted proposal rev=%s, got status=%s rev=%s", resRef, curProp.Status, curProp.ProposalRevisionID)
		}
		if curProp.Eligibility != model.EligibilityAutoEligibleFull {
			t.Fatalf("expected EligibilityAutoEligibleFull, got %s", curProp.Eligibility)
		}
		if curProp.Acceptance == nil || curProp.Acceptance.AuthorityBasis.Kind != model.AcceptanceAuthorityCoreAutomatic {
			t.Fatalf("expected core_automatic authority basis, got %+v", curProp.Acceptance)
		}
		if curProp.Acceptance.ReviewerIdentity != "system_auto" {
			t.Fatalf("expected reviewer system_auto, got %q", curProp.Acceptance.ReviewerIdentity)
		}
		if curProp.Acceptance.AuthorityBasis.GateResults == nil || !curProp.Acceptance.AuthorityBasis.GateResults.AllPassed() {
			t.Fatalf("expected all gate results passed, got %+v", curProp.Acceptance.AuthorityBasis.GateResults)
		}

		ev, err := rx.GetGovernanceAuditByRequestID("core_auto:" + job.JobID)
		if err != nil {
			t.Fatalf("GetGovernanceAuditByRequestID: %v", err)
		}
		if ev.Actor != "system" || ev.Action != "core_auto_accept" || ev.TargetID != propRef {
			t.Fatalf("unexpected governance audit event: %+v", ev)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}

func TestExecuteCoreAutomaticJob_PolicyDisabledFailsClosed(t *testing.T) {
	env := newRevTestEnv(t, WithReviewGlobalPromotion(config.GlobalPromotionConfig{
		Atom:           config.PromotionSemiAuto,
		Procedure:      config.PromotionSemiAuto,
		CoreMembership: config.PromotionFullAuto,
	}))
	ctx := context.Background()

	_, _, job, propRef := seedGlobalCoreAutoProposal(t, env, 0x72, "Never bypass TLS verification.")

	env.svc.UpdateLiveConfig(revTestHash(0xd1), config.GlobalPromotionConfig{
		Atom:           config.PromotionSemiAuto,
		Procedure:      config.PromotionSemiAuto,
		CoreMembership: config.PromotionManual,
	})

	_, termState, reason, err := env.svc.ExecuteCoreAutomaticJob(ctx, job)
	if err != nil {
		t.Fatalf("ExecuteCoreAutomaticJob error: %v", err)
	}
	if termState != "failed" || reason != "policy_disabled" {
		t.Fatalf("expected failed/policy_disabled, got state=%q reason=%q", termState, reason)
	}

	if err := env.store.WithReadTx(ctx, func(rx *store.ReadTx) error {
		members, err := revListCurrentCoreMemberships(rx)
		if err != nil {
			return err
		}
		if len(members) != 0 {
			t.Fatalf("expected 0 core memberships when policy disabled, got %d", len(members))
		}
		propID, _ := model.ParseRevisionProposalID(propRef)
		curProp, _, err := revGetCurrentProposal(rx, propID)
		if err != nil {
			return err
		}
		if curProp.Status != model.ProposalStatusPending {
			t.Fatalf("expected proposal to remain pending, got %s", curProp.Status)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}

func TestExecuteCoreAutomaticJob_DeletedInactiveSupportAndBlockedScopeFailClosed(t *testing.T) {
	t.Run("deleted_support_atom", func(t *testing.T) {
		env := newRevTestEnv(t, WithReviewGlobalPromotion(config.GlobalPromotionConfig{
			CoreMembership: config.PromotionFullAuto,
		}))
		ctx := context.Background()
		supportAtom, _, job, _ := seedGlobalCoreAutoProposal(t, env, 0x73, "Require signed releases.")

		if err := env.store.WithWriteTx(ctx, func(tx *store.Tx) error {
			return sqlite.Exec(tx.Conn(), `
				INSERT INTO object_deletions (
					target_kind, target_id, phase, deletion_generation, purge_job_id,
					semantic_kind_hash, canonical_payload_hash, scope_identity_hash,
					source_derivation_guard_hash, exact_revision_ids_json,
					recorded_at_us, updated_seq, payload_json
				) VALUES ('atom', ?, 'purged', 1, 'purge:1', 'sk', 'cp', 'si', 'sd', '[]', ?, ?, '{}')
			`, supportAtom.AtomID.String(), env.clock.Add(1000), tx.Seq())
		}); err != nil {
			t.Fatal(err)
		}

		_, termState, reason, err := env.svc.ExecuteCoreAutomaticJob(ctx, job)
		if err != nil {
			t.Fatalf("ExecuteCoreAutomaticJob error: %v", err)
		}
		if termState != "failed" || reason != "global_support_unavailable" {
			t.Fatalf("expected failed/global_support_unavailable, got state=%q reason=%q", termState, reason)
		}
		assertZeroCoreMemberships(t, env.store)
	})

	t.Run("inactive_support_atom", func(t *testing.T) {
		env := newRevTestEnv(t, WithReviewGlobalPromotion(config.GlobalPromotionConfig{
			CoreMembership: config.PromotionFullAuto,
		}))
		ctx := context.Background()
		supportAtom, _, job, _ := seedGlobalCoreAutoProposal(t, env, 0x74, "Require audit logging.")

		targetID := model.ProposalTargetID{Kind: model.ProposalTargetAtom, AtomID: supportAtom.AtomID}
		baseRev := supportAtom.RevisionID
		obs := revTestObs(0x75)
		depSub, err := env.svc.SubmitProposal(ctx, SubmitProposalRequest{
			TargetKind:     model.ProposalTargetAtom,
			TargetID:       &targetID,
			BaseRevisionID: &baseRev,
			Operation:      model.ProposalOpDeprecate,
			Payload: model.ProposalPayload{
				Kind: model.ProposalTargetAtom,
				Atom: &model.AtomProposalPayload{Operation: model.ProposalOpDeprecate, Reason: "Obsolete"},
			},
			EvidenceRefs:     []string{obs.String()},
			SourceCohortRefs: []string{obs.String()},
			Eligibility:      model.EligibilityManualRequired,
			CreatedBy:        model.ProposalCreatedByAgent,
		})
		if err != nil {
			t.Fatal(err)
		}
		view, err := env.svc.ReadProposalReview(ctx, ProposalReviewQuery{
			ProposalID:         depSub.Proposal.ProposalID,
			ExpectedRevisionID: depSub.Proposal.ProposalRevisionID,
		})
		if err != nil || !view.WebAcceptAvailable {
			t.Fatalf("deprecate review failed: %+v err=%v", view, err)
		}
		acc, err := env.svc.AcceptProposal(ctx, AcceptProposalReq{
			RequestID:          model.NewRequestID(),
			ReviewedFrontier:   view.Frontier,
			ProposalID:         depSub.Proposal.ProposalID,
			ExpectedRevisionID: depSub.Proposal.ProposalRevisionID,
			ExpectedDigest:     view.ConfirmationDigest,
		})
		if err != nil || acc.Status != ReviewStatusApplied {
			t.Fatalf("deprecate accept failed: %+v err=%v", acc, err)
		}

		_, termState, reason, err := env.svc.ExecuteCoreAutomaticJob(ctx, job)
		if err != nil {
			t.Fatalf("ExecuteCoreAutomaticJob error: %v", err)
		}
		if termState != "failed" || reason == "" {
			t.Fatalf("expected terminal failed for inactive support atom, got state=%q reason=%q", termState, reason)
		}
		assertZeroCoreMemberships(t, env.store)
	})

	t.Run("blocked_support_repo_scope", func(t *testing.T) {
		env := newRevTestEnv(t, WithReviewGlobalPromotion(config.GlobalPromotionConfig{
			CoreMembership: config.PromotionFullAuto,
		}))
		ctx := context.Background()
		_, _, job, _ := seedGlobalCoreAutoProposal(t, env, 0x76, "Require sandbox isolation.")

		env.svc.access = coreAutoDenyAccessChecker{denyRepo: env.repoID}

		_, termState, reason, err := env.svc.ExecuteCoreAutomaticJob(ctx, job)
		if err != nil {
			t.Fatalf("ExecuteCoreAutomaticJob error: %v", err)
		}
		if termState != "failed" || reason != "global_support_unavailable" {
			t.Fatalf("expected failed/global_support_unavailable, got state=%q reason=%q", termState, reason)
		}
		assertZeroCoreMemberships(t, env.store)
	})

	t.Run("blocked_global_scope_acl", func(t *testing.T) {
		env := newRevTestEnv(t, WithReviewGlobalPromotion(config.GlobalPromotionConfig{
			CoreMembership: config.PromotionFullAuto,
		}))
		ctx := context.Background()
		_, _, job, _ := seedGlobalCoreAutoProposal(t, env, 0x77, "Require deterministic builds.")

		env.svc.access = coreAutoDenyAccessChecker{denyGlobal: true}

		_, termState, reason, err := env.svc.ExecuteCoreAutomaticJob(ctx, job)
		if err != nil {
			t.Fatalf("ExecuteCoreAutomaticJob error: %v", err)
		}
		if termState != "failed" || reason != "scope_access_denied" {
			t.Fatalf("expected failed/scope_access_denied, got state=%q reason=%q", termState, reason)
		}
		assertZeroCoreMemberships(t, env.store)
	})
}

func TestExecuteCoreAutomaticJob_IdempotentReplay(t *testing.T) {
	env := newRevTestEnv(t, WithReviewGlobalPromotion(config.GlobalPromotionConfig{
		CoreMembership: config.PromotionFullAuto,
	}))
	ctx := context.Background()

	_, _, job, _ := seedGlobalCoreAutoProposal(t, env, 0x78, "Never disable CSRF checks.")

	firstRef, state1, reason1, err := env.svc.ExecuteCoreAutomaticJob(ctx, job)
	if err != nil || state1 != "succeeded" || reason1 != "completed" || firstRef == "" {
		t.Fatalf("first ExecuteCoreAutomaticJob failed: ref=%q state=%q reason=%q err=%v", firstRef, state1, reason1, err)
	}

	replayRef, state2, reason2, err := env.svc.ExecuteCoreAutomaticJob(ctx, job)
	if err != nil || state2 != "succeeded" || reason2 != "already_applied" || replayRef != firstRef {
		t.Fatalf("same-job replay mismatch: ref=%q (want %q) state=%q reason=%q err=%v", replayRef, firstRef, state2, reason2, err)
	}

	job2 := job
	job2.JobID = model.NewJobID().String()
	replayRef2, state3, reason3, err := env.svc.ExecuteCoreAutomaticJob(ctx, job2)
	if err != nil || state3 != "succeeded" || reason3 != "already_resolved" || replayRef2 != firstRef {
		t.Fatalf("new-job replay mismatch: ref=%q (want %q) state=%q reason=%q err=%v", replayRef2, firstRef, state3, reason3, err)
	}

	if err := env.store.WithReadTx(ctx, func(rx *store.ReadTx) error {
		members, err := revListCurrentCoreMemberships(rx)
		if err != nil {
			return err
		}
		if len(members) != 1 {
			t.Fatalf("expected 1 core membership after replays, got %d", len(members))
		}
		cnt, err := opsQuerySingleInt64(rx.Conn(), `SELECT COUNT(*) FROM governance_audit_events WHERE action = 'core_auto_accept'`)
		if err != nil {
			return err
		}
		if cnt != 1 {
			t.Fatalf("expected 1 core_auto_accept audit event after replays, got %d", cnt)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}

func assertZeroCoreMemberships(t *testing.T, st *store.Store) {
	t.Helper()
	if err := st.WithReadTx(context.Background(), func(rx *store.ReadTx) error {
		members, err := revListCurrentCoreMemberships(rx)
		if err != nil {
			return err
		}
		if len(members) != 0 {
			t.Fatalf("expected 0 core memberships, got %d", len(members))
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}
