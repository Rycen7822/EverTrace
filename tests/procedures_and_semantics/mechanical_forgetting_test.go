//go:build linux

package procedures_and_semantics_test

import (
	"context"
	"encoding/json"
	"errors"
	"testing"
	"time"

	"evertrace/internal/codec"
	"evertrace/internal/config"
	"evertrace/internal/forgetting"
	"evertrace/internal/governance"
	"evertrace/internal/model"
	"evertrace/internal/scheduler"
	"evertrace/internal/store"
)

func TestMechanicalForgetting14dDormancyWhenLLMDisabledAndSevenExemptions(t *testing.T) {
	h := newPSHarness(t)
	ctx := context.Background()

	// Configure mechanical forgetting with llm.enabled = false and 14d atom dormancy!
	cfg := config.DefaultConfig()
	cfg.Llm.Enabled = false
	cfg.Dreaming.ForgettingEnabled = true
	if d, ok := config.DurationFromSeconds(14 * 24 * 3600); ok {
		cfg.Dreaming.ForgettingAtomDormantAfter = d
		cfg.Dreaming.ForgettingProposalExpireAfter = d
		cfg.Dreaming.ForgettingProbationaryDormantAfter = d
	}
	if d, ok := config.DurationFromSeconds(7 * 24 * 3600); ok {
		cfg.Dreaming.ForgettingAtomFadeAfter = d
	}
	if d, ok := config.DurationFromSeconds(60); ok {
		cfg.Dreaming.ForgettingSweepInterval = d
	}
	effCfg, err := config.NewEffectiveConfig(cfg)
	if err != nil {
		t.Fatalf("NewEffectiveConfig: %v", err)
	}

	t0 := h.clk.NowUS()
	dayUS := int64(24 * time.Hour / time.Microsecond)
	repoScope := model.Scope{Kind: model.ScopeRepository, RepositoryID: h.repoID}
	obs := h.seedObservation(h.repoID, "sess-fgt", "Forgetting exemption observation", t0, model.SourceRoleTool, model.ContentTrustObserved, "")

	// Governed idle AgentInferred descriptive atom -> MUST become dormant after 14d!
	idleAtom := h.seedActiveAtom(
		makeAtomDraft(model.AtomKindClaim, model.EpistemicUnverified, repoScope, "idle_mod", "param", "Idle agent-inferred descriptive claim.", []model.SourceObservationID{obs.ObsID}, []string{obs.ObsID.String()}),
		model.AuthorityAgentInferred, t0,
	)

	// Historical import anchoring: OccurredAtUS is 60 days old, IngestedAtUS = t0 -> anchored on CreatedAtUS/IngestedAtUS, NOT immediately dormant at t0+1h!
	historicalAtom := h.seedActiveAtomWithTimes(
		makeAtomDraft(model.AtomKindClaim, model.EpistemicUnverified, repoScope, "hist_import", "fact", "Historical imported fact occurred 60 days ago.", []model.SourceObservationID{obs.ObsID}, []string{obs.ObsID.String()}),
		model.AuthorityAgentInferred, t0-60*dayUS, t0,
	)

	// --- ALL 7 HARD EXEMPTIONS ---
	// Exemption #1: AuthorityUserExplicit atom
	ex1UserAtom := h.seedActiveAtom(
		makeAtomDraft(model.AtomKindClaim, model.EpistemicUnverified, repoScope, "ex1_user", "pref", "User explicit atom spared from dormancy.", []model.SourceObservationID{obs.ObsID}, []string{obs.ObsID.String()}),
		model.AuthorityUserExplicit, t0,
	)
	// Exemption #2: Normative atom (Constraint)
	ex2NormAtom := h.seedActiveAtom(
		makeAtomDraft(model.AtomKindConstraint, model.EpistemicNotApplicable, repoScope, "ex2_norm", "rule", "Normative constraint spared from dormancy.", []model.SourceObservationID{obs.ObsID}, []string{obs.ObsID.String()}),
		model.AuthorityAgentInferred, t0,
	)
	// Exemption #3: ScopeGlobal atom
	ex3GlobalAtom := h.seedActiveAtom(
		makeAtomDraft(model.AtomKindClaim, model.EpistemicUnverified, model.Scope{Kind: model.ScopeGlobal}, "ex3_global", "fact", "Global scope atom spared from dormancy.", []model.SourceObservationID{obs.ObsID}, []string{obs.ObsID.String()}),
		model.AuthorityAgentInferred, t0,
	)
	// Exemption #4: Active CoreMembership atom
	ex4CoreAtom := h.seedActiveAtom(
		makeAtomDraft(model.AtomKindClaim, model.EpistemicUnverified, repoScope, "ex4_core", "anchor", "Active core membership atom spared from dormancy.", []model.SourceObservationID{obs.ObsID}, []string{obs.ObsID.String()}),
		model.AuthorityAgentInferred, t0,
	)
	if err := h.st.WithWriteTx(ctx, func(tx *store.Tx) error {
		rid := h.repoID.String()
		return tx.UpsertCoreMembership(store.CoreMembership{
			MembershipRevisionID: model.NewRevisionID().String(),
			CoreMembershipID:     model.NewCoreMembershipID().String(),
			IsCurrent:            true,
			ScopeKind:            string(model.ScopeRepository),
			RepositoryID:         &rid,
			AtomRevisionID:       ex4CoreAtom.RevisionID.String(),
			SupportContractRef:   model.NewRevisionID().String(),
			Active:               true,
			OccurredAtUS:         t0,
			IngestedAtUS:         t0,
			PayloadJSON:          "{}",
		})
	}); err != nil {
		t.Fatalf("seed core membership: %v", err)
	}
	// Exemption #5: ActiveStable procedure
	ex5StableProc := h.seedActiveProcedure(
		makeProcedureDraft(repoScope, "Exempt ActiveStable Procedure", "Stable procedures are exempt from dormancy.", []string{"stable"}, []string{"step 1"}, []string{"ok"}, []string{obs.ObsID.String()}),
		model.ProcedureActiveStable, t0,
	)
	// Exemption #6: ProposalCreatedBy::User pending proposal
	ex6UserProp := h.seedAtomProposal(
		makeAtomDraft(model.AtomKindClaim, model.EpistemicUnverified, repoScope, "ex6_user_prop", "val", "User proposal never expires.", []model.SourceObservationID{obs.ObsID}, []string{obs.ObsID.String()}),
		model.ProposalCreatedByUser, model.ProposalStatusPending, []string{obs.ObsID.String()}, []string{obs.ObsID.String()}, t0,
	)
	// Exemption #7: Explicit agent add proposal (AtomProposalPayload::Create + ProvenanceAgentClaimed)
	ex7ExplicitAddDraft := makeAtomDraft(model.AtomKindClaim, model.EpistemicUnverified, repoScope, "ex7_explicit_add", "val", "Explicit agent add proposal spared from expiry.", []model.SourceObservationID{obs.ObsID}, []string{obs.ObsID.String()})
	ex7ExplicitAddDraft.Provenance = codec.NonNilSlice[model.AtomProvenance]{model.ProvenanceAgentClaimed}
	ex7ExplicitProp := h.seedAtomProposal(
		ex7ExplicitAddDraft,
		model.ProposalCreatedByAgent, model.ProposalStatusPending, []string{obs.ObsID.String()}, []string{obs.ObsID.String()}, t0,
	)

	// Non-exempt agent-inferred pending proposal + Deferred proposal (retained for recurrence_count before expiry, expires after 14d).
	normalAgentDraft := makeAtomDraft(model.AtomKindClaim, model.EpistemicUnverified, repoScope, "normal_inferred", "val", "Inferred proposal expires after 14d.", []model.SourceObservationID{obs.ObsID}, []string{obs.ObsID.String()})
	normalAgentDraft.Provenance = codec.NonNilSlice[model.AtomProvenance]{model.ProvenanceObservedExec}
	expiringProp := h.seedAtomProposal(
		normalAgentDraft,
		model.ProposalCreatedByAgent, model.ProposalStatusPending, []string{obs.ObsID.String()}, []string{obs.ObsID.String()}, t0,
	)
	deferredDraft := makeAtomDraft(model.AtomKindClaim, model.EpistemicUnverified, repoScope, "deferred_inferred", "val", "Deferred proposal retained for recurrence_count while young.", []model.SourceObservationID{obs.ObsID}, []string{obs.ObsID.String()})
	deferredDraft.Provenance = codec.NonNilSlice[model.AtomProvenance]{model.ProvenanceObservedExec}
	deferredProp := h.seedAtomProposal(
		deferredDraft,
		model.ProposalCreatedByAgent, model.ProposalStatusDeferred, []string{obs.ObsID.String()}, []string{obs.ObsID.String()}, t0,
	)
	if err := h.st.WithWriteTx(ctx, func(tx *store.Tx) error {
		_, err := tx.RecordProposalAudit(deferredProp.ProposalID.String(), deferredProp.ProposalRevisionID.String(), 1, 2, t0+dayUS)
		return err
	}); err != nil {
		t.Fatalf("seed deferred proposal audit: %v", err)
	}

	// 1. Clock rollback guard (nowUS < createdAtUS) + Historical import anchoring at t0+1h:
	//    neither historicalAtom nor idleAtom nor deferredProp should expire/dormant yet!
	if _, err := h.forget.EvaluateAndApply(ctx, cfg.Dreaming, t0-dayUS); err != nil {
		t.Fatalf("EvaluateAndApply (clock rollback): %v", err)
	}
	if h.forget.Overlay().IsDormant(idleAtom.AtomID.String()) || h.forget.Overlay().IsDormant(historicalAtom.AtomID.String()) {
		t.Fatal("clock rollback MUST NOT cause premature dormancy")
	}
	h.clk.Advance(time.Hour)
	if _, err := h.forget.EvaluateAndApply(ctx, cfg.Dreaming, h.clk.NowUS()); err != nil {
		t.Fatalf("EvaluateAndApply (t0+1h): %v", err)
	}
	if h.forget.Overlay().IsDormant(historicalAtom.AtomID.String()) {
		t.Fatal("historical import (occurred 60d ago, ingested at t0) MUST NOT dormant at t0+1h")
	}
	// Verify Deferred proposal's audit row is retained while still open (not pruned)!
	if err := h.st.WithReadTx(ctx, func(rx *store.ReadTx) error {
		a, err := rx.GetProposalAudit(deferredProp.ProposalID.String())
		if err != nil {
			return err
		}
		if a.RecurrenceCount != 2 {
			t.Fatalf("deferred proposal recurrence_count must stay 2, got %d", a.RecurrenceCount)
		}
		return nil
	}); err != nil {
		t.Fatalf("deferred proposal audit retained check: %v", err)
	}

	// 2. Advance FakeClock past 14d (15d) and execute through scheduler.Scheduler with llm.enabled=false!
	h.clk.Advance(15 * 24 * time.Hour)
	sched, err := scheduler.New(scheduler.Options{
		Store:      h.st,
		Config:     effCfg,
		Clock:      h.clk,
		Forgetting: h.forget,
	})
	if err != nil {
		t.Fatalf("scheduler.New: %v", err)
	}
	if _, err := sched.RunOnce(ctx); err != nil {
		t.Fatalf("sched.RunOnce (llm.enabled=false): %v", err)
	}

	// Verify idleAtom + historicalAtom transitioned to dormant (ReasonIdleExpired) while LLM is disabled!
	ov := h.forget.Overlay()
	if !ov.IsDormant(idleAtom.AtomID.String()) {
		t.Fatal("idle agent-inferred atom MUST become dormant after 14d even when llm.enabled=false")
	}
	if !ov.IsDormant(historicalAtom.AtomID.String()) {
		t.Fatal("historical atom MUST become dormant once 14d elapsed after ingestion")
	}
	if err := h.st.WithReadTx(ctx, func(rx *store.ReadTx) error {
		v, err := rx.GetMemoryVitality(forgetting.ObjectKindAtom, idleAtom.AtomID.String())
		if err != nil {
			return err
		}
		if v.State != forgetting.StateDormant || v.DormantReason == nil || *v.DormantReason != forgetting.ReasonIdleExpired {
			t.Fatalf("unexpected vitality row for idleAtom: %+v", v)
		}
		return nil
	}); err != nil {
		t.Fatalf("check vitality row: %v", err)
	}

	// Verify expiringProp expired, while ALL 7 exemptions survived untouched!
	if got := h.currentProposal(expiringProp.ProposalID); got.Status != model.ProposalStatusRejected {
		t.Fatalf("non-exempt inferred agent proposal MUST expire after 14d, got %s", got.Status)
	}
	if got := h.currentProposal(ex6UserProp.ProposalID); got.Status != model.ProposalStatusPending {
		t.Fatalf("Exemption #6 User proposal MUST stay Pending, got %s", got.Status)
	}
	if got := h.currentProposal(ex7ExplicitProp.ProposalID); got.Status != model.ProposalStatusPending {
		t.Fatalf("Exemption #7 Explicit agent add proposal MUST stay Pending, got %s", got.Status)
	}
	for _, tc := range []struct {
		name string
		id   string
	}{
		{"ex1-user-explicit", ex1UserAtom.AtomID.String()},
		{"ex2-normative", ex2NormAtom.AtomID.String()},
		{"ex3-global", ex3GlobalAtom.AtomID.String()},
		{"ex4-core", ex4CoreAtom.AtomID.String()},
		{"ex5-stable-proc", ex5StableProc.ProcedureID.String()},
	} {
		if ov.IsDormant(tc.id) {
			t.Fatalf("%s MUST be exempt from dormancy", tc.name)
		}
	}
}

func TestForgetStrictlyBeatsWakeAndHidesForgottenObservationFromSessionEpisodes(t *testing.T) {
	h := newPSHarness(t)
	ctx := context.Background()
	t0 := h.clk.NowUS()
	dayUS := int64(24 * time.Hour / time.Microsecond)
	repoScope := model.Scope{Kind: model.ScopeRepository, RepositoryID: h.repoID}

	cfg := config.DefaultConfig()
	cfg.Llm.Enabled = false
	cfg.Dreaming.ForgettingEnabled = true
	if d, ok := config.DurationFromSeconds(14 * 24 * 3600); ok {
		cfg.Dreaming.ForgettingAtomDormantAfter = d
	}
	effCfg, err := config.NewEffectiveConfig(cfg)
	if err != nil {
		t.Fatalf("NewEffectiveConfig: %v", err)
	}

	opsSvc, err := governance.NewOpsService(h.st, governance.OpsServiceOptions{
		Config: effCfg,
		Clock:  h.clk.Now,
	})
	if err != nil {
		t.Fatalf("NewOpsService: %v", err)
	}

	// 1. Seed atom -> make dormant -> manual Forget -> WakeManual AND OpsService.WakeMemory MUST reject with memory_forgotten!
	obs := h.seedObservation(h.repoID, "sess-fw", "Sensitive observation for Forget>Wake", t0, model.SourceRoleTool, model.ContentTrustObserved, "")
	atom := h.seedActiveAtom(
		makeAtomDraft(model.AtomKindClaim, model.EpistemicUnverified, repoScope, "forget_target", "key", "Target atom for Forget > Wake.", []model.SourceObservationID{obs.ObsID}, []string{obs.ObsID.String()}),
		model.AuthorityAgentInferred, t0,
	)

	h.clk.Advance(20 * 24 * time.Hour)
	if _, err := h.forget.EvaluateAndApply(ctx, cfg.Dreaming, h.clk.NowUS()); err != nil {
		t.Fatalf("EvaluateAndApply: %v", err)
	}
	if !h.forget.Overlay().IsDormant(atom.AtomID.String()) {
		t.Fatal("expected atom dormant before manual Forget")
	}

	// Preview + execute two-phase ForgetObject via OpsService.
	atomTarget := model.ObjectDeletionTarget{
		Kind:   model.ProposalTargetAtom,
		AtomID: atom.AtomID,
	}
	preview, err := opsSvc.ForgetPreview(ctx, atomTarget)
	if err != nil || preview.Preview == nil {
		t.Fatalf("ForgetPreview: preview=%+v err=%v", preview, err)
	}
	forgetRes, err := opsSvc.ForgetObject(ctx, governance.ForgetObjectRequest{
		RequestID:                  model.NewRequestID(),
		ExpectedFrontier:           preview.Frontier,
		Target:                     atomTarget,
		ExpectedRevisionIDs:        []model.RevisionID{atom.RevisionID},
		ExpectedDeletionGeneration: preview.Preview.DeletionGeneration,
	})
	if err != nil || forgetRes.Status != "applied" {
		t.Fatalf("OpsService.ForgetObject failed: res=%+v err=%v", forgetRes, err)
	}

	// Forget > Wake on forgetting.Engine.WakeManual!
	if err := h.forget.WakeManual(ctx, forgetting.ObjectKindAtom, atom.AtomID.String(), h.clk.NowUS()+dayUS); !errors.Is(err, forgetting.ErrMemoryForgotten) || err.Error() != "memory_forgotten" {
		t.Fatalf("forgetting.Engine.WakeManual MUST reject forgotten atom with memory_forgotten, got %v", err)
	}
	// Forget > Wake on governance.OpsService.WakeMemory!
	var curFrontier uint64
	_ = h.st.WithReadTx(ctx, func(rx *store.ReadTx) error {
		if m, err := rx.GetStoreMeta(); err == nil {
			curFrontier = uint64(m.SeqCounter)
		}
		return nil
	})
	wakeRes, wakeErr := opsSvc.WakeMemory(ctx, governance.WakeMemoryRequest{
		RequestID:        model.NewRequestID(),
		ExpectedFrontier: curFrontier,
		Target:           atomTarget,
	})
	if wakeErr == nil && (wakeRes == nil || wakeRes.Reason == nil || *wakeRes.Reason != "memory_forgotten") {
		t.Fatalf("OpsService.WakeMemory MUST reject forgotten atom with memory_forgotten, got res=%+v err=%v", wakeRes, wakeErr)
	}

	// 2. Forgotten observation MUST be hidden from ListSessionEpisodes AND drop pending_uncut_count to 0!
	sessionID := "sess-ep-hide"
	supHide := sha256Hex("sup-ep-hide-obs")
	supUncut := sha256Hex("sup-ep-uncut-obs")
	obsHide := h.seedObservation(h.repoID, sessionID, "Secret observation inside session episode", t0+1000, model.SourceRoleUser, model.ContentTrustObserved, supHide)
	epWM := h.seqGen
	epID := model.NewWorkEpisodeID()
	epRev := model.NewRevisionID()
	taskID := model.NewTaskID()
	wsID := model.NewWorkstreamID()
	rid := h.repoID.String()
	ep := model.WorkEpisode{
		EpisodeID:            epID,
		RevisionID:           epRev,
		RevisionGeneration:   1,
		TaskID:               taskID,
		WorkstreamID:         wsID,
		RepositoryInstanceID: &h.repoID,
		PhaseContract: model.PhaseContract{
			LocalGoal:               "hidden episode",
			PhaseKind:               model.PhaseImplement,
			PhaseLabel:              "hide-test",
			PrimaryTargets:          codec.NonNilSlice[string]{"pkg"},
			EntryConditions:         codec.NonNilSlice[string]{"open"},
			AcceptanceBoundary:      "done",
			ExpectedStateTransition: "done",
		},
		LifecycleStatus:       model.EpisodeClosed,
		BoundaryStatus:        model.BoundaryConfirmed,
		SourceWatermark:       uint64(epWM),
		SemanticWatermark:     uint64(epWM),
		SessionIDs:            codec.NonNilSlice[string]{sessionID},
		SourceObservationRefs: codec.NonNilSlice[model.SourceObservationID]{obsHide.ObsID},
		CaptureSummary:        model.DefaultCaptureSummary(),
	}
	epJSON, _ := json.Marshal(ep)
	// Also seed an uncut observation in the same session to verify pending_uncut_count drops to 0 when forgotten!
	obsUncut := h.seedObservation(h.repoID, sessionID, "Uncut secret observation", t0+2000, model.SourceRoleUser, model.ContentTrustObserved, supUncut)
	if err := h.st.WithWriteTx(ctx, func(tx *store.Tx) error {
		if err := tx.UpsertWorkEpisode(store.WorkEpisode{
			RevisionID:        epRev.String(),
			EpisodeID:         epID.String(),
			IsCurrent:         true,
			TaskID:            taskID.String(),
			WorkstreamID:      wsID.String(),
			RepositoryID:      &rid,
			LifecycleStatus:   string(model.EpisodeClosed),
			BoundaryStatus:    string(model.BoundaryConfirmed),
			SourceWatermark:   epWM,
			SemanticWatermark: epWM,
			OccurredAtUS:      t0 + 1500,
			IngestedAtUS:      t0 + 1500,
			PayloadJSON:       string(epJSON),
		}, sessionID); err != nil {
			return err
		}
		if err := tx.UpsertRelation(store.Relation{
			RelationKind: "episode_session",
			SourceID:     epID.String(),
			TargetID:     sessionID,
		}); err != nil {
			return err
		}
		return tx.UpsertRelation(store.Relation{
			RelationKind: "episode_observation",
			SourceID:     epID.String(),
			TargetID:     obsHide.ObsID.String(),
		})
	}); err != nil {
		t.Fatalf("seed session episode: %v", err)
	}

	// Before forget: ListSessionEpisodes returns the episode and pending_uncut_count >= 1!
	var beforePage *store.SessionEpisodesPage
	if err := h.st.WithReadTx(ctx, func(rx *store.ReadTx) error {
		var err error
		beforePage, err = rx.ListSessionEpisodes(store.SessionEpisodesQuery{SessionID: sessionID, Descending: true, Limit: 10})
		return err
	}); err != nil {
		t.Fatalf("ListSessionEpisodes (before): %v", err)
	}
	if len(beforePage.Items) != 1 || beforePage.PendingUncutCount != 1 {
		t.Fatalf("before forget expected 1 episode + 1 pending_uncut, got items=%d uncut=%d", len(beforePage.Items), beforePage.PendingUncutCount)
	}

	// Hard-forget an atom backed by both observations with their CandidateSuppressionRefHashes so suppression_hashes hides both!
	secretAtom := h.seedActiveAtom(
		makeAtomDraft(model.AtomKindClaim, model.EpistemicUnverified, repoScope, "ep_secret", "key", "Derived from secret session observations.", []model.SourceObservationID{obsHide.ObsID, obsUncut.ObsID}, []string{obsHide.ObsID.String(), obsUncut.ObsID.String()}),
		model.AuthorityAgentInferred, t0+2500,
	)
	oGuards, err := model.DeriveObjectDeletionGuards(
		model.ObjectDeletionTarget{Kind: model.ProposalTargetAtom, AtomID: secretAtom.AtomID},
		string(secretAtom.Kind),
		[]string{secretAtom.Value.Subject, secretAtom.Value.Predicate, secretAtom.Value.Text},
		h.repoID.String(),
		nil,
	)
	if err != nil {
		t.Fatalf("DeriveObjectDeletionGuards: %v", err)
	}
	if _, err := h.st.ForgetObject(ctx, store.ForgetObjectRequest{
		TargetKind:                    forgetting.ObjectKindAtom,
		TargetID:                      secretAtom.AtomID.String(),
		Guards:                        oGuards,
		ExactRevisionIDs:              []string{secretAtom.RevisionID.String()},
		CandidateSuppressionRefHashes: []string{supHide, supUncut},
		RecordedAtUS:                  h.clk.NowUS(),
	}); err != nil {
		t.Fatalf("ForgetObject(secretAtom): %v", err)
	}

	// After forget: ListSessionEpisodes MUST hide the episode AND drop pending_uncut_count to 0!
	var afterPage *store.SessionEpisodesPage
	if err := h.st.WithReadTx(ctx, func(rx *store.ReadTx) error {
		var err error
		afterPage, err = rx.ListSessionEpisodes(store.SessionEpisodesQuery{SessionID: sessionID, Descending: true, Limit: 10})
		return err
	}); err != nil {
		t.Fatalf("ListSessionEpisodes (after): %v", err)
	}
	if len(afterPage.Items) != 0 || afterPage.PendingUncutCount != 0 {
		t.Fatalf("forgotten observations MUST be hidden from ListSessionEpisodes and drop pending_uncut_count to 0, got items=%d uncut=%d",
			len(afterPage.Items), afterPage.PendingUncutCount)
	}
}
