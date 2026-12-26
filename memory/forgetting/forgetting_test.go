package forgetting_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"evertrace/core/codec"
	"evertrace/core/config"
	"evertrace/core/model"
	"evertrace/memory/forgetting"
	"evertrace/storage/sqlite"
	"evertrace/storage/store"
	"evertrace/tests/memtest"
)

const (
	hourUS = int64(time.Hour / time.Microsecond)
	dayUS  = 24 * hourUS
)

type fakeClock struct{ now atomic.Int64 }

func newFakeClock(us int64) *fakeClock {
	c := &fakeClock{}
	c.now.Store(us)
	return c
}
func (c *fakeClock) Now() time.Time          { return time.UnixMicro(c.now.Load()).UTC() }
func (c *fakeClock) SetUS(us int64)          { c.now.Store(us) }
func (c *fakeClock) AdvanceUS(d int64) int64 { return c.now.Add(d) }

func openTestStoreAndEngine(t *testing.T, clk *fakeClock) (*store.Store, *forgetting.Engine) {
	t.Helper()
	st := memtest.OpenStore(t, t.TempDir(), store.WithClock(clk.Now))
	eng, err := forgetting.New(st, forgetting.WithClock(clk.Now))
	if err != nil {
		t.Fatalf("forgetting.New: %v", err)
	}
	return st, eng
}

func isDormant(t *testing.T, eng *forgetting.Engine, id string) bool {
	t.Helper()
	ids, err := eng.DormantIDs(context.Background())
	if err != nil {
		t.Fatalf("DormantIDs: %v", err)
	}
	_, ok := ids[id]
	return ok
}

func fadeBps(t *testing.T, eng *forgetting.Engine, kind, id string) uint16 {
	t.Helper()
	v, ok, err := eng.GetVitality(context.Background(), kind, id)
	if err != nil {
		t.Fatalf("GetVitality(%s,%s): %v", kind, id, err)
	}
	if !ok {
		return forgetting.FullFadeBps
	}
	return uint16(v.FadeMultiplierBPS)
}

func makeAtomRow(kind model.AtomKind, authority model.AtomAuthority, scope model.Scope, createdAtUS int64) store.Atom {
	atomID, revID := model.NewAtomID(), model.NewRevisionID()
	var repoID, wtID, taskID *string
	switch scope.Kind {
	case model.ScopeRepository:
		repoID = memtest.StrPtr(scope.RepositoryID.String())
	case model.ScopeWorktree:
		repoID, wtID = memtest.StrPtr(scope.RepositoryID.String()), memtest.StrPtr(scope.WorktreeID.String())
	case model.ScopeTask:
		taskID = memtest.StrPtr(scope.TaskID.String())
	}
	epistemic := model.EpistemicUnverified
	if kind.IsNormative() {
		epistemic = model.EpistemicNotApplicable
	}
	return store.Atom{
		RevisionID: revID.String(), AtomID: atomID.String(), IsCurrent: true, Kind: string(kind),
		ScopeKind: string(scope.Kind), RepositoryID: repoID, WorktreeID: wtID, TaskID: taskID,
		LifecycleStatus: string(model.AtomLifecycleActive), EpistemicStatus: string(epistemic), Authority: string(authority),
		Subject: "subject-" + atomID.String()[:12], Predicate: "notes", Text: "deterministic test memory body",
		CreatedAtUS: createdAtUS, OccurredAtUS: createdAtUS, IngestedAtUS: createdAtUS, PayloadJSON: `{}`,
	}
}

func makeModelProposal(
	t *testing.T, repo model.RepositoryID, createdBy model.ProposalCreatedBy,
	status model.ProposalStatus, provenance []model.AtomProvenance, createdAtUS int64,
) (model.RevisionProposal, store.Proposal) {
	t.Helper()
	if len(provenance) == 0 {
		provenance = []model.AtomProvenance{model.ProvenanceLlmDerived}
	}
	obsRef := "obs:0000000000000000000000000000000000000000000000000000000000000001"
	draft := &model.AtomDraft{
		Kind: model.AtomKindClaim, EpistemicStatus: model.EpistemicUnverified,
		Value: model.AtomValue{
			Text: "deterministic proposal body text", Subject: "proposal-subject", Predicate: "notes",
			Qualifiers: codec.NonNilSlice[model.SemanticQualifier]{}, CriticalRevisionRefs: codec.NonNilSlice[model.RevisionID]{},
		},
		Scope: model.RepositoryScope(repo), ApplicabilityExpr: model.ApplicabilityAlways(),
		ValidityInterval:      model.ValidityInterval{ValidFromUS: createdAtUS},
		Provenance:            codec.NonNilSlice[model.AtomProvenance](provenance),
		SourceObservationRefs: codec.NonNilSlice[model.SourceObservationID]{}, EvidenceRefs: codec.NonNilSlice[string]{obsRef},
		SupersedesRevisionRefs: codec.NonNilSlice[model.RevisionID]{}, SupportsRevisionRefs: codec.NonNilSlice[model.RevisionID]{},
		ContradictsRevisionRefs: codec.NonNilSlice[model.RevisionID]{},
	}
	prop := model.RevisionProposal{
		ProposalID: model.NewRevisionProposalID(), ProposalRevisionID: model.NewRevisionID(),
		TargetKind: model.ProposalTargetAtom, Operation: model.ProposalOpCreate,
		Payload: model.ProposalPayload{
			Kind: model.ProposalTargetAtom,
			Atom: &model.AtomProposalPayload{Operation: model.ProposalOpCreate, Draft: draft},
		},
		EvidenceRefs: codec.NonNilSlice[string]{obsRef}, SourceCohortRefs: codec.NonNilSlice[string]{obsRef},
		Eligibility: model.EligibilityManualRequired, Status: status,
		WaitingOn: codec.NonNilSlice[model.ProposalWaitingOn]{}, CreatedBy: createdBy, CreatedAtUS: createdAtUS,
	}
	if status == model.ProposalStatusDeferred {
		parent, revAt := model.NewRevisionID(), createdAtUS
		prop.ParentProposalRevisionID, prop.ReviewedAtUS = &parent, &revAt
		prop.WaitingOn = codec.NonNilSlice[model.ProposalWaitingOn]{model.WaitingOnNewEvidence}
	}
	if err := prop.Seal(); err != nil {
		t.Fatalf("prop.Seal: %v", err)
	}
	return prop, proposalToStoreRow(t, prop, repo, true)
}

func proposalToStoreRow(t *testing.T, prop model.RevisionProposal, repo model.RepositoryID, isCurrent bool) store.Proposal {
	t.Helper()
	raw, err := codec.MarshalCanonical(prop)
	if err != nil {
		t.Fatalf("MarshalCanonical proposal: %v", err)
	}
	return store.Proposal{
		ProposalRevisionID: prop.ProposalRevisionID.String(), ProposalID: prop.ProposalID.String(), IsCurrent: isCurrent,
		TargetKind: string(prop.TargetKind), Operation: string(prop.Operation), Status: string(prop.Status),
		CreatedBy: string(prop.CreatedBy), ReviewReason: prop.ReviewReason,
		ScopeKind: memtest.StrPtr(string(model.ScopeRepository)), RepositoryID: memtest.StrPtr(repo.String()),
		CreatedAtUS: prop.CreatedAtUS, OccurredAtUS: prop.CreatedAtUS, IngestedAtUS: prop.CreatedAtUS, PayloadJSON: string(raw),
	}
}

func makeProcedureRow(repo model.RepositoryID, pubState model.ProcedurePublicationState, createdAtUS int64) store.Procedure {
	procID, revID := model.NewProcedureID(), model.NewRevisionID()
	return store.Procedure{
		RevisionID: revID.String(), ProcedureID: procID.String(), IsCurrent: true,
		ScopeKind: string(model.ScopeRepository), RepositoryID: memtest.StrPtr(repo.String()), PublicationState: string(pubState),
		Title: "Verify build pipeline", Summary: "Run deterministic verification commands",
		CreatedAtUS: createdAtUS, OccurredAtUS: createdAtUS, IngestedAtUS: createdAtUS, PayloadJSON: `{}`,
	}
}

func TestComputeFadeBpsCurveAndCaps(t *testing.T) {
	t.Parallel()
	farFade, farDormant := int64(math.MaxInt64/4), int64(math.MaxInt64/2)
	for _, tc := range []struct {
		name             string
		idle, fade, dorm int64
		maxPen           uint8
		want             uint16
	}{
		{"negative_idle", -5 * dayUS, 7 * dayUS, 30 * dayUS, 30, 10_000},
		{"5d_idle", 5 * dayUS, 7 * dayUS, 30 * dayUS, 30, 10_000},
		{"7d_boundary", 7 * dayUS, 7 * dayUS, 30 * dayUS, 30, 10_000},
		{"18.5d_midpoint", 18*dayUS + dayUS/2, 7 * dayUS, 30 * dayUS, 30, 8_500},
		{"33.5d_ext_midpoint", 33*dayUS + dayUS/2, 7 * dayUS, 60 * dayUS, 30, 8_500},
		{"30d_boundary", 30 * dayUS, 7 * dayUS, 30 * dayUS, 30, 7_000},
		{"99d_idle", 99 * dayUS, 7 * dayUS, 30 * dayUS, 30, 7_000},
		{"0pct_penalty", 30 * dayUS, 7 * dayUS, 30 * dayUS, 0, 10_000},
		{"80pct_clamped", 30 * dayUS, 7 * dayUS, 30 * dayUS, 80, 5_000},
		{"extreme_int64_mid", farFade + (farDormant-farFade)/2, farFade, farDormant, 30, 8_500},
	} {
		if got := forgetting.ComputeFadeBps(tc.idle, tc.fade, tc.dorm, tc.maxPen); got != tc.want {
			t.Fatalf("%s = %d, want %d", tc.name, got, tc.want)
		}
	}
	if forgetting.FadePenaltyPct(10_000) != 0 || forgetting.FadePenaltyPct(7_000) != 30 {
		t.Fatalf("FadePenaltyPct mismatch")
	}
}

func TestForgetting4Classes7ExemptionsAndLlmDisabled(t *testing.T) {
	ctx, t0 := context.Background(), 1_000*dayUS
	clk := newFakeClock(t0)
	st, eng := openTestStoreAndEngine(t, clk)

	dreaming := config.DefaultConfig().Dreaming
	repoID, taskID, wtID := model.NewRepositoryID(), model.NewTaskID(), model.NewWorktreeID()
	rs := model.RepositoryScope(repoID)
	memtest.SeedRepository(t, st, repoID, "/workspace/repo", 1, t0)

	exemptUserAtom := makeAtomRow(model.AtomKindClaim, model.AuthorityUserExplicit, rs, t0)
	exemptConstraintAtom := makeAtomRow(model.AtomKindConstraint, model.AuthorityAgentInferred, rs, t0)
	exemptDecisionAtom := makeAtomRow(model.AtomKindDecision, model.AuthorityAgentInferred, rs, t0)
	exemptGlobalAtom := makeAtomRow(model.AtomKindClaim, model.AuthorityAgentInferred, model.GlobalScope(), t0)
	exemptCoreAtom := makeAtomRow(model.AtomKindClaim, model.AuthorityAgentInferred, rs, t0)
	exemptStableProc := makeProcedureRow(repoID, model.ProcedureActiveStable, t0)
	exemptUserPropModel, exemptUserProp := makeModelProposal(t, repoID, model.ProposalCreatedByUser, model.ProposalStatusPending, nil, t0)
	exemptAgentAddModel, exemptAgentAddProp := makeModelProposal(t, repoID, model.ProposalCreatedByAgent,
		model.ProposalStatusPending, []model.AtomProvenance{model.ProvenanceAgentClaimed}, t0)

	oldAgentPropModel, oldAgentProp := makeModelProposal(t, repoID, model.ProposalCreatedByAgent, model.ProposalStatusPending, nil, t0)
	ignoredAgentPropModel, ignoredAgentProp := makeModelProposal(t, repoID, model.ProposalCreatedByAgent,
		model.ProposalStatusPending, nil, t0+39*dayUS)

	closedTaskAtom := makeAtomRow(model.AtomKindClaim, model.AuthorityAgentInferred, model.TaskScope(taskID), t0)
	closedWTAtom := makeAtomRow(model.AtomKindClaim, model.AuthorityAgentInferred, model.WorktreeScope(repoID, wtID), t0)

	fadingAtom := makeAtomRow(model.AtomKindFact, model.AuthorityAgentInferred, rs, t0+22*dayUS)
	dormantAtom := makeAtomRow(model.AtomKindClaim, model.AuthorityAgentInferred, rs, t0)
	strongAtom := makeAtomRow(model.AtomKindClaim, model.AuthorityAgentInferred, rs, t0)
	weakNoisyAtom := makeAtomRow(model.AtomKindClaim, model.AuthorityAgentInferred, rs, t0)
	weakSavedAtom := makeAtomRow(model.AtomKindClaim, model.AuthorityAgentInferred, rs, t0+8*dayUS)

	probIdleProc := makeProcedureRow(repoID, model.ProcedureActiveProbationary, t0+26*dayUS)
	probRecentProc := makeProcedureRow(repoID, model.ProcedureActiveProbationary, t0+38*dayUS)

	if err := st.WithWriteTx(ctx, func(tx *store.Tx) error {
		if err := tx.UpsertTask(store.Task{
			RevisionID: model.NewRevisionID().String(), TaskID: taskID.String(), IsCurrent: true, Lifecycle: "completed",
			CanonicalGoal: "finished task", CreatedAtUS: t0, OccurredAtUS: t0 + dayUS, IngestedAtUS: t0 + dayUS,
			PayloadJSON: fmt.Sprintf(`{"closed_at_us":%d}`, t0+dayUS),
		}); err != nil {
			return err
		}
		if err := tx.UpsertWorktree(store.Worktree{
			WorktreeID: wtID.String(), WorktreeRevision: 1, IsCurrent: true, RepositoryID: repoID.String(),
			Kind: "linked", Lifecycle: "archived", RecordedAtUS: t0 + dayUS, PayloadJSON: `{}`,
		}); err != nil {
			return err
		}
		for _, a := range []store.Atom{exemptUserAtom, exemptConstraintAtom, exemptDecisionAtom, exemptGlobalAtom, exemptCoreAtom,
			closedTaskAtom, closedWTAtom, fadingAtom, dormantAtom, strongAtom, weakNoisyAtom, weakSavedAtom} {
			if err := tx.UpsertAtom(a); err != nil {
				return err
			}
		}
		if err := tx.UpsertCoreMembership(store.CoreMembership{
			MembershipRevisionID: model.NewRevisionID().String(), CoreMembershipID: model.NewCoreMembershipID().String(),
			IsCurrent: true, ScopeKind: string(model.ScopeRepository), RepositoryID: memtest.StrPtr(repoID.String()),
			AtomRevisionID: exemptCoreAtom.RevisionID, SupportContractRef: model.NewRevisionID().String(),
			Active: true, OccurredAtUS: t0, IngestedAtUS: t0, PayloadJSON: `{}`,
		}); err != nil {
			return err
		}
		for _, p := range []store.Procedure{exemptStableProc, probIdleProc, probRecentProc} {
			if err := tx.UpsertProcedure(p); err != nil {
				return err
			}
		}
		for _, p := range []store.Proposal{exemptUserProp, exemptAgentAddProp, oldAgentProp, ignoredAgentProp} {
			if err := tx.UpsertProposal(p); err != nil {
				return err
			}
		}
		for i := range 2 {
			if _, err := tx.RecordProposalAudit(ignoredAgentProp.ProposalID, ignoredAgentProp.ProposalRevisionID, 1, 0, t0+39*dayUS+int64(i)); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}

	for range 3 {
		if err := eng.RecordStrongUse(ctx, forgetting.ObjectKindAtom, strongAtom.AtomID, true, t0); err != nil {
			t.Fatal(err)
		}
	}
	for i := range 10 {
		if err := eng.RecordWeakHits(ctx, forgetting.ObjectKindAtom,
			[]string{weakNoisyAtom.AtomID, weakSavedAtom.AtomID, closedTaskAtom.AtomID}, t0+int64(i)*dayUS); err != nil {
			t.Fatal(err)
		}
	}

	clk.SetUS(t0 + 40*dayUS)
	report, err := eng.Sweep(ctx, dreaming)
	if err != nil || report.SkippedDisabled || report.ExpiredProposals != 2 {
		t.Fatalf("eng.Sweep mismatch: rep=%+v err=%v", report, err)
	}

	for _, tc := range []struct{ id, status, reason string }{
		{oldAgentPropModel.ProposalID.String(), string(model.ProposalStatusRejected), model.MechanicalForgettingExpiredReason},
		{ignoredAgentPropModel.ProposalID.String(), string(model.ProposalStatusRejected), model.MechanicalForgettingDeferredLimitReason},
		{exemptUserPropModel.ProposalID.String(), string(model.ProposalStatusPending), ""},
		{exemptAgentAddModel.ProposalID.String(), string(model.ProposalStatusPending), ""},
	} {
		if err := st.WithReadTx(ctx, func(rx *store.ReadTx) error {
			stmt, _, err := rx.Conn().Prepare(`SELECT status, review_reason, payload_json FROM proposals WHERE proposal_id = ? AND is_current = 1`)
			if err != nil {
				return err
			}
			defer stmt.Close()
			stmt.BindText(1, tc.id)
			if !stmt.Step() {
				return fmt.Errorf("proposal %s not found", tc.id)
			}
			var gotReason string
			if stmt.ColumnType(1) != 5 {
				gotReason = stmt.ColumnText(1)
			}
			if stmt.ColumnText(0) != tc.status || gotReason != tc.reason {
				return fmt.Errorf("proposal %s = (%q,%q), want (%q,%q)", tc.id, stmt.ColumnText(0), gotReason, tc.status, tc.reason)
			}
			var decoded model.RevisionProposal
			if err := json.Unmarshal([]byte(stmt.ColumnText(2)), &decoded); err != nil {
				return err
			}
			return decoded.Validate()
		}); err != nil {
			t.Fatal(err)
		}
	}

	for _, exemptID := range []string{
		exemptUserAtom.AtomID, exemptConstraintAtom.AtomID, exemptDecisionAtom.AtomID, exemptGlobalAtom.AtomID, exemptCoreAtom.AtomID,
	} {
		if _, ok, _ := eng.GetVitality(ctx, forgetting.ObjectKindAtom, exemptID); ok || isDormant(t, eng, exemptID) {
			t.Fatalf("exempt atom %s entered vitality", exemptID)
		}
	}
	if _, ok, _ := eng.GetVitality(ctx, forgetting.ObjectKindProcedure, exemptStableProc.ProcedureID); ok {
		t.Fatalf("ActiveStable procedure entered vitality")
	}
	for _, id := range []string{closedTaskAtom.AtomID, closedWTAtom.AtomID} {
		ent, ok, _ := eng.GetVitality(ctx, forgetting.ObjectKindAtom, id)
		if !ok || ent.State != forgetting.StateDormant || ent.DormantReason == nil || *ent.DormantReason != forgetting.ReasonScopeClosed {
			t.Fatalf("closed ephemeral atom %s = %+v (ok=%v)", id, ent, ok)
		}
	}
	if bps := fadeBps(t, eng, forgetting.ObjectKindAtom, fadingAtom.AtomID); bps <= 7_000 || bps >= 10_000 {
		t.Fatalf("fadingAtom bps = %d", bps)
	}
	if !isDormant(t, eng, dormantAtom.AtomID) || fadeBps(t, eng, forgetting.ObjectKindAtom, dormantAtom.AtomID) != 7_000 ||
		!isDormant(t, eng, weakNoisyAtom.AtomID) {
		t.Fatalf("dormantAtom/weakNoisyAtom mismatch")
	}
	if ent, ok, _ := eng.GetVitality(ctx, forgetting.ObjectKindAtom, weakSavedAtom.AtomID); !ok || ent.State != forgetting.StateFading {
		t.Fatalf("weakSavedAtom = %+v, want fading", ent)
	}
	if ent, ok, _ := eng.GetVitality(ctx, forgetting.ObjectKindAtom, strongAtom.AtomID); !ok || ent.State != forgetting.StateFading {
		t.Fatalf("strongAtom = %+v, want fading", ent)
	}
	if ent, ok, _ := eng.GetVitality(ctx, forgetting.ObjectKindProcedure, probIdleProc.ProcedureID); !ok ||
		ent.State != forgetting.StateDormant || ent.DormantReason == nil || *ent.DormantReason != forgetting.ReasonProbationaryIdle {
		t.Fatalf("probIdleProc = %+v", ent)
	}
	if isDormant(t, eng, probRecentProc.ProcedureID) || fadeBps(t, eng, forgetting.ObjectKindProcedure, probRecentProc.ProcedureID) != 10_000 {
		t.Fatalf("probRecentProc must stay active/10000")
	}

	reloaded, err := forgetting.New(st, forgetting.WithClock(clk.Now))
	if err != nil || !isDormant(t, reloaded, dormantAtom.AtomID) || reloaded.LastSweepAtUS() != t0+40*dayUS {
		t.Fatalf("reload verification failed: err=%v lastSweep=%d", err, reloaded.LastSweepAtUS())
	}

	task2ID := model.NewTaskID()
	ephemAtom := makeAtomRow(model.AtomKindClaim, model.AuthorityAgentInferred, model.TaskScope(task2ID), t0+40*dayUS)
	if err := st.WithWriteTx(ctx, func(tx *store.Tx) error {
		if err := tx.UpsertTask(store.Task{
			RevisionID: model.NewRevisionID().String(), TaskID: task2ID.String(), IsCurrent: true, Lifecycle: "abandoned",
			CanonicalGoal: "abandoned task", CreatedAtUS: t0 + 40*dayUS, OccurredAtUS: t0 + 40*dayUS, IngestedAtUS: t0 + 40*dayUS,
			PayloadJSON: fmt.Sprintf(`{"closed_at_us":%d}`, t0+40*dayUS),
		}); err != nil {
			return err
		}
		return tx.UpsertAtom(ephemAtom)
	}); err != nil {
		t.Fatal(err)
	}
	clk.SetUS(t0 + 42*dayUS)
	if _, err := reloaded.Sweep(ctx, dreaming); err != nil || isDormant(t, reloaded, ephemAtom.AtomID) {
		t.Fatalf("ephemAtom at +2d must stay Active: err=%v", err)
	}
	clk.SetUS(t0 + 43*dayUS)
	if _, err := reloaded.Sweep(ctx, dreaming); err != nil || !isDormant(t, reloaded, ephemAtom.AtomID) {
		t.Fatalf("ephemAtom at +3d must transition to Dormant: err=%v", err)
	}
	clk.SetUS(t0 + 60*dayUS)
	if _, err := reloaded.Sweep(ctx, dreaming); err != nil || !isDormant(t, reloaded, strongAtom.AtomID) {
		t.Fatalf("strongAtom at +60d must transition to Dormant: err=%v", err)
	}
}

func TestForgettingDisabledNoOpAndSweepIfDueInterval(t *testing.T) {
	ctx, t0 := context.Background(), 500*dayUS
	clk := newFakeClock(t0)
	st, eng := openTestStoreAndEngine(t, clk)

	repoID := model.NewRepositoryID()
	probProc := makeProcedureRow(repoID, model.ProcedureActiveProbationary, t0)
	oldAtom := makeAtomRow(model.AtomKindClaim, model.AuthorityAgentInferred, model.RepositoryScope(repoID), t0)
	_, oldProp := makeModelProposal(t, repoID, model.ProposalCreatedByAgent, model.ProposalStatusPending, nil, t0)
	if err := st.WithWriteTx(ctx, func(tx *store.Tx) error {
		if err := tx.UpsertProcedure(probProc); err != nil {
			return err
		}
		if err := tx.UpsertAtom(oldAtom); err != nil {
			return err
		}
		return tx.UpsertProposal(oldProp)
	}); err != nil {
		t.Fatal(err)
	}

	disabledCfg := config.DefaultConfig().Dreaming
	disabledCfg.ForgettingEnabled = false
	clk.SetUS(t0 + 45*dayUS)
	if rep, err := eng.Sweep(ctx, disabledCfg); err != nil || !rep.SkippedDisabled || rep.ExpiredProposals != 0 ||
		isDormant(t, eng, probProc.ProcedureID) || eng.LastSweepAtUS() != 0 || eng.ShouldSweep(disabledCfg, clk.now.Load()) {
		t.Fatalf("disabled forgetting mutated state: rep=%+v err=%v", rep, err)
	}

	enabledCfg := config.DefaultConfig().Dreaming
	if !eng.ShouldSweep(enabledCfg, clk.now.Load()) {
		t.Fatalf("first ShouldSweep: want true")
	}
	if rep, err := eng.EvaluateAndApply(ctx, enabledCfg, clk.now.Load()); err != nil || rep.ExpiredProposals != 1 ||
		!isDormant(t, eng, probProc.ProcedureID) || !isDormant(t, eng, oldAtom.AtomID) {
		t.Fatalf("first enabled sweep mismatch: rep=%+v err=%v", rep, err)
	}
	clk.AdvanceUS(5*hourUS + 59*(hourUS/60))
	if eng.ShouldSweep(enabledCfg, clk.now.Load()) {
		t.Fatalf("ShouldSweep at +5h59m: want false")
	}
	clk.AdvanceUS(hourUS / 60)
	if !eng.ShouldSweep(enabledCfg, clk.now.Load()) {
		t.Fatalf("ShouldSweep at +6h: want true")
	}
}

func TestWeakHitNonWakeStrongCorroborationAndForgetBeatsWake(t *testing.T) {
	ctx, t0 := context.Background(), 200*dayUS
	clk := newFakeClock(t0)
	st, eng := openTestStoreAndEngine(t, clk)

	dreaming, repoID := config.DefaultConfig().Dreaming, model.NewRepositoryID()
	rs := model.RepositoryScope(repoID)
	a1 := makeAtomRow(model.AtomKindClaim, model.AuthorityAgentInferred, rs, t0)
	a2 := makeAtomRow(model.AtomKindClaim, model.AuthorityAgentInferred, rs, t0)
	probProc := makeProcedureRow(repoID, model.ProcedureActiveProbationary, t0)
	if err := st.WithWriteTx(ctx, func(tx *store.Tx) error {
		for _, a := range []store.Atom{a1, a2} {
			if err := tx.UpsertAtom(a); err != nil {
				return err
			}
		}
		return tx.UpsertProcedure(probProc)
	}); err != nil {
		t.Fatal(err)
	}

	clk.SetUS(t0 + 35*dayUS)
	if _, err := eng.Sweep(ctx, dreaming); err != nil {
		t.Fatal(err)
	}
	for i := range 5 {
		if err := eng.RecordWeakHits(ctx, forgetting.ObjectKindAtom, []string{a1.AtomID}, t0+35*dayUS+int64(i)*hourUS); err != nil {
			t.Fatal(err)
		}
	}
	if ent, ok, _ := eng.GetVitality(ctx, forgetting.ObjectKindAtom, a1.AtomID); !ok || !isDormant(t, eng, a1.AtomID) || ent.WeakStreak != 0 {
		t.Fatalf("weak hits mutated dormant atom: %+v", ent)
	}
	if err := eng.RecordStrongUse(ctx, forgetting.ObjectKindAtom, a1.AtomID, false, t0+36*dayUS); err != nil || !isDormant(t, eng, a1.AtomID) {
		t.Fatalf("RecordStrongUse(wakeDormant=false) woke dormant atom: err=%v", err)
	}
	if err := eng.RecordStrongUse(ctx, forgetting.ObjectKindAtom, a1.AtomID, true, t0+36*dayUS); err != nil || isDormant(t, eng, a1.AtomID) {
		t.Fatalf("RecordStrongUse(wakeDormant=true) failed: err=%v", err)
	}
	if err := eng.RecordCorroboration(ctx, forgetting.ObjectKindAtom, a2.AtomID, t0+36*dayUS); err != nil || isDormant(t, eng, a2.AtomID) {
		t.Fatalf("RecordCorroboration failed: err=%v", err)
	}
	if err := eng.RecordStrongUse(ctx, forgetting.ObjectKindAtom, model.NewAtomID().String(), true, t0+36*dayUS); !errors.Is(err, forgetting.ErrMemoryNotFound) {
		t.Fatalf("RecordStrongUse missing = %v, want ErrMemoryNotFound", err)
	}

	atomGuards, err := model.DeriveObjectDeletionGuards(
		model.ObjectDeletionTarget{Kind: model.ProposalTargetAtom, AtomID: model.AtomID(a1.AtomID)},
		"claim", []string{"canonical-atom"}, repoID.String(), nil,
	)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.ForgetObject(ctx, store.ForgetObjectRequest{
		TargetKind: forgetting.ObjectKindAtom, TargetID: a1.AtomID, Guards: atomGuards, RecordedAtUS: t0 + 41*dayUS,
	}); err != nil {
		t.Fatal(err)
	}
	if err := eng.RecordStrongUse(ctx, forgetting.ObjectKindAtom, a1.AtomID, true, t0+42*dayUS); !errors.Is(err, forgetting.ErrMemoryForgotten) {
		t.Fatalf("forgotten RecordStrongUse = %v, want ErrMemoryForgotten", err)
	}
	if err := eng.RecordCorroboration(ctx, forgetting.ObjectKindAtom, a1.AtomID, t0+42*dayUS); !errors.Is(err, forgetting.ErrMemoryForgotten) {
		t.Fatalf("forgotten RecordCorroboration = %v, want ErrMemoryForgotten", err)
	}
	if isDormant(t, eng, a1.AtomID) {
		t.Fatalf("forgotten atom must not appear dormant")
	}
	for name, err := range map[string]error{
		"RecordStrongUse":     eng.RecordStrongUse(ctx, "bogus", "id", true, t0),
		"RecordCorroboration": eng.RecordCorroboration(ctx, "bogus", "id", t0),
		"RecordWeakHits":      eng.RecordWeakHits(ctx, "bogus", []string{"id"}, t0),
	} {
		if !errors.Is(err, forgetting.ErrInvalidObjectKind) {
			t.Fatalf("%s invalid kind = %v, want ErrInvalidObjectKind", name, err)
		}
	}
}

func TestProposalRecurrenceResetsDeferIgnoreAgeAndCap64(t *testing.T) {
	ctx, now := context.Background(), 100*dayUS
	clk := newFakeClock(now)
	st, eng := openTestStoreAndEngine(t, clk)

	repoID, dreaming := model.NewRepositoryID(), config.DefaultConfig().Dreaming
	dreaming.ForgettingProposalMaxDefers = 2

	pending, _ := makeModelProposal(t, repoID, model.ProposalCreatedByAgent, model.ProposalStatusPending, nil, now-26*dayUS)
	makeDeferred := func(base model.RevisionProposal, at int64) model.RevisionProposal {
		parent, next := base.ProposalRevisionID, base
		next.ProposalRevisionID, next.ParentProposalRevisionID = model.NewRevisionID(), &parent
		next.Status, next.WaitingOn = model.ProposalStatusDeferred, codec.NonNilSlice[model.ProposalWaitingOn]{model.WaitingOnNewEvidence}
		next.CreatedAtUS, next.ReviewedAtUS, next.ReviewReason = at, &at, memtest.StrPtr("deep_dream_v1")
		if err := base.ValidateSuccessor(next); err != nil {
			t.Fatal(err)
		}
		return next
	}
	def1 := makeDeferred(pending, now-25*dayUS)
	mid, p1 := def1, def1.ProposalRevisionID
	mid.ProposalRevisionID, mid.ParentProposalRevisionID = model.NewRevisionID(), &p1
	mid.Status, mid.WaitingOn, mid.ReviewedAtUS = model.ProposalStatusPending, codec.NonNilSlice[model.ProposalWaitingOn]{}, nil
	mid.ReviewReason, mid.CreatedAtUS = memtest.StrPtr("deep_dream_v1"), now-22*dayUS
	mid.EvidenceRefs = codec.NonNilSlice[string]{pending.EvidenceRefs[0], "sdig:mid"}
	if err := mid.Seal(); err != nil {
		t.Fatal(err)
	}
	def2 := makeDeferred(mid, now-20*dayUS)

	if err := st.WithWriteTx(ctx, func(tx *store.Tx) error {
		for i, p := range []model.RevisionProposal{pending, def1, mid, def2} {
			if err := tx.UpsertProposal(proposalToStoreRow(t, p, repoID, i == 3)); err != nil {
				return err
			}
		}
		return tx.UpsertProposalAudit(store.ProposalAudit{
			ProposalID: pending.ProposalID.String(), ProposalRevisionID: def2.ProposalRevisionID.String(),
			DeepDreamIgnoreCount: 0, RecurrenceCount: 1, LastRecurredAtUS: now - 2*dayUS, UpdatedAtUS: now - 2*dayUS,
		})
	}); err != nil {
		t.Fatal(err)
	}
	if rep, err := eng.Sweep(ctx, dreaming); err != nil || rep.ExpiredProposals != 0 {
		t.Fatalf("post-recurrence sweep mismatch: rep=%+v err=%v", rep, err)
	}

	if err := st.WithWriteTx(ctx, func(tx *store.Tx) error {
		for range 70 {
			_, row := makeModelProposal(t, repoID, model.ProposalCreatedByAgent, model.ProposalStatusPending, nil, now-20*dayUS)
			if err := tx.UpsertProposal(row); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if rep1, err := eng.Sweep(ctx, dreaming); err != nil || rep1.ExpiredProposals != forgetting.MaxProposalExpirationsPerSweep {
		t.Fatalf("sweep 1 cap64: rep=%+v err=%v", rep1, err)
	}
	if rep2, err := eng.Sweep(ctx, dreaming); err != nil || rep2.ExpiredProposals != 6 {
		t.Fatalf("sweep 2 remainder: rep=%+v err=%v", rep2, err)
	}
}

func TestPruningExemptionTransitionsNegativePairsAndPurgeClosure(t *testing.T) {
	ctx, t0 := context.Background(), 400*dayUS
	clk := newFakeClock(t0)
	st, eng := openTestStoreAndEngine(t, clk)

	dreaming, repoID := config.DefaultConfig().Dreaming, model.NewRepositoryID()
	rs := model.RepositoryScope(repoID)
	aKeep := makeAtomRow(model.AtomKindClaim, model.AuthorityAgentInferred, rs, t0)
	aPromote := makeAtomRow(model.AtomKindClaim, model.AuthorityAgentInferred, rs, t0)
	aDeprecate := makeAtomRow(model.AtomKindClaim, model.AuthorityAgentInferred, rs, t0)
	proc := makeProcedureRow(repoID, model.ProcedureActiveProbationary, t0)

	if err := st.WithWriteTx(ctx, func(tx *store.Tx) error {
		for _, a := range []store.Atom{aKeep, aPromote, aDeprecate} {
			if err := tx.UpsertAtom(a); err != nil {
				return err
			}
		}
		return tx.UpsertProcedure(proc)
	}); err != nil {
		t.Fatal(err)
	}

	clk.SetUS(t0 + 20*dayUS)
	if _, err := eng.Sweep(ctx, dreaming); err != nil || !isDormant(t, eng, proc.ProcedureID) || fadeBps(t, eng, forgetting.ObjectKindAtom, aPromote.AtomID) >= 10_000 {
		t.Fatalf("initial sweep mismatch: err=%v", err)
	}
	if err := st.WithWriteTx(ctx, func(tx *store.Tx) error {
		if err := tx.UpsertNegativePair("active_atom", aKeep.AtomID, aKeep.RevisionID, aPromote.AtomID, aPromote.RevisionID, t0+20*dayUS); err != nil {
			return err
		}
		if err := tx.UpsertNegativePair("active_atom", aKeep.AtomID, aKeep.RevisionID, aDeprecate.AtomID, aDeprecate.RevisionID, t0+20*dayUS); err != nil {
			return err
		}
		if err := tx.UpsertCoreMembership(store.CoreMembership{
			MembershipRevisionID: model.NewRevisionID().String(), CoreMembershipID: model.NewCoreMembershipID().String(),
			IsCurrent: true, ScopeKind: string(model.ScopeRepository), RepositoryID: memtest.StrPtr(repoID.String()),
			AtomRevisionID: aPromote.RevisionID, SupportContractRef: model.NewRevisionID().String(),
			Active: true, OccurredAtUS: t0 + 21*dayUS, IngestedAtUS: t0 + 21*dayUS, PayloadJSON: `{}`,
		}); err != nil {
			return err
		}
		dep := aDeprecate
		dep.LifecycleStatus = string(model.AtomLifecycleDeprecated)
		if err := tx.UpsertAtom(dep); err != nil {
			return err
		}
		from := string(model.ProcedureActiveProbationary)
		return tx.UpsertProcedureStateEvent(store.ProcedureStateEvent{
			StateEventID: model.NewRevisionID().String(), ProcedureRevisionID: proc.RevisionID, FromState: &from,
			ToState: string(model.ProcedureActiveStable), Reason: string(model.ProcReasonManual),
			IsCurrent: true, CreatedAtUS: t0 + 21*dayUS, PayloadJSON: `{}`,
		})
	}); err != nil {
		t.Fatal(err)
	}

	clk.SetUS(t0 + 21*dayUS)
	rep, err := eng.Sweep(ctx, dreaming)
	if err != nil || rep.Sweep.Pruned != 3 || rep.PrunedNegativePairs != 1 ||
		isDormant(t, eng, proc.ProcedureID) || fadeBps(t, eng, forgetting.ObjectKindAtom, aPromote.AtomID) != 10_000 {
		t.Fatalf("second sweep pruning mismatch: rep=%+v err=%v", rep, err)
	}

	// Verify task/worktree purge closure blocks vitality mutations.
	repoPurged, wtPurged, taskPurged := model.NewRepositoryID(), model.NewWorktreeID(), model.NewTaskID()
	memtest.SeedRepository(t, st, repoPurged, "/workspace/repo-purged", 99, t0)
	wtAtom := makeAtomRow(model.AtomKindFact, model.AuthorityAgentInferred, model.WorktreeScope(repoPurged, wtPurged), t0)
	wtAtom.RepositoryID = nil
	taskAtom := makeAtomRow(model.AtomKindFact, model.AuthorityAgentInferred, model.TaskScope(taskPurged), t0)
	if err := st.WithWriteTx(ctx, func(tx *store.Tx) error {
		if err := tx.UpsertWorktree(store.Worktree{
			WorktreeID: wtPurged.String(), WorktreeRevision: 1, IsCurrent: true,
			RepositoryID: repoPurged.String(), Kind: "linked", Lifecycle: "active", RecordedAtUS: t0, PayloadJSON: `{}`,
		}); err != nil {
			return err
		}
		if err := tx.UpsertTask(store.Task{
			RevisionID: model.NewRevisionID().String(), TaskID: taskPurged.String(), IsCurrent: true,
			Lifecycle: "open", CreatedAtUS: t0, OccurredAtUS: t0, IngestedAtUS: t0,
			PayloadJSON: `{"scope_memberships":[{"repository_id":"` + repoPurged.String() + `"}]}`,
		}); err != nil {
			return err
		}
		if err := tx.UpsertAtom(wtAtom); err != nil {
			return err
		}
		if err := tx.UpsertAtom(taskAtom); err != nil {
			return err
		}
		return sqlite.Exec(tx.Conn(), `
			INSERT INTO scope_purges (
				repository_id, repository_revision, stage, confirmation_frontier, deletion_generation,
				next_ordinal, purge_job_id, terminal_audit_ref, recorded_at_us, updated_seq, payload_json
			) VALUES (?, 1, 'purged', 0, 1, 0, ?, NULL, ?, ?, '{}')`,
			repoPurged.String(), model.NewJobID().String(), t0, tx.Seq())
	}); err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{wtAtom.AtomID, taskAtom.AtomID} {
		if err := eng.RecordStrongUse(ctx, forgetting.ObjectKindAtom, id, true, t0+22*dayUS); !errors.Is(err, forgetting.ErrMemoryForgotten) {
			t.Fatalf("purged closure RecordStrongUse(%s) = %v, want ErrMemoryForgotten", id, err)
		}
	}
}

func TestConcurrentSQLiteReadsAndEngineMutationsRace(t *testing.T) {
	ctx, t0 := context.Background(), 600*dayUS
	clk := newFakeClock(t0)
	st, eng := openTestStoreAndEngine(t, clk)

	dreaming, repoID := config.DefaultConfig().Dreaming, model.NewRepositoryID()
	atoms := make([]store.Atom, 8)
	for i := range atoms {
		atoms[i] = makeAtomRow(model.AtomKindClaim, model.AuthorityAgentInferred, model.RepositoryScope(repoID), t0-int64(i)*3*dayUS)
	}
	if err := st.WithWriteTx(ctx, func(tx *store.Tx) error {
		for _, a := range atoms {
			if err := tx.UpsertAtom(a); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}

	stop := make(chan struct{})
	var readers, writers sync.WaitGroup
	for range 4 {
		readers.Add(1)
		go func() {
			defer readers.Done()
			for {
				select {
				case <-stop:
					return
				default:
					_, _ = eng.DormantIDs(ctx)
					_, _, _ = eng.GetVitality(ctx, forgetting.ObjectKindAtom, atoms[0].AtomID)
				}
			}
		}()
	}

	errCh := make(chan error, 16)
	writers.Add(2)
	go func() {
		defer writers.Done()
		for i := range 6 {
			if _, err := eng.EvaluateAndApply(ctx, dreaming, t0+int64(i)*dayUS); err != nil {
				errCh <- err
				return
			}
		}
	}()
	go func() {
		defer writers.Done()
		for i := range 6 {
			if err := eng.RecordWeakHits(ctx, forgetting.ObjectKindAtom, []string{atoms[i%len(atoms)].AtomID}, t0+int64(i)*hourUS); err != nil {
				errCh <- err
				return
			}
		}
	}()
	writers.Wait()
	close(stop)
	readers.Wait()
	close(errCh)
	for err := range errCh {
		t.Fatalf("concurrent forgetting error: %v", err)
	}
}
