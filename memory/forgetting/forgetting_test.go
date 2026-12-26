package forgetting_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"os"
	"path/filepath"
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

func openTestStoreAndEngine(t *testing.T, clk *fakeClock, opts ...forgetting.Option) (*store.Store, *forgetting.Engine, string) {
	t.Helper()
	dataDir := filepath.Join(t.TempDir(), "data")
	st, err := store.Open(dataDir, store.WithClock(clk.Now))
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })
	eng, err := forgetting.New(st, append([]forgetting.Option{forgetting.WithClock(clk.Now)}, opts...)...)
	if err != nil {
		t.Fatalf("forgetting.New: %v", err)
	}
	return st, eng, dataDir
}

func strPtr(s string) *string { return &s }

func makeAtomRow(kind model.AtomKind, authority model.AtomAuthority, scope model.Scope, createdAtUS int64) store.Atom {
	atomID, revID := model.NewAtomID(), model.NewRevisionID()
	var repoID, wtID, taskID *string
	switch scope.Kind {
	case model.ScopeRepository:
		repoID = strPtr(scope.RepositoryID.String())
	case model.ScopeWorktree:
		repoID, wtID = strPtr(scope.RepositoryID.String()), strPtr(scope.WorktreeID.String())
	case model.ScopeTask:
		taskID = strPtr(scope.TaskID.String())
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
	if err := prop.Validate(); err != nil {
		t.Fatalf("prop.Validate: %v", err)
	}
	return prop, proposalToStoreRow(t, prop, repo, true)
}

func proposalToStoreRow(t *testing.T, prop model.RevisionProposal, repo model.RepositoryID, isCurrent bool) store.Proposal {
	t.Helper()
	raw, err := codec.MarshalCanonical(prop)
	if err != nil {
		t.Fatalf("MarshalCanonical proposal: %v", err)
	}
	scopeKind, repoStr := string(model.ScopeRepository), repo.String()
	return store.Proposal{
		ProposalRevisionID: prop.ProposalRevisionID.String(), ProposalID: prop.ProposalID.String(), IsCurrent: isCurrent,
		TargetKind: string(prop.TargetKind), Operation: string(prop.Operation), Status: string(prop.Status),
		CreatedBy: string(prop.CreatedBy), ReviewReason: prop.ReviewReason, ScopeKind: &scopeKind, RepositoryID: &repoStr,
		CreatedAtUS: prop.CreatedAtUS, OccurredAtUS: prop.CreatedAtUS, IngestedAtUS: prop.CreatedAtUS, PayloadJSON: string(raw),
	}
}

func makeProcedureRow(
	repo model.RepositoryID, pubState model.ProcedurePublicationState, createdAtUS int64,
) (store.Procedure, store.ProcedureStateEvent) {
	procID, revID, repoStr := model.NewProcedureID(), model.NewRevisionID(), repo.String()
	return store.Procedure{
		RevisionID: revID.String(), ProcedureID: procID.String(), IsCurrent: true,
		ScopeKind: string(model.ScopeRepository), RepositoryID: &repoStr, PublicationState: string(pubState),
		Title: "Verify build pipeline", Summary: "Run deterministic verification commands",
		CreatedAtUS: createdAtUS, OccurredAtUS: createdAtUS, IngestedAtUS: createdAtUS, PayloadJSON: `{}`,
	}, store.ProcedureStateEvent{
		StateEventID: model.NewRevisionID().String(), ProcedureRevisionID: revID.String(),
		ToState: string(pubState), Reason: string(model.ProcReasonAccepted),
		IsCurrent: true, CreatedAtUS: createdAtUS, PayloadJSON: `{}`,
	}
}

func upsertProcsTx(tx *store.Tx, pairs ...struct {
	p store.Procedure
	e store.ProcedureStateEvent
}) error {
	for _, pair := range pairs {
		if err := tx.UpsertProcedure(pair.p); err != nil {
			return err
		}
		if err := tx.UpsertProcedureStateEvent(pair.e); err != nil {
			return err
		}
	}
	return nil
}

func upsertAtomsTx(tx *store.Tx, atoms ...store.Atom) error {
	for _, a := range atoms {
		if err := tx.UpsertAtom(a); err != nil {
			return err
		}
	}
	return nil
}

func upsertRepoTx(tx *store.Tx, repo model.RepositoryID, ino int64, path string, at int64) error {
	return tx.UpsertRepository(store.Repository{
		RepositoryID: repo.String(), RepositoryRevision: 1, ObjectFormat: "sha1",
		CommonDirDev: 1, CommonDirIno: ino, CurrentPath: path, RecordedAtUS: at, PayloadJSON: `{}`,
	})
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
	st, eng, dataDir := openTestStoreAndEngine(t, clk)

	fullCfg := config.DefaultConfig()
	fullCfg.Llm.Enabled = false
	dreaming := fullCfg.Dreaming

	repoID, taskID, wtID := model.NewRepositoryID(), model.NewTaskID(), model.NewWorktreeID()
	rs := model.RepositoryScope(repoID)

	exemptUserAtom := makeAtomRow(model.AtomKindClaim, model.AuthorityUserExplicit, rs, t0)
	exemptConstraintAtom := makeAtomRow(model.AtomKindConstraint, model.AuthorityAgentInferred, rs, t0)
	exemptDecisionAtom := makeAtomRow(model.AtomKindDecision, model.AuthorityAgentInferred, rs, t0)
	exemptGlobalAtom := makeAtomRow(model.AtomKindClaim, model.AuthorityAgentInferred, model.GlobalScope(), t0)
	exemptCoreAtom := makeAtomRow(model.AtomKindClaim, model.AuthorityAgentInferred, rs, t0)
	exemptStableProc, exemptStableState := makeProcedureRow(repoID, model.ProcedureActiveStable, t0)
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

	probIdleProc, probIdleState := makeProcedureRow(repoID, model.ProcedureActiveProbationary, t0+26*dayUS)
	probRecentProc, probRecentState := makeProcedureRow(repoID, model.ProcedureActiveProbationary, t0+38*dayUS)

	if err := st.WithWriteTx(ctx, func(tx *store.Tx) error {
		if err := upsertRepoTx(tx, repoID, 1, "/workspace/repo", t0); err != nil {
			return err
		}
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
		if err := upsertAtomsTx(tx, exemptUserAtom, exemptConstraintAtom, exemptDecisionAtom, exemptGlobalAtom, exemptCoreAtom,
			closedTaskAtom, closedWTAtom, fadingAtom, dormantAtom, strongAtom, weakNoisyAtom, weakSavedAtom); err != nil {
			return err
		}
		repoStr := repoID.String()
		if err := tx.UpsertCoreMembership(store.CoreMembership{
			MembershipRevisionID: model.NewRevisionID().String(), CoreMembershipID: model.NewCoreMembershipID().String(),
			IsCurrent: true, ScopeKind: string(model.ScopeRepository), RepositoryID: &repoStr,
			AtomRevisionID: exemptCoreAtom.RevisionID, SupportContractRef: model.NewRevisionID().String(),
			Active: true, OccurredAtUS: t0, IngestedAtUS: t0, PayloadJSON: `{}`,
		}); err != nil {
			return err
		}
		if err := upsertProcsTx(tx,
			struct {
				p store.Procedure
				e store.ProcedureStateEvent
			}{exemptStableProc, exemptStableState},
			struct {
				p store.Procedure
				e store.ProcedureStateEvent
			}{probIdleProc, probIdleState},
			struct {
				p store.Procedure
				e store.ProcedureStateEvent
			}{probRecentProc, probRecentState},
		); err != nil {
			return err
		}
		for _, p := range []store.Proposal{exemptUserProp, exemptAgentAddProp, oldAgentProp, ignoredAgentProp} {
			if err := tx.UpsertProposal(p); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		t.Fatalf("seed unified store: %v", err)
	}

	if err := st.WithWriteTx(ctx, func(tx *store.Tx) error {
		for i := range 2 {
			pa, err := tx.RecordProposalAudit(ignoredAgentProp.ProposalID, ignoredAgentProp.ProposalRevisionID, 1, 0, t0+39*dayUS+int64(i))
			if err != nil || pa.DeepDreamIgnoreCount != int64(i+1) {
				t.Fatalf("ignore count = %+v, want %d err=%v", pa, i+1, err)
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if err := eng.Sync(ctx); err != nil {
		t.Fatalf("Sync: %v", err)
	}
	for range 3 {
		if err := eng.RecordStrongUse(ctx, forgetting.ObjectKindAtom, strongAtom.AtomID, true, t0); err != nil {
			t.Fatalf("RecordStrongUse: %v", err)
		}
	}
	for i := range 10 {
		if err := eng.RecordWeakHits(ctx, forgetting.ObjectKindAtom,
			[]string{weakNoisyAtom.AtomID, weakSavedAtom.AtomID, closedTaskAtom.AtomID}, t0+int64(i)*dayUS); err != nil {
			t.Fatalf("RecordWeakHits: %v", err)
		}
	}

	clk.SetUS(t0 + 40*dayUS)
	report, err := eng.Sweep(ctx, dreaming)
	if err != nil || report.SkippedDisabled || report.ExpiredProposals != 2 {
		t.Fatalf("eng.Sweep mismatch: rep=%+v err=%v", report, err)
	}
	if _, err := os.Stat(filepath.Join(dataDir, "runtime", "vitality.sqlite")); !os.IsNotExist(err) {
		t.Fatalf("unexpected vitality.sqlite sidecar created: err=%v", err)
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
				t.Fatalf("proposal %s = (%q,%q), want (%q,%q)", tc.id, stmt.ColumnText(0), gotReason, tc.status, tc.reason)
			}
			var decoded model.RevisionProposal
			if err := json.Unmarshal([]byte(stmt.ColumnText(2)), &decoded); err != nil {
				return err
			}
			return decoded.Validate()
		}); err != nil {
			t.Fatalf("verifyProp(%s): %v", tc.id, err)
		}
	}

	ov := eng.Overlay()
	for _, exemptID := range []string{
		exemptUserAtom.AtomID, exemptConstraintAtom.AtomID, exemptDecisionAtom.AtomID, exemptGlobalAtom.AtomID, exemptCoreAtom.AtomID,
	} {
		if _, exists := ov.Entry(forgetting.ObjectKindAtom, exemptID); exists || ov.IsDormant(exemptID) || ov.FadeBps(exemptID) != forgetting.FullFadeBps {
			t.Fatalf("exempt atom %s degraded or entered memory_vitality", exemptID)
		}
	}
	if _, exists := ov.Entry(forgetting.ObjectKindProcedure, exemptStableProc.ProcedureID); exists {
		t.Fatalf("ActiveStable procedure must not enter memory_vitality")
	}
	for _, id := range []string{closedTaskAtom.AtomID, closedWTAtom.AtomID} {
		ent, ok := ov.Entry(forgetting.ObjectKindAtom, id)
		if !ok || ent.State != forgetting.StateDormant || ent.DormantReason == nil ||
			*ent.DormantReason != forgetting.ReasonScopeClosed || !ov.IsDormant(id) {
			t.Fatalf("closed ephemeral atom %s = %+v (ok=%v), want dormant/scope_closed", id, ent, ok)
		}
	}

	if ent, ok := ov.Entry(forgetting.ObjectKindAtom, fadingAtom.AtomID); !ok || ent.State != forgetting.StateFading ||
		ov.FadeBps(fadingAtom.AtomID) <= 7_000 || ov.FadeBps(fadingAtom.AtomID) >= 10_000 {
		t.Fatalf("fadingAtom mismatch: ent=%+v bps=%d", ent, ov.FadeBps(fadingAtom.AtomID))
	}
	if !ov.IsDormant(dormantAtom.AtomID) || ov.FadeBps(dormantAtom.AtomID) != 7_000 || !ov.IsDormant(weakNoisyAtom.AtomID) {
		t.Fatalf("dormantAtom/weakNoisyAtom mismatch")
	}
	if ent, ok := ov.Entry(forgetting.ObjectKindAtom, weakSavedAtom.AtomID); !ok ||
		ent.State != forgetting.StateFading || ov.IsDormant(weakSavedAtom.AtomID) {
		t.Fatalf("weakSavedAtom = %+v, want fading", ent)
	}
	if ent, ok := ov.Entry(forgetting.ObjectKindAtom, strongAtom.AtomID); !ok || ent.State != forgetting.StateFading ||
		ent.FadeMultiplierBPS < 7_000 || ent.FadeMultiplierBPS >= 10_000 {
		t.Fatalf("strongAtom = %+v, want fading in [7000,10000)", ent)
	}
	if ent, ok := ov.Entry(forgetting.ObjectKindProcedure, probIdleProc.ProcedureID); !ok || ent.State != forgetting.StateDormant ||
		ent.DormantReason == nil || *ent.DormantReason != forgetting.ReasonProbationaryIdle {
		t.Fatalf("probIdleProc = %+v, want dormant/probationary_idle", ent)
	}
	if ov.IsDormant(probRecentProc.ProcedureID) || ov.FadeBps(probRecentProc.ProcedureID) != 10_000 {
		t.Fatalf("probRecentProc (2d old) must stay active/10000")
	}

	snap := eng.OverlaySnapshot()
	if !snap.IsDormant(dormantAtom.AtomID) || !snap.IsDormant(probIdleProc.ProcedureID) ||
		snap.FadeBps[fadingAtom.AtomID] != ov.FadeBps(fadingAtom.AtomID) {
		t.Fatalf("snapshot mismatch")
	}
	if _, inFadeMap := snap.FadeBps[dormantAtom.AtomID]; inFadeMap {
		t.Fatalf("Overlay.FadeBps must omit dormant items")
	}

	reloaded, err := forgetting.New(st, forgetting.WithClock(clk.Now))
	if err != nil || !reloaded.Overlay().IsDormant(dormantAtom.AtomID) || !reloaded.Overlay().IsDormant(probIdleProc.ProcedureID) ||
		reloaded.Overlay().LastSweepAtUS() != t0+40*dayUS {
		t.Fatalf("reload verification failed: err=%v lastSweep=%d", err, reloaded.Overlay().LastSweepAtUS())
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
	if _, err := reloaded.Sweep(ctx, dreaming); err != nil || reloaded.Overlay().IsDormant(ephemAtom.AtomID) ||
		reloaded.Overlay().FadeBps(ephemAtom.AtomID) != 10_000 {
		t.Fatalf("ephemAtom at +2d must stay Active/10000: err=%v", err)
	}
	clk.SetUS(t0 + 43*dayUS)
	if _, err := reloaded.Sweep(ctx, dreaming); err != nil || !reloaded.Overlay().IsDormant(ephemAtom.AtomID) {
		t.Fatalf("ephemAtom at +3d must transition to Dormant: err=%v", err)
	}
	clk.SetUS(t0 + 60*dayUS)
	if _, err := reloaded.Sweep(ctx, dreaming); err != nil || !reloaded.Overlay().IsDormant(strongAtom.AtomID) {
		t.Fatalf("strongAtom at +60d must transition to Dormant: err=%v", err)
	}
}

func TestForgettingDisabledNoOpAndSweepIfDueInterval(t *testing.T) {
	ctx, t0 := context.Background(), 500*dayUS
	clk := newFakeClock(t0)
	st, eng, _ := openTestStoreAndEngine(t, clk)

	repoID := model.NewRepositoryID()
	probProc, probState := makeProcedureRow(repoID, model.ProcedureActiveProbationary, t0)
	oldAtom := makeAtomRow(model.AtomKindClaim, model.AuthorityAgentInferred, model.RepositoryScope(repoID), t0)
	_, oldProp := makeModelProposal(t, repoID, model.ProposalCreatedByAgent, model.ProposalStatusPending, nil, t0)
	if err := st.WithWriteTx(ctx, func(tx *store.Tx) error {
		if err := upsertProcsTx(tx, struct {
			p store.Procedure
			e store.ProcedureStateEvent
		}{probProc, probState}); err != nil {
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
		rep.Sweep.Updated != 0 || eng.Overlay().IsDormant(probProc.ProcedureID) || eng.Overlay().IsDormant(oldAtom.AtomID) ||
		eng.Overlay().LastSweepAtUS() != 0 || eng.ShouldSweep(disabledCfg, clk.now.Load()) {
		t.Fatalf("disabled forgetting mutated state: rep=%+v err=%v", rep, err)
	}

	enabledCfg := config.DefaultConfig().Dreaming
	if !eng.ShouldSweep(enabledCfg, clk.now.Load()) {
		t.Fatalf("first ShouldSweep: want true")
	}
	if rep, err := eng.EvaluateAndApply(ctx, enabledCfg, clk.now.Load()); err != nil || rep.ExpiredProposals != 1 ||
		!eng.Overlay().IsDormant(probProc.ProcedureID) || !eng.Overlay().IsDormant(oldAtom.AtomID) {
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
	if _, err := eng.EvaluateAndApply(ctx, enabledCfg, clk.now.Load()); err != nil {
		t.Fatalf("EvaluateAndApply at +6h: %v", err)
	}
}

func TestWeakHitNonWakeAndStrongCorroborationManualWake(t *testing.T) {
	ctx, t0 := context.Background(), 200*dayUS
	clk := newFakeClock(t0)
	st, eng, _ := openTestStoreAndEngine(t, clk)

	dreaming, repoID := config.DefaultConfig().Dreaming, model.NewRepositoryID()
	rs := model.RepositoryScope(repoID)
	a1 := makeAtomRow(model.AtomKindClaim, model.AuthorityAgentInferred, rs, t0)
	a2 := makeAtomRow(model.AtomKindClaim, model.AuthorityAgentInferred, rs, t0)
	a3 := makeAtomRow(model.AtomKindClaim, model.AuthorityAgentInferred, rs, t0)
	probProc, probState := makeProcedureRow(repoID, model.ProcedureActiveProbationary, t0)
	if err := st.WithWriteTx(ctx, func(tx *store.Tx) error {
		if err := upsertAtomsTx(tx, a1, a2, a3); err != nil {
			return err
		}
		return upsertProcsTx(tx, struct {
			p store.Procedure
			e store.ProcedureStateEvent
		}{probProc, probState})
	}); err != nil {
		t.Fatal(err)
	}

	clk.SetUS(t0 + 35*dayUS)
	if _, err := eng.Sweep(ctx, dreaming); err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{a1.AtomID, a2.AtomID, a3.AtomID, probProc.ProcedureID} {
		if !eng.Overlay().IsDormant(id) {
			t.Fatalf("expected %s to be dormant at +35d", id)
		}
	}

	for i := range 10 {
		if err := eng.RecordWeakHits(ctx, forgetting.ObjectKindAtom, []string{a1.AtomID}, t0+35*dayUS+int64(i)*hourUS); err != nil {
			t.Fatal(err)
		}
	}
	if ent, ok := eng.Overlay().Entry(forgetting.ObjectKindAtom, a1.AtomID); !ok || !eng.Overlay().IsDormant(a1.AtomID) || ent.WeakStreak != 0 {
		t.Fatalf("weak hits mutated dormant atom: %+v", ent)
	}
	if _, err := eng.EvaluateAndApply(ctx, dreaming, t0+36*dayUS); err != nil || !eng.Overlay().IsDormant(a1.AtomID) {
		t.Fatalf("dormant atom woke after weak hits + sweep: err=%v", err)
	}
	if err := eng.RecordStrongUse(ctx, forgetting.ObjectKindAtom, a1.AtomID, false, t0+36*dayUS); err != nil || !eng.Overlay().IsDormant(a1.AtomID) {
		t.Fatalf("RecordStrongUse(wakeDormant=false) woke dormant atom: err=%v", err)
	}
	if err := eng.RecordStrongUse(ctx, forgetting.ObjectKindAtom, a1.AtomID, true, t0+36*dayUS); err != nil ||
		eng.Overlay().IsDormant(a1.AtomID) || eng.Overlay().FadeBps(a1.AtomID) != 10_000 {
		t.Fatalf("a1 did not wake on RecordStrongUse: err=%v", err)
	}
	if err := eng.RecordCorroboration(ctx, forgetting.ObjectKindAtom, a2.AtomID, t0+36*dayUS); err != nil ||
		eng.Overlay().IsDormant(a2.AtomID) || eng.Overlay().FadeBps(a2.AtomID) != 10_000 {
		t.Fatalf("a2 did not wake on RecordCorroboration: err=%v", err)
	}
	if err := eng.WakeManual(ctx, forgetting.ObjectKindAtom, a3.AtomID, t0+36*dayUS); err != nil {
		t.Fatal(err)
	}
	if err := eng.WakeManual(ctx, forgetting.ObjectKindProcedure, probProc.ProcedureID, t0+36*dayUS); err != nil {
		t.Fatal(err)
	}
	if eng.Overlay().IsDormant(a3.AtomID) || eng.Overlay().IsDormant(probProc.ProcedureID) {
		t.Fatalf("WakeManual failed to wake atom or procedure")
	}
	if err := eng.WakeManual(ctx, forgetting.ObjectKindAtom, model.NewAtomID().String(), t0+36*dayUS); !errors.Is(err, forgetting.ErrMemoryNotFound) {
		t.Fatalf("WakeManual missing = %v, want ErrMemoryNotFound", err)
	}
}

func assertBlockedVitalityOps(
	t *testing.T, ctx context.Context, st *store.Store, eng *forgetting.Engine,
	name, kind, id string, atUS int64, wantErr error,
) {
	t.Helper()
	if err := eng.RecordWeakHits(ctx, kind, []string{id}, atUS); err != nil {
		t.Fatalf("%s RecordWeakHits: %v", name, err)
	}
	if err := eng.WakeManual(ctx, kind, id, atUS); !errors.Is(err, wantErr) {
		t.Fatalf("%s WakeManual = %v, want %v", name, err, wantErr)
	}
	if err := eng.RecordStrongUse(ctx, kind, id, true, atUS); !errors.Is(err, wantErr) {
		t.Fatalf("%s RecordStrongUse(wake=true) = %v, want %v", name, err, wantErr)
	}
	if err := eng.RecordStrongUse(ctx, kind, id, false, atUS); !errors.Is(err, wantErr) {
		t.Fatalf("%s RecordStrongUse(wake=false) = %v, want %v", name, err, wantErr)
	}
	if err := eng.RecordCorroboration(ctx, kind, id, atUS); !errors.Is(err, wantErr) {
		t.Fatalf("%s RecordCorroboration = %v, want %v", name, err, wantErr)
	}
	if err := st.WithReadTx(ctx, func(rx *store.ReadTx) error {
		if v, err := rx.GetMemoryVitality(kind, id); !errors.Is(err, store.ErrNotFound) {
			return fmt.Errorf("unexpected memory_vitality row for %s: %+v err=%v", name, v, err)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}

func TestForgetBeatsWakePermanently(t *testing.T) {
	ctx, t0 := context.Background(), 300*dayUS
	clk := newFakeClock(t0)
	st, eng, _ := openTestStoreAndEngine(t, clk)

	dreaming, repoID := config.DefaultConfig().Dreaming, model.NewRepositoryID()
	atom := makeAtomRow(model.AtomKindClaim, model.AuthorityAgentInferred, model.RepositoryScope(repoID), t0)
	proc, procState := makeProcedureRow(repoID, model.ProcedureActiveProbationary, t0)
	suppHash := "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"

	if err := st.WithWriteTx(ctx, func(tx *store.Tx) error {
		if err := tx.UpsertAtom(atom); err != nil {
			return err
		}
		return upsertProcsTx(tx, struct {
			p store.Procedure
			e store.ProcedureStateEvent
		}{proc, procState})
	}); err != nil {
		t.Fatal(err)
	}
	clk.SetUS(t0 + 40*dayUS)
	if _, err := eng.Sweep(ctx, dreaming); err != nil || !eng.Overlay().IsDormant(atom.AtomID) || !eng.Overlay().IsDormant(proc.ProcedureID) {
		t.Fatalf("expected atom and proc dormant before Forget: err=%v", err)
	}

	atomGuards, err := model.DeriveObjectDeletionGuards(
		model.ObjectDeletionTarget{Kind: model.ProposalTargetAtom, AtomID: model.AtomID(atom.AtomID)},
		"claim", []string{"canonical-atom"}, repoID.String(), nil,
	)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.ForgetObject(ctx, store.ForgetObjectRequest{
		TargetKind: forgetting.ObjectKindAtom, TargetID: atom.AtomID, Guards: atomGuards,
		CandidateSuppressionRefHashes: []string{suppHash}, RecordedAtUS: t0 + 41*dayUS,
	}); err != nil {
		t.Fatal(err)
	}
	procGuards, err := model.DeriveObjectDeletionGuards(
		model.ObjectDeletionTarget{Kind: model.ProposalTargetProcedure, ProcedureID: model.ProcedureID(proc.ProcedureID)},
		"workflow", []string{"canonical-proc"}, repoID.String(), nil,
	)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.ForgetObject(ctx, store.ForgetObjectRequest{
		TargetKind: forgetting.ObjectKindProcedure, TargetID: proc.ProcedureID, Guards: procGuards, RecordedAtUS: t0 + 41*dayUS,
	}); err != nil {
		t.Fatal(err)
	}

	for _, tc := range []struct{ name, kind, id string }{
		{"atom", forgetting.ObjectKindAtom, atom.AtomID},
		{"procedure", forgetting.ObjectKindProcedure, proc.ProcedureID},
	} {
		assertBlockedVitalityOps(t, ctx, st, eng, tc.name, tc.kind, tc.id, t0+42*dayUS, forgetting.ErrMemoryForgotten)
	}

	if err := eng.Sync(ctx); err != nil {
		t.Fatal(err)
	}
	snapSup := eng.OverlaySnapshot().SuppressedIDs
	for _, suppressedID := range []string{atom.AtomID, atom.RevisionID, proc.ProcedureID, proc.RevisionID, suppHash} {
		if _, ok := snapSup[suppressedID]; !ok {
			t.Fatalf("expected suppressed %q in overlay snapshot", suppressedID)
		}
	}
	if eng.Overlay().IsDormant(atom.AtomID) || eng.Overlay().IsDormant(proc.ProcedureID) {
		t.Fatalf("forgotten objects must NOT appear dormant")
	}

	clk.SetUS(t0 + 45*dayUS)
	if _, err := eng.Sweep(ctx, dreaming); err != nil {
		t.Fatal(err)
	}
	reopened, err := forgetting.New(st, forgetting.WithClock(clk.Now))
	if err != nil {
		t.Fatal(err)
	}
	reopenedSup := reopened.OverlaySnapshot().SuppressedIDs
	if _, okA := reopenedSup[atom.AtomID]; !okA {
		t.Fatalf("reopened overlay lost atom suppression tombstone")
	}
	if _, okH := reopenedSup[suppHash]; !okH {
		t.Fatalf("reopened overlay lost hash suppression tombstone")
	}
	if err := reopened.WakeManual(ctx, forgetting.ObjectKindAtom, atom.AtomID, t0+46*dayUS); !errors.Is(err, forgetting.ErrMemoryForgotten) {
		t.Fatalf("reopened WakeManual = %v, want memory_forgotten", err)
	}
}

func TestProposalRecurrenceResetsDeferIgnoreAgeAndCap64(t *testing.T) {
	ctx, now := context.Background(), 100*dayUS
	clk := newFakeClock(now)
	st, eng, _ := openTestStoreAndEngine(t, clk)

	repoID, dreaming := model.NewRepositoryID(), config.DefaultConfig().Dreaming
	dreaming.ForgettingProposalMaxDefers = 2

	pending, _ := makeModelProposal(t, repoID, model.ProposalCreatedByAgent, model.ProposalStatusPending, nil, now-26*dayUS)
	makeDeferred := func(base model.RevisionProposal, at int64) model.RevisionProposal {
		parent, next := base.ProposalRevisionID, base
		next.ProposalRevisionID, next.ParentProposalRevisionID = model.NewRevisionID(), &parent
		next.Status, next.WaitingOn = model.ProposalStatusDeferred, codec.NonNilSlice[model.ProposalWaitingOn]{model.WaitingOnNewEvidence}
		next.CreatedAtUS, next.ReviewedAtUS, next.ReviewReason = at, &at, strPtr("deep_dream_v1")
		if err := base.ValidateSuccessor(next); err != nil {
			t.Fatalf("ValidateSuccessor(defer): %v", err)
		}
		return next
	}
	def1 := makeDeferred(pending, now-25*dayUS)
	mid, p1 := def1, def1.ProposalRevisionID
	mid.ProposalRevisionID, mid.ParentProposalRevisionID = model.NewRevisionID(), &p1
	mid.Status, mid.WaitingOn, mid.ReviewedAtUS = model.ProposalStatusPending, codec.NonNilSlice[model.ProposalWaitingOn]{}, nil
	mid.ReviewReason, mid.CreatedAtUS = strPtr("deep_dream_v1"), now-22*dayUS
	mid.EvidenceRefs = codec.NonNilSlice[string]{pending.EvidenceRefs[0], "sdig:mid"}
	if err := mid.Seal(); err != nil {
		t.Fatal(err)
	}
	if err := def1.ValidateSuccessor(mid); err != nil {
		t.Fatal(err)
	}
	def2 := makeDeferred(mid, now-20*dayUS)

	if err := st.WithWriteTx(ctx, func(tx *store.Tx) error {
		for i, p := range []model.RevisionProposal{pending, def1, mid, def2} {
			if err := tx.UpsertProposal(proposalToStoreRow(t, p, repoID, i == 3)); err != nil {
				return err
			}
		}
		for range 2 {
			if _, err := tx.RecordProposalAudit(pending.ProposalID.String(), def2.ProposalRevisionID.String(), 1, 0, now-19*dayUS); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if err := eng.Sync(ctx); err != nil {
		t.Fatal(err)
	}
	if eng.Overlay().ProposalAudit(pending.ProposalID.String(), def2.ProposalRevisionID.String()).IgnoreCount != 2 ||
		eng.Overlay().ProposalAudit(pending.ProposalID.String(), "other-rev").IgnoreCount != 0 {
		t.Fatalf("unexpected ignore count in overlay")
	}

	prePlan := forgetting.Evaluate(forgetting.SnapshotInput{
		Proposals: []store.Proposal{proposalToStoreRow(t, def2, repoID, true)},
		DeferredTimestamps: map[string]map[string]int64{
			pending.ProposalID.String(): {
				def1.ProposalRevisionID.String(): def1.CreatedAtUS,
				def2.ProposalRevisionID.String(): def2.CreatedAtUS,
			},
		},
		ExistingAudits: map[string]store.ProposalAudit{
			pending.ProposalID.String(): {
				ProposalID: pending.ProposalID.String(), ProposalRevisionID: def2.ProposalRevisionID.String(), DeepDreamIgnoreCount: 2,
			},
		},
	}, dreaming, now)
	if len(prePlan.ProposalExpirations) != 1 || prePlan.ProposalExpirations[0].Reason != model.MechanicalForgettingDeferredLimitReason {
		t.Fatalf("pre-recurrence plan = %+v, want 1 deferred_limit expiry", prePlan.ProposalExpirations)
	}

	if err := st.WithWriteTx(ctx, func(tx *store.Tx) error {
		return tx.UpsertProposalAudit(store.ProposalAudit{
			ProposalID: pending.ProposalID.String(), ProposalRevisionID: def2.ProposalRevisionID.String(),
			DeepDreamIgnoreCount: 0, RecurrenceCount: 1, LastRecurredAtUS: now - 2*dayUS, UpdatedAtUS: now - 2*dayUS,
		})
	}); err != nil {
		t.Fatal(err)
	}
	if err := eng.Sync(ctx); err != nil {
		t.Fatal(err)
	}
	info := eng.Overlay().ProposalAudit(pending.ProposalID.String(), def2.ProposalRevisionID.String())
	if info.IgnoreCount != 0 || info.RecurrenceCount != 1 || info.LastRecurredAtUS != now-2*dayUS {
		t.Fatalf("post-recurrence audit info = %+v", info)
	}
	if rep, err := eng.Sweep(ctx, dreaming); err != nil || rep.ExpiredProposals != 0 {
		t.Fatalf("post-recurrence sweep mismatch: rep=%+v err=%v", rep, err)
	}
	if err := st.WithReadTx(ctx, func(rx *store.ReadTx) error {
		audit, err := rx.GetProposalAudit(pending.ProposalID.String())
		if err != nil || audit.RecurrenceCount != 1 || audit.LastRecurredAtUS != now-2*dayUS {
			return fmt.Errorf("unexpected preserved audit: %+v err=%v", audit, err)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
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

func TestPruningExemptionTransitionsAndNegativePairs(t *testing.T) {
	ctx, t0 := context.Background(), 400*dayUS
	clk := newFakeClock(t0)
	st, eng, _ := openTestStoreAndEngine(t, clk)

	dreaming, repoID := config.DefaultConfig().Dreaming, model.NewRepositoryID()
	rs := model.RepositoryScope(repoID)
	aKeep := makeAtomRow(model.AtomKindClaim, model.AuthorityAgentInferred, rs, t0)
	aPromote := makeAtomRow(model.AtomKindClaim, model.AuthorityAgentInferred, rs, t0)
	aDeprecate := makeAtomRow(model.AtomKindClaim, model.AuthorityAgentInferred, rs, t0)
	proc, procInit := makeProcedureRow(repoID, model.ProcedureActiveProbationary, t0)

	if err := st.WithWriteTx(ctx, func(tx *store.Tx) error {
		if err := upsertAtomsTx(tx, aKeep, aPromote, aDeprecate); err != nil {
			return err
		}
		return upsertProcsTx(tx, struct {
			p store.Procedure
			e store.ProcedureStateEvent
		}{proc, procInit})
	}); err != nil {
		t.Fatal(err)
	}

	clk.SetUS(t0 + 20*dayUS)
	if _, err := eng.Sweep(ctx, dreaming); err != nil || !eng.Overlay().IsDormant(proc.ProcedureID) || eng.Overlay().FadeBps(aPromote.AtomID) >= 10_000 {
		t.Fatalf("initial sweep mismatch: err=%v", err)
	}
	if err := st.WithWriteTx(ctx, func(tx *store.Tx) error {
		if err := tx.UpsertNegativePair("active_atom", aKeep.AtomID, aKeep.RevisionID, aPromote.AtomID, aPromote.RevisionID, t0+20*dayUS); err != nil {
			return err
		}
		return tx.UpsertNegativePair("active_atom", aKeep.AtomID, aKeep.RevisionID, aDeprecate.AtomID, aDeprecate.RevisionID, t0+20*dayUS)
	}); err != nil {
		t.Fatal(err)
	}
	if ok, err := eng.IsNegativePair(ctx, "active_atom", aPromote.AtomID, aPromote.RevisionID, aKeep.AtomID, aKeep.RevisionID); err != nil || !ok {
		t.Fatalf("expected symmetric negative pair match: ok=%v err=%v", ok, err)
	}
	if ok, err := eng.IsNegativePair(ctx, "active_atom", aKeep.AtomID, "wrong-rev", aPromote.AtomID, aPromote.RevisionID); err != nil || ok {
		t.Fatalf("expected revision mismatch invalidation: ok=%v err=%v", ok, err)
	}

	if err := st.WithWriteTx(ctx, func(tx *store.Tx) error {
		repoStr := repoID.String()
		if err := tx.UpsertCoreMembership(store.CoreMembership{
			MembershipRevisionID: model.NewRevisionID().String(), CoreMembershipID: model.NewCoreMembershipID().String(),
			IsCurrent: true, ScopeKind: string(model.ScopeRepository), RepositoryID: &repoStr,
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
		eng.Overlay().IsDormant(proc.ProcedureID) || eng.Overlay().FadeBps(aPromote.AtomID) != 10_000 {
		t.Fatalf("second sweep pruning mismatch: rep=%+v err=%v", rep, err)
	}
	if ok, _ := eng.IsNegativePair(ctx, "active_atom", aKeep.AtomID, aKeep.RevisionID, aPromote.AtomID, aPromote.RevisionID); !ok {
		t.Fatalf("live negative pair was wrongly pruned")
	}
	if ok, _ := eng.IsNegativePair(ctx, "active_atom", aKeep.AtomID, aKeep.RevisionID, aDeprecate.AtomID, aDeprecate.RevisionID); ok {
		t.Fatalf("stale negative pair for deprecated atom was not pruned")
	}
}

func TestConcurrentOverlayReadsAndEngineMutationsRace(t *testing.T) {
	ctx, t0 := context.Background(), 600*dayUS
	clk := newFakeClock(t0)
	st, eng, _ := openTestStoreAndEngine(t, clk)

	dreaming, repoID := config.DefaultConfig().Dreaming, model.NewRepositoryID()
	atoms := make([]store.Atom, 12)
	for i := range atoms {
		atoms[i] = makeAtomRow(model.AtomKindClaim, model.AuthorityAgentInferred, model.RepositoryScope(repoID), t0-int64(i)*3*dayUS)
	}
	if err := st.WithWriteTx(ctx, func(tx *store.Tx) error { return upsertAtomsTx(tx, atoms...) }); err != nil {
		t.Fatal(err)
	}

	stop := make(chan struct{})
	var readers, writers sync.WaitGroup
	for range 8 {
		readers.Add(1)
		go func() {
			defer readers.Done()
			for {
				select {
				case <-stop:
					return
				default:
					ov := eng.Overlay()
					for _, a := range atoms {
						_ = ov.FadeBps(a.AtomID)
						_ = ov.IsDormant(a.AtomID)
					}
					snap := eng.OverlaySnapshot()
					_ = snap.IsDormant(atoms[0].AtomID)
					_ = snap.FadeBps[atoms[1].AtomID]
				}
			}
		}()
	}

	errCh := make(chan error, 64)
	writers.Add(4)
	go func() {
		defer writers.Done()
		for i := range 10 {
			if _, err := eng.EvaluateAndApply(ctx, dreaming, t0+int64(i)*dayUS); err != nil {
				errCh <- err
				return
			}
		}
	}()
	go func() {
		defer writers.Done()
		for i := range 20 {
			if err := eng.RecordWeakHits(ctx, forgetting.ObjectKindAtom, []string{atoms[i%len(atoms)].AtomID}, t0+int64(i)*hourUS); err != nil {
				errCh <- err
				return
			}
		}
	}()
	go func() {
		defer writers.Done()
		for i := range 15 {
			if err := eng.RecordStrongUse(ctx, forgetting.ObjectKindAtom, atoms[i%6].AtomID, true, t0+int64(i)*hourUS); err != nil &&
				!errors.Is(err, forgetting.ErrMemoryForgotten) {
				errCh <- err
				return
			}
		}
	}()
	go func() {
		defer writers.Done()
		for i := range 10 {
			if err := eng.RecordCorroboration(ctx, forgetting.ObjectKindAtom, atoms[6+i%6].AtomID, t0+int64(i)*hourUS); err != nil &&
				!errors.Is(err, forgetting.ErrMemoryForgotten) {
				errCh <- err
				return
			}
			if err := eng.Sync(ctx); err != nil {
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

func TestProbationaryPositiveFadeClockSkewAndValidationEdges(t *testing.T) {
	ctx, t0 := context.Background(), 700*dayUS
	clk := newFakeClock(t0)
	st, eng, _ := openTestStoreAndEngine(t, clk)

	dreaming, repoID := config.DefaultConfig().Dreaming, model.NewRepositoryID()
	procPos, procPosState := makeProcedureRow(repoID, model.ProcedureActiveProbationary, t0)
	wtRemoved, wtPruned, taskSup := model.NewWorktreeID(), model.NewWorktreeID(), model.NewTaskID()
	atomWtRemoved := makeAtomRow(model.AtomKindClaim, model.AuthorityAgentInferred, model.WorktreeScope(repoID, wtRemoved), t0)
	atomWtPruned := makeAtomRow(model.AtomKindClaim, model.AuthorityAgentInferred, model.WorktreeScope(repoID, wtPruned), t0)
	atomTaskSup := makeAtomRow(model.AtomKindClaim, model.AuthorityAgentInferred, model.TaskScope(taskSup), t0)
	_, youngProp := makeModelProposal(t, repoID, model.ProposalCreatedByAgent, model.ProposalStatusPending, nil, t0)

	if err := st.WithWriteTx(ctx, func(tx *store.Tx) error {
		if err := upsertProcsTx(tx, struct {
			p store.Procedure
			e store.ProcedureStateEvent
		}{procPos, procPosState}); err != nil {
			return err
		}
		for _, wt := range []struct {
			id model.WorktreeID
			lc string
		}{{wtRemoved, "removed"}, {wtPruned, "pruned"}} {
			if err := tx.UpsertWorktree(store.Worktree{
				WorktreeID: wt.id.String(), WorktreeRevision: 1, IsCurrent: true, RepositoryID: repoID.String(),
				Kind: "linked", Lifecycle: wt.lc, RecordedAtUS: t0, PayloadJSON: `{}`,
			}); err != nil {
				return err
			}
		}
		if err := tx.UpsertTask(store.Task{
			RevisionID: model.NewRevisionID().String(), TaskID: taskSup.String(), IsCurrent: true, Lifecycle: "superseded",
			CanonicalGoal: "superseded task", CreatedAtUS: t0, OccurredAtUS: t0, IngestedAtUS: t0, PayloadJSON: `{}`,
		}); err != nil {
			return err
		}
		if err := upsertAtomsTx(tx, atomWtRemoved, atomWtPruned, atomTaskSup); err != nil {
			return err
		}
		return tx.UpsertProposal(youngProp)
	}); err != nil {
		t.Fatal(err)
	}

	if repBack, err := eng.EvaluateAndApply(ctx, dreaming, t0-5*dayUS); err != nil ||
		repBack.ExpiredProposals != 0 || eng.Overlay().IsDormant(procPos.ProcedureID) {
		t.Fatalf("backwards clock caused false expiration/dormancy: rep=%+v err=%v", repBack, err)
	}
	if _, err := eng.EvaluateAndApply(ctx, dreaming, t0+10*dayUS+dayUS/2); err != nil {
		t.Fatal(err)
	}
	if ent, ok := eng.Overlay().Entry(forgetting.ObjectKindProcedure, procPos.ProcedureID); !ok ||
		ent.State != forgetting.StateFading || ent.FadeMultiplierBPS != 8_500 {
		t.Fatalf("procPos at 10.5d idle = %+v, want fading/8500", ent)
	}
	for _, id := range []string{atomWtRemoved.AtomID, atomWtPruned.AtomID, atomTaskSup.AtomID} {
		if ae, ok := eng.Overlay().Entry(forgetting.ObjectKindAtom, id); !ok ||
			ae.State != forgetting.StateDormant || ae.DormantReason == nil || *ae.DormantReason != forgetting.ReasonScopeClosed {
			t.Fatalf("closed ephemeral atom %s = %+v, want dormant/scope_closed", id, ae)
		}
	}
	if _, err := eng.EvaluateAndApply(ctx, dreaming, t0+15*dayUS); err != nil {
		t.Fatal(err)
	}
	if ent2, ok := eng.Overlay().Entry(forgetting.ObjectKindProcedure, procPos.ProcedureID); !ok ||
		ent2.State != forgetting.StateDormant || ent2.DormantReason == nil || *ent2.DormantReason != forgetting.ReasonProbationaryIdle {
		t.Fatalf("procPos at 14d idle = %+v, want dormant/probationary_idle", ent2)
	}

	for name, err := range map[string]error{
		"WakeManual":          eng.WakeManual(ctx, "bogus", "id", t0),
		"RecordStrongUse":     eng.RecordStrongUse(ctx, "bogus", "id", true, t0),
		"RecordCorroboration": eng.RecordCorroboration(ctx, "bogus", "id", t0),
		"RecordWeakHits":      eng.RecordWeakHits(ctx, "bogus", []string{"id"}, t0),
	} {
		if !errors.Is(err, forgetting.ErrInvalidObjectKind) {
			t.Fatalf("%s invalid kind = %v, want ErrInvalidObjectKind", name, err)
		}
	}

	eng.Overlay().MarkForgotten(forgetting.ObjectKindAtom, atomWtRemoved.AtomID, []string{atomWtRemoved.RevisionID}, []string{"hash-immediate"})
	immSup := eng.OverlaySnapshot().SuppressedIDs
	for _, k := range []string{atomWtRemoved.AtomID, atomWtRemoved.RevisionID, "hash-immediate"} {
		if _, ok := immSup[k]; !ok {
			t.Fatalf("MarkForgotten missing %q in suppression set", k)
		}
	}
	if eng.Overlay().IsDormant(atomWtRemoved.AtomID) {
		t.Fatalf("MarkForgotten did not clear dormant status")
	}
}

func readSeqCounter(t *testing.T, st *store.Store) int64 {
	t.Helper()
	var seq int64
	if err := st.WithReadTx(context.Background(), func(rx *store.ReadTx) error {
		meta, err := rx.GetStoreMeta()
		if err != nil {
			return err
		}
		seq = meta.SeqCounter
		return nil
	}); err != nil {
		t.Fatalf("readSeqCounter: %v", err)
	}
	return seq
}

func assertNoVitality(t *testing.T, st *store.Store, eng *forgetting.Engine, kind, id string) {
	t.Helper()
	if err := st.WithReadTx(context.Background(), func(rx *store.ReadTx) error {
		if v, err := rx.GetMemoryVitality(kind, id); !errors.Is(err, store.ErrNotFound) {
			return fmt.Errorf("unexpected memory_vitality row for %s/%s: %+v err=%v", kind, id, v, err)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if ent, ok := eng.Overlay().Entry(kind, id); ok || eng.Overlay().IsDormant(id) || eng.Overlay().FadeBps(id) != forgetting.FullFadeBps {
		t.Fatalf("unexpected overlay state for %s/%s: ent=%+v ok=%v dormant=%v bps=%d",
			kind, id, ent, ok, eng.Overlay().IsDormant(id), eng.Overlay().FadeBps(id))
	}
}

func TestPurgedRepoObjectsNeverResurrectVitality(t *testing.T) {
	ctx, t0 := context.Background(), 800*dayUS
	clk := newFakeClock(t0)
	st, eng, _ := openTestStoreAndEngine(t, clk)

	dreaming, repo1, repo2 := config.DefaultConfig().Dreaming, model.NewRepositoryID(), model.NewRepositoryID()
	atomR1 := makeAtomRow(model.AtomKindClaim, model.AuthorityAgentInferred, model.RepositoryScope(repo1), t0)
	procR1, procR1State := makeProcedureRow(repo1, model.ProcedureActiveProbationary, t0)
	atomR2 := makeAtomRow(model.AtomKindClaim, model.AuthorityAgentInferred, model.RepositoryScope(repo2), t0)
	procR2, procR2State := makeProcedureRow(repo2, model.ProcedureActiveProbationary, t0)

	if err := st.WithWriteTx(ctx, func(tx *store.Tx) error {
		for i, r := range []model.RepositoryID{repo1, repo2} {
			if err := upsertRepoTx(tx, r, int64(10+i), fmt.Sprintf("/workspace/repo-%d", i+1), t0); err != nil {
				return err
			}
		}
		if err := upsertAtomsTx(tx, atomR1, atomR2); err != nil {
			return err
		}
		return upsertProcsTx(tx,
			struct {
				p store.Procedure
				e store.ProcedureStateEvent
			}{procR1, procR1State},
			struct {
				p store.Procedure
				e store.ProcedureStateEvent
			}{procR2, procR2State},
		)
	}); err != nil {
		t.Fatal(err)
	}

	clk.SetUS(t0 + 20*dayUS)
	if _, err := eng.Sweep(ctx, dreaming); err != nil {
		t.Fatal(err)
	}
	if _, ok := eng.Overlay().Entry(forgetting.ObjectKindAtom, atomR1.AtomID); !ok {
		t.Fatalf("expected atomR1 vitality entry before purge")
	}
	if _, ok := eng.Overlay().Entry(forgetting.ObjectKindProcedure, procR1.ProcedureID); !ok {
		t.Fatalf("expected procR1 vitality entry before purge")
	}

	if _, err := st.PurgeRepository(ctx, store.PurgeRepositoryRequest{
		RepositoryID: repo1.String(), RepositoryRevision: 1, RecordedAtUS: t0 + 21*dayUS,
	}); err != nil {
		t.Fatal(err)
	}

	seqAfterPurge, atUS := readSeqCounter(t, st), t0+22*dayUS
	for _, tc := range []struct{ name, kind, id string }{
		{"atomR1", forgetting.ObjectKindAtom, atomR1.AtomID},
		{"procR1", forgetting.ObjectKindProcedure, procR1.ProcedureID},
	} {
		assertBlockedVitalityOps(t, ctx, st, eng, tc.name, tc.kind, tc.id, atUS, forgetting.ErrMemoryNotFound)
		assertNoVitality(t, st, eng, tc.kind, tc.id)
	}
	if got := readSeqCounter(t, st); got != seqAfterPurge {
		t.Fatalf("purged-only vitality calls bumped seq_counter: before=%d after=%d", seqAfterPurge, got)
	}

	if err := eng.RecordWeakHits(ctx, forgetting.ObjectKindAtom, []string{atomR1.AtomID, atomR2.AtomID}, atUS); err != nil {
		t.Fatal(err)
	}
	assertNoVitality(t, st, eng, forgetting.ObjectKindAtom, atomR1.AtomID)
	if entR2, ok := eng.Overlay().Entry(forgetting.ObjectKindAtom, atomR2.AtomID); !ok || entR2.WeakStreak != 1 {
		t.Fatalf("live atomR2 weak hit not recorded: ent=%+v ok=%v", entR2, ok)
	}
	if err := eng.RecordStrongUse(ctx, forgetting.ObjectKindProcedure, procR2.ProcedureID, true, atUS); err != nil {
		t.Fatal(err)
	}
	if err := eng.RecordCorroboration(ctx, forgetting.ObjectKindAtom, atomR2.AtomID, atUS); err != nil {
		t.Fatal(err)
	}

	staleR1Atom := makeAtomRow(model.AtomKindClaim, model.AuthorityAgentInferred, model.RepositoryScope(repo1), t0)
	staleR1Proc, staleR1ProcState := makeProcedureRow(repo1, model.ProcedureActiveProbationary, t0)
	if err := st.WithWriteTx(ctx, func(tx *store.Tx) error {
		if err := tx.UpsertAtom(staleR1Atom); err != nil {
			return err
		}
		return upsertProcsTx(tx, struct {
			p store.Procedure
			e store.ProcedureStateEvent
		}{staleR1Proc, staleR1ProcState})
	}); err != nil {
		t.Fatal(err)
	}
	seqBeforeStale := readSeqCounter(t, st)
	for _, tc := range []struct{ name, kind, id string }{
		{"staleAtomR1", forgetting.ObjectKindAtom, staleR1Atom.AtomID},
		{"staleProcR1", forgetting.ObjectKindProcedure, staleR1Proc.ProcedureID},
	} {
		assertBlockedVitalityOps(t, ctx, st, eng, tc.name, tc.kind, tc.id, atUS, forgetting.ErrMemoryForgotten)
		assertNoVitality(t, st, eng, tc.kind, tc.id)
		if _, ok := eng.OverlaySnapshot().SuppressedIDs[tc.id]; !ok {
			t.Fatalf("%s expected suppressed in overlay snapshot", tc.name)
		}
	}
	if got := readSeqCounter(t, st); got != seqBeforeStale {
		t.Fatalf("scope_purges vitality calls bumped seq_counter: before=%d after=%d", seqBeforeStale, got)
	}
}

func TestSyncVitalityOverlayAndTaskWorktreePurgeClosure(t *testing.T) {
	ctx, t0 := context.Background(), 100*dayUS
	clk := newFakeClock(t0)
	st, eng, _ := openTestStoreAndEngine(t, clk)

	repoPurged, wtPurged, taskPurged := model.NewRepositoryID(), model.NewWorktreeID(), model.NewTaskID()
	wtAtom := makeAtomRow(model.AtomKindFact, model.AuthorityAgentInferred, model.WorktreeScope(repoPurged, wtPurged), t0)
	wtAtom.RepositoryID = nil
	taskAtom := makeAtomRow(model.AtomKindFact, model.AuthorityAgentInferred, model.TaskScope(taskPurged), t0)
	liveAtom := makeAtomRow(model.AtomKindFact, model.AuthorityAgentInferred, model.GlobalScope(), t0)

	if err := st.WithWriteTx(ctx, func(tx *store.Tx) error {
		if err := upsertRepoTx(tx, repoPurged, 99, "/workspace/repo-purged", t0); err != nil {
			return err
		}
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
		if err := upsertAtomsTx(tx, wtAtom, taskAtom, liveAtom); err != nil {
			return err
		}
		if err := sqlite.Exec(tx.Conn(), `
			INSERT INTO scope_purges (
				repository_id, repository_revision, stage, confirmation_frontier, deletion_generation,
				next_ordinal, purge_job_id, terminal_audit_ref, recorded_at_us, updated_seq, payload_json
			) VALUES (?, 1, 'purged', 0, 1, 0, ?, NULL, ?, ?, '{}')`,
			repoPurged.String(), model.NewJobID().String(), t0, tx.Seq(),
		); err != nil {
			return err
		}
		dormAt := t0 + dayUS
		return tx.UpsertMemoryVitality(store.MemoryVitality{
			ObjectKind: forgetting.ObjectKindAtom, ObjectID: liveAtom.AtomID, State: forgetting.StateDormant,
			DormantAtUS: &dormAt, FadeMultiplierBPS: 5000, UpdatedAtUS: dormAt,
		})
	}); err != nil {
		t.Fatal(err)
	}
	if err := eng.Sync(ctx); err != nil {
		t.Fatal(err)
	}

	for _, tc := range []struct{ name, id string }{
		{"worktree_purged", wtAtom.AtomID},
		{"task_closure_purged", taskAtom.AtomID},
	} {
		if err := eng.WakeManual(ctx, forgetting.ObjectKindAtom, tc.id, t0+2*dayUS); !errors.Is(err, forgetting.ErrMemoryForgotten) {
			t.Fatalf("%s WakeManual = %v, want ErrMemoryForgotten", tc.name, err)
		}
		if err := eng.RecordStrongUse(ctx, forgetting.ObjectKindAtom, tc.id, true, t0+2*dayUS); !errors.Is(err, forgetting.ErrMemoryForgotten) {
			t.Fatalf("%s RecordStrongUse = %v, want ErrMemoryForgotten", tc.name, err)
		}
	}

	if !eng.Overlay().IsDormant(liveAtom.AtomID) {
		t.Fatalf("expected liveAtom dormant before SyncVitalityOverlay")
	}
	seqBefore := readSeqCounter(t, st)
	eng.SyncVitalityOverlay(store.MemoryVitality{
		ObjectKind: forgetting.ObjectKindAtom, ObjectID: liveAtom.AtomID, State: forgetting.StateActive,
		StrongUseCount: 1, FadeMultiplierBPS: int64(forgetting.FullFadeBps), UpdatedAtUS: t0 + 3*dayUS,
	})
	if readSeqCounter(t, st) != seqBefore || eng.Overlay().IsDormant(liveAtom.AtomID) ||
		eng.Overlay().FadeBps(liveAtom.AtomID) != forgetting.FullFadeBps {
		t.Fatalf("SyncVitalityOverlay mismatch")
	}
	eng.Overlay().MarkForgotten(forgetting.ObjectKindAtom, liveAtom.AtomID, nil, nil)
	eng.SyncVitalityOverlay(store.MemoryVitality{
		ObjectKind: forgetting.ObjectKindAtom, ObjectID: liveAtom.AtomID, State: forgetting.StateActive,
		FadeMultiplierBPS: int64(forgetting.FullFadeBps),
	})
	if _, ok := eng.OverlaySnapshot().SuppressedIDs[liveAtom.AtomID]; !ok {
		t.Fatalf("SyncVitalityOverlay must preserve Forget > Wake suppression")
	}
	if _, ok := eng.Overlay().Entry(forgetting.ObjectKindAtom, liveAtom.AtomID); ok {
		t.Fatalf("SyncVitalityOverlay must not re-insert forgotten entry")
	}
}
