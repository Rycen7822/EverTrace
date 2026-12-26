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

	"evertrace/internal/codec"
	"evertrace/internal/config"
	"evertrace/internal/forgetting"
	"evertrace/internal/model"
	"evertrace/internal/store"
)

const (
	hourUS = int64(time.Hour / time.Microsecond)
	dayUS  = 24 * hourUS
)

type fakeClock struct {
	now atomic.Int64 // unix microseconds
}

func newFakeClock(us int64) *fakeClock {
	c := &fakeClock{}
	c.now.Store(us)
	return c
}

func (c *fakeClock) Now() time.Time {
	return time.UnixMicro(c.now.Load()).UTC()
}

func (c *fakeClock) SetUS(us int64) {
	c.now.Store(us)
}

func (c *fakeClock) AdvanceUS(delta int64) int64 {
	return c.now.Add(delta)
}

func openTestStoreAndEngine(t *testing.T, clk *fakeClock, opts ...forgetting.Option) (*store.Store, *forgetting.Engine, string) {
	t.Helper()
	dataDir := filepath.Join(t.TempDir(), "data")
	st, err := store.Open(dataDir, store.WithClock(clk.Now))
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })

	allOpts := append([]forgetting.Option{forgetting.WithClock(clk.Now)}, opts...)
	eng, err := forgetting.New(st, allOpts...)
	if err != nil {
		t.Fatalf("forgetting.New: %v", err)
	}
	return st, eng, dataDir
}

func strPtr(s string) *string { return &s }

func makeAtomRow(
	kind model.AtomKind,
	authority model.AtomAuthority,
	scope model.Scope,
	createdAtUS int64,
) store.Atom {
	atomID := model.NewAtomID()
	revID := model.NewRevisionID()
	var repoID, wtID, taskID *string
	switch scope.Kind {
	case model.ScopeRepository:
		repoID = strPtr(scope.RepositoryID.String())
	case model.ScopeWorktree:
		repoID = strPtr(scope.RepositoryID.String())
		wtID = strPtr(scope.WorktreeID.String())
	case model.ScopeTask:
		taskID = strPtr(scope.TaskID.String())
	}
	epistemic := model.EpistemicUnverified
	if kind.IsNormative() {
		epistemic = model.EpistemicNotApplicable
	}
	return store.Atom{
		RevisionID:      revID.String(),
		AtomID:          atomID.String(),
		IsCurrent:       true,
		Kind:            string(kind),
		ScopeKind:       string(scope.Kind),
		RepositoryID:    repoID,
		WorktreeID:      wtID,
		TaskID:          taskID,
		LifecycleStatus: string(model.AtomLifecycleActive),
		EpistemicStatus: string(epistemic),
		Authority:       string(authority),
		Subject:         "subject-" + atomID.String()[:12],
		Predicate:       "notes",
		Text:            "deterministic test memory body",
		CreatedAtUS:     createdAtUS,
		OccurredAtUS:    createdAtUS,
		IngestedAtUS:    createdAtUS,
		PayloadJSON:     `{}`,
	}
}

func makeModelProposal(
	t *testing.T,
	repo model.RepositoryID,
	createdBy model.ProposalCreatedBy,
	status model.ProposalStatus,
	provenance []model.AtomProvenance,
	createdAtUS int64,
) (model.RevisionProposal, store.Proposal) {
	t.Helper()
	if len(provenance) == 0 {
		provenance = []model.AtomProvenance{model.ProvenanceLlmDerived}
	}
	obsRef := "obs:0000000000000000000000000000000000000000000000000000000000000001"
	draft := &model.AtomDraft{
		Kind:            model.AtomKindClaim,
		EpistemicStatus: model.EpistemicUnverified,
		Value: model.AtomValue{
			Text:                 "deterministic proposal body text",
			Subject:              "proposal-subject",
			Predicate:            "notes",
			Qualifiers:           make(codec.NonNilSlice[model.SemanticQualifier], 0),
			CriticalRevisionRefs: make(codec.NonNilSlice[model.RevisionID], 0),
		},
		Scope:                   model.RepositoryScope(repo),
		ApplicabilityExpr:       model.ApplicabilityAlways(),
		ValidityInterval:        model.ValidityInterval{ValidFromUS: createdAtUS},
		Provenance:              codec.NonNilSlice[model.AtomProvenance](provenance),
		SourceObservationRefs:   make(codec.NonNilSlice[model.SourceObservationID], 0),
		EvidenceRefs:            codec.NonNilSlice[string]{obsRef},
		SupersedesRevisionRefs:  make(codec.NonNilSlice[model.RevisionID], 0),
		SupportsRevisionRefs:    make(codec.NonNilSlice[model.RevisionID], 0),
		ContradictsRevisionRefs: make(codec.NonNilSlice[model.RevisionID], 0),
	}
	prop := model.RevisionProposal{
		ProposalID:         model.NewRevisionProposalID(),
		ProposalRevisionID: model.NewRevisionID(),
		TargetKind:         model.ProposalTargetAtom,
		Operation:          model.ProposalOpCreate,
		Payload: model.ProposalPayload{
			Kind: model.ProposalTargetAtom,
			Atom: &model.AtomProposalPayload{
				Operation: model.ProposalOpCreate,
				Draft:     draft,
			},
		},
		EvidenceRefs:     codec.NonNilSlice[string]{obsRef},
		SourceCohortRefs: codec.NonNilSlice[string]{obsRef},
		Eligibility:      model.EligibilityManualRequired,
		Status:           status,
		WaitingOn:        make(codec.NonNilSlice[model.ProposalWaitingOn], 0),
		CreatedBy:        createdBy,
		CreatedAtUS:      createdAtUS,
	}
	if status == model.ProposalStatusDeferred {
		parent := model.NewRevisionID()
		prop.ParentProposalRevisionID = &parent
		prop.WaitingOn = codec.NonNilSlice[model.ProposalWaitingOn]{model.WaitingOnNewEvidence}
		revAt := createdAtUS
		prop.ReviewedAtUS = &revAt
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
	scopeKind := string(model.ScopeRepository)
	repoStr := repo.String()
	return store.Proposal{
		ProposalRevisionID: prop.ProposalRevisionID.String(),
		ProposalID:         prop.ProposalID.String(),
		IsCurrent:          isCurrent,
		TargetKind:         string(prop.TargetKind),
		Operation:          string(prop.Operation),
		Status:             string(prop.Status),
		CreatedBy:          string(prop.CreatedBy),
		ReviewReason:       prop.ReviewReason,
		ScopeKind:          &scopeKind,
		RepositoryID:       &repoStr,
		CreatedAtUS:        prop.CreatedAtUS,
		OccurredAtUS:       prop.CreatedAtUS,
		IngestedAtUS:       prop.CreatedAtUS,
		PayloadJSON:        string(raw),
	}
}

func makeProcedureRow(
	repo model.RepositoryID,
	pubState model.ProcedurePublicationState,
	createdAtUS int64,
) (store.Procedure, store.ProcedureStateEvent) {
	procID := model.NewProcedureID()
	revID := model.NewRevisionID()
	repoStr := repo.String()
	proc := store.Procedure{
		RevisionID:       revID.String(),
		ProcedureID:      procID.String(),
		IsCurrent:        true,
		ScopeKind:        string(model.ScopeRepository),
		RepositoryID:     &repoStr,
		PublicationState: string(pubState),
		Title:            "Verify build pipeline",
		Summary:          "Run deterministic verification commands",
		CreatedAtUS:      createdAtUS,
		OccurredAtUS:     createdAtUS,
		IngestedAtUS:     createdAtUS,
		PayloadJSON:      `{}`,
	}
	ev := store.ProcedureStateEvent{
		StateEventID:        model.NewRevisionID().String(),
		ProcedureRevisionID: revID.String(),
		ToState:             string(pubState),
		Reason:              string(model.ProcReasonAccepted),
		IsCurrent:           true,
		CreatedAtUS:         createdAtUS,
		PayloadJSON:         `{}`,
	}
	return proc, ev
}

func makeProcedureUsageRow(
	procRevID string,
	repo model.RepositoryID,
	taskID model.TaskID,
	stage model.ProcedureUsageStage,
	outcome model.ProcedureTruth,
	createdAtUS int64,
) store.ProcedureUsage {
	usageID := model.NewProcedureUsageID()
	usageRevID := model.NewRevisionID()
	repoStr := repo.String()
	payload, _ := json.Marshal(struct {
		Stage            model.ProcedureUsageStage `json:"stage"`
		OutcomeSupported model.ProcedureTruth      `json:"outcome_supported"`
		CreatedAtUS      int64                     `json:"created_at_us"`
	}{
		Stage:            stage,
		OutcomeSupported: outcome,
		CreatedAtUS:      createdAtUS,
	})
	return store.ProcedureUsage{
		UsageRevisionID:     usageRevID.String(),
		ProcedureUsageID:    usageID.String(),
		ProcedureRevisionID: procRevID,
		IsCurrent:           true,
		TaskID:              taskID.String(),
		WorkstreamID:        model.NewWorkstreamID().String(),
		RepositoryID:        &repoStr,
		OutcomeSupported:    string(outcome),
		PayloadJSON:         string(payload),
	}
}

func TestComputeFadeBpsCurveAndCaps(t *testing.T) {
	t.Parallel()

	// Active window (<= 7d) -> 10000 bps.
	if got := forgetting.ComputeFadeBps(-5*dayUS, 7*dayUS, 30*dayUS, 30); got != 10_000 {
		t.Fatalf("negative idle = %d, want 10000", got)
	}
	if got := forgetting.ComputeFadeBps(5*dayUS, 7*dayUS, 30*dayUS, 30); got != 10_000 {
		t.Fatalf("5d idle = %d, want 10000", got)
	}
	if got := forgetting.ComputeFadeBps(7*dayUS, 7*dayUS, 30*dayUS, 30); got != 10_000 {
		t.Fatalf("7d boundary = %d, want 10000", got)
	}

	// Exact linear midpoint between 7d and 30d (18.5d) -> 8500 bps.
	mid := forgetting.ComputeFadeBps(18*dayUS+dayUS/2, 7*dayUS, 30*dayUS, 30)
	if mid != 8_500 {
		t.Fatalf("18.5d midpoint = %d, want 8500", mid)
	}

	// Exact linear midpoint between 7d and 60d (33.5d) -> 8500 bps.
	midExt := forgetting.ComputeFadeBps(33*dayUS+dayUS/2, 7*dayUS, 60*dayUS, 30)
	if midExt != 8_500 {
		t.Fatalf("33.5d extended midpoint = %d, want 8500", midExt)
	}

	// Dormant boundary (30d) and far beyond (99d) -> 7000 bps floor.
	if got := forgetting.ComputeFadeBps(30*dayUS, 7*dayUS, 30*dayUS, 30); got != 7_000 {
		t.Fatalf("30d boundary = %d, want 7000", got)
	}
	if got := forgetting.ComputeFadeBps(99*dayUS, 7*dayUS, 30*dayUS, 30); got != 7_000 {
		t.Fatalf("99d idle = %d, want 7000", got)
	}

	// Zero penalty -> always 10000.
	if got := forgetting.ComputeFadeBps(30*dayUS, 7*dayUS, 30*dayUS, 0); got != 10_000 {
		t.Fatalf("0%% penalty = %d, want 10000", got)
	}

	// Hard cap at 50% penalty (even if caller passes 80%).
	if got := forgetting.ComputeFadeBps(30*dayUS, 7*dayUS, 30*dayUS, 80); got != 5_000 {
		t.Fatalf("80%% clamped penalty = %d, want 5000", got)
	}

	// Overflow-safe extreme synthetic int64 timestamps (128-bit math).
	farFade := int64(math.MaxInt64 / 4)
	farDormant := int64(math.MaxInt64 / 2)
	farMid := farFade + (farDormant-farFade)/2
	if got := forgetting.ComputeFadeBps(farMid, farFade, farDormant, 30); got != 8_500 {
		t.Fatalf("extreme int64 midpoint = %d, want 8500", got)
	}

	// Penalty percentage rounding helper.
	if got := forgetting.FadePenaltyPct(10_000); got != 0 {
		t.Fatalf("FadePenaltyPct(10000) = %d, want 0", got)
	}
	if got := forgetting.FadePenaltyPct(7_000); got != 30 {
		t.Fatalf("FadePenaltyPct(7000) = %d, want 30", got)
	}
}

func TestForgetting4Classes7ExemptionsAndLlmDisabled(t *testing.T) {
	ctx := context.Background()
	t0 := 1_000 * dayUS // Synthetic epoch timestamp!
	clk := newFakeClock(t0)
	st, eng, dataDir := openTestStoreAndEngine(t, clk)

	// Explicitly disable LLM — deterministic mechanical forgetting MUST still run!
	fullCfg := config.DefaultConfig()
	fullCfg.Llm.Enabled = false
	if fullCfg.Llm.Enabled {
		t.Fatalf("expected llm.enabled == false")
	}
	dreaming := fullCfg.Dreaming

	repoID := model.NewRepositoryID()
	taskID := model.NewTaskID()
	wtID := model.NewWorktreeID()

	// === 7 Hard Exemptions ===
	// 1. UserExplicit atom
	exemptUserAtom := makeAtomRow(model.AtomKindClaim, model.AuthorityUserExplicit, model.RepositoryScope(repoID), t0)
	// 2. Normative atoms (Constraint + Decision, even if AgentInferred!)
	exemptConstraintAtom := makeAtomRow(model.AtomKindConstraint, model.AuthorityAgentInferred, model.RepositoryScope(repoID), t0)
	exemptDecisionAtom := makeAtomRow(model.AtomKindDecision, model.AuthorityAgentInferred, model.RepositoryScope(repoID), t0)
	// 3. Global atom
	exemptGlobalAtom := makeAtomRow(model.AtomKindClaim, model.AuthorityAgentInferred, model.GlobalScope(), t0)
	// 4. Active CoreMembership on descriptive AgentInferred atom
	exemptCoreAtom := makeAtomRow(model.AtomKindClaim, model.AuthorityAgentInferred, model.RepositoryScope(repoID), t0)
	// 5. ActiveStable procedure
	exemptStableProc, exemptStableState := makeProcedureRow(repoID, model.ProcedureActiveStable, t0)
	// 6. User-created proposal
	exemptUserPropModel, exemptUserProp := makeModelProposal(t, repoID, model.ProposalCreatedByUser, model.ProposalStatusPending, nil, t0)
	// 7. Explicit MCP add proposal (AgentClaimed provenance)
	exemptAgentAddModel, exemptAgentAddProp := makeModelProposal(t, repoID, model.ProposalCreatedByAgent, model.ProposalStatusPending, []model.AtomProvenance{model.ProvenanceAgentClaimed}, t0)

	// === Class 1: Agent Proposals ===
	oldAgentPropModel, oldAgentProp := makeModelProposal(t, repoID, model.ProposalCreatedByAgent, model.ProposalStatusPending, nil, t0)
	ignoredAgentPropModel, ignoredAgentProp := makeModelProposal(t, repoID, model.ProposalCreatedByAgent, model.ProposalStatusPending, nil, t0+39*dayUS)

	// === Class 2: Closed Ephemeral Atoms (Task + Worktree) ===
	closedTaskAtom := makeAtomRow(model.AtomKindClaim, model.AuthorityAgentInferred, model.TaskScope(taskID), t0)
	closedWTAtom := makeAtomRow(model.AtomKindClaim, model.AuthorityAgentInferred, model.WorktreeScope(repoID, wtID), t0)

	// === Class 3: Descriptive Repo Atoms ===
	fadingAtom := makeAtomRow(model.AtomKindFact, model.AuthorityAgentInferred, model.RepositoryScope(repoID), t0+22*dayUS)    // 18d old at t0+40d -> fading!
	dormantAtom := makeAtomRow(model.AtomKindClaim, model.AuthorityAgentInferred, model.RepositoryScope(repoID), t0)           // 40d old -> dormant
	strongAtom := makeAtomRow(model.AtomKindClaim, model.AuthorityAgentInferred, model.RepositoryScope(repoID), t0)            // 3 strong uses -> 60d window -> fading at 40d!
	weakNoisyAtom := makeAtomRow(model.AtomKindClaim, model.AuthorityAgentInferred, model.RepositoryScope(repoID), t0)         // 10 weak hits capped at 9d -> 40-9=31d -> dormant!
	weakSavedAtom := makeAtomRow(model.AtomKindClaim, model.AuthorityAgentInferred, model.RepositoryScope(repoID), t0+8*dayUS) // 32d old - 9d cap = 23d -> fading (NOT dormant)!

	// === Class 4: Probationary Procedures ===
	probNoPosProc, probNoPosState := makeProcedureRow(repoID, model.ProcedureActiveProbationary, t0+38*dayUS)           // young (2d) but 3 no-positive executions -> dormant!
	probIdleProc, probIdleState := makeProcedureRow(repoID, model.ProcedureActiveProbationary, t0+26*dayUS)             // 14d idle -> dormant!
	probFadeExecProc, probFadeExecState := makeProcedureRow(repoID, model.ProcedureActiveProbationary, t0+38*dayUS)     // 2d old, 1 no-pos execution -> fading with 500 bps extra penalty (9500)!
	probRoutedOnlyProc, probRoutedOnlyState := makeProcedureRow(repoID, model.ProcedureActiveProbationary, t0+38*dayUS) // 2d old, 3 routed-only (stage < action) -> Active (10000)!

	// Seed everything into unified evertrace.sqlite.
	if err := st.WithWriteTx(ctx, func(tx *store.Tx) error {
		if err := tx.UpsertRepository(store.Repository{
			RepositoryID:       repoID.String(),
			RepositoryRevision: 1,
			ObjectFormat:       "sha1",
			CommonDirDev:       1,
			CommonDirIno:       1,
			CurrentPath:        "/workspace/repo",
			RecordedAtUS:       t0,
			PayloadJSON:        `{}`,
		}); err != nil {
			return err
		}
		taskClosedJSON := fmt.Sprintf(`{"closed_at_us":%d}`, t0+dayUS)
		if err := tx.UpsertTask(store.Task{
			RevisionID:    model.NewRevisionID().String(),
			TaskID:        taskID.String(),
			IsCurrent:     true,
			Lifecycle:     "completed",
			CanonicalGoal: "finished task",
			CreatedAtUS:   t0,
			OccurredAtUS:  t0 + dayUS,
			IngestedAtUS:  t0 + dayUS,
			PayloadJSON:   taskClosedJSON,
		}); err != nil {
			return err
		}
		if err := tx.UpsertWorktree(store.Worktree{
			WorktreeID:       wtID.String(),
			WorktreeRevision: 1,
			IsCurrent:        true,
			RepositoryID:     repoID.String(),
			Kind:             "linked",
			Lifecycle:        "archived",
			RecordedAtUS:     t0 + dayUS,
			PayloadJSON:      `{}`,
		}); err != nil {
			return err
		}

		for _, a := range []store.Atom{
			exemptUserAtom, exemptConstraintAtom, exemptDecisionAtom, exemptGlobalAtom, exemptCoreAtom,
			closedTaskAtom, closedWTAtom,
			fadingAtom, dormantAtom, strongAtom, weakNoisyAtom, weakSavedAtom,
		} {
			if err := tx.UpsertAtom(a); err != nil {
				return err
			}
		}

		repoStr := repoID.String()
		if err := tx.UpsertCoreMembership(store.CoreMembership{
			MembershipRevisionID: model.NewRevisionID().String(),
			CoreMembershipID:     model.NewCoreMembershipID().String(),
			IsCurrent:            true,
			ScopeKind:            string(model.ScopeRepository),
			RepositoryID:         &repoStr,
			AtomRevisionID:       exemptCoreAtom.RevisionID,
			SupportContractRef:   model.NewRevisionID().String(),
			Active:               true,
			OccurredAtUS:         t0,
			IngestedAtUS:         t0,
			PayloadJSON:          `{}`,
		}); err != nil {
			return err
		}

		for _, pair := range []struct {
			p store.Procedure
			e store.ProcedureStateEvent
		}{
			{exemptStableProc, exemptStableState},
			{probNoPosProc, probNoPosState},
			{probIdleProc, probIdleState},
			{probFadeExecProc, probFadeExecState},
			{probRoutedOnlyProc, probRoutedOnlyState},
		} {
			if err := tx.UpsertProcedure(pair.p); err != nil {
				return err
			}
			if err := tx.UpsertProcedureStateEvent(pair.e); err != nil {
				return err
			}
		}

		// 3 executed (stage=action) no-positive usages on probNoPosProc.
		for i := range 3 {
			u := makeProcedureUsageRow(probNoPosProc.RevisionID, repoID, model.NewTaskID(), model.UsageStageAction, model.ProcTruthUnknown, t0+38*dayUS+int64(i)*hourUS)
			if err := tx.UpsertProcedureUsage(u); err != nil {
				return err
			}
		}
		// 1 executed no-positive usage on probFadeExecProc.
		if err := tx.UpsertProcedureUsage(makeProcedureUsageRow(probFadeExecProc.RevisionID, repoID, model.NewTaskID(), model.UsageStageAction, model.ProcTruthUnknown, t0+39*dayUS)); err != nil {
			return err
		}
		// 3 routed-only usages (stage=routed < action) on probRoutedOnlyProc.
		for i := range 3 {
			u := makeProcedureUsageRow(probRoutedOnlyProc.RevisionID, repoID, model.NewTaskID(), model.UsageStageRouted, model.ProcTruthUnknown, t0+39*dayUS+int64(i)*hourUS)
			if err := tx.UpsertProcedureUsage(u); err != nil {
				return err
			}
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

	// Record 2 Deep Dream ignores on ignoredAgentProp.
	for i := range 2 {
		cnt, err := eng.IncrementProposalIgnore(ctx, ignoredAgentProp.ProposalID, ignoredAgentProp.ProposalRevisionID, t0+39*dayUS+int64(i))
		if err != nil {
			t.Fatalf("IncrementProposalIgnore: %v", err)
		}
		if cnt != int64(i+1) {
			t.Fatalf("ignore count = %d, want %d", cnt, i+1)
		}
	}

	// Give strongAtom 3 strong uses at t0 (unlocking 60d dormancy threshold).
	for range 3 {
		if err := eng.RecordStrongUse(ctx, forgetting.ObjectKindAtom, strongAtom.AtomID, true, t0); err != nil {
			t.Fatalf("RecordStrongUse: %v", err)
		}
	}

	// Give weakNoisyAtom and weakSavedAtom 10 weak hits (capped at 3 * 3d = 9d).
	for i := range 10 {
		if err := eng.RecordWeakHits(ctx, forgetting.ObjectKindAtom, []string{weakNoisyAtom.AtomID, weakSavedAtom.AtomID, closedTaskAtom.AtomID}, t0+int64(i)*dayUS); err != nil {
			t.Fatalf("RecordWeakHits: %v", err)
		}
	}

	// Advance fake clock to t0 + 40d and sweep via clock-driven Sweep() with llm.enabled=false!
	clk.SetUS(t0 + 40*dayUS)
	report, err := eng.Sweep(ctx, dreaming)
	if err != nil {
		t.Fatalf("eng.Sweep: %v", err)
	}
	if report.SkippedDisabled {
		t.Fatalf("sweep unexpectedly skipped")
	}
	if report.ExpiredProposals != 2 {
		t.Fatalf("ExpiredProposals = %d, want 2", report.ExpiredProposals)
	}

	// Decision D8 check: ZERO vitality.sqlite sidecar file anywhere under dataDir!
	if _, err := os.Stat(filepath.Join(dataDir, "runtime", "vitality.sqlite")); !os.IsNotExist(err) {
		t.Fatalf("unexpected vitality.sqlite sidecar created (violates Decision D8!): err=%v", err)
	}

	// Verify proposal outcomes in SQLite.
	verifyProp := func(propID, wantStatus, wantReason string) {
		t.Helper()
		if err := st.WithReadTx(ctx, func(rx *store.ReadTx) error {
			stmt, _, err := rx.Conn().Prepare(`SELECT status, review_reason, payload_json FROM proposals WHERE proposal_id = ? AND is_current = 1`)
			if err != nil {
				return err
			}
			defer stmt.Close()
			stmt.BindText(1, propID)
			if !stmt.Step() {
				return fmt.Errorf("proposal %s not found", propID)
			}
			gotStatus := stmt.ColumnText(0)
			var gotReason string
			if stmt.ColumnType(1) != 5 { // not NULL
				gotReason = stmt.ColumnText(1)
			}
			if gotStatus != wantStatus {
				t.Fatalf("proposal %s status=%q, want %q", propID, gotStatus, wantStatus)
			}
			if gotReason != wantReason {
				t.Fatalf("proposal %s review_reason=%q, want %q", propID, gotReason, wantReason)
			}
			// Verify canonical model.RevisionProposal JSON stays strictly valid!
			var decoded model.RevisionProposal
			if err := json.Unmarshal([]byte(stmt.ColumnText(2)), &decoded); err != nil {
				t.Fatalf("unmarshal proposal %s payload_json: %v", propID, err)
			}
			if err := decoded.Validate(); err != nil {
				t.Fatalf("proposal %s decoded Validate(): %v", propID, err)
			}
			return nil
		}); err != nil {
			t.Fatalf("verifyProp(%s): %v", propID, err)
		}
	}
	verifyProp(oldAgentPropModel.ProposalID.String(), string(model.ProposalStatusRejected), model.MechanicalForgettingExpiredReason)
	verifyProp(ignoredAgentPropModel.ProposalID.String(), string(model.ProposalStatusRejected), model.MechanicalForgettingDeferredLimitReason)
	verifyProp(exemptUserPropModel.ProposalID.String(), string(model.ProposalStatusPending), "")
	verifyProp(exemptAgentAddModel.ProposalID.String(), string(model.ProposalStatusPending), "")

	// Verify ALL 7 hard exemptions never enter memory_vitality and stay 10000 bps / not dormant.
	ov := eng.Overlay()
	for _, exemptID := range []string{
		exemptUserAtom.AtomID,
		exemptConstraintAtom.AtomID,
		exemptDecisionAtom.AtomID,
		exemptGlobalAtom.AtomID,
		exemptCoreAtom.AtomID,
	} {
		if _, exists := ov.Entry(forgetting.ObjectKindAtom, exemptID); exists {
			t.Fatalf("exempt atom %s must not enter memory_vitality", exemptID)
		}
		if ov.IsDormant(exemptID) || ov.FadeBps(exemptID) != forgetting.FullFadeBps {
			t.Fatalf("exempt atom %s degraded: dormant=%v bps=%d", exemptID, ov.IsDormant(exemptID), ov.FadeBps(exemptID))
		}
	}
	if _, exists := ov.Entry(forgetting.ObjectKindProcedure, exemptStableProc.ProcedureID); exists {
		t.Fatalf("ActiveStable procedure must not enter memory_vitality")
	}

	// Verify Class 2 (Closed Task & Worktree -> Dormant with scope_closed; weak hits ignored).
	for _, id := range []string{closedTaskAtom.AtomID, closedWTAtom.AtomID} {
		ent, ok := ov.Entry(forgetting.ObjectKindAtom, id)
		if !ok || ent.State != forgetting.StateDormant || ent.DormantReason == nil || *ent.DormantReason != forgetting.ReasonScopeClosed {
			t.Fatalf("closed ephemeral atom %s = %+v (ok=%v), want dormant/scope_closed", id, ent, ok)
		}
		if !ov.IsDormant(id) {
			t.Fatalf("closed ephemeral atom %s must report IsDormant=true", id)
		}
	}

	// Verify Class 3 (Repo atoms: fading, dormant, 60d extension, 9d weak-hit cap).
	if ent, ok := ov.Entry(forgetting.ObjectKindAtom, fadingAtom.AtomID); !ok || ent.State != forgetting.StateFading {
		t.Fatalf("fadingAtom = %+v (ok=%v), want fading", ent, ok)
	}
	if bps := ov.FadeBps(fadingAtom.AtomID); bps <= 7_000 || bps >= 10_000 {
		t.Fatalf("fadingAtom bps = %d, want strictly in (7000, 10000)", bps)
	}
	if !ov.IsDormant(dormantAtom.AtomID) || ov.FadeBps(dormantAtom.AtomID) != 7_000 {
		t.Fatalf("dormantAtom dormant=%v bps=%d, want true/7000", ov.IsDormant(dormantAtom.AtomID), ov.FadeBps(dormantAtom.AtomID))
	}
	if !ov.IsDormant(weakNoisyAtom.AtomID) {
		t.Fatalf("weakNoisyAtom (40d - 9d cap = 31d >= 30d) must be dormant")
	}
	if ov.IsDormant(weakSavedAtom.AtomID) {
		t.Fatalf("weakSavedAtom (32d - 9d cap = 23d < 30d) must remain fading, not dormant")
	}
	if ent, ok := ov.Entry(forgetting.ObjectKindAtom, weakSavedAtom.AtomID); !ok || ent.State != forgetting.StateFading {
		t.Fatalf("weakSavedAtom = %+v, want fading", ent)
	}
	if ent, ok := ov.Entry(forgetting.ObjectKindAtom, strongAtom.AtomID); !ok || ent.State != forgetting.StateFading {
		t.Fatalf("strongAtom (3 uses -> 60d window; 40d old) = %+v, want fading", ent)
	} else if ent.FadeMultiplierBPS < 7_000 || ent.FadeMultiplierBPS >= 10_000 {
		t.Fatalf("strongAtom fade_bps = %d, want [7000, 10000)", ent.FadeMultiplierBPS)
	}

	// Verify Class 4 (Probationary procedures).
	if ent, ok := ov.Entry(forgetting.ObjectKindProcedure, probNoPosProc.ProcedureID); !ok || ent.State != forgetting.StateDormant || ent.DormantReason == nil || *ent.DormantReason != forgetting.ReasonProbationaryNoPositive {
		t.Fatalf("probNoPosProc = %+v, want dormant/probationary_no_positive", ent)
	}
	if ent, ok := ov.Entry(forgetting.ObjectKindProcedure, probIdleProc.ProcedureID); !ok || ent.State != forgetting.StateDormant || ent.DormantReason == nil || *ent.DormantReason != forgetting.ReasonProbationaryIdle {
		t.Fatalf("probIdleProc = %+v, want dormant/probationary_idle", ent)
	}
	if ent, ok := ov.Entry(forgetting.ObjectKindProcedure, probFadeExecProc.ProcedureID); !ok || ent.State != forgetting.StateFading || ent.FadeMultiplierBPS != 9_500 {
		t.Fatalf("probFadeExecProc = %+v, want fading with 9500 bps (500 bps extra penalty)", ent)
	}
	if ov.IsDormant(probRoutedOnlyProc.ProcedureID) || ov.FadeBps(probRoutedOnlyProc.ProcedureID) != 10_000 {
		t.Fatalf("probRoutedOnlyProc (routed-only, 2d old) must stay active/10000")
	}

	// Verify OverlaySnapshot parity (dormant in DormantIDs, fading in FadeBps).
	snap := eng.OverlaySnapshot()
	if !snap.IsDormant(dormantAtom.AtomID) || !snap.IsDormant(probNoPosProc.ProcedureID) {
		t.Fatalf("snapshot missing dormant IDs")
	}
	if snap.FadeBpsFor(fadingAtom.AtomID) != ov.FadeBps(fadingAtom.AtomID) {
		t.Fatalf("snapshot fading bps mismatch: snap=%d live=%d", snap.FadeBpsFor(fadingAtom.AtomID), ov.FadeBps(fadingAtom.AtomID))
	}
	// Dormant items are omitted from Overlay.FadeBps so OnlyDormant search fallback applies 1.0x weight.
	if _, inFadeMap := snap.FadeBps[dormantAtom.AtomID]; inFadeMap {
		t.Fatalf("Overlay.FadeBps must omit dormant items")
	}

	// Verify persistence across Engine restart from unified evertrace.sqlite!
	reloaded, err := forgetting.New(st, forgetting.WithClock(clk.Now))
	if err != nil {
		t.Fatalf("forgetting.New reload: %v", err)
	}
	if !reloaded.Overlay().IsDormant(dormantAtom.AtomID) || !reloaded.Overlay().IsDormant(probIdleProc.ProcedureID) {
		t.Fatalf("dormant vitality failed to persist across Engine reload")
	}
	if reloaded.Overlay().LastSweepAtUS() != t0+40*dayUS {
		t.Fatalf("LastSweepAtUS = %d, want %d", reloaded.Overlay().LastSweepAtUS(), t0+40*dayUS)
	}

	// Verify Class 2 exact 3-day boundary: new closed task atom is Active at +2d and Dormant at +3d.
	task2ID := model.NewTaskID()
	ephemAtom := makeAtomRow(model.AtomKindClaim, model.AuthorityAgentInferred, model.TaskScope(task2ID), t0+40*dayUS)
	if err := st.WithWriteTx(ctx, func(tx *store.Tx) error {
		if err := tx.UpsertTask(store.Task{
			RevisionID:    model.NewRevisionID().String(),
			TaskID:        task2ID.String(),
			IsCurrent:     true,
			Lifecycle:     "abandoned",
			CanonicalGoal: "abandoned task",
			CreatedAtUS:   t0 + 40*dayUS,
			OccurredAtUS:  t0 + 40*dayUS,
			IngestedAtUS:  t0 + 40*dayUS,
			PayloadJSON:   fmt.Sprintf(`{"closed_at_us":%d}`, t0+40*dayUS),
		}); err != nil {
			return err
		}
		return tx.UpsertAtom(ephemAtom)
	}); err != nil {
		t.Fatalf("seed ephemAtom: %v", err)
	}
	clk.SetUS(t0 + 42*dayUS)
	if _, err := reloaded.Sweep(ctx, dreaming); err != nil {
		t.Fatalf("sweep at +2d: %v", err)
	}
	if reloaded.Overlay().IsDormant(ephemAtom.AtomID) || reloaded.Overlay().FadeBps(ephemAtom.AtomID) != 10_000 {
		t.Fatalf("ephemAtom at +2d must stay Active/10000 (no fading stage)")
	}
	clk.SetUS(t0 + 43*dayUS)
	if _, err := reloaded.Sweep(ctx, dreaming); err != nil {
		t.Fatalf("sweep at +3d: %v", err)
	}
	if !reloaded.Overlay().IsDormant(ephemAtom.AtomID) {
		t.Fatalf("ephemAtom at +3d must transition to Dormant")
	}

	// Advance strongAtom past 60d -> transitions from Fading to Dormant!
	clk.SetUS(t0 + 60*dayUS)
	if _, err := reloaded.Sweep(ctx, dreaming); err != nil {
		t.Fatalf("sweep at +60d: %v", err)
	}
	if !reloaded.Overlay().IsDormant(strongAtom.AtomID) {
		t.Fatalf("strongAtom at +60d must transition to Dormant")
	}
}

func TestForgettingDisabledNoOpAndSweepIfDueInterval(t *testing.T) {
	ctx := context.Background()
	t0 := 500 * dayUS
	clk := newFakeClock(t0)
	st, eng, _ := openTestStoreAndEngine(t, clk)

	repoID := model.NewRepositoryID()
	probProc, probState := makeProcedureRow(repoID, model.ProcedureActiveProbationary, t0)
	oldAtom := makeAtomRow(model.AtomKindClaim, model.AuthorityAgentInferred, model.RepositoryScope(repoID), t0)
	_, oldProp := makeModelProposal(t, repoID, model.ProposalCreatedByAgent, model.ProposalStatusPending, nil, t0)

	if err := st.WithWriteTx(ctx, func(tx *store.Tx) error {
		if err := tx.UpsertProcedure(probProc); err != nil {
			return err
		}
		if err := tx.UpsertProcedureStateEvent(probState); err != nil {
			return err
		}
		if err := tx.UpsertAtom(oldAtom); err != nil {
			return err
		}
		return tx.UpsertProposal(oldProp)
	}); err != nil {
		t.Fatalf("seed: %v", err)
	}

	// Disable forgetting_enabled -> 14d probationary dormancy, atom dormancy, and proposal expiry are ALL suppressed!
	disabledCfg := config.DefaultConfig().Dreaming
	disabledCfg.ForgettingEnabled = false

	clk.SetUS(t0 + 45*dayUS)
	rep, err := eng.Sweep(ctx, disabledCfg)
	if err != nil {
		t.Fatalf("disabled Sweep: %v", err)
	}
	if !rep.SkippedDisabled || rep.ExpiredProposals != 0 || rep.Sweep.Updated != 0 {
		t.Fatalf("disabled sweep report = %+v, want SkippedDisabled=true and zero mutations", rep)
	}
	if eng.Overlay().IsDormant(probProc.ProcedureID) || eng.Overlay().IsDormant(oldAtom.AtomID) {
		t.Fatalf("disabled forgetting mutated dormancy state")
	}
	if eng.Overlay().LastSweepAtUS() != 0 {
		t.Fatalf("disabled forgetting advanced last_vitality_sweep_at_us=%d", eng.Overlay().LastSweepAtUS())
	}
	if _, ran, err := eng.SweepIfDue(ctx, disabledCfg); err != nil || ran {
		t.Fatalf("SweepIfDue when disabled: ran=%v err=%v", ran, err)
	}

	// Enable forgetting -> SweepIfDue respects 6h interval via injected fake Clock!
	enabledCfg := config.DefaultConfig().Dreaming
	rep, ran, err := eng.SweepIfDue(ctx, enabledCfg)
	if err != nil || !ran {
		t.Fatalf("first SweepIfDue: ran=%v err=%v", ran, err)
	}
	if rep.ExpiredProposals != 1 || !eng.Overlay().IsDormant(probProc.ProcedureID) || !eng.Overlay().IsDormant(oldAtom.AtomID) {
		t.Fatalf("first enabled sweep did not expire/dormant items: rep=%+v", rep)
	}

	// +5h59m -> NOT due yet.
	clk.AdvanceUS(5*hourUS + 59*(hourUS/60))
	if _, ran, err := eng.SweepIfDue(ctx, enabledCfg); err != nil || ran {
		t.Fatalf("SweepIfDue at +5h59m: ran=%v err=%v, want false", ran, err)
	}

	// +1m (total +6h) -> due again!
	clk.AdvanceUS(hourUS / 60)
	if _, ran, err := eng.SweepIfDue(ctx, enabledCfg); err != nil || !ran {
		t.Fatalf("SweepIfDue at +6h: ran=%v err=%v, want true", ran, err)
	}
}

func TestWeakHitNonWakeAndStrongCorroborationManualWake(t *testing.T) {
	ctx := context.Background()
	t0 := 200 * dayUS
	clk := newFakeClock(t0)
	st, eng, _ := openTestStoreAndEngine(t, clk)

	dreaming := config.DefaultConfig().Dreaming
	repoID := model.NewRepositoryID()
	a1 := makeAtomRow(model.AtomKindClaim, model.AuthorityAgentInferred, model.RepositoryScope(repoID), t0)
	a2 := makeAtomRow(model.AtomKindClaim, model.AuthorityAgentInferred, model.RepositoryScope(repoID), t0)
	a3 := makeAtomRow(model.AtomKindClaim, model.AuthorityAgentInferred, model.RepositoryScope(repoID), t0)
	probProc, probState := makeProcedureRow(repoID, model.ProcedureActiveProbationary, t0)

	if err := st.WithWriteTx(ctx, func(tx *store.Tx) error {
		for _, a := range []store.Atom{a1, a2, a3} {
			if err := tx.UpsertAtom(a); err != nil {
				return err
			}
		}
		if err := tx.UpsertProcedure(probProc); err != nil {
			return err
		}
		return tx.UpsertProcedureStateEvent(probState)
	}); err != nil {
		t.Fatalf("seed: %v", err)
	}

	// Sweep at t0 + 35d -> all 3 atoms and probationary procedure go Dormant.
	clk.SetUS(t0 + 35*dayUS)
	if _, err := eng.Sweep(ctx, dreaming); err != nil {
		t.Fatalf("sweep: %v", err)
	}
	for _, id := range []string{a1.AtomID, a2.AtomID, a3.AtomID, probProc.ProcedureID} {
		if !eng.Overlay().IsDormant(id) {
			t.Fatalf("expected %s to be dormant at +35d", id)
		}
	}

	// 1. Weak hits MUST NEVER wake dormant memories (even 10 hits + another sweep!).
	for i := range 10 {
		if err := eng.RecordWeakHits(ctx, forgetting.ObjectKindAtom, []string{a1.AtomID}, t0+35*dayUS+int64(i)*hourUS); err != nil {
			t.Fatalf("RecordWeakHits on dormant: %v", err)
		}
	}
	if !eng.Overlay().IsDormant(a1.AtomID) {
		t.Fatalf("weak hits woke dormant atom!")
	}
	if ent, ok := eng.Overlay().Entry(forgetting.ObjectKindAtom, a1.AtomID); !ok || ent.WeakStreak != 0 {
		t.Fatalf("weak hits mutated dormant atom weak_streak: %+v", ent)
	}
	if _, err := eng.EvaluateAndApply(ctx, dreaming, t0+36*dayUS); err != nil {
		t.Fatalf("post-weak sweep: %v", err)
	}
	if !eng.Overlay().IsDormant(a1.AtomID) {
		t.Fatalf("dormant atom woke after weak hits + sweep!")
	}

	// 2. RecordStrongUse with wakeDormant=false leaves dormant unchanged.
	if err := eng.RecordStrongUse(ctx, forgetting.ObjectKindAtom, a1.AtomID, false, t0+36*dayUS); err != nil {
		t.Fatalf("RecordStrongUse(wakeDormant=false): %v", err)
	}
	if !eng.Overlay().IsDormant(a1.AtomID) {
		t.Fatalf("RecordStrongUse(wakeDormant=false) woke dormant atom!")
	}

	// 3. RecordStrongUse with wakeDormant=true wakes a1 to Active/10000 bps.
	if err := eng.RecordStrongUse(ctx, forgetting.ObjectKindAtom, a1.AtomID, true, t0+36*dayUS); err != nil {
		t.Fatalf("RecordStrongUse(wakeDormant=true): %v", err)
	}
	if eng.Overlay().IsDormant(a1.AtomID) || eng.Overlay().FadeBps(a1.AtomID) != 10_000 {
		t.Fatalf("a1 did not wake on RecordStrongUse")
	}

	// 4. RecordCorroboration wakes a2 to Active/10000 bps.
	if err := eng.RecordCorroboration(ctx, forgetting.ObjectKindAtom, a2.AtomID, t0+36*dayUS); err != nil {
		t.Fatalf("RecordCorroboration: %v", err)
	}
	if eng.Overlay().IsDormant(a2.AtomID) || eng.Overlay().FadeBps(a2.AtomID) != 10_000 {
		t.Fatalf("a2 did not wake on RecordCorroboration")
	}

	// 5. WakeManual wakes a3 AND probationary procedure to Active/10000 bps.
	if err := eng.WakeManual(ctx, forgetting.ObjectKindAtom, a3.AtomID, t0+36*dayUS); err != nil {
		t.Fatalf("WakeManual atom: %v", err)
	}
	if err := eng.WakeManual(ctx, forgetting.ObjectKindProcedure, probProc.ProcedureID, t0+36*dayUS); err != nil {
		t.Fatalf("WakeManual procedure: %v", err)
	}
	if eng.Overlay().IsDormant(a3.AtomID) || eng.Overlay().IsDormant(probProc.ProcedureID) {
		t.Fatalf("WakeManual failed to wake atom or procedure")
	}

	// 6. WakeManual on non-existent object returns ErrMemoryNotFound.
	if err := eng.WakeManual(ctx, forgetting.ObjectKindAtom, model.NewAtomID().String(), t0+36*dayUS); !errors.Is(err, forgetting.ErrMemoryNotFound) {
		t.Fatalf("WakeManual missing = %v, want ErrMemoryNotFound", err)
	}
}

func TestForgetBeatsWakePermanently(t *testing.T) {
	ctx := context.Background()
	t0 := 300 * dayUS
	clk := newFakeClock(t0)
	st, eng, _ := openTestStoreAndEngine(t, clk)

	dreaming := config.DefaultConfig().Dreaming
	repoID := model.NewRepositoryID()
	atom := makeAtomRow(model.AtomKindClaim, model.AuthorityAgentInferred, model.RepositoryScope(repoID), t0)
	proc, procState := makeProcedureRow(repoID, model.ProcedureActiveProbationary, t0)
	suppHash := "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"

	if err := st.WithWriteTx(ctx, func(tx *store.Tx) error {
		if err := tx.UpsertAtom(atom); err != nil {
			return err
		}
		if err := tx.UpsertProcedure(proc); err != nil {
			return err
		}
		return tx.UpsertProcedureStateEvent(procState)
	}); err != nil {
		t.Fatalf("seed: %v", err)
	}

	// Make both dormant first.
	clk.SetUS(t0 + 40*dayUS)
	if _, err := eng.Sweep(ctx, dreaming); err != nil {
		t.Fatalf("sweep: %v", err)
	}
	if !eng.Overlay().IsDormant(atom.AtomID) || !eng.Overlay().IsDormant(proc.ProcedureID) {
		t.Fatalf("expected atom and proc dormant before manual Forget")
	}

	// Manually Forget both via irreversible store.ForgetObject (writes object_deletions + suppression_hashes).
	atomGuards, err := model.DeriveObjectDeletionGuards(
		model.ObjectDeletionTarget{Kind: model.ProposalTargetAtom, AtomID: model.AtomID(atom.AtomID)},
		"claim",
		[]string{"canonical-atom"},
		repoID.String(),
		nil,
	)
	if err != nil {
		t.Fatalf("DeriveObjectDeletionGuards atom: %v", err)
	}
	if _, err := st.ForgetObject(ctx, store.ForgetObjectRequest{
		TargetKind:                    forgetting.ObjectKindAtom,
		TargetID:                      atom.AtomID,
		Guards:                        atomGuards,
		CandidateSuppressionRefHashes: []string{suppHash},
		RecordedAtUS:                  t0 + 41*dayUS,
	}); err != nil {
		t.Fatalf("ForgetObject atom: %v", err)
	}

	procGuards, err := model.DeriveObjectDeletionGuards(
		model.ObjectDeletionTarget{Kind: model.ProposalTargetProcedure, ProcedureID: model.ProcedureID(proc.ProcedureID)},
		"workflow",
		[]string{"canonical-proc"},
		repoID.String(),
		nil,
	)
	if err != nil {
		t.Fatalf("DeriveObjectDeletionGuards proc: %v", err)
	}
	if _, err := st.ForgetObject(ctx, store.ForgetObjectRequest{
		TargetKind:   forgetting.ObjectKindProcedure,
		TargetID:     proc.ProcedureID,
		Guards:       procGuards,
		RecordedAtUS: t0 + 41*dayUS,
	}); err != nil {
		t.Fatalf("ForgetObject proc: %v", err)
	}

	// CRITICAL (Forget > Wake): EVERY wake/refresh path MUST fail closed with memory_forgotten
	// even BEFORE calling Sync()!
	for _, tc := range []struct {
		name string
		kind string
		id   string
	}{
		{"atom", forgetting.ObjectKindAtom, atom.AtomID},
		{"procedure", forgetting.ObjectKindProcedure, proc.ProcedureID},
	} {
		if err := eng.WakeManual(ctx, tc.kind, tc.id, t0+42*dayUS); !errors.Is(err, forgetting.ErrMemoryForgotten) || err.Error() != "memory_forgotten" {
			t.Fatalf("%s WakeManual = %v, want memory_forgotten", tc.name, err)
		}
		if err := eng.RecordStrongUse(ctx, tc.kind, tc.id, true, t0+42*dayUS); !errors.Is(err, forgetting.ErrMemoryForgotten) {
			t.Fatalf("%s RecordStrongUse(wake=true) = %v, want memory_forgotten", tc.name, err)
		}
		if err := eng.RecordStrongUse(ctx, tc.kind, tc.id, false, t0+42*dayUS); !errors.Is(err, forgetting.ErrMemoryForgotten) {
			t.Fatalf("%s RecordStrongUse(wake=false) = %v, want memory_forgotten", tc.name, err)
		}
		if err := eng.RecordCorroboration(ctx, tc.kind, tc.id, t0+42*dayUS); !errors.Is(err, forgetting.ErrMemoryForgotten) {
			t.Fatalf("%s RecordCorroboration = %v, want memory_forgotten", tc.name, err)
		}
		if err := eng.RecordWeakHits(ctx, tc.kind, []string{tc.id}, t0+42*dayUS); err != nil {
			t.Fatalf("%s RecordWeakHits: %v", tc.name, err)
		}
		// Verify zero resurrection in SQLite memory_vitality!
		if err := st.WithReadTx(ctx, func(rx *store.ReadTx) error {
			if _, err := rx.GetMemoryVitality(tc.kind, tc.id); !errors.Is(err, store.ErrNotFound) {
				return fmt.Errorf("forgotten %s resurrected in memory_vitality: err=%v", tc.name, err)
			}
			return nil
		}); err != nil {
			t.Fatal(err)
		}
	}

	// Sync overlay -> IsSuppressed covers logical IDs, exact deleted revision IDs, AND suppression_hashes!
	if err := eng.Sync(ctx); err != nil {
		t.Fatalf("eng.Sync: %v", err)
	}
	ov := eng.Overlay()
	for _, suppressedID := range []string{atom.AtomID, atom.RevisionID, proc.ProcedureID, proc.RevisionID, suppHash} {
		if !ov.IsSuppressed(suppressedID) {
			t.Fatalf("expected IsSuppressed(%q) == true", suppressedID)
		}
	}
	if ov.IsDormant(atom.AtomID) || ov.IsDormant(proc.ProcedureID) {
		t.Fatalf("forgotten objects must NOT appear dormant")
	}

	// Sweep + Engine reopen must preserve Forget > Wake permanently.
	clk.SetUS(t0 + 45*dayUS)
	if _, err := eng.Sweep(ctx, dreaming); err != nil {
		t.Fatalf("post-forget sweep: %v", err)
	}
	reopened, err := forgetting.New(st, forgetting.WithClock(clk.Now))
	if err != nil {
		t.Fatalf("reopen engine: %v", err)
	}
	if !reopened.Overlay().IsSuppressed(atom.AtomID) || !reopened.Overlay().IsSuppressed(suppHash) {
		t.Fatalf("reopened overlay lost suppression tombstones")
	}
	if err := reopened.WakeManual(ctx, forgetting.ObjectKindAtom, atom.AtomID, t0+46*dayUS); !errors.Is(err, forgetting.ErrMemoryForgotten) {
		t.Fatalf("reopened WakeManual = %v, want memory_forgotten", err)
	}
}

func TestProposalRecurrenceResetsDeferIgnoreAgeAndCap64(t *testing.T) {
	ctx := context.Background()
	now := 100 * dayUS
	clk := newFakeClock(now)
	st, eng, _ := openTestStoreAndEngine(t, clk)

	repoID := model.NewRepositoryID()
	dreaming := config.DefaultConfig().Dreaming
	dreaming.ForgettingProposalMaxDefers = 2

	// Build full 4-revision lineage matching Rust proposal_recurrence_resets_defer_ignore_and_age_decay:
	// pending (-26d) -> def1 (-25d) -> mid (-22d) -> def2 (-20d).
	pending, _ := makeModelProposal(t, repoID, model.ProposalCreatedByAgent, model.ProposalStatusPending, nil, now-26*dayUS)

	def1 := pending
	def1.ProposalRevisionID = model.NewRevisionID()
	p0 := pending.ProposalRevisionID
	def1.ParentProposalRevisionID = &p0
	def1.Status = model.ProposalStatusDeferred
	def1.WaitingOn = codec.NonNilSlice[model.ProposalWaitingOn]{model.WaitingOnNewEvidence}
	def1.CreatedAtUS = now - 25*dayUS
	r1 := now - 25*dayUS
	def1.ReviewedAtUS = &r1
	def1.ReviewReason = strPtr("deep_dream_v1")
	if err := pending.ValidateSuccessor(def1); err != nil {
		t.Fatalf("pending -> def1: %v", err)
	}

	mid := def1
	mid.ProposalRevisionID = model.NewRevisionID()
	p1 := def1.ProposalRevisionID
	mid.ParentProposalRevisionID = &p1
	mid.Status = model.ProposalStatusPending
	mid.WaitingOn = make(codec.NonNilSlice[model.ProposalWaitingOn], 0)
	mid.ReviewedAtUS = nil
	mid.ReviewReason = strPtr("deep_dream_v1")
	mid.CreatedAtUS = now - 22*dayUS
	mid.EvidenceRefs = codec.NonNilSlice[string]{pending.EvidenceRefs[0], "sdig:mid"}
	if err := mid.Seal(); err != nil {
		t.Fatalf("mid.Seal: %v", err)
	}
	if err := def1.ValidateSuccessor(mid); err != nil {
		t.Fatalf("def1 -> mid: %v", err)
	}

	def2 := mid
	def2.ProposalRevisionID = model.NewRevisionID()
	p2 := mid.ProposalRevisionID
	def2.ParentProposalRevisionID = &p2
	def2.Status = model.ProposalStatusDeferred
	def2.WaitingOn = codec.NonNilSlice[model.ProposalWaitingOn]{model.WaitingOnNewEvidence}
	def2.CreatedAtUS = now - 20*dayUS
	r2 := now - 20*dayUS
	def2.ReviewedAtUS = &r2
	def2.ReviewReason = strPtr("deep_dream_v1")
	if err := mid.ValidateSuccessor(def2); err != nil {
		t.Fatalf("mid -> def2: %v", err)
	}

	if err := st.WithWriteTx(ctx, func(tx *store.Tx) error {
		for i, p := range []model.RevisionProposal{pending, def1, mid, def2} {
			row := proposalToStoreRow(t, p, repoID, i == 3)
			if err := tx.UpsertProposal(row); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		t.Fatalf("seed proposal lineage: %v", err)
	}

	// Also add 2 ignores on def2 before testing pure Evaluate and recurrence reset!
	for range 2 {
		if _, err := eng.IncrementProposalIgnore(ctx, pending.ProposalID.String(), def2.ProposalRevisionID.String(), now-19*dayUS); err != nil {
			t.Fatalf("IncrementProposalIgnore: %v", err)
		}
	}
	if info := eng.Overlay().ProposalAudit(pending.ProposalID.String(), def2.ProposalRevisionID.String()); info.IgnoreCount != 2 {
		t.Fatalf("ignore_count = %d, want 2", info.IgnoreCount)
	}
	// Revision bump zeroes ignore_count on read.
	if info := eng.Overlay().ProposalAudit(pending.ProposalID.String(), "other-rev"); info.IgnoreCount != 0 {
		t.Fatalf("ignore_count on different rev = %d, want 0", info.IgnoreCount)
	}

	// Pure Evaluate BEFORE recurrence -> would expire due to deferred_limit (2 defers + 2 ignores).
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
				ProposalID:           pending.ProposalID.String(),
				ProposalRevisionID:   def2.ProposalRevisionID.String(),
				DeepDreamIgnoreCount: 2,
			},
		},
	}, dreaming, now)
	if len(prePlan.ProposalExpirations) != 1 || prePlan.ProposalExpirations[0].Reason != model.MechanicalForgettingDeferredLimitReason {
		t.Fatalf("pre-recurrence plan = %+v, want 1 deferred_limit expiry", prePlan.ProposalExpirations)
	}

	// Record recurrence at now - 2d on the SAME revision def2 -> resets ignore_count=0,
	// resets historical defer counts, and resets age decay!
	recCount, err := eng.RecordProposalRecurrence(ctx, pending.ProposalID.String(), def2.ProposalRevisionID.String(), now-2*dayUS)
	if err != nil || recCount != 1 {
		t.Fatalf("RecordProposalRecurrence: count=%d err=%v", recCount, err)
	}
	info := eng.Overlay().ProposalAudit(pending.ProposalID.String(), def2.ProposalRevisionID.String())
	if info.IgnoreCount != 0 || info.RecurrenceCount != 1 || info.LastRecurredAtUS != now-2*dayUS {
		t.Fatalf("post-recurrence audit info = %+v, want ignore=0 rec=1 last=%d", info, now-2*dayUS)
	}

	// Running sweep now MUST NOT expire the proposal AND MUST preserve its Deferred proposal_audits row!
	rep, err := eng.Sweep(ctx, dreaming)
	if err != nil {
		t.Fatalf("post-recurrence sweep: %v", err)
	}
	if rep.ExpiredProposals != 0 {
		t.Fatalf("ExpiredProposals = %d, want 0 after recurrence reset", rep.ExpiredProposals)
	}
	if err := st.WithReadTx(ctx, func(rx *store.ReadTx) error {
		audit, err := rx.GetProposalAudit(pending.ProposalID.String())
		if err != nil {
			return fmt.Errorf("deferred proposal_audits row was prematurely pruned: %w", err)
		}
		if audit.RecurrenceCount != 1 || audit.LastRecurredAtUS != now-2*dayUS {
			return fmt.Errorf("unexpected preserved audit: %+v", audit)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}

	// Verify MaxProposalExpirationsPerSweep (64) cap: seed 70 old proposals -> 64 expired on sweep 1, 6 on sweep 2.
	if err := st.WithWriteTx(ctx, func(tx *store.Tx) error {
		for range 70 {
			_, row := makeModelProposal(t, repoID, model.ProposalCreatedByAgent, model.ProposalStatusPending, nil, now-20*dayUS)
			if err := tx.UpsertProposal(row); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		t.Fatalf("seed 70 proposals: %v", err)
	}
	rep1, err := eng.Sweep(ctx, dreaming)
	if err != nil {
		t.Fatalf("sweep 1 cap64: %v", err)
	}
	if rep1.ExpiredProposals != forgetting.MaxProposalExpirationsPerSweep {
		t.Fatalf("sweep 1 expired = %d, want %d", rep1.ExpiredProposals, forgetting.MaxProposalExpirationsPerSweep)
	}
	rep2, err := eng.Sweep(ctx, dreaming)
	if err != nil {
		t.Fatalf("sweep 2 remainder: %v", err)
	}
	if rep2.ExpiredProposals != 6 {
		t.Fatalf("sweep 2 expired = %d, want 6", rep2.ExpiredProposals)
	}
}

func TestPruningExemptionTransitionsAndNegativePairs(t *testing.T) {
	ctx := context.Background()
	t0 := 400 * dayUS
	clk := newFakeClock(t0)
	st, eng, _ := openTestStoreAndEngine(t, clk)

	dreaming := config.DefaultConfig().Dreaming
	repoID := model.NewRepositoryID()
	aKeep := makeAtomRow(model.AtomKindClaim, model.AuthorityAgentInferred, model.RepositoryScope(repoID), t0)
	aPromote := makeAtomRow(model.AtomKindClaim, model.AuthorityAgentInferred, model.RepositoryScope(repoID), t0)
	aDeprecate := makeAtomRow(model.AtomKindClaim, model.AuthorityAgentInferred, model.RepositoryScope(repoID), t0)
	proc, procInit := makeProcedureRow(repoID, model.ProcedureActiveProbationary, t0)

	if err := st.WithWriteTx(ctx, func(tx *store.Tx) error {
		for _, a := range []store.Atom{aKeep, aPromote, aDeprecate} {
			if err := tx.UpsertAtom(a); err != nil {
				return err
			}
		}
		if err := tx.UpsertProcedure(proc); err != nil {
			return err
		}
		return tx.UpsertProcedureStateEvent(procInit)
	}); err != nil {
		t.Fatalf("seed: %v", err)
	}

	// Sweep at t0 + 20d -> all fading/dormant.
	clk.SetUS(t0 + 20*dayUS)
	if _, err := eng.Sweep(ctx, dreaming); err != nil {
		t.Fatalf("initial sweep: %v", err)
	}
	if !eng.Overlay().IsDormant(proc.ProcedureID) {
		t.Fatalf("probationary proc should be dormant at +20d")
	}
	if eng.Overlay().FadeBps(aPromote.AtomID) >= 10_000 {
		t.Fatalf("aPromote should be fading at +20d")
	}

	// Record 2 negative pairs: (aKeep, aPromote) stays live; (aKeep, aDeprecate) becomes stale!
	if _, err := eng.RecordNegativePairs(ctx, []forgetting.NegativePair{
		{ScopeKind: "active_atom", IDA: aKeep.AtomID, RevA: aKeep.RevisionID, IDB: aPromote.AtomID, RevB: aPromote.RevisionID},
		{ScopeKind: "active_atom", IDA: aKeep.AtomID, RevA: aKeep.RevisionID, IDB: aDeprecate.AtomID, RevB: aDeprecate.RevisionID},
	}, t0+20*dayUS); err != nil {
		t.Fatalf("RecordNegativePairs: %v", err)
	}
	if ok, err := eng.IsNegativePair(ctx, "active_atom", aPromote.AtomID, aPromote.RevisionID, aKeep.AtomID, aKeep.RevisionID); err != nil || !ok {
		t.Fatalf("expected symmetric negative pair match: ok=%v err=%v", ok, err)
	}
	if ok, err := eng.IsNegativePair(ctx, "active_atom", aKeep.AtomID, "wrong-rev", aPromote.AtomID, aPromote.RevisionID); err != nil || ok {
		t.Fatalf("expected revision mismatch invalidation: ok=%v err=%v", ok, err)
	}

	// Promote aPromote -> CoreMembership, deprecate aDeprecate, promote proc -> ActiveStable via procedure_state_events!
	if err := st.WithWriteTx(ctx, func(tx *store.Tx) error {
		repoStr := repoID.String()
		if err := tx.UpsertCoreMembership(store.CoreMembership{
			MembershipRevisionID: model.NewRevisionID().String(),
			CoreMembershipID:     model.NewCoreMembershipID().String(),
			IsCurrent:            true,
			ScopeKind:            string(model.ScopeRepository),
			RepositoryID:         &repoStr,
			AtomRevisionID:       aPromote.RevisionID,
			SupportContractRef:   model.NewRevisionID().String(),
			Active:               true,
			OccurredAtUS:         t0 + 21*dayUS,
			IngestedAtUS:         t0 + 21*dayUS,
			PayloadJSON:          `{}`,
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
			StateEventID:        model.NewRevisionID().String(),
			ProcedureRevisionID: proc.RevisionID,
			FromState:           &from,
			ToState:             string(model.ProcedureActiveStable),
			Reason:              string(model.ProcReasonObjectiveSuccesses),
			IsCurrent:           true,
			CreatedAtUS:         t0 + 21*dayUS,
			PayloadJSON:         `{}`,
		})
	}); err != nil {
		t.Fatalf("mutate promotions/deprecation: %v", err)
	}

	clk.SetUS(t0 + 21*dayUS)
	rep, err := eng.Sweep(ctx, dreaming)
	if err != nil {
		t.Fatalf("second sweep: %v", err)
	}
	if rep.Sweep.Pruned != 3 {
		t.Fatalf("Pruned vitality entries = %d, want 3 (core atom + deprecated atom + stable proc)", rep.Sweep.Pruned)
	}
	if rep.PrunedNegativePairs != 1 {
		t.Fatalf("PrunedNegativePairs = %d, want 1", rep.PrunedNegativePairs)
	}

	// Overlay reflects pruned entries cleanly.
	if eng.Overlay().IsDormant(proc.ProcedureID) || eng.Overlay().FadeBps(aPromote.AtomID) != 10_000 {
		t.Fatalf("promoted items still degraded in overlay")
	}
	if ok, _ := eng.IsNegativePair(ctx, "active_atom", aKeep.AtomID, aKeep.RevisionID, aPromote.AtomID, aPromote.RevisionID); !ok {
		t.Fatalf("live negative pair was wrongly pruned")
	}
	if ok, _ := eng.IsNegativePair(ctx, "active_atom", aKeep.AtomID, aKeep.RevisionID, aDeprecate.AtomID, aDeprecate.RevisionID); ok {
		t.Fatalf("stale negative pair for deprecated atom was not pruned")
	}
}

func TestConcurrentOverlayReadsAndEngineMutationsRace(t *testing.T) {
	ctx := context.Background()
	t0 := 600 * dayUS
	clk := newFakeClock(t0)
	st, eng, _ := openTestStoreAndEngine(t, clk)

	dreaming := config.DefaultConfig().Dreaming
	repoID := model.NewRepositoryID()
	atoms := make([]store.Atom, 12)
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
		t.Fatalf("seed race atoms: %v", err)
	}

	stop := make(chan struct{})
	var readers sync.WaitGroup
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
						_ = ov.IsSuppressed(a.AtomID)
					}
					snap := eng.OverlaySnapshot()
					_ = snap.IsDormant(atoms[0].AtomID)
					_ = snap.FadeBpsFor(atoms[1].AtomID)
				}
			}
		}()
	}

	var writers sync.WaitGroup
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
			id := atoms[i%6].AtomID
			if err := eng.RecordStrongUse(ctx, forgetting.ObjectKindAtom, id, true, t0+int64(i)*hourUS); err != nil && !errors.Is(err, forgetting.ErrMemoryForgotten) {
				errCh <- err
				return
			}
		}
	}()
	go func() {
		defer writers.Done()
		for i := range 10 {
			if err := eng.RecordCorroboration(ctx, forgetting.ObjectKindAtom, atoms[6+i%6].AtomID, t0+int64(i)*hourUS); err != nil && !errors.Is(err, forgetting.ErrMemoryForgotten) {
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
	ctx := context.Background()
	t0 := 700 * dayUS
	clk := newFakeClock(t0)
	st, eng, _ := openTestStoreAndEngine(t, clk)

	dreaming := config.DefaultConfig().Dreaming
	repoID := model.NewRepositoryID()
	procPos, procPosState := makeProcedureRow(repoID, model.ProcedureActiveProbationary, t0)
	wtRemoved := model.NewWorktreeID()
	wtPruned := model.NewWorktreeID()
	taskSup := model.NewTaskID()
	atomWtRemoved := makeAtomRow(model.AtomKindClaim, model.AuthorityAgentInferred, model.WorktreeScope(repoID, wtRemoved), t0)
	atomWtPruned := makeAtomRow(model.AtomKindClaim, model.AuthorityAgentInferred, model.WorktreeScope(repoID, wtPruned), t0)
	atomTaskSup := makeAtomRow(model.AtomKindClaim, model.AuthorityAgentInferred, model.TaskScope(taskSup), t0)
	_, youngProp := makeModelProposal(t, repoID, model.ProposalCreatedByAgent, model.ProposalStatusPending, nil, t0)

	if err := st.WithWriteTx(ctx, func(tx *store.Tx) error {
		if err := tx.UpsertProcedure(procPos); err != nil {
			return err
		}
		if err := tx.UpsertProcedureStateEvent(procPosState); err != nil {
			return err
		}
		// 3 executions where 1 is positive at t0 + 1d -> MUST NOT hit probationary_no_positive!
		for i := range 2 {
			if err := tx.UpsertProcedureUsage(makeProcedureUsageRow(procPos.RevisionID, repoID, model.NewTaskID(), model.UsageStageAction, model.ProcTruthUnknown, t0+int64(i)*hourUS)); err != nil {
				return err
			}
		}
		if err := tx.UpsertProcedureUsage(makeProcedureUsageRow(procPos.RevisionID, repoID, model.NewTaskID(), model.UsageStageOutcome, model.ProcTruthTrue, t0+dayUS)); err != nil {
			return err
		}
		if err := tx.UpsertWorktree(store.Worktree{
			WorktreeID: wtRemoved.String(), WorktreeRevision: 1, IsCurrent: true,
			RepositoryID: repoID.String(), Kind: "linked", Lifecycle: "removed",
			RecordedAtUS: t0, PayloadJSON: `{}`,
		}); err != nil {
			return err
		}
		if err := tx.UpsertWorktree(store.Worktree{
			WorktreeID: wtPruned.String(), WorktreeRevision: 1, IsCurrent: true,
			RepositoryID: repoID.String(), Kind: "linked", Lifecycle: "pruned",
			RecordedAtUS: t0, PayloadJSON: `{}`,
		}); err != nil {
			return err
		}
		if err := tx.UpsertTask(store.Task{
			RevisionID: model.NewRevisionID().String(), TaskID: taskSup.String(), IsCurrent: true,
			Lifecycle: "superseded", CanonicalGoal: "superseded task",
			CreatedAtUS: t0, OccurredAtUS: t0, IngestedAtUS: t0, PayloadJSON: `{}`,
		}); err != nil {
			return err
		}
		for _, a := range []store.Atom{atomWtRemoved, atomWtPruned, atomTaskSup} {
			if err := tx.UpsertAtom(a); err != nil {
				return err
			}
		}
		return tx.UpsertProposal(youngProp)
	}); err != nil {
		t.Fatalf("seed edge cases: %v", err)
	}

	// Clock skew backwards (now < t0) must never expire or underflow.
	repBack, err := eng.EvaluateAndApply(ctx, dreaming, t0-5*dayUS)
	if err != nil {
		t.Fatalf("backwards clock sweep: %v", err)
	}
	if repBack.ExpiredProposals != 0 || eng.Overlay().IsDormant(procPos.ProcedureID) {
		t.Fatalf("backwards clock caused false expiration/dormancy: %+v", repBack)
	}

	// At t0 + 11.5d (10.5d after last positive exec at t0+1d):
	// Midpoint of 7d..14d -> exact 8500 bps (NO extra unverified penalty because positiveCount == 1)!
	if _, err := eng.EvaluateAndApply(ctx, dreaming, t0+11*dayUS+dayUS/2); err != nil {
		t.Fatalf("midpoint probationary sweep: %v", err)
	}
	ent, ok := eng.Overlay().Entry(forgetting.ObjectKindProcedure, procPos.ProcedureID)
	if !ok || ent.State != forgetting.StateFading || ent.FadeMultiplierBPS != 8_500 || ent.StrongUseCount != 1 {
		t.Fatalf("procPos at 10.5d idle = %+v (ok=%v), want fading/8500/strong=1", ent, ok)
	}
	// All closed ephemeral variants (removed/pruned worktree, superseded task without closed_at_us JSON key) -> dormant/scope_closed.
	for _, id := range []string{atomWtRemoved.AtomID, atomWtPruned.AtomID, atomTaskSup.AtomID} {
		ae, ok := eng.Overlay().Entry(forgetting.ObjectKindAtom, id)
		if !ok || ae.State != forgetting.StateDormant || ae.DormantReason == nil || *ae.DormantReason != forgetting.ReasonScopeClosed {
			t.Fatalf("closed ephemeral atom %s = %+v, want dormant/scope_closed", id, ae)
		}
	}

	// At t0 + 15d (14d after last positive exec at t0+1d) -> Dormant with probationary_idle!
	if _, err := eng.EvaluateAndApply(ctx, dreaming, t0+15*dayUS); err != nil {
		t.Fatalf("14d idle probationary sweep: %v", err)
	}
	ent2, ok := eng.Overlay().Entry(forgetting.ObjectKindProcedure, procPos.ProcedureID)
	if !ok || ent2.State != forgetting.StateDormant || ent2.DormantReason == nil || *ent2.DormantReason != forgetting.ReasonProbationaryIdle {
		t.Fatalf("procPos at 14d idle = %+v, want dormant/probationary_idle", ent2)
	}

	// Validation errors for unsupported object kind.
	if err := eng.WakeManual(ctx, "bogus", "id", t0); !errors.Is(err, forgetting.ErrInvalidObjectKind) {
		t.Fatalf("WakeManual invalid kind = %v, want ErrInvalidObjectKind", err)
	}
	if err := eng.RecordStrongUse(ctx, "bogus", "id", true, t0); !errors.Is(err, forgetting.ErrInvalidObjectKind) {
		t.Fatalf("RecordStrongUse invalid kind = %v, want ErrInvalidObjectKind", err)
	}
	if err := eng.RecordCorroboration(ctx, "bogus", "id", t0); !errors.Is(err, forgetting.ErrInvalidObjectKind) {
		t.Fatalf("RecordCorroboration invalid kind = %v, want ErrInvalidObjectKind", err)
	}
	if err := eng.RecordWeakHits(ctx, "bogus", []string{"id"}, t0); !errors.Is(err, forgetting.ErrInvalidObjectKind) {
		t.Fatalf("RecordWeakHits invalid kind = %v, want ErrInvalidObjectKind", err)
	}

	// MarkForgotten immediate hot-path suppression without SQLite roundtrip.
	eng.Overlay().MarkForgotten(forgetting.ObjectKindAtom, atomWtRemoved.AtomID, []string{atomWtRemoved.RevisionID}, []string{"hash-immediate"})
	if !eng.Overlay().IsSuppressed(atomWtRemoved.AtomID) || !eng.Overlay().IsSuppressed(atomWtRemoved.RevisionID) || !eng.Overlay().IsSuppressed("hash-immediate") {
		t.Fatalf("MarkForgotten did not immediately populate suppression set")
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
	if ent, ok := eng.Overlay().Entry(kind, id); ok {
		t.Fatalf("unexpected VitalityOverlay entry for %s/%s: %+v", kind, id, ent)
	}
	if eng.Overlay().IsDormant(id) || eng.Overlay().FadeBps(id) != forgetting.FullFadeBps {
		t.Fatalf("unexpected overlay state for %s/%s: dormant=%v bps=%d",
			kind, id, eng.Overlay().IsDormant(id), eng.Overlay().FadeBps(id))
	}
}

func TestPurgedRepoObjectsNeverResurrectVitality(t *testing.T) {
	ctx := context.Background()
	t0 := 800 * dayUS
	clk := newFakeClock(t0)
	st, eng, _ := openTestStoreAndEngine(t, clk)

	dreaming := config.DefaultConfig().Dreaming
	repo1 := model.NewRepositoryID()
	repo2 := model.NewRepositoryID()
	atomR1 := makeAtomRow(model.AtomKindClaim, model.AuthorityAgentInferred, model.RepositoryScope(repo1), t0)
	procR1, procR1State := makeProcedureRow(repo1, model.ProcedureActiveProbationary, t0)
	atomR2 := makeAtomRow(model.AtomKindClaim, model.AuthorityAgentInferred, model.RepositoryScope(repo2), t0)
	procR2, procR2State := makeProcedureRow(repo2, model.ProcedureActiveProbationary, t0)

	if err := st.WithWriteTx(ctx, func(tx *store.Tx) error {
		for i, r := range []model.RepositoryID{repo1, repo2} {
			if err := tx.UpsertRepository(store.Repository{
				RepositoryID:       r.String(),
				RepositoryRevision: 1,
				ObjectFormat:       "sha1",
				CommonDirDev:       1,
				CommonDirIno:       int64(10 + i),
				CurrentPath:        fmt.Sprintf("/workspace/repo-%d", i+1),
				RecordedAtUS:       t0,
				PayloadJSON:        `{}`,
			}); err != nil {
				return err
			}
		}
		for _, a := range []store.Atom{atomR1, atomR2} {
			if err := tx.UpsertAtom(a); err != nil {
				return err
			}
		}
		for _, pair := range []struct {
			p store.Procedure
			e store.ProcedureStateEvent
		}{{procR1, procR1State}, {procR2, procR2State}} {
			if err := tx.UpsertProcedure(pair.p); err != nil {
				return err
			}
			if err := tx.UpsertProcedureStateEvent(pair.e); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		t.Fatalf("seed R1/R2: %v", err)
	}

	// Populate memory_vitality and VitalityOverlay before purge so stale-overlay eviction is exercised too.
	clk.SetUS(t0 + 20*dayUS)
	if _, err := eng.Sweep(ctx, dreaming); err != nil {
		t.Fatalf("pre-purge sweep: %v", err)
	}
	if _, ok := eng.Overlay().Entry(forgetting.ObjectKindAtom, atomR1.AtomID); !ok {
		t.Fatalf("expected atomR1 vitality entry before purge")
	}
	if _, ok := eng.Overlay().Entry(forgetting.ObjectKindProcedure, procR1.ProcedureID); !ok {
		t.Fatalf("expected procR1 vitality entry before purge")
	}

	// Purge R1 without calling eng.Sync() (reproduces R2-BUG-033 async boundary).
	if _, err := st.PurgeRepository(ctx, store.PurgeRepositoryRequest{
		RepositoryID:       repo1.String(),
		RepositoryRevision: 1,
		RecordedAtUS:       t0 + 21*dayUS,
	}); err != nil {
		t.Fatalf("PurgeRepository(R1): %v", err)
	}

	seqAfterPurge := readSeqCounter(t, st)
	atUS := t0 + 22*dayUS

	// 1. All vitality write paths on purged R1 atom and procedure MUST insert zero rows,
	//    keep seq_counter unchanged, and leave zero entries in VitalityOverlay.
	for _, tc := range []struct {
		name string
		kind string
		id   string
	}{
		{"atomR1", forgetting.ObjectKindAtom, atomR1.AtomID},
		{"procR1", forgetting.ObjectKindProcedure, procR1.ProcedureID},
	} {
		if err := eng.RecordWeakHits(ctx, tc.kind, []string{tc.id}, atUS); err != nil {
			t.Fatalf("%s RecordWeakHits: %v", tc.name, err)
		}
		assertNoVitality(t, st, eng, tc.kind, tc.id)

		if err := eng.RecordStrongUse(ctx, tc.kind, tc.id, true, atUS); !errors.Is(err, forgetting.ErrMemoryNotFound) {
			t.Fatalf("%s RecordStrongUse(wake=true) = %v, want ErrMemoryNotFound", tc.name, err)
		}
		assertNoVitality(t, st, eng, tc.kind, tc.id)

		if err := eng.RecordStrongUse(ctx, tc.kind, tc.id, false, atUS); !errors.Is(err, forgetting.ErrMemoryNotFound) {
			t.Fatalf("%s RecordStrongUse(wake=false) = %v, want ErrMemoryNotFound", tc.name, err)
		}
		assertNoVitality(t, st, eng, tc.kind, tc.id)

		if err := eng.RecordCorroboration(ctx, tc.kind, tc.id, atUS); !errors.Is(err, forgetting.ErrMemoryNotFound) {
			t.Fatalf("%s RecordCorroboration = %v, want ErrMemoryNotFound", tc.name, err)
		}
		assertNoVitality(t, st, eng, tc.kind, tc.id)

		if err := eng.WakeManual(ctx, tc.kind, tc.id, atUS); !errors.Is(err, forgetting.ErrMemoryNotFound) {
			t.Fatalf("%s WakeManual = %v, want ErrMemoryNotFound", tc.name, err)
		}
		assertNoVitality(t, st, eng, tc.kind, tc.id)
	}
	if got := readSeqCounter(t, st); got != seqAfterPurge {
		t.Fatalf("purged-only vitality calls bumped seq_counter: before=%d after=%d", seqAfterPurge, got)
	}

	// 2. Mixed RecordWeakHits batch updates live R2 atom while skipping purged R1 atom cleanly.
	if err := eng.RecordWeakHits(ctx, forgetting.ObjectKindAtom, []string{atomR1.AtomID, atomR2.AtomID}, atUS); err != nil {
		t.Fatalf("mixed RecordWeakHits: %v", err)
	}
	assertNoVitality(t, st, eng, forgetting.ObjectKindAtom, atomR1.AtomID)
	entR2, ok := eng.Overlay().Entry(forgetting.ObjectKindAtom, atomR2.AtomID)
	if !ok || entR2.WeakStreak != 1 {
		t.Fatalf("live atomR2 weak hit not recorded: ent=%+v ok=%v", entR2, ok)
	}

	// 3. Live R2 objects still accept RecordStrongUse and RecordCorroboration normally.
	if err := eng.RecordStrongUse(ctx, forgetting.ObjectKindProcedure, procR2.ProcedureID, true, atUS); err != nil {
		t.Fatalf("live procR2 RecordStrongUse: %v", err)
	}
	if err := eng.RecordCorroboration(ctx, forgetting.ObjectKindAtom, atomR2.AtomID, atUS); err != nil {
		t.Fatalf("live atomR2 RecordCorroboration: %v", err)
	}

	// 4. Defense-in-depth: if a row still exists for a scope_purges repository, IsRepositoryPurged
	//    rejects strong/corroboration/wake with ErrMemoryForgotten and skips weak hits cleanly.
	staleR1Atom := makeAtomRow(model.AtomKindClaim, model.AuthorityAgentInferred, model.RepositoryScope(repo1), t0)
	staleR1Proc, staleR1ProcState := makeProcedureRow(repo1, model.ProcedureActiveProbationary, t0)
	if err := st.WithWriteTx(ctx, func(tx *store.Tx) error {
		if err := tx.UpsertAtom(staleR1Atom); err != nil {
			return err
		}
		if err := tx.UpsertProcedure(staleR1Proc); err != nil {
			return err
		}
		return tx.UpsertProcedureStateEvent(staleR1ProcState)
	}); err != nil {
		t.Fatalf("seed stale R1 rows: %v", err)
	}
	seqBeforeStale := readSeqCounter(t, st)
	for _, tc := range []struct {
		name string
		kind string
		id   string
	}{
		{"staleAtomR1", forgetting.ObjectKindAtom, staleR1Atom.AtomID},
		{"staleProcR1", forgetting.ObjectKindProcedure, staleR1Proc.ProcedureID},
	} {
		if err := eng.RecordWeakHits(ctx, tc.kind, []string{tc.id}, atUS); err != nil {
			t.Fatalf("%s RecordWeakHits: %v", tc.name, err)
		}
		if err := eng.RecordStrongUse(ctx, tc.kind, tc.id, true, atUS); !errors.Is(err, forgetting.ErrMemoryForgotten) {
			t.Fatalf("%s RecordStrongUse = %v, want ErrMemoryForgotten", tc.name, err)
		}
		if err := eng.RecordCorroboration(ctx, tc.kind, tc.id, atUS); !errors.Is(err, forgetting.ErrMemoryForgotten) {
			t.Fatalf("%s RecordCorroboration = %v, want ErrMemoryForgotten", tc.name, err)
		}
		if err := eng.WakeManual(ctx, tc.kind, tc.id, atUS); !errors.Is(err, forgetting.ErrMemoryForgotten) {
			t.Fatalf("%s WakeManual = %v, want ErrMemoryForgotten", tc.name, err)
		}
		assertNoVitality(t, st, eng, tc.kind, tc.id)
		if !eng.Overlay().IsSuppressed(tc.id) {
			t.Fatalf("%s expected IsSuppressed == true", tc.name)
		}
	}
	if got := readSeqCounter(t, st); got != seqBeforeStale {
		t.Fatalf("scope_purges vitality calls bumped seq_counter: before=%d after=%d", seqBeforeStale, got)
	}
}

func TestSyncVitalityOverlayAndTaskWorktreePurgeClosure(t *testing.T) {
	ctx := context.Background()
	t0 := 100 * dayUS
	clk := newFakeClock(t0)
	st, eng, _ := openTestStoreAndEngine(t, clk)

	repoPurged := model.NewRepositoryID()
	wtPurged := model.NewWorktreeID()
	taskPurged := model.NewTaskID()
	wtAtom := makeAtomRow(model.AtomKindFact, model.AuthorityAgentInferred, model.WorktreeScope(repoPurged, wtPurged), t0)
	wtAtom.RepositoryID = nil
	taskAtom := makeAtomRow(model.AtomKindFact, model.AuthorityAgentInferred, model.TaskScope(taskPurged), t0)
	liveAtom := makeAtomRow(model.AtomKindFact, model.AuthorityAgentInferred, model.GlobalScope(), t0)

	if err := st.WithWriteTx(ctx, func(tx *store.Tx) error {
		if err := tx.UpsertRepository(store.Repository{
			RepositoryID: repoPurged.String(), RepositoryRevision: 1, ObjectFormat: "sha1",
			CommonDirDev: 1, CommonDirIno: 99, CurrentPath: "/workspace/repo-purged",
			RecordedAtUS: t0, PayloadJSON: `{}`,
		}); err != nil {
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
		for _, a := range []store.Atom{wtAtom, taskAtom, liveAtom} {
			if err := tx.UpsertAtom(a); err != nil {
				return err
			}
		}
		if err := tx.UpsertScopePurge(store.ScopePurge{
			RepositoryID: repoPurged.String(), RepositoryRevision: 1, Stage: "purged",
			DeletionGeneration: 1, PurgeJobID: model.NewJobID().String(),
			RecordedAtUS: t0, PayloadJSON: `{}`,
		}); err != nil {
			return err
		}
		dormAt := t0 + dayUS
		return tx.UpsertMemoryVitality(store.MemoryVitality{
			ObjectKind: forgetting.ObjectKindAtom, ObjectID: liveAtom.AtomID,
			State: forgetting.StateDormant, DormantAtUS: &dormAt,
			FadeMultiplierBPS: 5000, UpdatedAtUS: dormAt,
		})
	}); err != nil {
		t.Fatal(err)
	}
	if err := eng.Sync(ctx); err != nil {
		t.Fatal(err)
	}

	// 1. Worktree-only and 6-table task-linked purged atoms MUST fail closed with ErrMemoryForgotten.
	for _, tc := range []struct {
		name string
		id   string
	}{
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

	// 2. SyncVitalityOverlay updates RAM cache with ZERO SQLite tx (seq_counter unchanged)
	//    and never resurrects a forgotten tombstone.
	if !eng.Overlay().IsDormant(liveAtom.AtomID) {
		t.Fatalf("expected liveAtom dormant before SyncVitalityOverlay")
	}
	seqBefore := readSeqCounter(t, st)
	eng.SyncVitalityOverlay(store.MemoryVitality{
		ObjectKind: forgetting.ObjectKindAtom, ObjectID: liveAtom.AtomID,
		State: forgetting.StateActive, StrongUseCount: 1,
		FadeMultiplierBPS: int64(forgetting.FullFadeBps), UpdatedAtUS: t0 + 3*dayUS,
	})
	if got := readSeqCounter(t, st); got != seqBefore {
		t.Fatalf("SyncVitalityOverlay bumped seq_counter: before=%d after=%d", seqBefore, got)
	}
	if eng.Overlay().IsDormant(liveAtom.AtomID) || eng.Overlay().FadeBps(liveAtom.AtomID) != forgetting.FullFadeBps {
		t.Fatalf("SyncVitalityOverlay did not update RAM overlay: dormant=%v fade=%d",
			eng.Overlay().IsDormant(liveAtom.AtomID), eng.Overlay().FadeBps(liveAtom.AtomID))
	}
	eng.Overlay().MarkForgotten(forgetting.ObjectKindAtom, liveAtom.AtomID, nil, nil)
	eng.SyncVitalityOverlay(store.MemoryVitality{
		ObjectKind: forgetting.ObjectKindAtom, ObjectID: liveAtom.AtomID,
		State: forgetting.StateActive, FadeMultiplierBPS: int64(forgetting.FullFadeBps),
	})
	if !eng.Overlay().IsSuppressed(liveAtom.AtomID) {
		t.Fatalf("SyncVitalityOverlay must preserve Forget > Wake suppression")
	}
	if _, ok := eng.Overlay().Entry(forgetting.ObjectKindAtom, liveAtom.AtomID); ok {
		t.Fatalf("SyncVitalityOverlay must not re-insert forgotten entry")
	}
}
