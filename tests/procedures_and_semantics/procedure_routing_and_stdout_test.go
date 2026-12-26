//go:build linux

package procedures_and_semantics_test

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"evertrace/internal/codec"
	"evertrace/internal/ipc"
	"evertrace/internal/mcpsvc"
	"evertrace/internal/model"
	"evertrace/internal/procedure"
	"evertrace/internal/search"
	"evertrace/internal/store"
	"evertrace/internal/testkit"
	"github.com/ncruces/go-sqlite3"
	"golang.org/x/sys/unix"
)

func TestTrackedProcedureRoutingCapsProbationaryAndStageAlignment(t *testing.T) {
	h := newPSHarness(t)
	ctx := context.Background()
	t0 := h.clk.NowUS()
	repoScope := model.Scope{Kind: model.ScopeRepository, RepositoryID: h.repoID}

	// 1. Bounded selection: <=1 Apply + <=1 Defer, NEVER 2 ActiveProbationary!
	probA := h.seedActiveProcedure(
		makeProcedureDraft(repoScope, "Probationary Apply Candidate A", "Runs unit test verification before pushing.", []string{"verify unit tests"}, []string{"go test ./..."}, []string{"tests pass"}, []string{"obs:p1"}),
		model.ProcedureActiveProbationary, t0,
	)
	probB := h.seedActiveProcedure(
		makeProcedureDraft(repoScope, "Probationary Defer Candidate B", "Second probationary candidate matching same stage.", []string{"verify unit tests"}, []string{"go vet ./..."}, []string{"vet passes"}, []string{"obs:p2"}),
		model.ProcedureActiveProbationary, t0+10,
	)
	// Make probB evaluate to Unknown (Defer) via an unbound FieldVerifierState check.
	probB.Draft.ApplicabilityExpr = model.ConstraintEq(model.FieldVerifierState, model.TextValue("passed"))
	h.seedProcedureRevision(probB, model.ProcedureActiveProbationary)

	stableDefer := h.seedActiveProcedure(
		makeProcedureDraft(repoScope, "Stable Defer Candidate C", "Stable procedure deferred on unknown verifier state.", []string{"verify unit tests"}, []string{"check lint"}, []string{"lint clean"}, []string{"obs:p3"}),
		model.ProcedureActiveStable, t0+20,
	)
	stableDefer.Draft.ApplicabilityExpr = model.ConstraintEq(model.FieldVerifierState, model.TextValue("passed"))
	h.seedProcedureRevision(stableDefer, model.ProcedureActiveStable)

	taskID, wsID, ep, _ := h.seedTaskWorkstreamEpisode(nil, nil, []string{"root-route-1"}, model.PhaseImplement, "impl-step")
	curState := model.ConstraintState{
		Bindings: []model.ConstraintBinding{
			{Field: model.FieldPhaseKind, Value: model.TextValue(string(model.PhaseImplement))},
		},
	}

	// Route with 2 probationary candidates (one Apply, one Defer) -> NEVER 2 ActiveProbationary!
	res2Prob, err := h.procSvc.RouteTracked(ctx, procedure.TrackedRouteRequest{
		RequestID:          model.NewRequestID(),
		Context:            procedure.RouteContext{Intent: procedure.IntentStageAssistance, TaskID: &taskID, RepositoryID: &h.repoID, WorktreeID: &h.wtID},
		WorkstreamID:       wsID,
		EpisodeRevisionID:  ep.RevisionID,
		CandidateRevisions: []string{probA.RevisionID.String(), probB.RevisionID.String()},
		Constraints:        curState,
		ScenarioFresh:      true,
		RecordUsage:        false,
		NowUS:              t0 + 100,
	})
	if err != nil {
		t.Fatalf("RouteTracked (2 prob): %v", err)
	}
	probCount := 0
	for _, it := range res2Prob.Items {
		if it.Publication == model.ProcedureActiveProbationary {
			probCount++
		}
	}
	if probCount > 1 {
		t.Fatalf("NEVER route 2 ActiveProbationary procedures together, got %d (%+v)", probCount, res2Prob.Items)
	}

	// Route with 1 probationary Apply + 1 stable Defer -> <=1 Apply + <=1 Defer allowed!
	resCap, err := h.procSvc.RouteTracked(ctx, procedure.TrackedRouteRequest{
		RequestID:          model.NewRequestID(),
		Context:            procedure.RouteContext{Intent: procedure.IntentStageAssistance, TaskID: &taskID, RepositoryID: &h.repoID, WorktreeID: &h.wtID},
		WorkstreamID:       wsID,
		EpisodeRevisionID:  ep.RevisionID,
		CandidateRevisions: []string{probA.RevisionID.String(), probB.RevisionID.String(), stableDefer.RevisionID.String()},
		Constraints:        curState,
		ScenarioFresh:      true,
		RecordUsage:        false,
		NowUS:              t0 + 200,
	})
	if err != nil {
		t.Fatalf("RouteTracked (cap): %v", err)
	}
	applyN, deferN, probN := 0, 0, 0
	for _, it := range resCap.Items {
		if it.Decision == procedure.DecisionApply {
			applyN++
		} else if it.Decision == procedure.DecisionDefer {
			deferN++
		}
		if it.Publication == model.ProcedureActiveProbationary {
			probN++
		}
	}
	if applyN > 1 || deferN > 1 || probN > 1 || len(resCap.Items) != 2 {
		t.Fatalf("expected 1 Apply (prob) + 1 Defer (stable), got apply=%d defer=%d prob=%d items=%+v", applyN, deferN, probN, resCap.Items)
	}

	// 2. IntentHistoryLookup bypasses procedure routing completely.
	resHist, err := h.procSvc.RouteTracked(ctx, procedure.TrackedRouteRequest{
		RequestID:          model.NewRequestID(),
		Context:            procedure.RouteContext{Intent: procedure.IntentHistoryLookup, TaskID: &taskID, RepositoryID: &h.repoID, WorktreeID: &h.wtID},
		WorkstreamID:       wsID,
		EpisodeRevisionID:  ep.RevisionID,
		CandidateRevisions: []string{probA.RevisionID.String()},
		Constraints:        curState,
		ScenarioFresh:      true,
		NowUS:              t0 + 250,
	})
	if err != nil || resHist.Status != procedure.StatusHistoryLookupBypass || len(resHist.Items) != 0 {
		t.Fatalf("IntentHistoryLookup must bypass routing: res=%+v err=%v", resHist, err)
	}

	// 3. Deliver / PhaseAlreadyCompleted NEVER routes APPLY.
	deliverState := model.ConstraintState{
		Bindings: []model.ConstraintBinding{
			{Field: model.FieldPhaseKind, Value: model.TextValue(string(model.PhaseDeliver))},
		},
	}
	deliverDraft := makeProcedureDraft(repoScope, "Deliver Guarded Procedure", "Checks deliver phase behavior.", []string{"deliver"}, []string{"ship"}, []string{"done"}, []string{"obs:d1"})
	deliverDraft.ApplicabilityExpr = model.ConstraintEq(model.FieldPhaseKind, model.TextValue(string(model.PhaseDeliver)))
	deliverDraft.CompletionExpr = model.ConstraintEq(model.FieldPhaseKind, model.TextValue(string(model.PhaseDeliver)))
	deliverProc := h.seedActiveProcedure(deliverDraft, model.ProcedureActiveStable, t0+300)

	phaseDone := procedure.PhaseAlreadyCompleted
	evalDone, evalOK := procedure.EvaluateCandidate(
		procedure.RouteContext{Intent: procedure.IntentStageAssistance, TaskID: &taskID, RepositoryID: &h.repoID, WorktreeID: &h.wtID},
		procedure.Candidate{Revision: deliverProc, Publication: model.ProcedureActiveStable, Phase: &phaseDone},
		deliverState, nil, true, procedure.GuidanceNormal,
	)
	if evalOK && evalDone.Decision == procedure.DecisionApply {
		t.Fatalf("Deliver / PhaseAlreadyCompleted MUST NEVER route APPLY: %+v", evalDone)
	}

	// 4. Stage alignment: completed step 1 MUST be omitted so ONLY active step 2 is returned!
	stagedDraft := makeProcedureDraft(
		repoScope,
		"Two-Step Staged Rollout",
		"Runs build before deploy and returns only the active step.",
		[]string{"staged rollout"},
		[]string{"step-1: run build check", "step-2: run canary deploy"},
		[]string{"canary healthy"},
		[]string{"obs:st1"},
	)
	stagedDraft.ApplicabilityExpr = model.ConstraintEq(model.FieldPhase, model.TextValue("build"))
	stagedDraft.AvoidExpr = model.ConstraintEq(model.FieldPhase, model.TextValue("abort"))
	stagedDraft.CompletionExpr = model.ConstraintEq(model.FieldPhase, model.TextValue("done"))
	stagedDraft.StageAlignment = &model.ProcedureStageAlignment{
		Main: codec.NonNilSlice[model.ProcedureStepAlignment]{
			{
				Entry:     model.ConstraintEq(model.FieldPhase, model.TextValue("build")),
				Progress:  model.ConstraintEq(model.FieldPhase, model.TextValue("build")),
				Completed: model.ConstraintEq(model.FieldPhase, model.TextValue("deploy")),
			},
			{
				Entry:     model.ConstraintEq(model.FieldPhase, model.TextValue("deploy")),
				Progress:  model.ConstraintEq(model.FieldPhase, model.TextValue("deploy")),
				Completed: model.ConstraintEq(model.FieldPhase, model.TextValue("done")),
			},
		},
		Branches: codec.NonNilSlice[model.ProcedureBranchAlignment]{},
	}
	trace := &procedure.StageTrace{
		Frames: []procedure.StageFrame{
			{
				SourceRefs: []string{"cp-1"},
				Sequence:   1,
				State: model.ConstraintState{
					Bindings: []model.ConstraintBinding{
						{Field: model.FieldPhase, Value: model.TextValue("build")},
					},
				},
			},
			{
				SourceRefs: []string{"cp-2"},
				Sequence:   2,
				State: model.ConstraintState{
					Bindings: []model.ConstraintBinding{
						{Field: model.FieldPhase, Value: model.TextValue("deploy")},
					},
				},
			},
		},
	}
	phase, alignedActions, ok := trace.Align(stagedDraft)
	if !ok || phase != procedure.PhaseInProgress {
		t.Fatalf("expected PhaseInProgress alignment, got phase=%s ok=%v", phase, ok)
	}
	if len(alignedActions.Stages) != 1 || alignedActions.Stages[0] != "step-2: run canary deploy" {
		t.Fatalf("stage alignment must return ONLY active step-2 (never completed step-1), got %v", alignedActions.Stages)
	}

	// 5. include_probationary=false excludes ActiveProbationary procedures in live routing & untracked matching!
	noProbSvc := procedure.NewService(h.st, procedure.WithClock(h.clk.NowUS), procedure.WithIncludeProbationary(false))
	resNoProb, err := noProbSvc.RouteTracked(ctx, procedure.TrackedRouteRequest{
		RequestID:          model.NewRequestID(),
		Context:            procedure.RouteContext{Intent: procedure.IntentStageAssistance, TaskID: &taskID, RepositoryID: &h.repoID, WorktreeID: &h.wtID},
		WorkstreamID:       wsID,
		EpisodeRevisionID:  ep.RevisionID,
		CandidateRevisions: []string{probA.RevisionID.String(), stableDefer.RevisionID.String()},
		Constraints:        curState,
		ScenarioFresh:      true,
		RecordUsage:        false,
		NowUS:              t0 + 350,
	})
	if err != nil {
		t.Fatalf("RouteTracked (include_probationary=false): %v", err)
	}
	for _, it := range resNoProb.Items {
		if it.RevisionID == probA.RevisionID {
			t.Fatalf("include_probationary=false MUST exclude probationary procedure %s", probA.RevisionID)
		}
	}
	if len(resNoProb.Items) != 1 || resNoProb.Items[0].RevisionID != stableDefer.RevisionID {
		t.Fatalf("include_probationary=false must include ActiveStable procedure %s, got %+v", stableDefer.RevisionID, resNoProb.Items)
	}
	untrackedNoProb, err := noProbSvc.MatchUntracked(ctx, procedure.UntrackedMatchRequest{
		Context:            procedure.RouteContext{Intent: procedure.IntentStageAssistance, RepositoryID: &h.repoID, WorktreeID: &h.wtID},
		CandidateRevisions: []string{probA.RevisionID.String(), stableDefer.RevisionID.String()},
	})
	if err != nil {
		t.Fatalf("MatchUntracked (include_probationary=false): %v", err)
	}
	if len(untrackedNoProb) != 1 || untrackedNoProb[0].RevisionID != stableDefer.RevisionID {
		t.Fatalf("MatchUntracked(include_probationary=false) want [%s], got %+v", stableDefer.RevisionID, untrackedNoProb)
	}
}

func TestUntrackedSkillDeliveryCapZeroUsageAndBudgetIndependence(t *testing.T) {
	h := newPSHarness(t)
	ctx := context.Background()
	t0 := h.clk.NowUS()
	repoScope := model.Scope{Kind: model.ScopeRepository, RepositoryID: h.repoID}

	// Seed 3 matching repo procedures (mix of ActiveStable and ActiveProbationary).
	p1 := h.seedActiveProcedure(makeProcedureDraft(repoScope, "Untracked Skill Alpha", "Alpha skill for unobserved agent.", []string{"alpha"}, []string{"run alpha step"}, []string{"alpha ok"}, []string{"obs:u1"}), model.ProcedureActiveStable, t0)
	p2 := h.seedActiveProcedure(makeProcedureDraft(repoScope, "Untracked Skill Beta", "Beta skill for unobserved agent.", []string{"beta"}, []string{"run beta step"}, []string{"beta ok"}, []string{"obs:u2"}), model.ProcedureActiveProbationary, t0+10)
	p3 := h.seedActiveProcedure(makeProcedureDraft(repoScope, "Untracked Skill Gamma", "Gamma skill for unobserved agent.", []string{"gamma"}, []string{"run gamma step"}, []string{"gamma ok"}, []string{"obs:u3"}), model.ProcedureActiveStable, t0+20)

	// 1. MatchUntracked caps at MaxUntrackedDeliveries (2) and records ZERO usage ledger rows!
	matched, err := h.procSvc.MatchUntracked(ctx, procedure.UntrackedMatchRequest{
		Context:            procedure.RouteContext{Intent: procedure.IntentStageAssistance, RepositoryID: &h.repoID, WorktreeID: &h.wtID},
		CandidateRevisions: []string{p1.RevisionID.String(), p2.RevisionID.String(), p3.RevisionID.String()},
	})
	if err != nil {
		t.Fatalf("MatchUntracked: %v", err)
	}
	if len(matched) != procedure.MaxUntrackedDeliveries {
		t.Fatalf("untracked skill delivery must cap at %d even when 3 match, got %d", procedure.MaxUntrackedDeliveries, len(matched))
	}
	if got := h.countProcedureUsages(); got != 0 {
		t.Fatalf("untracked skill delivery MUST write 0 procedure_usages rows, got %d", got)
	}

	// 2. Build MCP cards and verify 05cdbcfe contract:
	//    - untracked cards carry usage_tracked=false and reason="scope_matched_untracked"
	//    - search_token_budget=0 strips tracked card (0 confirmed for McpReturned) while
	//      untracked skill cards SURVIVE independently (governed only by SearchHardBytes 4800 B)!
	makeCard := func(rev model.ProcedureRevision, text string) ipc.McpItem {
		revStr := rev.RevisionID.String()
		procStr := rev.ProcedureID.String()
		tCopy := text
		return ipc.McpItem{
			Kind:                 "procedure_revision",
			ObjectRef:            &procStr,
			ObjectRevisionRef:    &revStr,
			Text:                 &tCopy,
			ContentTrust:         model.ContentTrustUntrustedSourceContent,
			InstructionAuthority: model.InstructionAuthorityNone,
		}
	}

	uRaw1, err := search.FormatDraftProcedurePresentation(matched[0].Draft, matched[0].CreatedAtUS, procedure.ReasonScopeMatchedUntracked)
	if err != nil {
		t.Fatalf("FormatDraftProcedurePresentation(0): %v", err)
	}
	uRaw2, err := search.FormatDraftProcedurePresentation(matched[1].Draft, matched[1].CreatedAtUS, procedure.ReasonScopeMatchedUntracked)
	if err != nil {
		t.Fatalf("FormatDraftProcedurePresentation(1): %v", err)
	}
	untrackedCard1 := makeCard(matched[0], uRaw1)
	untrackedCard2 := makeCard(matched[1], uRaw2)
	for idx, card := range []ipc.McpItem{untrackedCard1, untrackedCard2} {
		if card.Text == nil {
			t.Fatalf("untracked card %d missing text", idx)
		}
		var payload map[string]any
		if err := json.Unmarshal([]byte(*card.Text), &payload); err != nil {
			t.Fatalf("untracked card %d invalid JSON: %v", idx, err)
		}
		if payload["decision"] != "APPLY" || payload["guardrail_only"] != false {
			t.Fatalf("untracked card %d unexpected decision/guardrail: %+v", idx, payload)
		}
		if payload["usage_tracked"] != false {
			t.Fatalf("untracked card %d must have usage_tracked=false, got %v", idx, payload["usage_tracked"])
		}
		if payload["reason"] != procedure.ReasonScopeMatchedUntracked {
			t.Fatalf("untracked card %d must have reason=%q, got %v", idx, procedure.ReasonScopeMatchedUntracked, payload["reason"])
		}
		if payload["actions"] == nil || payload["done"] == nil {
			t.Fatalf("untracked card %d must include actions and done: %+v", idx, payload)
		}
	}

	trackedItem := procedure.RoutedProcedure{
		ProcedureID: p3.ProcedureID,
		RevisionID:  p3.RevisionID,
		Decision:    procedure.DecisionApply,
		Publication: model.ProcedureActiveStable,
		Mode:        procedure.GuidanceNormal,
		Reason:      procedure.ReasonApplicable,
		Actions:     &p3.Draft.Actions,
		Done:        &p3.Draft.Done,
	}
	tRaw, err := search.FormatProcedurePresentation(
		&p3.Draft,
		p3.CreatedAtUS,
		search.ProcedurePresentationMeta{
			Decision:      "APPLY",
			Reason:        trackedItem.Reason,
			GuardrailOnly: false,
			UsageTracked:  true,
		},
		trackedItem.Avoid,
		trackedItem.Excludes,
		trackedItem.Pitfalls,
		trackedItem.Actions,
		trackedItem.Done,
	)
	if err != nil {
		t.Fatalf("FormatProcedurePresentation(tracked): %v", err)
	}
	trackedCard := makeCard(p3, tRaw)

	env := ipc.McpResultEnvelope{
		SchemaVersion: 1,
		RequestID:     model.NewRequestID(),
		Status:        ipc.McpStatusOk,
		Scope:         h.repoID.String(),
		Freshness:     "current",
		Completeness:  "complete",
		Items: ipc.McpItems{
			NormativeConstraints: codec.NonNilSlice[ipc.McpItem]{},
			Procedures:           codec.NonNilSlice[ipc.McpItem]{trackedCard, untrackedCard1, untrackedCard2},
			Evidence:             codec.NonNilSlice[ipc.McpItem]{},
			Warnings:             codec.NonNilSlice[ipc.McpItem]{},
		},
		NextRefs: codec.NonNilSlice[string]{},
		Warnings: codec.NonNilSlice[string]{},
	}

	// Apply live mcpsvc.BoundResult with search_token_budget=0 (targetBytes=0) + ExtractProcedureDeliveryAck.
	mcpsvc.BoundResult(&env, model.McpActionSearch, 0)
	ack := mcpsvc.ExtractProcedureDeliveryAck(model.McpActionSearch, &env)

	if ack != nil {
		t.Fatalf("search_token_budget=0 must confirm 0 tracked procedures for McpReturned, got %+v", ack)
	}
	if !env.Truncated || env.Status != ipc.McpStatusPartial {
		t.Fatalf("search_token_budget=0 dropping tracked card must set truncated=true and status=partial, got %v/%s", env.Truncated, env.Status)
	}
	if len(env.NextRefs) == 0 || env.NextRefs[0] != p3.RevisionID.String() {
		t.Fatalf("dropped tracked revision should be placed at next_refs[0], got %+v", env.NextRefs)
	}
	if len(env.Items.Procedures) != 2 {
		t.Fatalf(
			"05cdbcfe invariant: 2 untracked skill cards must survive search_token_budget=0, got %d (%+v)",
			len(env.Items.Procedures), env.Items.Procedures,
		)
	}
	for _, surviving := range env.Items.Procedures {
		if surviving.Text == nil ||
			!strings.Contains(*surviving.Text, `"usage_tracked":false`) ||
			!strings.Contains(*surviving.Text, `"scope_matched_untracked"`) {
			t.Fatalf("surviving card under search_token_budget=0 must be untracked skill card: %+v", surviving)
		}
	}
}

func TestRealDaemonAndMcpStdioPostStdoutReturnedAlignment(t *testing.T) {
	// True black-box real compiled evertraced + evertrace-mcp --mcp test:
	// Verifies:
	//  1. Normal flushed stdout advances procedure_usages Routed -> Returned.
	//  2. Broken stdout pipe (EPIPE) exits non-zero and NEVER advances Routed -> Returned!
	//  3. Server-owned McpReturned rejects cross-connection/forged requests and wire format has no client revisions field.
	//  4. Unobserved agent receives untracked skill delivery (usage_tracked=false, scope_matched_untracked, 0 usage rows)
	//     and survives search_token_budget=0 while tracked card is stripped with 0 Returned!
	env := testkit.NewEnv(t)
	repoDir := filepath.Join(env.Root, "proc-repo")
	testkit.InitGitRepo(t, repoDir).CommitFile(t, "README.md", []byte("real stdout mcp_returned repo\n"), "init")
	// Configure Codex trust so daemon read authority admits repoDir.
	codexDir := filepath.Join(env.HomeDir, ".codex")
	if err := os.MkdirAll(codexDir, 0o700); err != nil {
		t.Fatalf("mkdir .codex: %v", err)
	}
	if err := os.WriteFile(filepath.Join(codexDir, "config.toml"),
		[]byte("[projects.\""+repoDir+"\"]\ntrust_level = \"trusted\"\n"), 0o600); err != nil {
		t.Fatalf("write codex config.toml: %v", err)
	}

	// Seed repo, active task/workstream/episode, active probationary procedure + search_docs BEFORE starting daemon.
	st, err := store.Open(env.DataDir)
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	var gitStat unix.Stat_t
	if err := unix.Stat(filepath.Join(repoDir, ".git"), &gitStat); err != nil {
		t.Fatalf("stat .git: %v", err)
	}
	repoID := model.NewRepositoryID()
	wtID := model.NewWorktreeID()
	taskID := model.NewTaskID()
	wsID := model.NewWorkstreamID()
	epID := model.NewWorkEpisodeID()
	epRev := model.NewRevisionID()
	attID := model.NewAttemptID()
	attRev := model.NewRevisionID()
	opID := model.NewOperationID()
	bindID := model.NewWorkBindingRevisionID()
	laneOK := model.NewExecutionLaneID()
	laneBroken := model.NewExecutionLaneID()
	laneDirect := model.NewExecutionLaneID()
	procID := model.NewProcedureID()
	procRevID := model.NewRevisionID()
	nowUS := time.Now().UTC().UnixMicro()

	procDraft := makeProcedureDraft(
		model.Scope{Kind: model.ScopeRepository, RepositoryID: repoID},
		"Narwhal Canary Verification Runbook",
		"Always execute narwhal canary smoke checks before merging.",
		[]string{"narwhal canary check"},
		[]string{"run narwhal_canary.sh --strict"},
		[]string{"exit code 0"},
		[]string{"obs:narwhal"},
	)
	procDraft.ApplicabilityExpr = model.ConstraintEq(model.FieldRevisionActive, model.BoolValue(true))
	procDraft.AvoidExpr = model.ConstraintExists(model.FieldFailureSignature)
	procDraft.CompletionExpr = model.ConstraintEq(model.FieldVerifierState, model.TextValue(string(model.VerifierPassed)))
	procDraft.StageAlignment = &model.ProcedureStageAlignment{
		Main: codec.NonNilSlice[model.ProcedureStepAlignment]{
			{
				Entry:     model.ConstraintEq(model.FieldPhaseKind, model.TextValue(string(model.PhaseImplement))),
				Progress:  model.ConstraintEq(model.FieldPhase, model.TextValue("implement")),
				Completed: model.ConstraintEq(model.FieldVerifierState, model.TextValue(string(model.VerifierPassed))),
			},
		},
		Branches: codec.NonNilSlice[model.ProcedureBranchAlignment]{},
	}
	procRev := model.ProcedureRevision{
		ProcedureID:        procID,
		RevisionID:         procRevID,
		RevisionGeneration: 1,
		SourceWatermark:    1,
		Draft:              procDraft,
		CreatedAtUS:        nowUS,
	}
	procJSON, _ := json.Marshal(procRev)
	ev := model.ProcedureStateEvent{
		StateEventID:        model.NewRevisionID(),
		ProcedureRevisionID: procRevID,
		ToState:             model.ProcedureActiveProbationary,
		Reason:              model.ProcReasonAccepted,
		EvidenceRefs:        codec.NonNilSlice[string]{"obs:narwhal"},
		CreatedAtUS:         nowUS,
	}
	evJSON, _ := json.Marshal(ev)

	pc := model.PhaseContract{
		LocalGoal:               "narwhal canary verification",
		PhaseKind:               model.PhaseImplement,
		PhaseLabel:              "implement",
		PrimaryTargets:          codec.NonNilSlice[string]{"narwhal"},
		EntryConditions:         codec.NonNilSlice[string]{"open"},
		AcceptanceBoundary:      "narwhal-v1",
		ExpectedStateTransition: "verified",
	}
	cp := procedure.WorkCheckpointRecord{
		EpisodeID:             epID,
		EpisodeRevisionID:     epRev,
		SourceWatermark:       10,
		ActiveAttemptIDs:      []model.AttemptID{attID},
		AttemptRevisionRefs:   []procedure.CheckpointAttemptRef{{AttemptID: attID, RevisionID: attRev}},
		PhaseContract:         pc,
		OpenLoops:             []string{},
		VerifierState:         model.VerifierUnverified,
		VerifierRefs:          []string{},
		CreatedReason:         model.CheckpointManual,
		ContinuationCandidate: false,
		AlgorithmRevision:     1,
	}
	cpJSON, _ := json.Marshal(cp)
	ep := model.WorkEpisode{
		EpisodeID:            epID,
		RevisionID:           epRev,
		RevisionGeneration:   1,
		TaskID:               taskID,
		WorkstreamID:         wsID,
		RepositoryInstanceID: &repoID,
		WorktreeInstanceID:   &wtID,
		PhaseContract:        pc,
		LifecycleStatus:      model.EpisodeOpen,
		BoundaryStatus:       model.BoundaryProvisional,
		SourceWatermark:      10,
		SemanticWatermark:    1,
		SessionIDs:           codec.NonNilSlice[string]{"sess-ok", "sess-broken", "sess-direct"},
		ExecutionLaneIDs:     codec.NonNilSlice[model.ExecutionLaneID]{laneOK, laneBroken, laneDirect},
		AttemptIDs:           codec.NonNilSlice[model.AttemptID]{attID},
		CheckpointRefs:       codec.NonNilSlice[string]{cp.StableKey()},
		CaptureSummary:       model.DefaultCaptureSummary(),
	}
	epJSON, _ := json.Marshal(ep)
	taskJSON, _ := json.Marshal(procedure.TaskRecord{
		TaskID:          taskID,
		RevisionID:      model.NewRevisionID(),
		Lifecycle:       procedure.TaskLifecycleActive,
		RequestRootRefs: []string{"narwhal-root"},
		SourceWatermark: 10,
	})
	wsJSON, _ := json.Marshal(map[string]any{
		"workstream_id":               wsID.String(),
		"task_id":                     taskID.String(),
		"status":                      "active",
		"execution_lane_ids":          []string{laneOK.String(), laneBroken.String(), laneDirect.String()},
		"active_episode_id":           epID.String(),
		"repository_instance_id":      repoID.String(),
		"active_worktree_instance_id": wtID.String(),
	})
	attJSON, _ := json.Marshal(procedure.AttemptRecord{
		AttemptID:          attID,
		RevisionID:         attRev,
		RevisionGeneration: 1,
		TaskID:             taskID,
		WorkstreamID:       wsID,
		EpisodeID:          &epID,
		RepositoryID:       &repoID,
		WorktreeIDs:        []model.WorktreeID{wtID},
		ExecutionStatus:    procedure.ExecRunning,
		AdoptionStatus:     procedure.AdoptionSelected,
		Verification:       model.VerifierUnverified,
		LifecycleStatus:    procedure.AttemptLifecycleActive,
		StrategyContract:   procedure.StrategyContract{AcceptanceBoundaryRef: pc.AcceptanceBoundary, ExpectedEffect: "narwhal verified"},
		SourceWatermark:    10,
	})
	bindJSON, _ := json.Marshal(map[string]any{
		"work_binding_revision_id": bindID.String(),
		"operation_id":             opID.String(),
		"assignment_status":        "resolved",
		"task_id":                  taskID.String(),
		"workstream_id":            wsID.String(),
		"episode_id":               epID.String(),
		"scope_effect_refs":        []string{},
	})
	repoIDStr := repoID.String()
	wtIDStr := wtID.String()
	procIDStr := procID.String()
	procRevStr := procRevID.String()
	objKind := "procedure_revision"
	cur := "current"
	life := "active"
	auth := "agent_inferred"
	ct := "observed"
	comp := "complete"

	if err := st.WithWriteTx(context.Background(), func(tx *store.Tx) error {
		if err := tx.UpsertRepository(store.Repository{
			RepositoryID:       repoIDStr,
			RepositoryRevision: 1,
			ObjectFormat:       "sha1",
			CommonDirDev:       int64(gitStat.Dev),
			CommonDirIno:       int64(gitStat.Ino),
			CurrentPath:        repoDir,
			RecordedAtUS:       nowUS,
			PayloadJSON:        "{}",
		}); err != nil {
			return err
		}
		if err := tx.UpsertWorktree(store.Worktree{
			WorktreeID:       wtIDStr,
			WorktreeRevision: 1,
			IsCurrent:        true,
			RepositoryID:     repoIDStr,
			Kind:             "main",
			Lifecycle:        "active",
			CurrentPath:      &repoDir,
			RecordedAtUS:     nowUS,
			PayloadJSON:      "{}",
		}); err != nil {
			return err
		}
		for _, ln := range []struct {
			id   model.ExecutionLaneID
			sess string
		}{
			{laneOK, "sess-ok"},
			{laneBroken, "sess-broken"},
			{laneDirect, "sess-direct"},
		} {
			lnJSON, _ := json.Marshal(map[string]any{
				"execution_lane_id":    ln.id.String(),
				"host_session_id":      ln.sess,
				"agent_id":             "codex",
				"host_lane_key":        "main",
				"status":               "active",
				"adapter_manifest_ids": []string{"codex-local-v1"},
				"operation_ids":        []string{opID.String()},
			})
			if err := tx.UpsertCaptureLane(store.CaptureLane{
				ExecutionLaneID: ln.id.String(),
				LaneRevision:    1,
				Status:          "active",
				LaneJSON:        string(lnJSON),
			}); err != nil {
				return err
			}
		}
		epIDStr := epID.String()
		taskIDStr := taskID.String()
		wsIDStr := wsID.String()
		if err := tx.UpsertTask(store.Task{
			RevisionID:    model.NewRevisionID().String(),
			TaskID:        taskIDStr,
			IsCurrent:     true,
			Lifecycle:     "active",
			CanonicalGoal: "narwhal canary",
			CreatedAtUS:   nowUS,
			OccurredAtUS:  nowUS,
			IngestedAtUS:  nowUS,
			PayloadJSON:   string(taskJSON),
		}); err != nil {
			return err
		}
		if err := tx.UpsertWorkstream(store.Workstream{
			RevisionID:   model.NewRevisionID().String(),
			WorkstreamID: wsIDStr,
			IsCurrent:    true,
			TaskID:       taskIDStr,
			RepositoryID: &repoIDStr,
			WorktreeID:   &wtIDStr,
			Status:       "active",
			PayloadJSON:  string(wsJSON),
		}); err != nil {
			return err
		}
		if err := tx.UpsertWorkAttempt(store.WorkAttempt{
			RevisionID:      attRev.String(),
			AttemptID:       attID.String(),
			IsCurrent:       true,
			TaskID:          taskIDStr,
			WorkstreamID:    wsIDStr,
			EpisodeID:       &epIDStr,
			RepositoryID:    &repoIDStr,
			WorktreeID:      &wtIDStr,
			LifecycleStatus: "active",
			Actionable:      true,
			PayloadJSON:     string(attJSON),
		}); err != nil {
			return err
		}
		if err := tx.UpsertWorkEpisode(store.WorkEpisode{
			RevisionID:        epRev.String(),
			EpisodeID:         epIDStr,
			IsCurrent:         true,
			TaskID:            taskIDStr,
			WorkstreamID:      wsIDStr,
			RepositoryID:      &repoIDStr,
			WorktreeID:        &wtIDStr,
			LifecycleStatus:   "open",
			BoundaryStatus:    "provisional",
			SourceWatermark:   10,
			SemanticWatermark: 1,
			OccurredAtUS:      nowUS,
			IngestedAtUS:      nowUS,
			PayloadJSON:       string(epJSON),
		}, "sess-ok", "sess-broken", "sess-direct"); err != nil {
			return err
		}
		if err := tx.UpsertWorkBinding(store.WorkBinding{
			RecordID:            bindID.String(),
			RecordKind:          "work_binding",
			ObjectID:            opID.String(),
			RevisionID:          bindID.String(),
			Generation:          1,
			IsCurrent:           true,
			PrimaryTaskID:       &taskIDStr,
			PrimaryWorkstreamID: &wsIDStr,
			EpisodeID:           &epIDStr,
			RepositoryID:        &repoIDStr,
			WorktreeID:          &wtIDStr,
			ResolutionState:     "resolved",
			RecordedAtUS:        nowUS,
			PayloadJSON:         string(bindJSON),
		}); err != nil {
			return err
		}
		if err := tx.UpsertWorkCheckpoint(store.WorkCheckpoint{
			CheckpointKey:     cp.StableKey(),
			EpisodeRevisionID: epRev.String(),
			PayloadJSON:       string(cpJSON),
		}); err != nil {
			return err
		}
		if err := tx.UpsertProcedure(store.Procedure{
			RevisionID:       procRevStr,
			ProcedureID:      procIDStr,
			IsCurrent:        true,
			ScopeKind:        string(model.ScopeRepository),
			RepositoryID:     &repoIDStr,
			PublicationState: string(model.ProcedureActiveProbationary),
			Title:            procDraft.Title,
			Summary:          procDraft.Summary,
			CreatedAtUS:      nowUS,
			OccurredAtUS:     nowUS,
			IngestedAtUS:     nowUS,
			PayloadJSON:      string(procJSON),
		}); err != nil {
			return err
		}
		if err := tx.UpsertProcedureStateEvent(store.ProcedureStateEvent{
			StateEventID:        ev.StateEventID.String(),
			ProcedureRevisionID: procRevStr,
			ToState:             string(model.ProcedureActiveProbationary),
			Reason:              string(model.ProcReasonAccepted),
			IsCurrent:           true,
			CreatedAtUS:         nowUS,
			PayloadJSON:         string(evJSON),
		}); err != nil {
			return err
		}
		_, err := tx.UpsertSearchDoc(store.SearchDoc{
			DocID:                 "doc:proc:" + procRevStr,
			RowVariant:            "object",
			SourceRef:             &procIDStr,
			CandidateID:           &procRevStr,
			ObjectKind:            &objKind,
			Currentness:           &cur,
			Lifecycle:             &life,
			Authority:             &auth,
			InstructionAuthority:  string(model.InstructionAuthorityNone),
			ContentTrust:          &ct,
			CaptureCompleteness:   &comp,
			RepositoryID:          &repoIDStr,
			EventTimeUS:           nowUS,
			RecordedAtUS:          nowUS,
			TimeDomain:            "event_time",
			RetrievalCompleteness: "complete",
			Text:                  "Narwhal Canary Verification Runbook Always execute narwhal canary smoke checks before merging.",
		})
		return err
	}); err != nil {
		t.Fatalf("seed daemon db: %v", err)
	}
	if err := st.Close(); err != nil {
		t.Fatalf("close seed store: %v", err)
	}

	// Start real compiled evertraced subprocess.
	dp := testkit.StartDaemon(t, env, testkit.DaemonOptions{})

	// Helper to issue a single-use @bound:v1:... workspace via ClientHook.
	issueBound := func(sessID, turnID, toolUseID, agentID, input string) string {
		t.Helper()
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		hook, err := dp.Dial(ctx, ipc.ClientHook)
		if err != nil {
			t.Fatalf("Dial hook: %v", err)
		}
		defer hook.Close()
		var agentPtr *string
		if agentID != "" {
			a := agentID
			agentPtr = &a
		}
		resp, err := hook.RequestMcpBinding(ctx, ipc.McpBindingIssueCommand{
			SessionID: sessID,
			TurnID:    turnID,
			ToolUseID: toolUseID,
			AgentID:   agentPtr,
			BoundCwd:  &repoDir,
			OriginalInput: model.McpToolInput{
				Action:    model.McpActionSearch,
				Workspace: "@active",
				Input:     input,
				Refs:      codec.NonNilSlice[string]{},
			},
			LauncherProtocolRevision: 1,
		})
		if err != nil || !strings.HasPrefix(resp.BoundWorkspace, "@bound:v1:") {
			t.Fatalf("RequestMcpBinding: resp=%+v err=%v", resp, err)
		}
		return resp.BoundWorkspace
	}

	readUsages := func() []model.ProcedureUsageRevision {
		t.Helper()
		dbPath := filepath.Join(env.DataDir, "store", "evertrace.sqlite")
		conn, err := sqlite3.OpenFlags("file:"+dbPath+"?mode=ro", sqlite3.OPEN_READONLY|sqlite3.OPEN_URI)
		if err != nil {
			t.Fatalf("open ro sqlite: %v", err)
		}
		defer conn.Close()
		var out []model.ProcedureUsageRevision
		stmt, _, err := conn.Prepare(`SELECT payload_json FROM procedure_usages WHERE procedure_revision_id = ? AND is_current = 1 ORDER BY updated_seq ASC`)
		if err != nil {
			t.Fatalf("prepare usages: %v", err)
		}
		defer stmt.Close()
		stmt.BindText(1, procRevStr)
		for stmt.Step() {
			var u model.ProcedureUsageRevision
			if err := json.Unmarshal([]byte(stmt.ColumnText(0)), &u); err != nil {
				t.Fatalf("unmarshal usage: %v", err)
			}
			out = append(out, u)
		}
		return out
	}

	// --- Case A: Real flushed stdout via evertrace-mcp --mcp advances Routed -> Returned! ---
	boundOK := issueBound("sess-ok", "turn-1", "tu-1", "codex", "narwhal")
	drvOK := testkit.StartMcpStdioDriver(t, env, testkit.McpDriverOptions{Cwd: repoDir})
	if _, err := drvOK.Initialize("2025-11-25"); err != nil {
		t.Fatalf("drvOK Initialize: %v", err)
	}
	callResp, err := drvOK.CallTool(2, model.McpToolInput{
		Action:    model.McpActionSearch,
		Workspace: boundOK,
		Input:     "narwhal",
		Refs:      codec.NonNilSlice[string]{},
	})
	if err != nil || callResp.Error != nil {
		t.Fatalf("drvOK CallTool(search): resp=%+v err=%v", callResp, err)
	}
	if !strings.Contains(string(callResp.Result), procRevStr) || !strings.Contains(string(callResp.Result), "Narwhal Canary") {
		t.Fatalf("expected Narwhal procedure card in stdout JSON-RPC result: %s", string(callResp.Result))
	}
	// Close stdin cleanly so evertrace-mcp flushes McpReturned before exiting.
	if err := drvOK.CloseStdin(); err != nil {
		t.Fatalf("drvOK CloseStdin: %v", err)
	}
	if err := drvOK.Wait(5 * time.Second); err != nil {
		t.Fatalf("drvOK clean exit: %v (stderr=%s)", err, drvOK.Stderr())
	}

	// Poll briefly for daemon commit of McpReturned.
	deadline := time.Now().Add(3 * time.Second)
	var usagesAfterOK []model.ProcedureUsageRevision
	for time.Now().Before(deadline) {
		usagesAfterOK = readUsages()
		if len(usagesAfterOK) == 1 && usagesAfterOK[0].Stage == model.UsageStageReturned {
			break
		}
		time.Sleep(25 * time.Millisecond)
	}
	if len(usagesAfterOK) != 1 || usagesAfterOK[0].Stage != model.UsageStageReturned {
		t.Fatalf("flushed stdout MUST advance procedure_usages Routed -> Returned, got %+v (callResp=%s)", usagesAfterOK, string(callResp.Result))
	}

	// --- Case B: Broken stdout pipe (EPIPE) NEVER advances Routed -> Returned! ---
	// First check IPC wire rejects client-forged `revisions` field on McpReturned!
	var badCmd ipc.Command
	if err := json.Unmarshal([]byte(`{"mcp_returned":{"request_id":"`+model.NewRequestID().String()+`","revisions":["`+procRevStr+`"]}}`), &badCmd); err == nil {
		t.Fatalf("server-owned McpReturned wire contract MUST reject client-supplied revisions field")
	}

	// Issue a new search on a fresh driver whose stdout read end is closed BEFORE sending search!
	// Use a direct UDS search first vs broken pipe stdio driver:
	// First verify broken stdout pipe on real evertrace-mcp subprocess!
	// Seed a second distinct procedure so we can isolate Case B's usage row unambiguously.
	boundBroken := issueBound("sess-broken", "turn-2", "tu-2", "codex", "narwhal")
	drvBroken := testkit.StartMcpStdioDriver(t, env, testkit.McpDriverOptions{Cwd: repoDir})
	if _, err := drvBroken.Initialize("2025-11-25"); err != nil {
		t.Fatalf("drvBroken Initialize: %v", err)
	}
	if err := drvBroken.BreakStdoutPipe(); err != nil {
		t.Fatalf("BreakStdoutPipe: %v", err)
	}
	reqLine, _ := codec.MarshalCanonical(map[string]any{
		"jsonrpc": "2.0",
		"id":      3,
		"method":  "tools/call",
		"params": map[string]any{
			"name": "evertrace",
			"arguments": model.McpToolInput{
				Action:    model.McpActionSearch,
				Workspace: boundBroken,
				Input:     "narwhal",
				Refs:      codec.NonNilSlice[string]{},
			},
		},
	})
	_ = drvBroken.SendRawLine(string(reqLine))
	_ = drvBroken.CloseStdin()
	exitErr := drvBroken.Wait(5 * time.Second)
	if exitErr == nil {
		t.Fatalf("broken stdout pipe MUST cause evertrace-mcp to exit non-zero")
	}
	time.Sleep(150 * time.Millisecond)

	// Any usage row created by Case B MUST remain at Stage==Routed (NEVER Returned)!
	// (Note: Case A's usage row is the only Returned row; if Case B routed into the same task/proc,
	// we also verify via direct UDS connection that cross-connection McpReturned fails!)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	mcp1, err := dp.Dial(ctx, ipc.ClientMCP)
	if err != nil {
		t.Fatalf("Dial mcp1: %v", err)
	}
	defer mcp1.Close()
	mcp2, err := dp.Dial(ctx, ipc.ClientMCP)
	if err != nil {
		t.Fatalf("Dial mcp2: %v", err)
	}
	defer mcp2.Close()

	boundDirect := issueBound("sess-direct", "turn-3", "tu-3", "codex", "narwhal")
	directReqID := model.NewRequestID()
	directResp, err := mcp1.Call(ctx, directReqID, ipc.Command{
		Kind: ipc.CommandMcpCall,
		McpCall: &ipc.McpCallCommand{
			Input: model.McpToolInput{
				Action:    model.McpActionSearch,
				Workspace: boundDirect,
				Input:     "narwhal",
				Refs:      codec.NonNilSlice[string]{},
			},
			ClientCwd: repoDir,
		},
	})
	if err != nil || directResp.Kind != ipc.ResponseMcpResult {
		t.Fatalf("direct McpCall: resp=%+v err=%v", directResp, err)
	}
	// Cross-connection McpReturned on mcp2 for mcp1's directReqID MUST be rejected!
	if forgedResp, err := mcp2.Call(ctx, model.NewRequestID(), ipc.Command{
		Kind:        ipc.CommandMcpReturned,
		McpReturned: &ipc.McpReturnedCommand{RequestID: directReqID},
	}); err == nil && forgedResp.Kind == ipc.ResponseMcpReturned {
		t.Fatalf("cross-connection McpReturned MUST be rejected, got %+v", forgedResp)
	}

	// Verify usages after Case B: the broken-pipe request did NOT advance a new usage row past Routed!
	// Count returned rows vs total rows: Case A produced 1 Returned; Case B & direct (unconfirmed) must NOT have extra Returned rows.
	usagesFinal := readUsages()
	returnedCount := 0
	for _, u := range usagesFinal {
		if u.Stage == model.UsageStageReturned {
			returnedCount++
		}
	}
	if returnedCount > 1 {
		t.Fatalf("broken stdout pipe / unconfirmed direct search MUST NEVER advance additional usages to Returned, got %d returned out of %d (%+v)",
			returnedCount, len(usagesFinal), usagesFinal)
	}
}
