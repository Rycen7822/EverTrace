package procedure_test

import (
	"context"
	"sync"
	"testing"

	"evertrace/internal/codec"
	"evertrace/internal/model"
	"evertrace/internal/procedure"
)

func TestServiceLiveConfigUpdateAndConcurrency(t *testing.T) {
	ctx := context.Background()
	f := newFixture(t)

	rev := makeRev(model.RepositoryScope(f.repoID), "hot-reloadable probationary skill", f.nowUS)
	rev.Draft.StageAlignment = &model.ProcedureStageAlignment{
		Main: codec.NonNilSlice[model.ProcedureStepAlignment]{
			alignStep("one", "two"),
			alignStep("two", "done"),
		},
		Branches: codec.NonNilSlice[model.ProcedureBranchAlignment]{},
	}
	f.seedProcedure(rev, model.ProcedureActiveProbationary)

	// 1. Default startup config includes probationary procedures and threshold 3.
	if !f.svc.LiveIncludeProbationary() || f.svc.LiveStableMinOutcomeSupported() != 3 {
		t.Fatalf(
			"unexpected startup live config: includeProb=%v threshold=%d",
			f.svc.LiveIncludeProbationary(),
			f.svc.LiveStableMinOutcomeSupported(),
		)
	}

	taskID, wsID, ep, _ := f.seedTaskWorkstreamEpisode(nil, nil, []string{"root:live:0"})
	curState := model.ConstraintState{
		Bindings: []model.ConstraintBinding{
			{Field: model.FieldPhaseKind, Value: model.TextValue(string(model.PhaseImplement))},
			{Field: model.FieldRevisionActive, Value: model.BoolValue(true)},
			{Field: model.FieldPhase, Value: model.TextValue("one")},
		},
	}
	routeReq := procedure.TrackedRouteRequest{
		Context: procedure.RouteContext{
			Intent:       procedure.IntentStageAssistance,
			TaskID:       &taskID,
			RepositoryID: &f.repoID,
			WorktreeID:   &f.wtID,
		},
		WorkstreamID:       wsID,
		EpisodeRevisionID:  ep.RevisionID,
		CandidateRevisions: []string{rev.RevisionID.String()},
		Constraints:        curState,
		ScenarioFresh:      true,
		NowUS:              f.nowUS,
	}
	untrackedReq := procedure.UntrackedMatchRequest{
		Context: procedure.RouteContext{
			Intent:       procedure.IntentStageAssistance,
			RepositoryID: &f.repoID,
			WorktreeID:   &f.wtID,
		},
		CandidateRevisions: []string{rev.RevisionID.String()},
	}
	authRevs := map[string]struct{}{rev.RevisionID.String(): {}}
	digestRefs := map[string]struct{}{rev.Draft.EvidenceRefs[0]: {}}

	// 2. Disable include_probationary via UpdateLiveConfig -> filtered out everywhere.
	f.svc.UpdateLiveConfig(false, 4)
	if f.svc.LiveIncludeProbationary() || f.svc.LiveStableMinOutcomeSupported() != 4 {
		t.Fatalf(
			"post-update live config = (%v, %d), want (false, 4)",
			f.svc.LiveIncludeProbationary(),
			f.svc.LiveStableMinOutcomeSupported(),
		)
	}
	if res, err := f.svc.RouteTracked(ctx, routeReq); err != nil || len(res.Items) != 0 {
		t.Fatalf("RouteTracked with include_probationary=false: err=%v items=%d", err, len(res.Items))
	}
	if got, err := f.svc.MatchUntracked(ctx, untrackedReq); err != nil || len(got) != 0 {
		t.Fatalf("MatchUntracked with include_probationary=false: err=%v len=%d", err, len(got))
	}
	if bridged := f.svc.BridgeFromDigests(ctx, authRevs, digestRefs, 4); len(bridged) != 0 {
		t.Fatalf("BridgeFromDigests with include_probationary=false: got %v", bridged)
	}

	// Out-of-range threshold must preserve previous valid threshold (4).
	f.svc.UpdateLiveConfig(true, 1)
	if !f.svc.LiveIncludeProbationary() || f.svc.LiveStableMinOutcomeSupported() != 4 {
		t.Fatalf(
			"invalid threshold should preserve 4: got (%v, %d)",
			f.svc.LiveIncludeProbationary(),
			f.svc.LiveStableMinOutcomeSupported(),
		)
	}

	// 3. Re-enabled include_probationary immediately restores visibility everywhere.
	if res, err := f.svc.RouteTracked(ctx, routeReq); err != nil || len(res.Items) != 1 {
		t.Fatalf("RouteTracked re-enabled: err=%v items=%d", err, len(res.Items))
	}
	if got, err := f.svc.MatchUntracked(ctx, untrackedReq); err != nil || len(got) != 1 {
		t.Fatalf("MatchUntracked re-enabled: err=%v len=%d", err, len(got))
	}
	if bridged := f.svc.BridgeFromDigests(ctx, authRevs, digestRefs, 4); len(bridged) != 1 {
		t.Fatalf("BridgeFromDigests re-enabled: got %v", bridged)
	}

	// 4. Live stable_min_outcome_supported=4 gates inline promotion in AdvanceUsage:
	// 3 independent root tasks must NOT promote; the 4th MUST promote to ActiveStable.
	for i := 1; i <= 4; i++ {
		f.nowUS += 1000
		tid, wid, epI, _ := f.seedTaskWorkstreamEpisode(nil, nil, []string{"root:promo:" + string(rune('0'+i))})
		adv, _, _ := f.routeConfirmAndCompleteUsage(rev, tid, wid, epI, true)
		if i < 4 && adv.PromotionEvent != nil {
			t.Fatalf("task %d promoted early under live threshold=4: %+v", i, adv.PromotionEvent)
		}
		if i == 4 && (adv.PromotionEvent == nil || adv.PromotionEvent.ToState != model.ProcedureActiveStable) {
			t.Fatalf("task 4 did not promote under live threshold=4: %+v", adv.PromotionEvent)
		}
	}

	// 5. Concurrent UpdateLiveConfig + reads must be -race clean.
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		for i := 0; i < 60; i++ {
			f.svc.UpdateLiveConfig(i%2 == 0, uint32(3+(i%5)))
		}
	}()
	go func() {
		defer wg.Done()
		for i := 0; i < 40; i++ {
			_, _ = f.svc.MatchUntracked(ctx, untrackedReq)
			_ = f.svc.BridgeFromDigests(ctx, authRevs, digestRefs, 2)
			_ = f.svc.LiveIncludeProbationary()
			_ = f.svc.LiveStableMinOutcomeSupported()
		}
	}()
	wg.Wait()
}
