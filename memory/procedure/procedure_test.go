package procedure_test

import (
	"context"
	"encoding/json"
	"sync"
	"testing"

	"evertrace/core/codec"
	"evertrace/core/model"
	"evertrace/edge/ipc"
	"evertrace/memory/procedure"
	"evertrace/storage/store"
	"evertrace/tests/memtest"
)

func makeRev(scope model.Scope, title string, createdAtUS int64) model.ProcedureRevision {
	draft := model.ProcedureDraft{
		Scope: scope, Title: title, Summary: "Deterministic procedure summary for testing", Kind: model.ProcedureKindWorkflow,
		When: model.ProcedureWhen{
			Goals: codec.NonNilSlice[string]{"fix bug"}, Targets: codec.NonNilSlice[string]{"memory/procedure"},
			Signals: codec.NonNilSlice[string]{"test failure"}, Stage: "implement",
			Requires: codec.NonNilSlice[string]{"go toolchain"}, Excludes: codec.NonNilSlice[string]{"dry-run only"},
		},
		ConditionIRVersion: 1,
		ApplicabilityExpr:  model.ConstraintEq(model.FieldRevisionActive, model.BoolValue(true)),
		AvoidExpr:          model.ConstraintEq(model.FieldRevisionActive, model.BoolValue(false)),
		CompletionExpr:     model.ConstraintEq(model.FieldPhaseKind, model.TextValue(string(model.PhaseDeliver))),
		Actions: model.ProcedureActions{
			Stages:   codec.NonNilSlice[string]{"run first stage", "run second stage"},
			Branches: codec.NonNilSlice[model.ProcedureBranch]{}, Avoid: codec.NonNilSlice[string]{"skip verification"},
		},
		Done: model.ProcedureDone{
			Success: codec.NonNilSlice[string]{"all tests pass"}, Abort: codec.NonNilSlice[string]{"stop on corruption"},
			Verify: codec.NonNilSlice[string]{"go test -race"},
		},
		Pitfalls:            codec.NonNilSlice[string]{"do not skip verification"},
		EvidenceRefs:        codec.NonNilSlice[string]{"sdig:019c0000-0000-7000-8000-000000000001"},
		SupportRevisionRefs: codec.NonNilSlice[model.RevisionID]{},
	}
	if scope.Kind == model.ScopeGlobal {
		draft.SupportRevisionRefs = codec.NonNilSlice[model.RevisionID]{model.NewRevisionID()}
	}
	return model.ProcedureRevision{
		ProcedureID: model.NewProcedureID(), RevisionID: model.NewRevisionID(),
		RevisionGeneration: 1, Draft: draft, SourceWatermark: 1, CreatedAtUS: createdAtUS,
	}
}

func seedProcedure(t *testing.T, st *store.Store, rev model.ProcedureRevision, pub model.ProcedurePublicationState, support *string) {
	t.Helper()
	raw, err := json.Marshal(rev)
	if err != nil {
		t.Fatal(err)
	}
	var repoID, wtID *string
	if rev.Draft.Scope.RepositoryID != "" {
		repoID = memtest.StrPtr(rev.Draft.Scope.RepositoryID.String())
	}
	if rev.Draft.Scope.WorktreeID != "" {
		wtID = memtest.StrPtr(rev.Draft.Scope.WorktreeID.String())
	}
	if err := st.WithWriteTx(context.Background(), func(tx *store.Tx) error {
		return tx.UpsertProcedure(store.Procedure{
			RevisionID: rev.RevisionID.String(), ProcedureID: rev.ProcedureID.String(), IsCurrent: true,
			ScopeKind: string(rev.Draft.Scope.Kind), RepositoryID: repoID, WorktreeID: wtID,
			PublicationState: string(pub), SupportState: support,
			Title: rev.Draft.Title, Summary: rev.Draft.Summary,
			CreatedAtUS: rev.CreatedAtUS, OccurredAtUS: rev.CreatedAtUS, IngestedAtUS: rev.CreatedAtUS,
			PayloadJSON: string(raw),
		})
	}); err != nil {
		t.Fatalf("seedProcedure: %v", err)
	}
}

func TestMatchUntrackedBridgeAndCompactCard(t *testing.T) {
	ctx := context.Background()
	st := memtest.OpenWriter(t, t.TempDir())
	svc := procedure.NewService(st, procedure.WithIncludeProbationary(true))
	repoID, otherRepo := model.NewRepositoryID(), model.NewRepositoryID()
	scope := model.RepositoryScope(repoID)

	prob := makeRev(scope, "probationary", 100)
	stable := makeRev(scope, "stable", 100)
	globalOK := makeRev(model.GlobalScope(), "global valid", 100)
	globalBad := makeRev(model.GlobalScope(), "global invalid", 100)
	wrongScope := makeRev(model.RepositoryScope(otherRepo), "wrong repo", 100)
	suspended := makeRev(scope, "suspended", 100)
	avoidTrue := makeRev(scope, "avoided", 100)
	avoidTrue.Draft.AvoidExpr = model.ConstraintEq(model.FieldRevisionActive, model.BoolValue(true))
	stable.Draft.EvidenceRefs = codec.NonNilSlice[string]{"sdig:1", "obs:a"}
	prob.Draft.EvidenceRefs = codec.NonNilSlice[string]{"sdig:1"}

	seedProcedure(t, st, prob, model.ProcedureActiveProbationary, nil)
	seedProcedure(t, st, stable, model.ProcedureActiveStable, nil)
	seedProcedure(t, st, globalOK, model.ProcedureActiveStable, memtest.StrPtr("valid"))
	seedProcedure(t, st, globalBad, model.ProcedureActiveStable, memtest.StrPtr("invalidated"))
	seedProcedure(t, st, wrongScope, model.ProcedureActiveStable, nil)
	seedProcedure(t, st, suspended, model.ProcedureSuspended, nil)
	seedProcedure(t, st, avoidTrue, model.ProcedureActiveStable, nil)

	cands := []string{
		prob.RevisionID.String(), globalOK.RevisionID.String(), stable.RevisionID.String(),
		globalBad.RevisionID.String(), wrongScope.RevisionID.String(), suspended.RevisionID.String(), avoidTrue.RevisionID.String(),
	}
	if got, err := svc.MatchUntracked(ctx, procedure.UntrackedMatchRequest{
		Context: procedure.RouteContext{Intent: procedure.IntentHistoryLookup, RepositoryID: &repoID}, CandidateRevisions: cands,
	}); err != nil || len(got) != 0 {
		t.Fatalf("history_lookup must bypass untracked matching, got (%d, %v)", len(got), err)
	}

	got, err := svc.MatchUntracked(ctx, procedure.UntrackedMatchRequest{
		Context: procedure.RouteContext{Intent: procedure.IntentStageAssistance, RepositoryID: &repoID}, CandidateRevisions: cands,
	})
	if err != nil || len(got) != procedure.MaxUntrackedDeliveries ||
		got[0].RevisionID != globalOK.RevisionID || got[1].RevisionID != stable.RevisionID {
		t.Fatalf("MatchUntracked ranking mismatch: got=%+v err=%v", got, err)
	}

	authRevs := map[string]struct{}{stable.RevisionID.String(): {}, prob.RevisionID.String(): {}}
	digestRefs := map[string]struct{}{"sdig:1": {}, "obs:a": {}}
	if err := st.WithReadTx(ctx, func(rx *store.ReadTx) error {
		bridged, err := svc.BridgeFromDigestsTx(rx, authRevs, digestRefs, 1)
		if err != nil || len(bridged) != 1 || bridged[0] != stable.RevisionID.String() {
			t.Fatalf("BridgeFromDigestsTx = (%v, %v), want [%s]", bridged, err, stable.RevisionID)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}

	rawCard, _ := json.Marshal(map[string]any{
		"title": "t", "description": "d", "kind": "workflow", "usage_tracked": false,
		"actions": map[string]any{"stages": []string{"step 1", "step 2", "step 3", "step 4"}},
		"done":    map[string]any{"verify": []string{"go test ./..."}},
	})
	txt := string(rawCard)
	card := ipc.McpItem{Text: &txt}
	if !procedure.CompactProcedureCard(&card) || procedure.CompactProcedureCard(&card) {
		t.Fatal("CompactProcedureCard idempotency failed")
	}
}

func TestServiceLiveConfigAndSearchDocSync(t *testing.T) {
	ctx := context.Background()
	st := memtest.OpenWriter(t, t.TempDir())
	repoID := model.NewRepositoryID()
	scope := model.RepositoryScope(repoID)
	svc := procedure.NewService(st, procedure.WithIncludeProbationary(true))

	rev1 := makeRev(scope, "hot-reloadable probationary skill", 1000)
	seedProcedure(t, st, rev1, model.ProcedureActiveProbationary, nil)

	req := procedure.UntrackedMatchRequest{
		Context:            procedure.RouteContext{Intent: procedure.IntentStageAssistance, RepositoryID: &repoID},
		CandidateRevisions: []string{rev1.RevisionID.String()},
	}
	svc.UpdateLiveConfig(false)
	if svc.LiveIncludeProbationary() {
		t.Fatal("expected LiveIncludeProbationary=false")
	}
	if got, err := svc.MatchUntracked(ctx, req); err != nil || len(got) != 0 {
		t.Fatalf("MatchUntracked(includeProb=false) = (%d, %v)", len(got), err)
	}

	svc.UpdateLiveConfig(true)
	if got, err := svc.MatchUntracked(ctx, req); err != nil || len(got) != 1 {
		t.Fatalf("MatchUntracked(includeProb=true) = (%d, %v)", len(got), err)
	}

	var wg sync.WaitGroup
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for j := 0; j < 20; j++ {
				svc.UpdateLiveConfig((id+j)%2 == 0)
				_, _ = svc.MatchUntracked(ctx, req)
			}
		}(i)
	}
	wg.Wait()

	rev2 := makeRev(scope, "revised skill", 2000)
	rev2.ProcedureID, rev2.ParentRevisionID, rev2.RevisionGeneration = rev1.ProcedureID, &rev1.RevisionID, 2
	if err := st.WithWriteTx(ctx, func(tx *store.Tx) error {
		if err := procedure.SyncProcedureSearchDocTx(tx, rev1, model.ProcedureActiveProbationary, true, 1000); err != nil {
			return err
		}
		return procedure.SyncProcedureSearchDocTx(tx, rev2, model.ProcedureSuspended, true, 2000)
	}); err != nil {
		t.Fatalf("SyncProcedureSearchDocTx: %v", err)
	}

	if err := st.WithReadTx(ctx, func(rx *store.ReadTx) error {
		d1, err := rx.GetSearchDoc(rev1.RevisionID.String())
		if err != nil || d1.Currentness == nil || *d1.Currentness != "historical" {
			t.Fatalf("parent doc mismatch: %+v err=%v", d1, err)
		}
		d2, err := rx.GetSearchDoc(rev2.RevisionID.String())
		if err != nil || d2.Currentness == nil || *d2.Currentness != "current" || d2.Lifecycle == nil || *d2.Lifecycle != "terminal" {
			t.Fatalf("child doc mismatch: %+v err=%v", d2, err)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}
