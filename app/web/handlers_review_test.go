package web

import (
	"context"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"evertrace/core/codec"
	"evertrace/core/model"
	"evertrace/storage/store"
)

func TestProcedureSuspendHTTPConcurrency(t *testing.T) {
	env := newTestEnv(t, nil)
	seedRepoAndWorktree(t, env.store, filepath.Join(env.dir, "demo-repo"))
	cookie, csrf := env.login()
	ctx := context.Background()

	nowUS := int64(1_700_000_000_000_000)
	repoStr := testRepoID
	obsID := "obs:" + strings.Repeat("7", 64)

	proc2ID := "proc:019d0000-0000-7000-8000-000000000802"
	proc2Rev := "019d0000-0000-7000-8000-000000000812"

	if err := env.store.WithWriteTx(ctx, func(tx *store.Tx) error {
		draft := sampleProcedureDraft("Suspend Concurrency Proc")
		draft.ApplicabilityExpr = model.ConstraintEq(model.FieldRevisionActive, model.BoolValue(true))
		draft.AvoidExpr = model.ConstraintEq(model.FieldRevisionActive, model.BoolValue(false))
		draft.CompletionExpr = model.ConstraintEq(model.FieldRevisionActive, model.BoolValue(false))
		draft.EvidenceRefs = codec.NonNilSlice[string]{obsID}
		pr := model.ProcedureRevision{
			ProcedureID:        model.ProcedureID(proc2ID),
			RevisionID:         model.RevisionID(proc2Rev),
			RevisionGeneration: 1,
			Draft:              draft,
			SourceWatermark:    1,
			CreatedAtUS:        nowUS,
		}
		raw, err := codec.MarshalCanonical(pr)
		if err != nil {
			return err
		}
		return tx.UpsertProcedure(store.Procedure{
			RevisionID: proc2Rev, ProcedureID: proc2ID, IsCurrent: true,
			ScopeKind: "repository", RepositoryID: &repoStr,
			PublicationState: "active_probationary", Title: pr.Draft.Title, Summary: pr.Draft.Summary,
			CreatedAtUS: nowUS, OccurredAtUS: nowUS, IngestedAtUS: nowUS, PayloadJSON: string(raw),
		})
	}); err != nil {
		t.Fatalf("seed procedure: %v", err)
	}

	getFrontier := func() (uint64, string) {
		t.Helper()
		res := mustPostOK(t, env, cookie, csrf, "/api/read", map[string]any{"kind": "list"})
		fStr := res["frontier"].(string)
		f, err := strconv.ParseUint(fStr, 10, 64)
		if err != nil {
			t.Fatalf("invalid frontier %q: %v", fStr, err)
		}
		return f, fStr
	}

	f3, f3Str := getFrontier()
	if f3 < 2 {
		t.Fatalf("expected initial frontier >= 2, got %d", f3)
	}
	staleStr := strconv.FormatUint(f3-1, 10)
	for _, tc := range []struct {
		name, frontier string
	}{
		{"future_frontier", "999999999"},
		{"stale_frontier", staleStr},
	} {
		resp := mustPostOK(t, env, cookie, csrf, "/api/procedure-suspend", map[string]any{
			"request_id": newUUIDv7String(),
			"revision":   proc2Rev,
			"frontier":   tc.frontier,
		})
		if resp["status"] != "conflict" {
			t.Fatalf("/api/procedure-suspend(%s): expected conflict, got %#v", tc.name, resp)
		}
		if fNow, _ := getFrontier(); fNow != f3 {
			t.Fatalf("/api/procedure-suspend(%s) mutated frontier: %d != %d", tc.name, fNow, f3)
		}
	}

	suspReqID := newUUIDv7String()
	suspApplied := mustPostOK(t, env, cookie, csrf, "/api/procedure-suspend", map[string]any{
		"request_id": suspReqID,
		"revision":   proc2Rev,
		"frontier":   f3Str,
	})
	if suspApplied["status"] != "applied" {
		t.Fatalf("/api/procedure-suspend exact match failed: %#v", suspApplied)
	}
	suspReplay := mustPostOK(t, env, cookie, csrf, "/api/procedure-suspend", map[string]any{
		"request_id": suspReqID,
		"revision":   proc2Rev,
		"frontier":   f3Str,
	})
	if suspReplay["status"] != "no_delta" || suspReplay["current_revision_ref"] != suspApplied["current_revision_ref"] {
		t.Fatalf("/api/procedure-suspend replay failed: %#v", suspReplay)
	}

	confZero := mustPostOK(t, env, cookie, csrf, "/api/read", map[string]any{
		"kind":          "proposal_confirmation",
		"proposal_id":   "proposal:" + newUUIDv7String(),
		"revision":      newUUIDv7String(),
		"frontier":      "0",
		"review_digest": strings.Repeat("a", 64),
	})
	if confZero["confirmation"] != "conflict" || confZero["edit_available"] != false {
		t.Fatalf("expected proposal_confirmation frontier=0 conflict, got %#v", confZero)
	}
	editZero := mustPostOK(t, env, cookie, csrf, "/api/read", map[string]any{
		"kind":          "proposal_atom_edit",
		"proposal_id":   "proposal:" + newUUIDv7String(),
		"revision":      newUUIDv7String(),
		"frontier":      "0",
		"review_digest": strings.Repeat("a", 64),
		"atom_edit": map[string]any{
			"text": "x", "subject": "s", "predicate": "p", "object": nil,
		},
	})
	if editZero["conflict"] != true {
		t.Fatalf("expected proposal_atom_edit frontier=0 conflict, got %#v", editZero)
	}
}
