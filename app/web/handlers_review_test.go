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
			ProcedureID: model.ProcedureID(proc2ID), RevisionID: model.RevisionID(proc2Rev),
			RevisionGeneration: 1, Draft: draft, SourceWatermark: 1, CreatedAtUS: nowUS,
		}
		raw, err := codec.MarshalCanonical(pr)
		if err != nil {
			return err
		}
		return tx.UpsertProcedure(store.Procedure{
			RevisionID: proc2Rev, ProcedureID: proc2ID, IsCurrent: true, ScopeKind: "repository",
			RepositoryID: &repoStr, PublicationState: "active_probationary", Title: pr.Draft.Title,
			Summary: pr.Draft.Summary, CreatedAtUS: nowUS, OccurredAtUS: nowUS, IngestedAtUS: nowUS, PayloadJSON: string(raw),
		})
	}); err != nil {
		t.Fatalf("seed procedure: %v", err)
	}

	getFrontier := func() (uint64, string) {
		res := env.mustPostOK("/api/read", map[string]any{"kind": "list"})
		fStr := res["frontier"].(string)
		f, _ := strconv.ParseUint(fStr, 10, 64)
		return f, fStr
	}

	f3, f3Str := getFrontier()
	for _, tc := range []struct{ name, frontier string }{
		{"future_frontier", "999999999"},
		{"stale_frontier", strconv.FormatUint(f3-1, 10)},
	} {
		resp := env.mustPostOK("/api/procedure-suspend", map[string]any{
			"request_id": newUUIDv7String(), "revision": proc2Rev, "frontier": tc.frontier,
		})
		if resp["status"] != "conflict" {
			t.Fatalf("/api/procedure-suspend(%s): expected conflict, got %v", tc.name, resp)
		}
		if fNow, _ := getFrontier(); fNow != f3 {
			t.Fatalf("/api/procedure-suspend(%s) mutated frontier", tc.name)
		}
	}

	suspReqID := newUUIDv7String()
	applied := env.mustPostOK("/api/procedure-suspend", map[string]any{
		"request_id": suspReqID, "revision": proc2Rev, "frontier": f3Str,
	})
	if applied["status"] != "applied" {
		t.Fatalf("/api/procedure-suspend failed: %v", applied)
	}
	replay := env.mustPostOK("/api/procedure-suspend", map[string]any{
		"request_id": suspReqID, "revision": proc2Rev, "frontier": f3Str,
	})
	if replay["status"] != "no_delta" || replay["current_revision_ref"] != applied["current_revision_ref"] {
		t.Fatalf("/api/procedure-suspend replay failed: %v", replay)
	}
}
