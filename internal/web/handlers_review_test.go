package web

import (
	"context"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"

	"evertrace/internal/codec"
	"evertrace/internal/model"
	"evertrace/internal/store"
)

func TestNegativeReviewRevisionAndSuspendHTTPConcurrency(t *testing.T) {
	env := newTestEnv(t, nil)
	seedRepoAndWorktree(t, env.store, filepath.Join(env.dir, "demo-repo"))
	cookie, csrf := env.login()
	ctx := context.Background()

	nowUS := int64(1_700_000_000_000_000)
	repoStr := testRepoID
	obsID := "obs:" + strings.Repeat("7", 64)

	proc1ID := "proc:019d0000-0000-7000-8000-000000000801"
	proc1Rev := "019d0000-0000-7000-8000-000000000811"
	proc2ID := "proc:019d0000-0000-7000-8000-000000000802"
	proc2Rev := "019d0000-0000-7000-8000-000000000812"
	negID1 := "pneg:019d0000-0000-7000-8000-000000000851"
	negRev1 := "019d0000-0000-7000-8000-000000000861"
	negIDNullRev := "pneg:019d0000-0000-7000-8000-000000000852"
	negIDRace := "pneg:019d0000-0000-7000-8000-000000000853"
	negRevRace := "019d0000-0000-7000-8000-000000000863"

	if err := env.store.WithWriteTx(ctx, func(tx *store.Tx) error {
		seedProc := func(pid, prev, title string) error {
			draft := sampleProcedureDraft(title)
			draft.ApplicabilityExpr = model.ConstraintEq(model.FieldRevisionActive, model.BoolValue(true))
			draft.AvoidExpr = model.ConstraintEq(model.FieldRevisionActive, model.BoolValue(false))
			draft.CompletionExpr = model.ConstraintEq(model.FieldRevisionActive, model.BoolValue(false))
			draft.EvidenceRefs = codec.NonNilSlice[string]{obsID}
			pr := model.ProcedureRevision{
				ProcedureID:        model.ProcedureID(pid),
				RevisionID:         model.RevisionID(prev),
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
				RevisionID: prev, ProcedureID: pid, IsCurrent: true,
				ScopeKind: "repository", RepositoryID: &repoStr,
				PublicationState: "active_probationary", Title: pr.Draft.Title, Summary: pr.Draft.Summary,
				CreatedAtUS: nowUS, OccurredAtUS: nowUS, IngestedAtUS: nowUS, PayloadJSON: string(raw),
			})
		}
		if err := seedProc(proc1ID, proc1Rev, "Negative Review Proc"); err != nil {
			return err
		}
		if err := seedProc(proc2ID, proc2Rev, "Suspend Concurrency Proc"); err != nil {
			return err
		}

		seedNeg := func(negID, procRev string, latestRev *string) error {
			neg := model.ProcedureNegativeEvidence{
				NegativeEvidenceID:  model.ProcedureNegativeEvidenceID(negID),
				ProcedureRevisionID: model.RevisionID(procRev),
				ProcedureUsageID:    model.NewProcedureUsageID(),
				TaskID:              testTaskID,
				SessionID:           "sess-review-01",
				Level:               model.ProcNegativeSuspectedHarm,
				ObservedEffect:      "Flaky step observed",
				ExpectedEffect:      "Clean pass",
				AttributionBasis:    model.AttributionContextUnbounded,
				DecisionSource:      model.NegativeSourceAdoptedAttemptFailed,
				Confounders:         codec.NonNilSlice[string]{},
				EvidenceRefs:        codec.NonNilSlice[string]{obsID},
				CreatedAtUS:         nowUS,
			}
			raw, err := codec.MarshalCanonical(neg)
			if err != nil {
				return err
			}
			return tx.UpsertProcedureNegativeEvidence(store.ProcedureNegativeEvidence{
				NegativeEvidenceID:  negID,
				ProcedureRevisionID: procRev,
				TaskID:              testTaskID,
				RepositoryID:        &repoStr,
				Level:               "suspected_harm",
				ReviewStatus:        "pending",
				LatestReviewID:      latestRev,
				PayloadJSON:         string(raw),
			})
		}
		r1 := negRev1
		if err := seedNeg(negID1, proc1Rev, &r1); err != nil {
			return err
		}
		if err := seedNeg(negIDNullRev, proc1Rev, nil); err != nil {
			return err
		}
		rRace := negRevRace
		return seedNeg(negIDRace, proc1Rev, &rRace)
	}); err != nil {
		t.Fatalf("seed procedures & negative evidence: %v", err)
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

	f0, f0Str := getFrontier()
	if f0 < 2 {
		t.Fatalf("expected initial frontier >= 2, got %d", f0)
	}
	staleStr := strconv.FormatUint(f0-1, 10)
	wrongRev := newUUIDv7String()

	// 1. /api/negative-revision rejects future frontier, stale frontier, mismatched review_revision, and NULL latest_review_id.
	for _, tc := range []struct {
		name, negID, rev, frontier string
	}{
		{"future_frontier", negID1, negRev1, "999999999"},
		{"stale_frontier", negID1, negRev1, staleStr},
		{"wrong_review_revision", negID1, wrongRev, f0Str},
		{"null_latest_review_id", negIDNullRev, wrongRev, f0Str},
	} {
		resp := mustPostOK(t, env, cookie, csrf, "/api/negative-revision", map[string]any{
			"request_id":           newUUIDv7String(),
			"negative_evidence_id": tc.negID,
			"review_revision":      tc.rev,
			"frontier":             tc.frontier,
		})
		if resp["status"] != "conflict" {
			t.Fatalf("/api/negative-revision(%s): expected conflict, got %#v", tc.name, resp)
		}
		if fNow, _ := getFrontier(); fNow != f0 {
			t.Fatalf("/api/negative-revision(%s) mutated frontier: %d != %d", tc.name, fNow, f0)
		}
	}

	// Exact frontier + exact review_revision applies cleanly and replays as no_delta.
	negRevReqID := newUUIDv7String()
	negRevApplied := mustPostOK(t, env, cookie, csrf, "/api/negative-revision", map[string]any{
		"request_id":           negRevReqID,
		"negative_evidence_id": negID1,
		"review_revision":      negRev1,
		"frontier":             f0Str,
	})
	if negRevApplied["status"] != "applied" {
		t.Fatalf("/api/negative-revision exact match failed: %#v", negRevApplied)
	}
	f1, f1Str := getFrontier()
	if f1 <= f0 {
		t.Fatalf("expected frontier advance after /api/negative-revision: %d <= %d", f1, f0)
	}
	negRevReplay := mustPostOK(t, env, cookie, csrf, "/api/negative-revision", map[string]any{
		"request_id":           negRevReqID,
		"negative_evidence_id": negID1,
		"review_revision":      negRev1,
		"frontier":             f0Str,
	})
	if negRevReplay["status"] != "no_delta" || negRevReplay["current_revision_ref"] != negRevApplied["current_revision_ref"] {
		t.Fatalf("/api/negative-revision replay failed: %#v", negRevReplay)
	}

	// 2. /api/negative-review rejects future frontier, stale frontier, mismatched review_revision, and NULL latest_review_id.
	for _, tc := range []struct {
		name, negID, rev, frontier string
	}{
		{"future_frontier", negID1, negRev1, "999999999"},
		{"stale_frontier", negID1, negRev1, f0Str},
		{"wrong_review_revision", negID1, wrongRev, f1Str},
		{"null_latest_review_id", negIDNullRev, wrongRev, f1Str},
	} {
		resp := mustPostOK(t, env, cookie, csrf, "/api/negative-review", map[string]any{
			"request_id":           newUUIDv7String(),
			"negative_evidence_id": tc.negID,
			"review_revision":      tc.rev,
			"frontier":             tc.frontier,
			"decision":             "resolve_as_ineffective",
		})
		if resp["status"] != "conflict" {
			t.Fatalf("/api/negative-review(%s): expected conflict, got %#v", tc.name, resp)
		}
		if fNow, _ := getFrontier(); fNow != f1 {
			t.Fatalf("/api/negative-review(%s) mutated frontier: %d != %d", tc.name, fNow, f1)
		}
	}

	// Exact frontier + exact review_revision succeeds and replays as no_delta.
	negReviewReqID := newUUIDv7String()
	negReviewApplied := mustPostOK(t, env, cookie, csrf, "/api/negative-review", map[string]any{
		"request_id":           negReviewReqID,
		"negative_evidence_id": negID1,
		"review_revision":      negRev1,
		"frontier":             f1Str,
		"decision":             "dismiss_attribution",
	})
	if negReviewApplied["status"] != "applied" {
		t.Fatalf("/api/negative-review exact match failed: %#v", negReviewApplied)
	}
	f2, f2Str := getFrontier()
	if f2 <= f1 {
		t.Fatalf("expected frontier advance after /api/negative-review: %d <= %d", f2, f1)
	}
	negReviewReplay := mustPostOK(t, env, cookie, csrf, "/api/negative-review", map[string]any{
		"request_id":           negReviewReqID,
		"negative_evidence_id": negID1,
		"review_revision":      negRev1,
		"frontier":             f1Str,
		"decision":             "dismiss_attribution",
	})
	if negReviewReplay["status"] != "no_delta" || negReviewReplay["current_revision_ref"] != negReviewApplied["current_revision_ref"] {
		t.Fatalf("/api/negative-review replay failed: %#v", negReviewReplay)
	}

	// Concurrent race on /api/negative-review with valid frontier + review_revision: exactly 1 applied, 1 conflict.
	var wg sync.WaitGroup
	raceStatuses := make([]string, 2)
	for i, dec := range []string{"resolve_as_ineffective", "dismiss_attribution"} {
		wg.Add(1)
		go func(idx int, decision string) {
			defer wg.Done()
			resp := mustPostOK(t, env, cookie, csrf, "/api/negative-review", map[string]any{
				"request_id":           newUUIDv7String(),
				"negative_evidence_id": negIDRace,
				"review_revision":      negRevRace,
				"frontier":             f2Str,
				"decision":             decision,
			})
			raceStatuses[idx], _ = resp["status"].(string)
		}(i, dec)
	}
	wg.Wait()
	applied, conflicted := 0, 0
	for _, st := range raceStatuses {
		switch st {
		case "applied":
			applied++
		case "conflict":
			conflicted++
		}
	}
	if applied != 1 || conflicted != 1 {
		t.Fatalf("concurrent /api/negative-review race expected 1 applied + 1 conflict, got %v", raceStatuses)
	}

	// 3. /api/procedure-suspend rejects future & stale frontier, applies on exact frontier, and replays as no_delta.
	f3, f3Str := getFrontier()
	for _, tc := range []struct {
		name, frontier string
	}{
		{"future_frontier", "999999999"},
		{"stale_frontier", f2Str},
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

	// 4. Read-only proposal_confirmation & proposal_atom_edit reject frontier="0" as conflict.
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
