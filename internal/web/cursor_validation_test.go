package web

import (
	"context"
	"encoding/json"
	"fmt"
	"path/filepath"
	"strings"
	"testing"

	"evertrace/internal/codec"
	"evertrace/internal/model"
	"evertrace/internal/store"
)

func mutateCursorJSON(t *testing.T, raw string, fn func(m map[string]any)) string {
	t.Helper()
	var m map[string]any
	if err := json.Unmarshal([]byte(raw), &m); err != nil {
		t.Fatalf("unmarshal cursor %q: %v", raw, err)
	}
	fn(m)
	out, err := json.Marshal(m)
	if err != nil {
		t.Fatalf("marshal mutated cursor: %v", err)
	}
	return string(out)
}

func TestStrictPaginationCursorValidationAcross7Endpoints(t *testing.T) {
	env := newTestEnv(t, nil)
	ctx := context.Background()
	seedRepoAndWorktree(t, env.store, filepath.Join(env.dir, "CursorRepo"))

	repoStr := testRepoID
	wtStr := testWorktreeID
	const (
		atomID = "atom:01972000-0000-7000-8000-000000000001"
		rev1   = "01972000-0000-7000-8000-000000000011"
		rev2   = "01972000-0000-7000-8000-000000000012"
		sess1  = "sess-cur-1"
		sess2  = "sess-cur-2"
		inst1  = "session-rollout:sess-cur-1:live"
		inst2  = "session-rollout:sess-cur-2:live"
	)
	srcRevCur := strings.Repeat("c", 64)
	srcRevOld := strings.Repeat("b", 64)
	obs1 := "obs:" + strings.Repeat("1", 64)
	obs2 := "obs:" + strings.Repeat("2", 64)
	longText := strings.Repeat("UTF8块数据", 1500) // > 8 KiB so content paginates
	nowUS := int64(1_700_000_000_000_000)

	if err := env.store.WithWriteTx(ctx, func(tx *store.Tx) error {
		// 2 atom revisions (rev2 > 8 KiB for content + 2 links for sources + 2 revisions).
		for idx, spec := range []struct {
			rev string
			txt string
			cur bool
		}{
			{rev1, "first revision", false},
			{rev2, longText, true},
		} {
			a := sampleAtom(atomID, spec.rev, "cur-sub", spec.txt, model.RepositoryScope(testRepoID))
			a.SourceObservationRefs = codec.NonNilSlice[model.SourceObservationID]{
				model.SourceObservationID(obs1), model.SourceObservationID(obs2),
			}
			a.EvidenceRefs = codec.NonNilSlice[string]{}
			raw, err := codec.MarshalCanonical(a)
			if err != nil {
				return err
			}
			if err := tx.UpsertAtom(store.Atom{
				RevisionID: spec.rev, AtomID: atomID, IsCurrent: spec.cur,
				Kind: "fact", ScopeKind: "repository", RepositoryID: &repoStr, WorktreeID: &wtStr,
				LifecycleStatus: "active", EpistemicStatus: "supported", Authority: "user_explicit",
				Subject: a.Value.Subject, Predicate: a.Value.Predicate, Text: spec.txt,
				CreatedAtUS: nowUS + int64(idx), OccurredAtUS: nowUS + int64(idx),
				IngestedAtUS: nowUS + int64(idx), UpdatedSeq: int64(10 + idx),
				PayloadJSON: string(raw),
			}); err != nil {
				return err
			}
		}

		// 2 catalog sessions for source_catalog pagination.
		for i, sp := range []struct{ sid, inst string }{
			{sess1, inst1},
			{sess2, inst2},
		} {
			ic := sp.inst
			if err := tx.UpsertSession(store.Session{
				SourceKey: sp.inst, SessionID: sp.sid, SourceInstanceID: &ic,
				Revision: 1, SourcePath: filepath.Join(env.dir, sp.sid+".jsonl"),
				SourceFormat: "codex_session_jsonl", SourceRevision: srcRevCur,
				SourceFingerprint: srcRevCur, MetadataState: "indexed", BodyState: "imported",
				WorkspaceResolutionKind: "repository", ResolvedRepositoryID: &repoStr,
				ResolvedWorktreeID: &wtStr, UpdatedAtUS: nowUS + int64(200-i*50), MetadataJSON: "{}",
			}); err != nil {
				return err
			}
		}

		// 2 archive watermarks + 2 archive records on inst1.
		for _, wm := range []store.SourceWatermark{
			{SourceInstanceID: inst1, SourceRevision: srcRevCur, AdmissionSeq: 2, SourceSequence: 20},
			{SourceInstanceID: inst1, SourceRevision: srcRevOld, AdmissionSeq: 1, SourceSequence: 10},
		} {
			if err := tx.UpsertSourceWatermark(wm); err != nil {
				return err
			}
		}
		for i, sp := range []struct {
			obs, rec string
			seq      int64
		}{
			{obs1, "src:" + strings.Repeat("1", 64), 1},
			{obs2, "src:" + strings.Repeat("2", 64), 2},
		} {
			txt := fmt.Sprintf(`{"type":"user","message":"msg-%d"}`, i+1)
			if err := tx.UpsertSourceRecord(store.SourceRecord{
				SourceObservationID: sp.obs, SourceReceiptID: sp.rec,
				SourceInstanceID: inst1, SourceRevision: srcRevCur,
				SourceRecordIdentity: fmt.Sprintf("r-%d", i+1), SourceSessionRef: sess1,
				SourceKind: "codex_session_jsonl", ObservationRole: "message",
				ArchiveMode: "exact", SourceSequence: sp.seq, CasRef: fmt.Sprintf("cas:%d", i+1),
				ProtectedLength: int64(len(txt)), OriginalLength: int64(len(txt)),
				EventTimeUS: nowUS + int64(i), RecordedAtUS: nowUS + int64(i),
				RepositoryID: &repoStr, WorktreeID: &wtStr, SurfaceText: &txt,
				ReceiptJSON: `{}`, ObservationJSON: `{"source_role":"user"}`,
			}); err != nil {
				return err
			}
		}

		// 2 episodes on sess1 for session_episodes pagination.
		for i, wm := range []int64{10, 20} {
			epID := fmt.Sprintf("ep:01972000-0000-7000-8000-00000000010%d", i+1)
			epRev := fmt.Sprintf("01972000-0000-7000-8000-00000000011%d", i+1)
			ep := model.WorkEpisode{
				EpisodeID: model.WorkEpisodeID(epID), RevisionID: model.RevisionID(epRev),
				TaskID: testTaskID, WorkstreamID: "ws:01972000-0000-7000-8000-000000000999",
				LifecycleStatus: model.EpisodeClosed, BoundaryStatus: model.BoundaryConfirmed,
				SourceWatermark: uint64(wm),
				PhaseContract:   model.PhaseContract{PhaseKind: model.PhaseImplement, PhaseLabel: "p", LocalGoal: "g"},
				SourceObservationRefs: codec.NonNilSlice[model.SourceObservationID]{
					model.SourceObservationID(obs1),
				},
			}
			rawEp, err := codec.MarshalCanonical(ep)
			if err != nil {
				return err
			}
			if err := tx.UpsertWorkEpisode(store.WorkEpisode{
				RevisionID: epRev, EpisodeID: epID, IsCurrent: true,
				TaskID: testTaskID, WorkstreamID: ep.WorkstreamID.String(),
				RepositoryID: &repoStr, WorktreeID: &wtStr,
				LifecycleStatus: "closed", BoundaryStatus: "confirmed",
				SourceWatermark: wm, SemanticWatermark: wm,
				OccurredAtUS: nowUS + wm, IngestedAtUS: nowUS + wm, PayloadJSON: string(rawEp),
			}, sess1); err != nil {
				return err
			}
		}

		// 66 jobs so handleReadJobs (limit 64) emits next_cursor.
		for i := range 66 {
			jid := fmt.Sprintf("job:01972000-0000-7000-8000-%012d", i+1)
			if err := tx.UpsertJob(store.Job{
				JobID: jid, IdempotencyKey: "k:" + jid, Kind: "validation_v1",
				TargetRevision: rev2, TargetWatermark: int64(i + 1), TargetGeneration: 1,
				AlgorithmRevision: "v1", State: "succeeded", Attempt: 1,
				ConfigHash: [32]byte{}, BudgetJSON: `{}`, OccurredAtUS: nowUS + int64(i),
			}); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		t.Fatalf("seed cursor test fixtures: %v", err)
	}

	cookie, csrf := env.login()

	// 1. content: rejects bogus algorithm and unknown extra fields; accepts valid cursor.
	c1 := mustPostOK(t, env, cookie, csrf, "/api/read", map[string]any{
		"kind": "content", "reference": atomID, "revision": rev2,
		"frontier": "0", "representation": "text", "after": nil,
	})
	contentCur, ok := c1["next_cursor"].(string)
	if !ok || contentCur == "" {
		t.Fatalf("content page 1 missing next_cursor: %+v", c1)
	}
	badAlgoCur := mutateCursorJSON(t, contentCur, func(m map[string]any) { m["algorithm"] = "bogus_algo_v99" })
	if code, resp, _ := env.postJSON(cookie, csrf, "/api/read", map[string]any{
		"kind": "content", "reference": atomID, "revision": rev2,
		"frontier": c1["frontier"], "representation": "text", "after": badAlgoCur,
	}); code != 400 {
		t.Fatalf("content bogus algorithm expected 400, got %d %v", code, resp)
	}
	extraContentCur := mutateCursorJSON(t, contentCur, func(m map[string]any) { m["unknown_extra"] = true })
	if code, resp, _ := env.postJSON(cookie, csrf, "/api/read", map[string]any{
		"kind": "content", "reference": atomID, "revision": rev2,
		"frontier": c1["frontier"], "representation": "text", "after": extraContentCur,
	}); code != 400 {
		t.Fatalf("content extra cursor field expected 400, got %d %v", code, resp)
	}
	mustPostOK(t, env, cookie, csrf, "/api/read", map[string]any{
		"kind": "content", "reference": atomID, "revision": rev2,
		"frontier": c1["frontier"], "representation": "text", "after": contentCur,
	})

	// 2. source_catalog: rejects future frontier (conflict), expected_frontier mismatch (400), extra fields (400).
	cat1 := mustPostOK(t, env, cookie, csrf, "/api/read", map[string]any{
		"kind": "source_catalog", "query": map[string]any{"selection": map[string]any{"kind": "all"}}, "limit": 1,
	})
	catCur := cat1["next_cursor"].(string)
	futureCatCur := mutateCursorJSON(t, catCur, func(m map[string]any) { m["frontier"] = 999999999 })
	if code, resp, _ := env.postJSON(cookie, csrf, "/api/read", map[string]any{
		"kind": "source_catalog", "query": map[string]any{"selection": map[string]any{"kind": "all"}},
		"after": futureCatCur, "limit": 1,
	}); code != 200 || resp["conflict"] != true {
		t.Fatalf("source_catalog future cursor frontier expected conflict=true, got %d %v", code, resp)
	}
	if code, resp, _ := env.postJSON(cookie, csrf, "/api/read", map[string]any{
		"kind": "source_catalog", "query": map[string]any{"selection": map[string]any{"kind": "all"}},
		"after": catCur, "expected_frontier": "1", "limit": 1,
	}); code != 400 {
		t.Fatalf("source_catalog expected_frontier mismatch expected 400, got %d %v", code, resp)
	}
	extraCatCur := mutateCursorJSON(t, catCur, func(m map[string]any) { m["extra_field"] = "nope" })
	if code, resp, _ := env.postJSON(cookie, csrf, "/api/read", map[string]any{
		"kind": "source_catalog", "query": map[string]any{"selection": map[string]any{"kind": "all"}},
		"after": extraCatCur, "limit": 1,
	}); code != 400 {
		t.Fatalf("source_catalog extra cursor field expected 400, got %d %v", code, resp)
	}
	mustPostOK(t, env, cookie, csrf, "/api/read", map[string]any{
		"kind": "source_catalog", "query": map[string]any{"selection": map[string]any{"kind": "all"}},
		"after": catCur, "expected_frontier": cat1["frontier"], "limit": 1,
	})

	// 3. source_archive (revisions & records): expected_frontier mismatch (400), future frontier (conflict), extra field (400).
	for _, q := range []map[string]any{
		{"kind": "revisions", "source_instance_id": inst1},
		{"kind": "records", "source_instance_id": inst1, "source_revision": srcRevCur},
	} {
		ar1 := mustPostOK(t, env, cookie, csrf, "/api/read", map[string]any{
			"kind": "source_archive", "query": q, "limit": 1,
		})
		arCur := ar1["next_cursor"].(string)
		if code, resp, _ := env.postJSON(cookie, csrf, "/api/read", map[string]any{
			"kind": "source_archive", "query": q, "after": arCur, "expected_frontier": "1", "limit": 1,
		}); code != 400 {
			t.Fatalf("source_archive(%v) expected_frontier mismatch expected 400, got %d %v", q["kind"], code, resp)
		}
		extraArCur := mutateCursorJSON(t, arCur, func(m map[string]any) { m["extra_outer"] = 123 })
		if code, resp, _ := env.postJSON(cookie, csrf, "/api/read", map[string]any{
			"kind": "source_archive", "query": q, "after": extraArCur, "limit": 1,
		}); code != 400 {
			t.Fatalf("source_archive(%v) extra outer field expected 400, got %d %v", q["kind"], code, resp)
		}
		futureArCur := mutateCursorJSON(t, arCur, func(m map[string]any) { m["frontier"] = 999999999 })
		if code, resp, _ := env.postJSON(cookie, csrf, "/api/read", map[string]any{
			"kind": "source_archive", "query": q, "after": futureArCur, "limit": 1,
		}); code != 200 || resp["conflict"] != true {
			t.Fatalf("source_archive(%v) future frontier expected conflict=true, got %d %v", q["kind"], code, resp)
		}
		mustPostOK(t, env, cookie, csrf, "/api/read", map[string]any{
			"kind": "source_archive", "query": q, "after": arCur, "expected_frontier": ar1["frontier"], "limit": 1,
		})
	}

	// 4. session_episodes: rejects unknown extra JSON field with 400.
	ep1 := mustPostOK(t, env, cookie, csrf, "/api/read", map[string]any{
		"kind": "session_episodes", "session_id": sess1, "source_instance_id": inst1, "limit": 1,
	})
	epCur := ep1["next_cursor"].(string)
	extraEpCur := mutateCursorJSON(t, epCur, func(m map[string]any) { m["extra_field"] = 1 })
	if code, resp, _ := env.postJSON(cookie, csrf, "/api/read", map[string]any{
		"kind": "session_episodes", "session_id": sess1, "source_instance_id": inst1,
		"after": extraEpCur, "limit": 1,
	}); code != 400 {
		t.Fatalf("session_episodes extra cursor field expected 400, got %d %v", code, resp)
	}

	// 5. sources: rejects unknown extra JSON field with 400.
	src1 := mustPostOK(t, env, cookie, csrf, "/api/read", map[string]any{
		"kind": "sources", "reference": atomID, "revision": rev2, "frontier": "0", "limit": 1,
	})
	srcCur := src1["next_cursor"].(string)
	extraSrcCur := mutateCursorJSON(t, srcCur, func(m map[string]any) { m["extra_field"] = 1 })
	if code, resp, _ := env.postJSON(cookie, csrf, "/api/read", map[string]any{
		"kind": "sources", "reference": atomID, "revision": rev2,
		"frontier": src1["frontier"], "after": extraSrcCur, "limit": 1,
	}); code != 400 {
		t.Fatalf("sources extra cursor field expected 400, got %d %v", code, resp)
	}

	// 6. revisions: rejects unknown extra JSON field (outer & position) with 400.
	rv1 := mustPostOK(t, env, cookie, csrf, "/api/read", map[string]any{
		"kind": "revisions", "reference": atomID, "revision": rev2, "frontier": "0", "limit": 1,
	})
	rvCur := rv1["next_cursor"].(string)
	extraRvCur := mutateCursorJSON(t, rvCur, func(m map[string]any) { m["extra_field"] = 1 })
	if code, resp, _ := env.postJSON(cookie, csrf, "/api/read", map[string]any{
		"kind": "revisions", "reference": atomID, "revision": rev2,
		"frontier": rv1["frontier"], "after": extraRvCur, "limit": 1,
	}); code != 400 {
		t.Fatalf("revisions extra outer cursor field expected 400, got %d %v", code, resp)
	}
	extraRvPosCur := mutateCursorJSON(t, rvCur, func(m map[string]any) {
		m["position"].(map[string]any)["extra_pos"] = 1
	})
	if code, resp, _ := env.postJSON(cookie, csrf, "/api/read", map[string]any{
		"kind": "revisions", "reference": atomID, "revision": rev2,
		"frontier": rv1["frontier"], "after": extraRvPosCur, "limit": 1,
	}); code != 400 {
		t.Fatalf("revisions extra position field expected 400, got %d %v", code, resp)
	}

	// 7. jobs: rejects unknown extra JSON field with 400; valid cursor advances cleanly.
	jobs1 := mustPostOK(t, env, cookie, csrf, "/api/read", map[string]any{"kind": "jobs"})
	jobsCur, ok := jobs1["next_cursor"].(string)
	if !ok || jobsCur == "" {
		t.Fatalf("jobs page 1 expected next_cursor with 66 jobs: %+v", jobs1)
	}
	extraJobsCur := mutateCursorJSON(t, jobsCur, func(m map[string]any) { m["extra_field"] = 1 })
	if code, resp, _ := env.postJSON(cookie, csrf, "/api/read", map[string]any{
		"kind": "jobs", "after": extraJobsCur,
	}); code != 400 {
		t.Fatalf("jobs extra cursor field expected 400, got %d %v", code, resp)
	}
	jobs2 := mustPostOK(t, env, cookie, csrf, "/api/read", map[string]any{
		"kind": "jobs", "after": jobsCur, "expected_frontier": jobs1["frontier"],
	})
	if jobs2["count"] != float64(2) || jobs2["next_cursor"] != nil {
		t.Fatalf("jobs page 2 mismatch: count=%v next=%v", jobs2["count"], jobs2["next_cursor"])
	}
}

func TestSourceCatalogCursorRejectsQuerySwapAndMissingQuery(t *testing.T) {
	env := newTestEnv(t, nil)
	ctx := context.Background()
	seedRepoAndWorktree(t, env.store, filepath.Join(env.dir, "CatQueryRepo"))

	repoStr := testRepoID
	wtStr := testWorktreeID
	srcRev := strings.Repeat("d", 64)
	nowUS := int64(1_700_000_000_000_000)

	if err := env.store.WithWriteTx(ctx, func(tx *store.Tx) error {
		for i, sid := range []string{"sess-qswap-1", "sess-qswap-2"} {
			inst := "session-rollout:" + sid + ":live"
			if err := tx.UpsertSession(store.Session{
				SourceKey: inst, SessionID: sid, SourceInstanceID: &inst,
				Revision: 1, SourcePath: filepath.Join(env.dir, sid+".jsonl"),
				SourceFormat: "codex_session_jsonl", SourceRevision: srcRev,
				SourceFingerprint: srcRev, MetadataState: "indexed", BodyState: "imported",
				WorkspaceResolutionKind: "repository", ResolvedRepositoryID: &repoStr,
				ResolvedWorktreeID: &wtStr, UpdatedAtUS: nowUS + int64(200-i*50), MetadataJSON: "{}",
			}); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		t.Fatalf("seed catalog sessions: %v", err)
	}

	cookie, csrf := env.login()
	p1 := mustPostOK(t, env, cookie, csrf, "/api/read", map[string]any{
		"kind": "source_catalog", "query": map[string]any{"selection": map[string]any{"kind": "all"}}, "limit": 1,
	})
	cur, ok := p1["next_cursor"].(string)
	if !ok || cur == "" {
		t.Fatalf("source_catalog page 1 missing next_cursor: %+v", p1)
	}

	// Emitted cursor MUST contain canonical normalized query with all 6 keys.
	var decoded map[string]any
	if err := json.Unmarshal([]byte(cur), &decoded); err != nil {
		t.Fatalf("unmarshal next_cursor: %v", err)
	}
	qm, ok := decoded["query"].(map[string]any)
	if !ok {
		t.Fatalf("source_catalog next_cursor missing query object: %+v", decoded)
	}
	for _, k := range []string{
		"selection", "session_id", "source_instance_id",
		"unassigned_only", "include_subagents", "imported_only",
	} {
		if _, exists := qm[k]; !exists {
			t.Fatalf("source_catalog cursor query missing key %q: %+v", k, qm)
		}
	}

	// Cross-selection & changed filter/boolean flag replays MUST fail with HTTP 400 invalid_input.
	swappedQueries := []struct {
		name  string
		query map[string]any
	}{
		{"selection_repository", map[string]any{
			"selection": map[string]any{"kind": "repository", "repository_id": repoStr},
		}},
		{"selection_unassigned", map[string]any{
			"selection": map[string]any{"kind": "unassigned"},
		}},
		{"imported_only_true", map[string]any{
			"selection": map[string]any{"kind": "all"}, "imported_only": true,
		}},
		{"include_subagents_true", map[string]any{
			"selection": map[string]any{"kind": "all"}, "include_subagents": true,
		}},
		{"unassigned_only_true", map[string]any{
			"selection": map[string]any{"kind": "all"}, "unassigned_only": true,
		}},
		{"session_id_filter", map[string]any{
			"selection": map[string]any{"kind": "all"}, "session_id": "sess-qswap",
		}},
	}
	for _, tc := range swappedQueries {
		code, resp, _ := env.postJSON(cookie, csrf, "/api/read", map[string]any{
			"kind": "source_catalog", "query": tc.query,
			"after": cur, "expected_frontier": p1["frontier"], "limit": 1,
		})
		if code != 400 || resp["error"] != "invalid_input" {
			t.Fatalf("source_catalog query swap %s expected 400 invalid_input, got %d %v", tc.name, code, resp)
		}
	}

	// Missing/null/partial query inside cursor MUST fail with HTTP 400 invalid_input.
	badCursors := []struct {
		name string
		raw  string
	}{
		{"missing_query", mutateCursorJSON(t, cur, func(m map[string]any) { delete(m, "query") })},
		{"null_query", mutateCursorJSON(t, cur, func(m map[string]any) { m["query"] = nil })},
		{"missing_bool_key", mutateCursorJSON(t, cur, func(m map[string]any) {
			delete(m["query"].(map[string]any), "imported_only")
		})},
		{"null_selection", mutateCursorJSON(t, cur, func(m map[string]any) {
			m["query"].(map[string]any)["selection"] = nil
		})},
	}
	for _, bc := range badCursors {
		code, resp, _ := env.postJSON(cookie, csrf, "/api/read", map[string]any{
			"kind": "source_catalog", "query": map[string]any{"selection": map[string]any{"kind": "all"}},
			"after": bc.raw, "expected_frontier": p1["frontier"], "limit": 1,
		})
		if code != 400 || resp["error"] != "invalid_input" {
			t.Fatalf("source_catalog bad cursor %s expected 400 invalid_input, got %d %v", bc.name, code, resp)
		}
	}

	// Identical normalized query (with explicit defaults) advances cleanly to page 2 and terminates.
	p2 := mustPostOK(t, env, cookie, csrf, "/api/read", map[string]any{
		"kind": "source_catalog",
		"query": map[string]any{
			"selection":          map[string]any{"kind": "all"},
			"session_id":         nil,
			"source_instance_id": nil,
			"unassigned_only":    false,
			"include_subagents":  false,
			"imported_only":      false,
		},
		"after": cur, "expected_frontier": p1["frontier"], "limit": 1,
	})
	if p2["count"] != float64(1) || p2["next_cursor"] != nil ||
		!strings.Contains(p2["html"].(string), "sess-qswap-2") {
		t.Fatalf("source_catalog valid page 2 mismatch: count=%v next=%v html=%s",
			p2["count"], p2["next_cursor"], p2["html"])
	}
}
