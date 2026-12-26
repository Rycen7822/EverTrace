package web

import (
	"context"
	"fmt"
	"path/filepath"
	"strings"
	"testing"

	"evertrace/internal/codec"
	"evertrace/internal/model"
	"evertrace/internal/store"
)

func TestSourceCatalogTaskSelectionScopingAndMissingTask(t *testing.T) {
	env := newTestEnv(t, nil)
	ctx := context.Background()
	nowUS := int64(1_700_000_000_000_000)

	const (
		repo1 = "repo:01984000-0000-7000-8000-000000000001"
		repo2 = "repo:01984000-0000-7000-8000-000000000002"
		wt1   = "wt:01984000-0000-7000-8000-000000000001"
		wt2   = "wt:01984000-0000-7000-8000-000000000002"

		task1       = "task:01984000-0000-7000-8000-000000000101"
		taskReqRoot = "task:01984000-0000-7000-8000-000000000102"
		taskDeleted = "task:01984000-0000-7000-8000-000000000103"
		taskMissing = "task:01984000-0000-7000-8000-000000009999"

		sessTask1Ep  = "sess-t1-ep"
		instTask1Ep  = "session-rollout:sess-t1-ep:live"
		sessTask1Rec = "sess-t1-rec"
		instTask1Rec = "session-rollout:sess-t1-rec:live"
		sessReqRoot  = "sess-t-root"
		instReqRoot  = "session-rollout:sess-t-root:live"
		sessRepo1Oth = "sess-r1-unrelated"
		instRepo1Oth = "session-rollout:sess-r1-unrelated:live"
		sessRepo2    = "sess-r2-other"
		instRepo2    = "session-rollout:sess-r2-other:live"
		sessUnass    = "sess-unassigned"
		instUnass    = "session-rollout:sess-unassigned:live"
	)

	seedRepoWithFixture(t, env.store, repo1, wt1, task1, filepath.Join(env.dir, "cat-r1"), false, false)
	seedRepoWithFixture(t, env.store, repo2, wt2, "task:01984000-0000-7000-8000-000000000202",
		filepath.Join(env.dir, "cat-r2"), false, false)

	obsTask1Rec := "obs:" + strings.Repeat("1", 64)
	obsReqRoot := "obs:" + strings.Repeat("2", 64)
	srcRev := strings.Repeat("e", 64)

	if err := env.store.WithWriteTx(ctx, func(tx *store.Tx) error {
		r1, w1, r2, w2 := repo1, wt1, repo2, wt2
		t1 := task1

		// Additional tasks: taskReqRoot (linked via request_root_refs) and taskDeleted (in object_deletions).
		if err := tx.UpsertTask(store.Task{
			RevisionID: newUUIDv7String(), TaskID: taskReqRoot, IsCurrent: true,
			Lifecycle: "active", CanonicalGoal: "Root ref task",
			CreatedAtUS: nowUS, OccurredAtUS: nowUS, IngestedAtUS: nowUS,
			PayloadJSON: fmt.Sprintf(`{"request_root_refs":[%q]}`, obsReqRoot),
		}); err != nil {
			return err
		}
		if err := tx.UpsertTask(store.Task{
			RevisionID: newUUIDv7String(), TaskID: taskDeleted, IsCurrent: false,
			Lifecycle: "abandoned", CanonicalGoal: "Non-current task",
			CreatedAtUS: nowUS, OccurredAtUS: nowUS, IngestedAtUS: nowUS, PayloadJSON: `{}`,
		}); err != nil {
			return err
		}

		// Seed 6 sessions across repo1, repo2, and unassigned.
		type sessSpec struct {
			sid, inst, title string
			repo, wt         *string
			ts               int64
		}
		for _, sp := range []sessSpec{
			{sessTask1Ep, instTask1Ep, "TITLE_T1_EP", &r1, &w1, nowUS + 600},
			{sessTask1Rec, instTask1Rec, "TITLE_T1_REC", &r1, &w1, nowUS + 500},
			{sessReqRoot, instReqRoot, "TITLE_REQ_ROOT", &r1, &w1, nowUS + 400},
			{sessRepo1Oth, instRepo1Oth, "TITLE_R1_UNRELATED", &r1, &w1, nowUS + 300},
			{sessRepo2, instRepo2, "TITLE_R2_OTHER", &r2, &w2, nowUS + 200},
			{sessUnass, instUnass, "TITLE_UNASSIGNED", nil, nil, nowUS + 100},
		} {
			inst := sp.inst
			title := sp.title
			wsKind := "unassigned"
			if sp.repo != nil {
				wsKind = "repository"
			}
			if err := tx.UpsertSession(store.Session{
				SourceKey: sp.inst, SessionID: sp.sid, SourceInstanceID: &inst,
				Revision: 1, SourcePath: filepath.Join(env.dir, sp.sid+".jsonl"),
				SourceFormat: "codex_session_jsonl", SourceRevision: srcRev,
				SourceFingerprint: srcRev, Title: &title,
				MetadataState: "indexed", BodyState: "imported",
				WorkspaceResolutionKind: wsKind, ResolvedRepositoryID: sp.repo,
				ResolvedWorktreeID: sp.wt, UpdatedAtUS: sp.ts, MetadataJSON: "{}",
			}); err != nil {
				return err
			}
		}

		// Link task1 -> sessTask1Ep via work_episodes/episode_sessions.
		epID := "ep:01984000-0000-7000-8000-000000000301"
		epRev := "01984000-0000-7000-8000-000000000302"
		ep := model.WorkEpisode{
			EpisodeID: model.WorkEpisodeID(epID), RevisionID: model.RevisionID(epRev),
			TaskID: model.TaskID(task1), WorkstreamID: "ws:01984000-0000-7000-8000-000000000301",
			LifecycleStatus: model.EpisodeClosed, BoundaryStatus: model.BoundaryConfirmed,
			SourceWatermark: 5,
			PhaseContract:   model.PhaseContract{PhaseKind: model.PhaseImplement, PhaseLabel: "p", LocalGoal: "g"},
			SourceObservationRefs: codec.NonNilSlice[model.SourceObservationID]{
				model.SourceObservationID(obsTask1Rec),
			},
		}
		rawEp, err := codec.MarshalCanonical(ep)
		if err != nil {
			return err
		}
		if err := tx.UpsertWorkEpisode(store.WorkEpisode{
			RevisionID: epRev, EpisodeID: epID, IsCurrent: true,
			TaskID: task1, WorkstreamID: ep.WorkstreamID.String(),
			RepositoryID: &r1, WorktreeID: &w1,
			LifecycleStatus: "closed", BoundaryStatus: "confirmed",
			SourceWatermark: 5, SemanticWatermark: 5,
			OccurredAtUS: nowUS, IngestedAtUS: nowUS, PayloadJSON: string(rawEp),
		}, sessTask1Ep); err != nil {
			return err
		}

		// Link task1 -> sessTask1Rec via source_records.task_id.
		surf := `{"type":"user","message":"hi"}`
		if err := tx.UpsertSourceRecord(store.SourceRecord{
			SourceObservationID: obsTask1Rec, SourceReceiptID: "src:" + strings.Repeat("1", 64),
			SourceInstanceID: instTask1Rec, SourceRevision: srcRev,
			SourceRecordIdentity: "rec-t1", SourceSessionRef: sessTask1Rec,
			SourceKind: "codex_session_jsonl", ObservationRole: "message",
			ArchiveMode: "exact", SourceSequence: 1, CasRef: "cas:t1",
			ProtectedLength: int64(len(surf)), OriginalLength: int64(len(surf)),
			EventTimeUS: nowUS, RecordedAtUS: nowUS,
			RepositoryID: &r1, WorktreeID: &w1, TaskID: &t1, SurfaceText: &surf,
			ReceiptJSON: `{}`, ObservationJSON: `{"source_role":"user"}`,
		}); err != nil {
			return err
		}

		// Link taskReqRoot -> sessReqRoot via tasks.payload_json.request_root_refs -> source_records.
		return tx.UpsertSourceRecord(store.SourceRecord{
			SourceObservationID: obsReqRoot, SourceReceiptID: "src:" + strings.Repeat("2", 64),
			SourceInstanceID: instReqRoot, SourceRevision: srcRev,
			SourceRecordIdentity: "rec-root", SourceSessionRef: sessReqRoot,
			SourceKind: "codex_session_jsonl", ObservationRole: "message",
			ArchiveMode: "exact", SourceSequence: 1, CasRef: "cas:root",
			ProtectedLength: int64(len(surf)), OriginalLength: int64(len(surf)),
			EventTimeUS: nowUS, RecordedAtUS: nowUS,
			RepositoryID: &r1, WorktreeID: &w1, SurfaceText: &surf,
			ReceiptJSON: `{}`, ObservationJSON: `{"source_role":"user"}`,
		})
	}); err != nil {
		t.Fatalf("seed task catalog fixtures: %v", err)
	}

	cookie, csrf := env.login()

	// 1. selection.task_id=task1 returns ONLY sessTask1Ep + sessTask1Rec (2 sessions),
	// strictly excluding repo1-unrelated, repo2, and unassigned sessions!
	r1 := mustPostOK(t, env, cookie, csrf, "/api/read", map[string]any{
		"kind":  "source_catalog",
		"query": map[string]any{"selection": map[string]any{"kind": "task", "task_id": task1}},
	})
	if r1["state"] != "ready" || r1["count"] != float64(2) || r1["matching_count"] != "2" {
		t.Fatalf("source_catalog(task1) expected state=ready count=2, got state=%v count=%v matching=%v",
			r1["state"], r1["count"], r1["matching_count"])
	}
	h1 := r1["html"].(string)
	if !strings.Contains(h1, "TITLE_T1_EP") || !strings.Contains(h1, "TITLE_T1_REC") {
		t.Fatalf("source_catalog(task1) missing linked sessions:\n%s", h1)
	}
	for _, forbidden := range []string{"TITLE_REQ_ROOT", "TITLE_R1_UNRELATED", "TITLE_R2_OTHER", "TITLE_UNASSIGNED"} {
		if strings.Contains(h1, forbidden) {
			t.Fatalf("source_catalog(task1) leaked unrelated session %s:\n%s", forbidden, h1)
		}
	}

	// Exact source_instance_id lookup on unrelated session MUST NOT bypass task1 selection.
	r1Bypass := mustPostOK(t, env, cookie, csrf, "/api/read", map[string]any{
		"kind": "source_catalog",
		"query": map[string]any{
			"selection":          map[string]any{"kind": "task", "task_id": task1},
			"source_instance_id": instRepo2,
		},
	})
	if strings.Contains(r1Bypass["detail_html"].(string), instRepo2) {
		t.Fatalf("source_catalog(task1) exact lookup bypassed task scope:\n%s", r1Bypass["detail_html"])
	}

	// 2. selection.task_id=taskReqRoot returns ONLY sessReqRoot (via request_root_refs).
	rRoot := mustPostOK(t, env, cookie, csrf, "/api/read", map[string]any{
		"kind":  "source_catalog",
		"query": map[string]any{"selection": map[string]any{"kind": "task", "task_id": taskReqRoot}},
	})
	if rRoot["state"] != "ready" || rRoot["count"] != float64(1) || rRoot["matching_count"] != "1" ||
		!strings.Contains(rRoot["html"].(string), "TITLE_REQ_ROOT") {
		t.Fatalf("source_catalog(taskReqRoot) mismatch: %+v", rRoot)
	}

	// 3. Nonexistent task AND deleted/forgotten task MUST return state="missing" with 0 items & nil matching_count!
	for _, tid := range []string{taskMissing, taskDeleted} {
		rm := mustPostOK(t, env, cookie, csrf, "/api/read", map[string]any{
			"kind":  "source_catalog",
			"query": map[string]any{"selection": map[string]any{"kind": "task", "task_id": tid}},
		})
		if rm["state"] != "missing" || rm["count"] != float64(0) || rm["matching_count"] != nil ||
			strings.Contains(rm["html"].(string), "TITLE_") {
			t.Fatalf("source_catalog(missing/deleted %s) leaked: %+v", tid, rm)
		}
	}
}
