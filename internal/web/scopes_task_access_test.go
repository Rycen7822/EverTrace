package web

import (
	"context"
	"fmt"
	"path/filepath"
	"strings"
	"testing"

	"evertrace/internal/store"
)

func TestWebUIScopesRedactsBlockedTaskGoalsAndBlocksNameOracle(t *testing.T) {
	env := newTestEnv(t, nil)
	ctx := context.Background()
	nowUS := int64(1_700_000_000_000_000)

	const (
		repoActive   = "repo:01983000-0000-7000-8000-000000000001"
		repoDisabled = "repo:01983000-0000-7000-8000-000000000002"
		repoRevoked  = "repo:01983000-0000-7000-8000-000000000003"
		repoPurged   = "repo:01983000-0000-7000-8000-000000000004"

		wtActive   = "wt:01983000-0000-7000-8000-000000000001"
		wtDisabled = "wt:01983000-0000-7000-8000-000000000002"
		wtRevoked  = "wt:01983000-0000-7000-8000-000000000003"
		wtPurged   = "wt:01983000-0000-7000-8000-000000000004"

		taskActive  = "task:01983000-0000-7000-8000-000000000101"
		taskRevoked = "task:01983000-0000-7000-8000-000000000102"
		taskDisEp   = "task:01983000-0000-7000-8000-000000000103"
		taskPurged  = "task:01983000-0000-7000-8000-000000000104"
		taskActBind = "task:01983000-0000-7000-8000-000000000105"
	)

	seedRepoWithFixture(t, env.store, repoActive, wtActive, "task:01983000-0000-7000-8000-000000000091",
		filepath.Join(env.dir, "act-sc"), false, false)
	seedRepoWithFixture(t, env.store, repoDisabled, wtDisabled, "task:01983000-0000-7000-8000-000000000092",
		filepath.Join(env.dir, "dis-sc"), true, false)
	seedRepoWithFixture(t, env.store, repoRevoked, wtRevoked, "task:01983000-0000-7000-8000-000000000093",
		filepath.Join(env.dir, "rev-sc"), false, true)
	seedRepoWithFixture(t, env.store, repoPurged, wtPurged, "task:01983000-0000-7000-8000-000000000094",
		filepath.Join(env.dir, "prg-sc"), false, false)

	if err := env.store.WithWriteTx(ctx, func(tx *store.Tx) error {
		stmt, _, err := tx.Conn().Prepare(`
			INSERT INTO scope_purges (
				repository_id, repository_revision, stage, confirmation_frontier,
				deletion_generation, next_ordinal, purge_job_id, recorded_at_us, updated_seq, payload_json
			) VALUES (?, 1, 'purged', 1, 1, 0, 'job:sc-purge-1', ?, 10, '{}')
		`)
		if err != nil {
			return err
		}
		stmt.BindText(1, repoPurged)
		stmt.BindInt64(2, nowUS)
		if err := stmt.Exec(); err != nil {
			stmt.Close()
			return err
		}
		stmt.Close()

		tasks := []struct {
			id, goal, payload string
		}{
			{taskActive, "Active visible goal alpha", `{}`},
			{taskRevoked, "SECRET_REVOKED_TASK_GOAL", `{}`},
			{taskDisEp, "SECRET_DISABLED_EPISODE_GOAL", `{}`},
			{taskPurged, "SECRET_PURGED_TASK_GOAL",
				fmt.Sprintf(`{"scope_memberships":[{"repository_instance_id":%q}]}`, repoPurged)},
			{taskActBind, "Active binding goal beta", `{}`},
		}
		for i, tk := range tasks {
			if err := tx.UpsertTask(store.Task{
				RevisionID: newUUIDv7String(), TaskID: tk.id, IsCurrent: true,
				Lifecycle: "active", CanonicalGoal: tk.goal,
				CreatedAtUS: nowUS + int64(i), OccurredAtUS: nowUS + int64(i),
				IngestedAtUS: nowUS + int64(i), PayloadJSON: tk.payload,
			}); err != nil {
				return err
			}
		}

		rAct, rRev, rDis, wAct := repoActive, repoRevoked, repoDisabled, wtActive
		tActBind := taskActBind
		if err := tx.UpsertWorkstream(store.Workstream{
			RevisionID: newUUIDv7String(), WorkstreamID: "ws:01983000-0000-7000-8000-000000000001",
			IsCurrent: true, TaskID: taskActive, RepositoryID: &rAct, WorktreeID: &wAct,
			Status: "active", PayloadJSON: `{}`,
		}); err != nil {
			return err
		}
		if err := tx.UpsertWorkstream(store.Workstream{
			RevisionID: newUUIDv7String(), WorkstreamID: "ws:01983000-0000-7000-8000-000000000002",
			IsCurrent: true, TaskID: taskRevoked, RepositoryID: &rRev,
			Status: "active", PayloadJSON: `{}`,
		}); err != nil {
			return err
		}
		if err := tx.UpsertWorkEpisode(store.WorkEpisode{
			RevisionID: newUUIDv7String(), EpisodeID: "ep:01983000-0000-7000-8000-000000000003",
			IsCurrent: true, TaskID: taskDisEp, WorkstreamID: "ws:01983000-0000-7000-8000-000000000003",
			RepositoryID: &rDis, LifecycleStatus: "closed", BoundaryStatus: "confirmed",
			SourceWatermark: 5, SemanticWatermark: 5, OccurredAtUS: nowUS, IngestedAtUS: nowUS,
			PayloadJSON: `{}`,
		}, "sess-dis-sc"); err != nil {
			return err
		}
		return tx.UpsertWorkBinding(store.WorkBinding{
			RecordID: "wb:sc-act-bind", RecordKind: "work_binding", ObjectID: "wbobj:sc-act-bind",
			RevisionID: newUUIDv7String(), Generation: 1, IsCurrent: true,
			PrimaryTaskID: &tActBind, WorktreeID: &wAct, ResolutionState: "resolved",
			RecordedAtUS: nowUS, PayloadJSON: `{}`,
		})
	}); err != nil {
		t.Fatalf("seed scopes fixtures: %v", err)
	}

	cookie, csrf := env.login()

	// 1. Root scopes listing: active task goal visible; revoked/disabled task goals redacted
	// with names_complete=false and access-denied notice; purged task completely excluded.
	root := mustPostOK(t, env, cookie, csrf, "/api/read", map[string]any{
		"kind": "scopes", "query": map[string]any{"parent": nil, "name": ""},
	})
	rootHTML := root["html"].(string)
	if root["names_complete"] != false {
		t.Fatalf("scopes root expected names_complete=false with blocked tasks, got %v", root["names_complete"])
	}
	if !strings.Contains(rootHTML, "Active visible goal alpha") {
		t.Fatalf("scopes root missing active task goal:\n%s", rootHTML)
	}
	for _, secret := range []string{
		"SECRET_REVOKED_TASK_GOAL", "SECRET_DISABLED_EPISODE_GOAL", "SECRET_PURGED_TASK_GOAL", taskPurged,
	} {
		if strings.Contains(rootHTML, secret) {
			t.Fatalf("scopes root leaked %q:\n%s", secret, rootHTML)
		}
	}
	if !strings.Contains(rootHTML, "暂时读不到这个任务的名称") {
		t.Fatalf("scopes root missing access-denied task placeholder:\n%s", rootHTML)
	}

	// 2. query.name substring oracle against revoked/disabled/purged task goals MUST return 0 items
	// with names_complete=false and matching_count=nil!
	for _, probe := range []string{"SECRET_REVOKED", "SECRET_DISABLED", "SECRET_PURGED"} {
		resp := mustPostOK(t, env, cookie, csrf, "/api/read", map[string]any{
			"kind": "scopes", "query": map[string]any{"parent": nil, "name": probe},
		})
		h := resp["html"].(string)
		if resp["names_complete"] != false || resp["matching_count"] != nil {
			t.Fatalf("scopes name oracle %q expected names_complete=false matching_count=nil, got %+v",
				probe, resp)
		}
		if strings.Contains(h, taskRevoked) || strings.Contains(h, taskDisEp) ||
			strings.Contains(h, taskPurged) || strings.Contains(h, "scope-entry") {
			t.Fatalf("scopes name oracle %q matched redacted/purged task:\n%s", probe, h)
		}
	}

	// 3. Parent-child links across 6-table closure:
	// - parent=worktree(wtActive) discovers BOTH workstream-linked taskActive AND work_binding-linked taskActBind!
	wtChildren := mustPostOK(t, env, cookie, csrf, "/api/read", map[string]any{
		"kind": "scopes",
		"query": map[string]any{
			"parent": map[string]any{"kind": "worktree", "worktree_id": wtActive},
			"name":   "",
		},
	})
	wtHTML := wtChildren["html"].(string)
	if !strings.Contains(wtHTML, "Active visible goal alpha") ||
		!strings.Contains(wtHTML, "Active binding goal beta") {
		t.Fatalf("scopes(parent=wtActive) missing 6-table linked tasks:\n%s", wtHTML)
	}
	// - parent=task(taskRevoked) exposes 0 blocked links.
	revChildren := mustPostOK(t, env, cookie, csrf, "/api/read", map[string]any{
		"kind": "scopes",
		"query": map[string]any{
			"parent": map[string]any{"kind": "task", "task_id": taskRevoked},
			"name":   "",
		},
	})
	if strings.Contains(revChildren["html"].(string), repoRevoked) ||
		strings.Contains(revChildren["html"].(string), "scope-entry") {
		t.Fatalf("scopes(parent=taskRevoked) leaked blocked repo link:\n%s", revChildren["html"].(string))
	}
}
