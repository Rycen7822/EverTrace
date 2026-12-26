package web

import (
	"context"
	"path/filepath"
	"strconv"
	"testing"

	"evertrace/core/codec"
	"evertrace/core/model"
	"evertrace/storage/store"
)

func TestWebUIAccessControlAcrossEndpointsAndTaskClosure(t *testing.T) {
	env := newTestEnv(t, nil)
	ctx := context.Background()
	nowUS := int64(1_700_000_000_000_000)

	repoOK := testRepoID
	repoDis := "repo:019d0000-0000-7000-8000-0000000000a1"
	repoRev := "repo:019d0000-0000-7000-8000-0000000000a2"
	wtOK := testWorktreeID
	wtDis := "wt:019d0000-0000-7000-8000-0000000000b1"
	taskBlocked := "task:019d0000-0000-7000-8000-0000000000c1"
	taskAllowed := testTaskID
	secretGoal := "TOP_SECRET_TASK_ORACLE_GOAL"

	if err := env.store.WithWriteTx(ctx, func(tx *store.Tx) error {
		for _, r := range []store.Repository{
			{
				RepositoryID: repoOK, CurrentPath: filepath.Join(env.dir, "ok-repo"), RepositoryRevision: 1,
				ObjectFormat: "sha1", CommonDirDev: 1, CommonDirIno: 1, RecordedAtUS: nowUS, PayloadJSON: `{}`,
			},
			{
				RepositoryID: repoDis, CurrentPath: filepath.Join(env.dir, "dis-repo"), RepositoryRevision: 1,
				ObjectFormat: "sha1", CommonDirDev: 1, CommonDirIno: 2, UserDisabled: true, RecordedAtUS: nowUS, PayloadJSON: `{}`,
			},
			{
				RepositoryID: repoRev, CurrentPath: filepath.Join(env.dir, "rev-repo"), RepositoryRevision: 1,
				ObjectFormat: "sha1", CommonDirDev: 1, CommonDirIno: 3, TrustRevoked: true, RecordedAtUS: nowUS, PayloadJSON: `{}`,
			},
		} {
			if err := tx.UpsertRepository(r); err != nil {
				return err
			}
		}
		for _, w := range []store.Worktree{
			{
				WorktreeID: wtOK, WorktreeRevision: 1, IsCurrent: true, RepositoryID: repoOK, Kind: "main",
				Lifecycle: "active", CurrentPath: ptrStr(filepath.Join(env.dir, "ok-repo")), RecordedAtUS: nowUS, PayloadJSON: `{}`,
			},
			{
				WorktreeID: wtDis, WorktreeRevision: 1, IsCurrent: true, RepositoryID: repoDis, Kind: "main",
				Lifecycle: "active", CurrentPath: ptrStr(filepath.Join(env.dir, "dis-repo")), RecordedAtUS: nowUS, PayloadJSON: `{}`,
			},
		} {
			if err := tx.UpsertWorktree(w); err != nil {
				return err
			}
		}
		if err := tx.UpsertTask(store.Task{
			RevisionID: newUUIDv7String(), TaskID: taskAllowed, IsCurrent: true, CanonicalGoal: "Public Task",
			Lifecycle: "active", CreatedAtUS: nowUS, OccurredAtUS: nowUS, IngestedAtUS: nowUS, PayloadJSON: `{}`,
		}); err != nil {
			return err
		}
		if err := tx.UpsertTask(store.Task{
			RevisionID: newUUIDv7String(), TaskID: taskBlocked, IsCurrent: true, CanonicalGoal: secretGoal,
			Lifecycle: "active", CreatedAtUS: nowUS, OccurredAtUS: nowUS, IngestedAtUS: nowUS, PayloadJSON: `{}`,
		}); err != nil {
			return err
		}
		// Link blocked task to disabled repo via worktree/task relation so task closure blocks it.
		if err := tx.UpsertRelation(store.Relation{RelationKind: "task_worktree", SourceID: taskBlocked, TargetID: wtDis}); err != nil {
			return err
		}
		// Link an episode under disabled repo to blocked task as well.
		epDis := model.WorkEpisode{
			EpisodeID: "ep:019d0000-0000-7000-8000-0000000000e1", RevisionID: "019d0000-0000-7000-8000-0000000000e2",
			TaskID: model.TaskID(taskBlocked), BoundaryStatus: model.BoundaryConfirmed,
			PhaseContract:         model.PhaseContract{PhaseKind: model.PhaseImplement, PhaseLabel: "SecretPhase", LocalGoal: "SecretGoal"},
			SourceObservationRefs: codec.NonNilSlice[model.SourceObservationID]{}, SemanticDigestRefs: codec.NonNilSlice[string]{},
			OpenLoops: codec.NonNilSlice[string]{},
		}
		epRaw, _ := codec.MarshalCanonical(epDis)
		return tx.UpsertWorkEpisode(store.WorkEpisode{
			RevisionID: epDis.RevisionID.String(), EpisodeID: epDis.EpisodeID.String(), IsCurrent: true,
			TaskID: taskBlocked, WorkstreamID: "ws:019d0000-0000-7000-8000-0000000000f1",
			RepositoryID: &repoDis, WorktreeID: &wtDis,
			LifecycleStatus: "closed", BoundaryStatus: "confirmed", SourceWatermark: 1,
			OccurredAtUS: nowUS, IngestedAtUS: nowUS, PayloadJSON: string(epRaw),
		})
	}); err != nil {
		t.Fatalf("seed ACL fixtures: %v", err)
	}

	okAtom := sampleAtom(testAtomID, testAtomRevID, "VisibleAtom", "Safe text", model.RepositoryScope(model.RepositoryID(repoOK)))
	disAtomID, disAtomRev := "atom:019d0000-0000-7000-8000-0000000000d1", "019d0000-0000-7000-8000-0000000000d2"
	disAtom := sampleAtom(disAtomID, disAtomRev, "DisabledSecretAtom", "Disabled secret", model.RepositoryScope(model.RepositoryID(repoDis)))
	revAtomID, revAtomRev := "atom:019d0000-0000-7000-8000-0000000000d3", "019d0000-0000-7000-8000-0000000000d4"
	revAtom := sampleAtom(revAtomID, revAtomRev, "RevokedSecretAtom", "Revoked secret", model.RepositoryScope(model.RepositoryID(repoRev)))
	okAtom.SupportsRevisionRefs = codec.NonNilSlice[model.RevisionID]{model.RevisionID(disAtomRev)}
	seedAtom(t, env.store, okAtom, 0)
	seedAtom(t, env.store, disAtom, 1)
	seedAtom(t, env.store, revAtom, 2)

	// 1. list(all) hides disabled & revoked repo atoms
	listAll := env.mustPostOK("/api/read", map[string]any{"kind": "list"})
	if !jsonContains(listAll, "VisibleAtom") || jsonContains(listAll, "DisabledSecretAtom") || jsonContains(listAll, "RevokedSecretAtom") {
		t.Fatalf("list(all) ACL leak: %v", listAll)
	}

	// 2. list(disabled repo / revoked repo / blocked task) reports scope_available=false
	for _, sel := range []map[string]any{
		{"kind": "repository", "repository_id": repoDis},
		{"kind": "repository", "repository_id": repoRev},
		{"kind": "task", "task_id": taskBlocked},
	} {
		r := env.mustPostOK("/api/read", map[string]any{"kind": "list", "query": map[string]any{"selection": sel}})
		if r["scope_available"] != false || int(r["count"].(float64)) != 0 {
			t.Errorf("blocked selection %v leaked data: %v", sel, r)
		}
	}

	// 3. detail / content / revisions / sources deny disabled & revoked atoms, and sources redacts linked disabled target
	for _, pair := range [][2]string{{disAtomID, disAtomRev}, {revAtomID, revAtomRev}} {
		det := env.mustPostOK("/api/read", map[string]any{
			"kind": "detail", "surface": "explorer", "object_kind": "atom_revision", "reference": pair[0], "revision": pair[1],
		})
		if det["found"] != false {
			t.Errorf("detail(%s) leaked blocked atom: %v", pair[0], det)
		}
		cnt := env.mustPostOK("/api/read", map[string]any{
			"kind": "content", "reference": pair[0], "revision": pair[1], "representation": "text",
		})
		if cnt["state"] != "access_denied" {
			t.Errorf("content(%s) expected access_denied, got %v", pair[0], cnt["state"])
		}
		revs := env.mustPostOK("/api/read", map[string]any{"kind": "revisions", "reference": pair[0], "revision": pair[1]})
		if revs["state"] != "access_denied" {
			t.Errorf("revisions(%s) expected access_denied, got %v", pair[0], revs["state"])
		}
	}
	srcLinks := env.mustPostOK("/api/read", map[string]any{"kind": "sources", "reference": testAtomID, "revision": testAtomRevID})
	if jsonContains(srcLinks, disAtomRev) {
		t.Fatalf("sources leaked linked disabled atom %s: %v", disAtomRev, srcLinks)
	}

	// 4. scopes redacts blocked task goal AND prevents task-name oracle via name filter
	scRoot := env.mustPostOK("/api/read", map[string]any{"kind": "scopes"})
	if jsonContains(scRoot, secretGoal) {
		t.Fatalf("scopes leaked blocked task goal: %v", scRoot)
	}
	scOracle := env.mustPostOK("/api/read", map[string]any{"kind": "scopes", "query": map[string]any{"name": "TOP_SECRET"}})
	if jsonContains(scOracle, taskBlocked) || scOracle["names_complete"] != false || scOracle["matching_count"] != nil {
		t.Fatalf("scopes task-name oracle leaked blocked task: %v", scOracle)
	}

	// 5. source_catalog denies blocked task & returns missing for unknown task
	scBlocked := env.mustPostOK("/api/read", map[string]any{
		"kind": "source_catalog", "query": map[string]any{"selection": map[string]any{"kind": "task", "task_id": taskBlocked}},
	})
	if scBlocked["state"] != "access_denied" {
		t.Fatalf("source_catalog blocked task expected access_denied, got %v", scBlocked["state"])
	}
	scMissing := env.mustPostOK("/api/read", map[string]any{
		"kind": "source_catalog", "query": map[string]any{"selection": map[string]any{"kind": "task", "task_id": "task:" + newUUIDv7String()}},
	})
	if scMissing["state"] != "missing" {
		t.Fatalf("source_catalog missing task expected missing, got %v", scMissing["state"])
	}

	// 6. list time_range basis (event vs recorded)
	earlyAtom := sampleAtom("atom:"+newUUIDv7String(), newUUIDv7String(), "EarlyEvent", "early", model.RepositoryScope(model.RepositoryID(repoOK)))
	earlyAtom.CreatedAtUS = nowUS - 10_000_000
	seedAtom(t, env.store, earlyAtom, 0)
	evList := env.mustPostOK("/api/read", map[string]any{
		"kind": "list",
		"query": map[string]any{
			"selection": map[string]any{"kind": "repository", "repository_id": repoOK},
			"time_range": map[string]any{
				"basis":    "event",
				"from_us":  strconv.FormatInt(nowUS-20_000_000, 10),
				"until_us": strconv.FormatInt(nowUS-5_000_000, 10),
			},
		},
	})
	if !jsonContains(evList, "EarlyEvent") || jsonContains(evList, "VisibleAtom") {
		t.Fatalf("event time_range filter mismatch: %v", evList)
	}
}
