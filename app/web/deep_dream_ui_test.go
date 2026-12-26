package web

import (
	"context"
	"net/http"
	"testing"

	"evertrace/core/codec"
	"evertrace/core/model"
	"evertrace/edge/ipc"
)

func TestDeepDreamTriggerRouteGuardsAndErrorMapping(t *testing.T) {
	var calls []*model.RepositoryID
	var triggerErr error

	env := newTestEnv(t, func(o *Options) {
		o.TriggerDeepDream = func(_ context.Context, repoID *model.RepositoryID) (*ipc.DeepDreamTriggerResponse, error) {
			calls = append(calls, repoID)
			if triggerErr != nil {
				return nil, triggerErr
			}
			return &ipc.DeepDreamTriggerResponse{
				Status:              ipc.DeepDreamQueued,
				QueuedJobIDs:        codec.NonNilSlice[model.JobID]{model.JobID(testJobID)},
				SkippedRepositories: 0,
			}, nil
		}
	})

	resp := env.mustPostOK("/api/trigger-deep-dream", map[string]any{"repository_id": testRepoID})
	if resp["status"] != "queued" {
		t.Fatalf("repo trigger failed: %v", resp)
	}
	env.mustPostOK("/api/trigger-deep-dream", map[string]any{"repository_id": nil})
	env.mustPostOK("/api/trigger-deep-dream", map[string]any{})
	if len(calls) != 3 || calls[0] == nil || calls[0].String() != testRepoID || calls[1] != nil || calls[2] != nil {
		t.Fatalf("unexpected trigger calls: %+v", calls)
	}

	for _, bad := range []map[string]any{
		{"repository_id": "repo:invalid"},
		{"repository_id": testWorktreeID},
		{"repository_id": 42},
		{"repository_id": nil, "extra": true},
	} {
		c, errResp, _ := env.postJSON("/api/trigger-deep-dream", bad)
		if c != http.StatusBadRequest || errResp["error"] != "invalid_input" {
			t.Errorf("bad payload %v expected 400 invalid_input, got %d %v", bad, c, errResp)
		}
	}

	if r := env.doReq(http.MethodGet, "/api/trigger-deep-dream", nil, nil); r.Code != http.StatusMethodNotAllowed {
		t.Errorf("GET /api/trigger-deep-dream expected 405, got %d", r.Code)
	}

	triggerErr = model.NewError(model.ErrorMaintenanceMode, "paused")
	if c, r, _ := env.postJSON("/api/trigger-deep-dream", map[string]any{}); c != http.StatusServiceUnavailable || r["error"] != "maintenance_mode" {
		t.Errorf("maintenance error expected 503 maintenance_mode, got %d %v", c, r)
	}
}
