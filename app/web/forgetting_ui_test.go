package web

import (
	"context"
	"path/filepath"
	"testing"

	"evertrace/core/model"
	"evertrace/memory/forgetting"
	"evertrace/storage/store"
)

func TestMechanicalForgettingVitalityFilterAndWakeRoute(t *testing.T) {
	env := newTestEnv(t, nil)
	seedRepoAndWorktree(t, env.store, filepath.Join(env.dir, "EverTrace"))

	dormantAtom := sampleAtom(testAtomID, testAtomRevID, "旧缓存规则", "摘要内容", model.RepositoryScope(testRepoID))
	seedAtom(t, env.store, dormantAtom, 0)

	activeID, activeRev := "atom:"+newUUIDv7String(), newUUIDv7String()
	seedAtom(t, env.store, sampleAtom(activeID, activeRev, "活跃规则", "活跃摘要", model.RepositoryScope(testRepoID)), 10)

	reason := forgetting.ReasonIdleExpired
	nowUS := env.curTime.UnixMicro()
	if err := env.store.WithWriteTx(context.Background(), func(tx *store.Tx) error {
		return tx.UpsertMemoryVitality(store.MemoryVitality{
			ObjectKind: forgetting.ObjectKindAtom, ObjectID: testAtomID,
			State: forgetting.StateDormant, DormantAtUS: &nowUS, DormantReason: &reason,
			FadeMultiplierBPS: 5000, UpdatedAtUS: nowUS,
		})
	}); err != nil {
		t.Fatalf("seed dormant vitality: %v", err)
	}
	fg, err := forgetting.New(env.store)
	if err != nil {
		t.Fatalf("reload forgetting: %v", err)
	}
	env.srv.forgetting = fg

	if code, _, _ := env.postJSON("/api/read", map[string]any{"kind": "list", "query": map[string]any{"vitality": "invalid"}}); code != 400 {
		t.Fatalf("invalid vitality filter expected 400, got %d", code)
	}

	listResp := env.mustPostOK("/api/read", map[string]any{
		"kind": "list", "query": map[string]any{"kind": "facts_and_constraints", "vitality": "dormant"},
	})
	if !jsonContains(listResp, "旧缓存规则") || jsonContains(listResp, "活跃规则") {
		t.Fatalf("dormant filter mismatch: %v", listResp)
	}

	dResp := env.mustPostOK("/api/read", map[string]any{
		"kind": "detail", "surface": "explorer", "object_kind": "atom_revision", "reference": testAtomID, "revision": testAtomRevID,
	})
	if dResp["can_wake"] != true {
		t.Fatalf("dormant detail expected can_wake=true: %v", dResp)
	}
	aResp := env.mustPostOK("/api/read", map[string]any{
		"kind": "detail", "surface": "explorer", "object_kind": "atom_revision", "reference": activeID, "revision": activeRev,
	})
	if aResp["can_wake"] != false {
		t.Fatalf("active detail expected can_wake=false: %v", aResp)
	}

	if code, _, _ := env.postJSON("/api/wake-memory", map[string]any{
		"request_id": testReqID, "frontier": "1",
		"target": map[string]any{"kind": "core_membership", "core_membership_id": "coremem:019d0000-0000-7000-8000-000000000099"},
	}); code != 400 {
		t.Errorf("wake-memory on core_membership expected 400, got %d", code)
	}

	wResp := env.mustPostOK("/api/wake-memory", map[string]any{
		"request_id": testReqID, "frontier": "1",
		"target": map[string]any{"kind": "atom", "atom_id": testAtomID},
	})
	if wResp["status"] != "applied" {
		t.Fatalf("wake-memory atom failed: %v", wResp)
	}
	afterResp := env.mustPostOK("/api/read", map[string]any{
		"kind": "detail", "surface": "explorer", "object_kind": "atom_revision", "reference": testAtomID, "revision": testAtomRevID,
	})
	if afterResp["can_wake"] != false {
		t.Errorf("woken atom detail should have can_wake=false")
	}
}
