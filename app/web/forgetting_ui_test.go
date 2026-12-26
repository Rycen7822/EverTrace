package web

import (
	"context"
	"path/filepath"
	"strings"
	"testing"

	"evertrace/core/model"
	"evertrace/memory/forgetting"
	"evertrace/storage/store"
)

func TestMechanicalForgettingVitalityFilterWakeRouteAndTemplates(t *testing.T) {
	env := newTestEnv(t, nil)
	seedRepoAndWorktree(t, env.store, filepath.Join(env.dir, "EverTrace"))

	dormantAtom := sampleAtom(testAtomID, testAtomRevID, "旧缓存规则", "摘要内容", model.RepositoryScope(testRepoID))
	seedAtom(t, env.store, dormantAtom, 0)

	activeID := "atom:" + newUUIDv7String()
	activeRev := newUUIDv7String()
	activeAtom := sampleAtom(activeID, activeRev, "活跃规则", "活跃摘要", model.RepositoryScope(testRepoID))
	seedAtom(t, env.store, activeAtom, 10)

	reason := forgetting.ReasonIdleExpired
	nowUS := env.curTime.UnixMicro()
	if err := env.store.WithWriteTx(context.Background(), func(tx *store.Tx) error {
		return tx.UpsertMemoryVitality(store.MemoryVitality{
			ObjectKind:        forgetting.ObjectKindAtom,
			ObjectID:          testAtomID,
			State:             forgetting.StateDormant,
			DormantAtUS:       &nowUS,
			DormantReason:     &reason,
			FadeMultiplierBPS: 5000,
			UpdatedAtUS:       nowUS,
		})
	}); err != nil {
		t.Fatalf("seed dormant vitality: %v", err)
	}
	fg, err := forgetting.New(env.store)
	if err != nil {
		t.Fatalf("reload forgetting: %v", err)
	}
	env.srv.forgetting = fg

	cookie, csrf := env.login()

	badCode, _, _ := env.postJSON(cookie, csrf, "/api/read", map[string]any{
		"kind":  "list",
		"query": map[string]any{"vitality": "invalid"},
	})
	if badCode != 400 {
		t.Fatalf("invalid vitality filter expected 400, got %d", badCode)
	}

	code, listResp, _ := env.postJSON(cookie, csrf, "/api/read", map[string]any{
		"kind":  "list",
		"query": map[string]any{"kind": "facts_and_constraints", "vitality": "dormant"},
	})
	if code != 200 {
		t.Fatalf("dormant list failed: %d %v", code, listResp)
	}
	listHTML, _ := listResp["html"].(string)
	if !strings.Contains(listHTML, "已休眠") || !strings.Contains(listHTML, "memory-item-muted") {
		t.Errorf("dormant list HTML missing muted styling or 已休眠 badge: %s", listHTML)
	}
	if strings.Contains(listHTML, "活跃规则") {
		t.Errorf("dormant filter leaked active memory")
	}

	dCode, dResp, _ := env.postJSON(cookie, csrf, "/api/read", map[string]any{
		"kind":        "detail",
		"surface":     "explorer",
		"object_kind": "atom_revision",
		"reference":   testAtomID,
		"revision":    testAtomRevID,
		"frontier":    "1",
	})
	if dCode != 200 {
		t.Fatalf("dormant detail failed: %d %v", dCode, dResp)
	}
	dormantDetailHTML, _ := dResp["html"].(string)
	for _, must := range []string{"data-wake-memory", "唤醒恢复", "长期未用休眠"} {
		if !strings.Contains(dormantDetailHTML, must) {
			t.Errorf("dormant detail HTML missing %q", must)
		}
	}

	aCode, aResp, _ := env.postJSON(cookie, csrf, "/api/read", map[string]any{
		"kind":        "detail",
		"surface":     "explorer",
		"object_kind": "atom_revision",
		"reference":   activeID,
		"revision":    activeRev,
		"frontier":    "1",
	})
	if aCode != 200 {
		t.Fatalf("active detail failed: %d %v", aCode, aResp)
	}
	activeDetailHTML, _ := aResp["html"].(string)
	if strings.Contains(activeDetailHTML, "data-wake-memory") {
		t.Errorf("active detail must NOT render data-wake-memory button")
	}

	cmCode, _, _ := env.postJSON(cookie, csrf, "/api/wake-memory", map[string]any{
		"request_id": testReqID,
		"frontier":   "1",
		"target": map[string]any{
			"kind":               "core_membership",
			"core_membership_id": "coremem:019d0000-0000-7000-8000-000000000099",
		},
	})
	if cmCode != 400 {
		t.Errorf("wake-memory on core_membership expected 400, got %d", cmCode)
	}

	wCode, wResp, _ := env.postJSON(cookie, csrf, "/api/wake-memory", map[string]any{
		"request_id": testReqID,
		"frontier":   "1",
		"target":     map[string]any{"kind": "atom", "atom_id": testAtomID},
	})
	if wCode != 200 || wResp["status"] != "applied" {
		t.Fatalf("wake-memory atom failed: %d %v", wCode, wResp)
	}

	afterCode, afterResp, _ := env.postJSON(cookie, csrf, "/api/read", map[string]any{
		"kind":        "detail",
		"surface":     "explorer",
		"object_kind": "atom_revision",
		"reference":   testAtomID,
		"revision":    testAtomRevID,
		"frontier":    "1",
	})
	if afterCode != 200 {
		t.Fatalf("detail after wake failed: %d", afterCode)
	}
	if strings.Contains(afterResp["html"].(string), "data-wake-memory") {
		t.Errorf("woken atom detail should no longer display data-wake-memory")
	}
}
