package importer

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"

	"evertrace/internal/adapter"
	"evertrace/internal/ingest"
	"evertrace/internal/model"
	"evertrace/internal/store"
)

type hookInventoryAdapter struct {
	adapter.HostAdapter
	onPlanInventory func(ctx context.Context, req adapter.InventoryPlanReq)
}

func (a *hookInventoryAdapter) PlanInventory(
	ctx context.Context,
	req adapter.InventoryPlanReq,
	budget *adapter.PlanBudget,
) (adapter.FiniteAssetPlan, error) {
	if a.onPlanInventory != nil {
		a.onPlanInventory(ctx, req)
	}
	return a.HostAdapter.PlanInventory(ctx, req, budget)
}

func countCapabilityInventoriesForRepo(t *testing.T, ctx context.Context, st *store.Store, repoID string) int {
	t.Helper()
	var count int
	if err := st.WithReadTx(ctx, func(rx *store.ReadTx) error {
		stmt, _, err := rx.Conn().Prepare(
			`SELECT COUNT(*) FROM capability_inventories WHERE repository_id = ?`,
		)
		if err != nil {
			return err
		}
		defer stmt.Close()
		stmt.BindText(1, repoID)
		if stmt.Step() {
			count = stmt.ColumnInt(0)
		}
		return stmt.Err()
	}); err != nil {
		t.Fatalf("countCapabilityInventoriesForRepo(%s): %v", repoID, err)
	}
	return count
}

func TestInventoryScanQuantumRejectsPurgedRepositoryAndMidFlightPurge(t *testing.T) {
	ctx := context.Background()

	setupRepo := func(t *testing.T, h *testHarness, name string) (repoDir, repoID, wtID string) {
		t.Helper()
		repoDir = filepath.Join(h.homeDir, name)
		if err := os.MkdirAll(repoDir, 0o700); err != nil {
			t.Fatalf("mkdir %s: %v", name, err)
		}
		runGitCmd(t, repoDir, "init")
		if err := os.WriteFile(filepath.Join(repoDir, "README.md"), []byte("hello\n"), 0o600); err != nil {
			t.Fatalf("write README: %v", err)
		}
		runGitCmd(t, repoDir, "add", "README.md")
		runGitCmd(t, repoDir, "commit", "-m", "initial")

		skillDir := filepath.Join(repoDir, ".agents", "skills", "purge-check")
		if err := os.MkdirAll(skillDir, 0o700); err != nil {
			t.Fatalf("mkdir skillDir: %v", err)
		}
		skillContent := "---\nname: purge-check\ndescription: \"safe skill\"\n---\nBody.\n"
		if err := os.WriteFile(filepath.Join(skillDir, "SKILL.md"), []byte(skillContent), 0o600); err != nil {
			t.Fatalf("write SKILL.md: %v", err)
		}

		repoID = model.NewRepositoryID().String()
		wtID = model.NewWorktreeID().String()
		if err := h.store.WithWriteTx(ctx, func(tx *store.Tx) error {
			return tx.UpsertRepository(store.Repository{
				RepositoryID:       repoID,
				RepositoryRevision: 1,
				ObjectFormat:       "sha1",
				CurrentPath:        repoDir,
				RecordedAtUS:       h.now.UnixMicro(),
				UpdatedSeq:         tx.Seq(),
				PayloadJSON:        "{}",
			})
		}); err != nil {
			t.Fatalf("UpsertRepository: %v", err)
		}
		return repoDir, repoID, wtID
	}

	t.Run("pre_purged_repository_aborts_before_scanning_with_zero_resurrection", func(t *testing.T) {
		h := newTestHarness(t)
		repoDir, repoID, wtID := setupRepo(t, h, "inv-purged-pre")

		scanReq := InventoryScanReq{
			HostKind:      adapter.HostCodex,
			RepositoryID:  repoID,
			WorktreeID:    wtID,
			WorktreeRoot:  repoDir,
			Cwd:           repoDir,
			HomeDir:       h.homeDir,
			HostConfigDir: h.codexHome,
			TrustEvidence: model.TrustEvidence{State: model.TrustTrusted},
		}

		initialRes, err := h.inventory.ScanQuantum(ctx, scanReq)
		if err != nil {
			t.Fatalf("initial ScanQuantum: %v", err)
		}
		if got := countCapabilityInventoriesForRepo(t, ctx, h.store, repoID); got != 1 {
			t.Fatalf("expected 1 capability_inventories row before purge, got %d", got)
		}

		if _, err := h.ingestSvc.PurgeRepository(ctx, ingest.RepoScopePurgeReq{
			PurgeRepositoryRequest: store.PurgeRepositoryRequest{
				RepositoryID:       repoID,
				RepositoryRevision: 1,
			},
			RequestID: "req-purge-inv-pre",
		}); err != nil {
			t.Fatalf("PurgeRepository: %v", err)
		}
		if got := countCapabilityInventoriesForRepo(t, ctx, h.store, repoID); got != 0 {
			t.Fatalf("expected 0 capability_inventories rows after purge, got %d", got)
		}

		var planCalls atomic.Int32
		h.deps.Adapters[adapter.HostCodex] = &hookInventoryAdapter{
			HostAdapter: h.codexAd,
			onPlanInventory: func(_ context.Context, _ adapter.InventoryPlanReq) {
				planCalls.Add(1)
			},
		}

		if _, err := h.inventory.ScanQuantum(ctx, scanReq); !errors.Is(err, ErrUnavailable) {
			t.Fatalf("expected ErrUnavailable for purged repository ScanQuantum, got %v", err)
		}
		if got := planCalls.Load(); got != 0 {
			t.Fatalf("expected pre-check to abort before PlanInventory, got %d PlanInventory calls", got)
		}
		if got := countCapabilityInventoriesForRepo(t, ctx, h.store, repoID); got != 0 {
			t.Fatalf("purged repository resurrected capability_inventories row: count=%d", got)
		}
		if cur, err := h.inventory.IsSnapshotCurrent(ctx, initialRes.SnapshotID); err != nil || cur {
			t.Fatalf("expected IsSnapshotCurrent=false after purge, got (%v, %v)", cur, err)
		}
	})

	t.Run("mid_flight_purge_before_write_tx_fails_closed_without_persisting", func(t *testing.T) {
		h := newTestHarness(t)
		repoDir, repoID, wtID := setupRepo(t, h, "inv-purged-midflight")

		var purgedMidFlight atomic.Bool
		h.deps.Adapters[adapter.HostCodex] = &hookInventoryAdapter{
			HostAdapter: h.codexAd,
			onPlanInventory: func(cbCtx context.Context, _ adapter.InventoryPlanReq) {
				if purgedMidFlight.CompareAndSwap(false, true) {
					if _, err := h.ingestSvc.PurgeRepository(cbCtx, ingest.RepoScopePurgeReq{
						PurgeRepositoryRequest: store.PurgeRepositoryRequest{
							RepositoryID:       repoID,
							RepositoryRevision: 1,
						},
						RequestID: "req-purge-inv-midflight",
					}); err != nil {
						t.Errorf("mid-flight PurgeRepository: %v", err)
					}
				}
			},
		}

		scanReq := InventoryScanReq{
			HostKind:      adapter.HostCodex,
			RepositoryID:  repoID,
			WorktreeID:    wtID,
			WorktreeRoot:  repoDir,
			Cwd:           repoDir,
			HomeDir:       h.homeDir,
			HostConfigDir: h.codexHome,
			TrustEvidence: model.TrustEvidence{State: model.TrustTrusted},
		}
		if _, err := h.inventory.ScanQuantum(ctx, scanReq); !errors.Is(err, ErrUnavailable) {
			t.Fatalf("expected ErrUnavailable on mid-flight purge, got %v", err)
		}
		if !purgedMidFlight.Load() {
			t.Fatalf("expected mid-flight PlanInventory hook to run")
		}
		if got := countCapabilityInventoriesForRepo(t, ctx, h.store, repoID); got != 0 {
			t.Fatalf("mid-flight ScanQuantum resurrected capability_inventories row for purged repo: count=%d", got)
		}
	})
}
