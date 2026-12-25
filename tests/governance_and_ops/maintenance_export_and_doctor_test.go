//go:build linux

package governance_and_ops_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"evertrace/internal/daemon"
	"evertrace/internal/governance"
	"evertrace/internal/hostwire"
	"evertrace/internal/ipc"
	"evertrace/internal/model"
	"evertrace/internal/scheduler"
	"evertrace/internal/security"
	"evertrace/internal/store"
	"evertrace/internal/testkit"
	"evertrace/internal/vector"

	"github.com/ncruces/go-sqlite3"
)

func TestMaintenanceBarrierQuiescedBackupVerifyTamperWALBusyOfflineRestoreAndDirFDPinning(t *testing.T) {
	ctx := context.Background()

	// === PART 1: Startup --maintenance mode & Runtime MaintenanceBarrier IPC quiesce ===
	envMaint := testkit.NewEnv(t)
	sigM := make(chan os.Signal, 2)
	dMaint, err := daemon.Open(ctx, daemon.Options{
		ConfigPath:   envMaint.ConfigPath,
		BuildVersion: "maint-v2",
		Maintenance:  true,
		SignalCh:     sigM,
		LookupEnv:    func(k string) (string, bool) { if k == "HOME" { return envMaint.HomeDir, true }; return "", false },
	})
	if err != nil {
		t.Fatalf("daemon.Open(--maintenance): %v", err)
	}
	maintDone := make(chan error, 1)
	go func() { maintDone <- dMaint.Serve(ctx) }()
	t.Cleanup(func() {
		select {
		case sigM <- syscall.SIGTERM:
		default:
		}
		<-maintDone
	})

	var cliM *ipc.LocalClient
	for dl := time.Now().Add(3 * time.Second); time.Now().Before(dl); {
		if c, err := ipc.Connect(ctx, dMaint.SocketPath(), "maint-v2", ipc.ClientCLI, time.Second); err == nil {
			cliM = c
			break
		}
		time.Sleep(15 * time.Millisecond)
	}
	if cliM == nil {
		t.Fatal("failed to connect to --maintenance daemon")
	}
	defer cliM.Close()

	hMaint, err := cliM.Call(ctx, model.NewRequestID(), ipc.Command{Kind: ipc.CommandHealth})
	if err != nil || hMaint.Health == nil || hMaint.Health.Mode != ipc.HealthModeMaintenance {
		t.Fatalf("startup --maintenance Health must report HealthModeMaintenance, got %+v err=%v", hMaint, err)
	}
	if _, err := cliM.Call(ctx, model.NewRequestID(), ipc.Command{Kind: ipc.CommandConfigRead}); func() bool { c, ok := ipc.ErrorCodeOf(err); return !ok || c != model.ErrorMaintenanceMode }() {
		t.Fatalf("startup --maintenance must reject ConfigRead with maintenance_mode, got %v", err)
	}

	// Scheduler MaintenanceBarrier hook ordering + draining in-flight EnterDispatch!
	h := newGovHarness(t)
	barrier := scheduler.NewMaintenanceBarrier()
	releaseInFlight, err := barrier.EnterDispatch()
	if err != nil {
		t.Fatal(err)
	}

	var (
		hookMu       sync.Mutex
		hookOrder    []string
		backupCalled = make(chan struct{})
		releaseBk    = make(chan struct{})
		recallPaused atomic.Bool
	)
	bkJobID := model.NewJobID().String()
	bkJob := store.Job{
		JobID: bkJobID, IdempotencyKey: scheduler.JobKindQuiescedBackup + ":" + bkJobID,
		Kind: scheduler.JobKindQuiescedBackup, TargetRevision: bkJobID,
		TargetWatermark: 1, TargetGeneration: 1, AlgorithmRevision: scheduler.BackupAlgorithmRevision,
		Priority: 100, State: "queued", Attempt: 1, ConfigHash: h.effCfg.Hash(),
		BudgetJSON: `{"max_items":100000,"max_wall_time_ms":60000}`, OccurredAtUS: h.clk.NowUS(),
	}
	if err := h.st.WithWriteTx(ctx, func(tx *store.Tx) error { return tx.UpsertJob(bkJob) }); err != nil {
		t.Fatal(err)
	}
	var avail1GiB uint64 = 1024 * 1024 * 1024
	sched, err := scheduler.New(scheduler.Options{
		Store:              h.st,
		Config:             h.effCfg,
		Clock:              h.clk,
		MaintenanceBarrier: barrier,
		MaintenanceHooks: scheduler.MaintenanceHooks{
			QuiesceRecovery: func(context.Context) error {
				hookMu.Lock()
				hookOrder = append(hookOrder, "quiesce_recovery")
				hookMu.Unlock()
				return nil
			},
			PauseRecall: func(context.Context) error {
				recallPaused.Store(true)
				hookMu.Lock()
				hookOrder = append(hookOrder, "pause_recall")
				hookMu.Unlock()
				close(backupCalled)
				<-releaseBk
				return nil
			},
			ResumeRecovery: func(context.Context) error {
				hookMu.Lock()
				hookOrder = append(hookOrder, "resume_recovery")
				hookMu.Unlock()
				return nil
			},
			ResumeRecall: func(context.Context) error {
				recallPaused.Store(false)
				hookMu.Lock()
				hookOrder = append(hookOrder, "resume_recall")
				hookMu.Unlock()
				return nil
			},
		},
		BackupOptions: func(job store.Job) store.BackupOptions {
			return store.BackupOptions{
				JobID:                  job.TargetRevision,
				NowUS:                  h.clk.NowUS(),
				SpaceReserveBytes:      1024,
				AvailableSpaceOverride: &avail1GiB,
			}
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	tickErr := make(chan error, 1)
	go func() {
		_, err := sched.RunOnce(ctx)
		tickErr <- err
	}()
	for dl := time.Now().Add(2 * time.Second); !barrier.IsMaintenanceActive(); {
		if time.Now().After(dl) {
			t.Fatal("timed out waiting for barrier maintenanceActive=true")
		}
		time.Sleep(5 * time.Millisecond)
	}
	if _, err := barrier.EnterDispatch(); err != scheduler.ErrMaintenanceMode {
		t.Fatalf("new EnterDispatch during barrier expected ErrMaintenanceMode, got %v", err)
	}
	// Release in-flight RPC -> backup proceeds!
	releaseInFlight()
	<-backupCalled
	if !recallPaused.Load() {
		t.Fatal("recall must be paused during quiesced backup")
	}
	close(releaseBk)
	if err := <-tickErr; err != nil {
		t.Fatalf("quiesced backup tick: %v", err)
	}
	hookMu.Lock()
	gotHooks := strings.Join(hookOrder, "->")
	hookMu.Unlock()
	if gotHooks != "quiesce_recovery->pause_recall->resume_recovery->resume_recall" {
		t.Fatalf("unexpected barrier hook sequence: %s", gotHooks)
	}

	// === PART 2: Quiesced Backup Sanitizes recall_cues, Excludes keys/backups/sock, WAL-Busy Non-Fatal,
	//             VerifyBackup (?immutable=1) Rejects Tamper/Symlink/Traversal/ExtraDir/NonEmptyCues ===
	atomForget := model.NewAtomID()
	revForget := model.NewRevisionID()
	h.seedAtom(atomForget, revForget, "global", nil, "user_explicit", "pre-backup-forget", "forget after backup")

	atomKeep := model.NewAtomID()
	revKeep := model.NewRevisionID()
	h.seedAtom(atomKeep, revKeep, "global", nil, "user_explicit", "pre-backup-keep", "survives restore")

	repoPurge := model.NewRepositoryID()
	repoPurgeStr := repoPurge.String()
	h.seedRepo(repoPurge, "/workspace/purge-after-bak", 1, false, false)
	atomPurge := model.NewAtomID()
	revPurge := model.NewRevisionID()
	h.seedAtom(atomPurge, revPurge, "repository", &repoPurge, "user_explicit", "repo-atom", "purged after backup")

	leaseUntil := h.clk.NowUS() + 60_000_000
	backoffUntil := h.clk.NowUS() + 999_000
	if err := h.st.WithWriteTx(ctx, func(tx *store.Tx) error {
		if err := tx.UpsertVectors("emb-bak", 4, []vector.UpsertEntry{
			{DocID: revForget.String(), ContentHash: "hf", ObjectKind: "atom_revision", Embedding: unitVec(4, 0)},
			{DocID: revKeep.String(), ContentHash: "hk", ObjectKind: "atom_revision", Embedding: unitVec(4, 1)},
			{DocID: revPurge.String(), ContentHash: "hp", ObjectKind: "atom_revision", RepoID: repoPurgeStr, Embedding: unitVec(4, 2)},
		}, h.clk.NowUS()); err != nil {
			return err
		}
		j := makeQueuedJob(scheduler.JobKindSemanticSynthesis, "idem:leased-restore", revKeep.String(), 0, 1, 1, h.effCfg.Hash(), strPtr("m"), `{}`, h.clk.NowUS())
		j.State = "leased"
		j.Attempt = 3
		j.LeaseUntilUS = &leaseUntil
		j.BackoffUntilUS = &backoffUntil
		if err := tx.UpsertJob(j); err != nil {
			return err
		}
		// ClaimedForBoundary recall_need -> must downgrade to presentation_unknown on restore; Emitted -> stays emitted!
		if err := tx.UpsertRecallNeed(store.RecallNeed{
			RecallNeedID: "need:claimed-bak", RevisionID: "nrev:claimed", SessionID: "s-bak",
			ExecutionLaneID: "lane:1", TaskID: "task:1", WorkstreamID: "ws:1", EpisodeRevisionID: "ep:1",
			ObligationState: "active", DeliveryState: "claimed_for_boundary", AgentResponse: "retrieval_claimed",
			PayloadJSON: `{"delivery_state":"claimed_for_boundary","agent_response":"retrieval_claimed"}`,
		}); err != nil {
			return err
		}
		return tx.UpsertRecallNeed(store.RecallNeed{
			RecallNeedID: "need:emitted-bak", RevisionID: "nrev:emitted", SessionID: "s-bak",
			ExecutionLaneID: "lane:1", TaskID: "task:1", WorkstreamID: "ws:1", EpisodeRevisionID: "ep:1",
			ObligationState: "active", DeliveryState: "emitted", AgentResponse: "retrieval_returned",
			PayloadJSON: `{"delivery_state":"emitted","agent_response":"retrieval_returned"}`,
		})
	}); err != nil {
		t.Fatal(err)
	}

	// Write live runtime/hook-runtime-v1.json containing an active recall_cue + live keys/device.secret + fake .sock!
	cue := hostwire.RecallCueSnapshot{
		SessionID:             "s-bak",
		ExecutionLaneID:       model.NewExecutionLaneID().String(),
		HostLaneKey:           "host-lane-1",
		AdapterManifestID:     "codex-manifest-v1",
		RuntimeGeneration:     2,
		RecallNeedHash:        hostwire.Digest32{1, 2, 3, 4},
		PresentationAttemptID: model.NewPresentationAttemptID().String(),
		ExpiresAtUs:           h.clk.NowUS() + 60_000_000,
	}
	cue.Seal()
	liveCueSnap := &hostwire.RuntimeSnapshot{
		SnapshotVersion:                hostwire.RuntimeSnapshotVersion,
		Generation:                     2,
		DeviceKeyDir:                   h.env.KeysDir,
		CasDir:                         h.env.CasDir,
		SpoolDir:                       h.env.SpoolDir,
		MainHighWatermarkBytes:         64 << 20,
		MainLowWatermarkBytes:          48 << 20,
		MaxMainFiles:                   16384,
		EmergencySlots:                 8,
		EffectiveConfigHash:            h.effCfg.Hash(),
		RecoveryGate:                   hostwire.RecoveryGateDisabled,
		RecoveryClassifierRevision:     1,
		RecoverySocketPath:             h.env.SocketPath,
		RecoveryPreflightTimeoutMs:     5000,
		RecoveryMaxBundleBytes:         64 << 20,
		RecoveryMaxUntrackedFileBytes:  4 << 20,
		RecoveryMaxUntrackedTotalBytes: 16 << 20,
		RecallCueGate:                  hostwire.RecallCueGateActive,
		RecallCueAdapterManifestID:     "codex-manifest-v1",
		RecallCues:                     []hostwire.RecallCueSnapshot{cue},
	}
	liveSnapBytes, err := liveCueSnap.Encode()
	if err != nil {
		t.Fatalf("liveCueSnap.Encode: %v", err)
	}
	snapPath := filepath.Join(h.env.DataDir, store.RuntimeSnapshotRelPath)
	testkit.WriteFile600(t, snapPath, liveSnapBytes)
	testkit.WriteFile600(t, filepath.Join(h.env.KeysDir, "device.secret"), []byte("live-device-secret"))
	testkit.WriteFile600(t, filepath.Join(h.env.RuntimeDir, "evertraced-v1.sock"), []byte("sock"))

	// 2a. External RO SQLite connection pinning WAL -> non-fatal ErrBackupWALBusy, 0 staging dir, writer stays healthy!
	extRO, err := sqlite3.OpenFlags(h.st.DBPath(), sqlite3.OPEN_READONLY|sqlite3.OPEN_NOFOLLOW)
	if err != nil {
		t.Fatalf("open extRO: %v", err)
	}
	if err := extRO.Exec(`BEGIN; SELECT COUNT(*) FROM store_meta;`); err != nil {
		extRO.Close()
		t.Fatal(err)
	}
	if err := h.st.WithWriteTx(ctx, func(tx *store.Tx) error {
		_, err := tx.UpsertSearchDoc(store.SearchDoc{DocID: "doc:wal-pin", RowVariant: "object", InstructionAuthority: "none", Text: "wal pinned frame"})
		return err
	}); err != nil {
		extRO.Close()
		t.Fatal(err)
	}
	if _, err := h.st.QuiesceForBackup(ctx, store.BackupOptions{JobID: "wal-busy", SpaceReserveBytes: 1024, AvailableSpaceOverride: &avail1GiB}); !errors.Is(err, store.ErrBackupWALBusy) {
		extRO.Close()
		t.Fatalf("WAL-pinned external reader must return ErrBackupWALBusy, got %v", err)
	}
	if _, err := os.Lstat(filepath.Join(h.env.DataDir, "backups", ".staging-wal-busy")); !errors.Is(err, os.ErrNotExist) {
		extRO.Close()
		t.Fatal("WAL-busy backup leaked staging dir")
	}
	// Writer MUST remain 100% healthy!
	if err := h.st.WithWriteTx(ctx, func(tx *store.Tx) error {
		return tx.DeleteSearchDoc("doc:wal-pin")
	}); err != nil {
		extRO.Close()
		t.Fatalf("writer unhealthy after WAL-busy backup: %v", err)
	}
	_ = extRO.Close()

	// 2b. Clean quiesced backup strips recall_cues from backup snapshot while keeping live snapshot intact!
	sanitizeSnap := func(raw []byte) ([]byte, error) {
		s, err := hostwire.DecodeSnapshot(raw)
		if err != nil {
			return nil, err
		}
		san, err := s.SanitizedForBackup()
		if err != nil {
			return nil, err
		}
		return san.Encode()
	}
	validateSnap := func(raw []byte) error {
		s, err := hostwire.DecodeSnapshot(raw)
		if err != nil {
			return err
		}
		if len(s.RecallCues) != 0 {
			return errors.New("backup snapshot contains non-empty recall_cues")
		}
		return nil
	}
	bkRes, err := h.st.QuiesceForBackup(ctx, store.BackupOptions{
		JobID:                   "clean-gov-b1",
		NowUS:                   h.clk.NowUS(),
		SpaceReserveBytes:       1024,
		AvailableSpaceOverride:  &avail1GiB,
		SanitizeRuntimeSnapshot: sanitizeSnap,
		ValidateRuntimeSnapshot: validateSnap,
	})
	if err != nil {
		t.Fatalf("QuiesceForBackup: %v", err)
	}

	// Live snapshot still has its recall cue; backed-up snapshot has 0 cues; excluded dirs/files absent!
	liveAfter, _ := os.ReadFile(snapPath)
	if !bytes.Equal(liveAfter, liveSnapBytes) {
		t.Fatal("live runtime snapshot was mutated by backup")
	}
	bakSnapRaw, err := os.ReadFile(filepath.Join(bkRes.BackupDir, store.RuntimeSnapshotRelPath))
	if err != nil {
		t.Fatal(err)
	}
	if err := validateSnap(bakSnapRaw); err != nil {
		t.Fatalf("backup snapshot still had recall_cues: %v", err)
	}
	for _, forbidden := range []string{
		filepath.Join(bkRes.BackupDir, "keys"),
		filepath.Join(bkRes.BackupDir, "backups"),
		filepath.Join(bkRes.BackupDir, "runtime", "evertraced-v1.sock"),
		filepath.Join(bkRes.BackupDir, "store", "evertrace.sqlite-wal"),
		filepath.Join(bkRes.BackupDir, "store", "evertrace.sqlite-shm"),
	} {
		if _, err := os.Lstat(forbidden); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("forbidden path %s leaked into backup", forbidden)
		}
	}

	// VerifyBackup (?immutable=1) succeeds with 0 -wal/-shm sidecars, and rejects ALL tamper classes!
	if _, err := store.VerifyBackup(bkRes.BackupDir, store.VerifyBackupOptions{ValidateRuntimeSnapshot: validateSnap}); err != nil {
		t.Fatalf("VerifyBackup clean: %v", err)
	}
	for _, suffix := range []string{"-wal", "-shm"} {
		if _, err := os.Lstat(filepath.Join(bkRes.BackupDir, "store", "evertrace.sqlite"+suffix)); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("VerifyBackup created sidecar %s", suffix)
		}
	}

	// Copy backup outside dataDir for offline restore & tamper tests.
	extBackup := filepath.Join(h.env.Root, "ext-backup-clean")
	if err := copyDirPrivate(bkRes.BackupDir, extBackup); err != nil {
		t.Fatal(err)
	}
	tamperDir := filepath.Join(h.env.Root, "ext-backup-tamper")
	if err := copyDirPrivate(bkRes.BackupDir, tamperDir); err != nil {
		t.Fatal(err)
	}

	// Tamper 1: non-empty recall_cues (even with recomputed SHA-256 in manifest!).
	tamperSnapPath := filepath.Join(tamperDir, store.RuntimeSnapshotRelPath)
	_ = os.WriteFile(tamperSnapPath, liveSnapBytes, 0o600)
	if _, err := store.VerifyBackup(tamperDir, store.VerifyBackupOptions{ValidateRuntimeSnapshot: validateSnap}); !errors.Is(err, store.ErrBackupCorrupt) {
		t.Fatalf("VerifyBackup must reject non-empty recall_cues/hash mismatch, got %v", err)
	}
	_ = os.WriteFile(tamperSnapPath, bakSnapRaw, 0o600)

	// Tamper 2: extra excluded directory exports/ inside backup.
	extraExports := filepath.Join(tamperDir, "exports")
	testkit.Mkdir700(t, extraExports)
	testkit.WriteFile600(t, filepath.Join(extraExports, "leak.txt"), []byte("x"))
	if _, err := store.VerifyBackup(tamperDir, store.VerifyBackupOptions{}); !errors.Is(err, store.ErrBackupCorrupt) {
		t.Fatalf("VerifyBackup must reject extra excluded exports/ dir, got %v", err)
	}
	_ = os.RemoveAll(extraExports)

	// Tamper 3: symlink inside backup.
	symLeak := filepath.Join(tamperDir, "sym-leak")
	if err := os.Symlink(snapPath, symLeak); err != nil {
		t.Fatal(err)
	}
	if _, err := store.VerifyBackup(tamperDir, store.VerifyBackupOptions{}); !errors.Is(err, store.ErrBackupCorrupt) {
		t.Fatalf("VerifyBackup must reject symlink inside backup, got %v", err)
	}
	_ = os.Remove(symLeak)

	// Tamper 4: path traversal ("../escape") in manifest.json.
	manPath := filepath.Join(tamperDir, store.BackupManifestFileName)
	origMan, _ := os.ReadFile(manPath)
	var manObj store.BackupManifest
	_ = json.Unmarshal(origMan, &manObj)
	manObj.Files = append(manObj.Files, store.BackupFileEntry{RelPath: "../escape", Size: 1, SHA256: strings.Repeat("a", 64)})
	badMan, _ := json.Marshal(manObj)
	_ = os.WriteFile(manPath, badMan, 0o600)
	if _, err := store.VerifyBackup(tamperDir, store.VerifyBackupOptions{}); !errors.Is(err, store.ErrBackupCorrupt) {
		t.Fatalf("VerifyBackup must reject ../ path traversal in manifest, got %v", err)
	}
	_ = os.WriteFile(manPath, origMan, 0o600)

	// === PART 3: Offline Restore Imports Live Tombstones (No Resurrection!), Resets Leased Jobs, Downgrades Recall Boundaries ===
	// Forget atomForget & purge repoPurge AFTER backup B1!
	if _, err := h.st.ForgetObject(ctx, store.ForgetObjectRequest{
		TargetKind: "atom", TargetID: atomForget.String(), RecordedAtUS: h.clk.NowUS() + 100,
		Guards: model.ObjectDeletionGuards{
			SemanticKindHash: strings.Repeat("1", 64), CanonicalPayloadHash: strings.Repeat("1", 64),
			ScopeIdentityHash: strings.Repeat("1", 64), SourceDerivationGuardHash: strings.Repeat("1", 64),
		},
	}); err != nil {
		t.Fatalf("ForgetObject post-backup: %v", err)
	}
	if _, err := h.st.PurgeRepository(ctx, store.PurgeRepositoryRequest{
		RepositoryID: repoPurgeStr, RecordedAtUS: h.clk.NowUS() + 200,
	}); err != nil {
		t.Fatalf("PurgeRepository post-backup: %v", err)
	}
	if err := h.st.Close(); err != nil {
		t.Fatal(err)
	}

	restRes, err := store.RestoreOffline(ctx, store.RestoreOfflineOptions{
		DataDir:   h.env.DataDir,
		BackupDir: extBackup,
		JobID:     "restore-gov-b1",
	})
	if err != nil {
		t.Fatalf("RestoreOffline: %v", err)
	}
	if restRes.ImportedObjectDeletions != 1 || restRes.ImportedScopePurges != 1 ||
		restRes.ResetLeasedJobs != 1 || restRes.DowngradedRecallBoundaries != 1 {
		t.Fatalf("unexpected RestoreOffline counters: %+v", restRes)
	}

	// Reopen restored store: live keys preserved, forgotten/purged objects & vectors NOT resurrected,
	// leased job reset to queued keeping attempt=3 & backoff_until_us, claimed_for_boundary -> presentation_unknown!
	if gotKey, err := os.ReadFile(filepath.Join(h.env.KeysDir, "device.secret")); err != nil || string(gotKey) != "live-device-secret" {
		t.Fatalf("live keys/ not preserved across restore: %q err=%v", gotKey, err)
	}
	restoredSt, err := store.Open(h.env.DataDir, store.WithClock(h.clk.Now))
	if err != nil {
		t.Fatalf("reopen restored store: %v", err)
	}
	h.st = restoredSt
	if err := restoredSt.WithReadTx(ctx, func(rx *store.ReadTx) error {
		if _, err := rx.GetCurrentAtom(atomForget.String()); !errors.Is(err, store.ErrNotFound) {
			t.Fatalf("RESURRECTION BUG: forgotten atom resurrected on restore")
		}
		if _, err := rx.GetRepository(repoPurgeStr); !errors.Is(err, store.ErrNotFound) {
			t.Fatalf("RESURRECTION BUG: purged repo resurrected on restore")
		}
		if cnt := countSQLRows(t, rx.Conn(), `SELECT COUNT(*) FROM search_vectors WHERE doc_id IN (?, ?)`, revForget.String(), revPurge.String()); cnt != 0 {
			t.Fatalf("RESURRECTION BUG: %d deleted/purged vectors resurrected", cnt)
		}
		if _, err := rx.GetCurrentAtom(atomKeep.String()); err != nil {
			t.Fatalf("surviving atomKeep missing after restore: %v", err)
		}
		j, err := rx.LatestJobByIdempotencyKey(scheduler.JobKindSemanticSynthesis, "idem:leased-restore")
		if err != nil || j == nil || j.State != "queued" || j.LeaseUntilUS != nil || j.Attempt != 3 ||
			j.BackoffUntilUS == nil || *j.BackoffUntilUS != backoffUntil {
			t.Fatalf("leased job not normalized preserving attempt/backoff: %+v err=%v", j, err)
		}
		n1, err := rx.GetRecallNeed("need:claimed-bak")
		if err != nil || n1.DeliveryState != "presentation_unknown" || n1.AgentResponse != "retrieval_unknown" {
			t.Fatalf("claimed_for_boundary recall need not downgraded: %+v err=%v", n1, err)
		}
		n2, err := rx.GetRecallNeed("need:emitted-bak")
		if err != nil || n2.DeliveryState != "emitted" {
			t.Fatalf("emitted recall need altered on restore: %+v err=%v", n2, err)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}

	// === PART 4: Dir-FD / Inode Pinning (Trap #21): Renamed & Recreated data/ Fails Closed! ===
	fenceParent := testkit.TempDir(t)
	pinnedDir := filepath.Join(fenceParent, "data-pinned")
	testkit.Mkdir700(t, pinnedDir)
	testkit.WriteFile600(t, filepath.Join(pinnedDir, "keep.txt"), []byte("original"))

	confined, err := security.OpenOwnedPrivate(pinnedDir)
	if err != nil {
		t.Fatalf("OpenOwnedPrivate: %v", err)
	}
	defer confined.Close()
	if err := confined.RevalidateStable(); err != nil {
		t.Fatalf("initial RevalidateStable: %v", err)
	}

	// Rename away original dir and recreate a fresh dir at the exact same path!
	movedAway := filepath.Join(fenceParent, "data-moved-away")
	if err := os.Rename(pinnedDir, movedAway); err != nil {
		t.Fatal(err)
	}
	testkit.Mkdir700(t, pinnedDir)
	testkit.WriteFile600(t, filepath.Join(pinnedDir, "keep.txt"), []byte("new-unrelated-dir"))

	// Pinned ConfinedRoot MUST detect inode/identity drift and fail closed!
	if err := confined.RevalidateStable(); err == nil {
		t.Fatal("SECURITY VIOLATION: ConfinedRoot failed to detect renamed & recreated directory!")
	}
}

type memCASReader struct {
	blobs map[string][]byte
}

func (m *memCASReader) ReadProtectedSource(_ context.Context, rec store.SourceRecord, _ uint64) ([]byte, error) {
	b, ok := m.blobs[rec.CasRef]
	if !ok {
		return nil, os.ErrNotExist
	}
	return b, nil
}

func TestSelectiveConfinedExportWebNilPathVsCLIProtectedCASAndSymlinkRejection(t *testing.T) {
	utf8Payload := []byte("protected UTF-8 source surviving original file deletion\n")
	binPayload := []byte{0xff, 0xfe, 0x00, 0x01, 0x80, 0xaa, 0xbb}
	cas := &memCASReader{blobs: map[string][]byte{
		"blake3:utf8-1": utf8Payload,
		"blake3:bin-1":  binPayload,
	}}
	h := newGovHarness(t, func(o *governance.OpsServiceOptions) {
		o.CASReader = cas
	})
	ctx := context.Background()

	// 1. Cap 1..64 enforced; Web result.Path == nil ALWAYS (success & failure); CLI retains Path!
	sels := make([]ipc.HumanExportSelection, 65)
	for i := range sels {
		aid := model.NewAtomID()
		h.seedAtom(aid, model.NewRevisionID(), "global", nil, "user_explicit", fmt.Sprintf("exp-%02d", i+1), fmt.Sprintf("content %02d", i+1))
		sels[i] = ipc.HumanExportSelection{ObjectRef: aid.String()}
	}
	overWeb, err := h.opsSvc.ExportForWeb(ctx, sels)
	if err != nil || overWeb.Result.Status != ipc.HumanExportFailed || overWeb.Result.Path != nil {
		t.Fatalf("65 items must fail with nil Path for Web, got %+v err=%v", overWeb, err)
	}
	okWeb, err := h.opsSvc.ExportForWeb(ctx, sels[:64])
	if err != nil || okWeb.Result.Status != ipc.HumanExportPublished || okWeb.Result.Path != nil ||
		okWeb.Result.ObjectCount != 64 || len(okWeb.Files) != 64 {
		t.Fatalf("64-item Web export invariant violated: %+v err=%v", okWeb, err)
	}
	cliRes := h.opsSvc.Export(ctx, sels[:2], false)
	if cliRes.Status != ipc.HumanExportPublished || cliRes.Path == nil || *cliRes.Path == "" {
		t.Fatalf("CLI export must return non-nil local path, got %+v", cliRes)
	}

	// 2. Protected source export survives deleted external file (UTF-8 inlined + binary attachment) AND rejects revoked repo!
	repoOK := model.NewRepositoryID()
	repoRevoked := model.NewRepositoryID()
	h.seedRepo(repoOK, "/workspace/exp-ok", 1, false, false)
	h.seedRepo(repoRevoked, "/workspace/exp-revoked", 1, false, true)
	repoOKStr := repoOK.String()

	obsU := "obs:" + hex.EncodeToString(func() []byte { s := sha256.Sum256([]byte("exp-utf8")); return s[:] }())
	obsB := "obs:" + hex.EncodeToString(func() []byte { s := sha256.Sum256([]byte("exp-bin")); return s[:] }())
	if err := h.st.WithWriteTx(ctx, func(tx *store.Tx) error {
		if err := tx.UpsertSourceRecord(store.SourceRecord{
			SourceObservationID: obsU, SourceReceiptID: "src:" + obsU[4:],
			SourceInstanceID: "si:e", SourceRevision: "r1", SourceRecordIdentity: "eu1",
			SourceSessionRef: "se1", SourceKind: "codex_session", ObservationRole: "user",
			ArchiveMode: "exact", SourceSequence: 1, CasRef: "blake3:utf8-1",
			ProtectedLength: int64(len(utf8Payload)), OriginalLength: int64(len(utf8Payload)),
			EventTimeUS: h.clk.NowUS(), RecordedAtUS: h.clk.NowUS(), RepositoryID: &repoOKStr,
			ReceiptJSON: `{}`, ObservationJSON: `{}`,
		}); err != nil {
			return err
		}
		return tx.UpsertSourceRecord(store.SourceRecord{
			SourceObservationID: obsB, SourceReceiptID: "src:" + obsB[4:],
			SourceInstanceID: "si:e", SourceRevision: "r1", SourceRecordIdentity: "eu2",
			SourceSessionRef: "se1", SourceKind: "codex_session", ObservationRole: "assistant",
			ArchiveMode: "exact", SourceSequence: 2, CasRef: "blake3:bin-1",
			ProtectedLength: int64(len(binPayload)), OriginalLength: int64(len(binPayload)),
			EventTimeUS: h.clk.NowUS(), RecordedAtUS: h.clk.NowUS(), RepositoryID: &repoOKStr,
			ReceiptJSON: `{}`, ObservationJSON: `{}`,
		})
	}); err != nil {
		t.Fatal(err)
	}

	srcWeb, err := h.opsSvc.ExportForWeb(ctx, []ipc.HumanExportSelection{{ObjectRef: obsU}, {ObjectRef: obsB}})
	if err != nil || srcWeb.Result.Status != ipc.HumanExportPublished || srcWeb.Result.Path != nil {
		t.Fatalf("protected source export failed: %+v err=%v", srcWeb, err)
	}
	f1 := "01-object.md"
	dl1, err := h.opsSvc.ReadExportDownload(ctx, *srcWeb.Result.ExportID, &f1, 0, governance.ExportStreamChunkBytes)
	if err != nil || !strings.Contains(string(dl1.Data), "protected UTF-8 source surviving") {
		t.Fatalf("UTF-8 protected source not inlined: %+v err=%v", dl1, err)
	}
	f2 := "02-protected.bin"
	dl2, err := h.opsSvc.ReadExportDownload(ctx, *srcWeb.Result.ExportID, &f2, 0, governance.ExportStreamChunkBytes)
	if err != nil || !bytes.Equal(dl2.Data, binPayload) {
		t.Fatalf("binary protected attachment mismatch: %+v err=%v", dl2, err)
	}

	// Revoked repo atom MUST be denied!
	revAtom := model.NewAtomID()
	h.seedAtom(revAtom, model.NewRevisionID(), "repository", &repoRevoked, "user_explicit", "revoked", "must not export")
	denRes, err := h.opsSvc.ExportForWeb(ctx, []ipc.HumanExportSelection{{ObjectRef: revAtom.String()}})
	if err != nil || denRes.Result.Status != ipc.HumanExportDenied || denRes.Result.Path != nil {
		t.Fatalf("revoked repo export expected Denied with nil Path, got %+v err=%v", denRes, err)
	}

	// 3. Streaming >128 KiB file aborts mid-stream if session expires, and symlinked exports/ is rejected!
	bigAtom := model.NewAtomID()
	h.seedAtom(bigAtom, model.NewRevisionID(), "global", nil, "user_explicit", "big", strings.Repeat("EverTrace-Chunk-Line-0123456789 ", 5000))
	bigWeb, err := h.opsSvc.ExportForWeb(ctx, []ipc.HumanExportSelection{{ObjectRef: bigAtom.String()}})
	if err != nil || bigWeb.Result.Status != ipc.HumanExportPublished {
		t.Fatalf("big export failed: %+v err=%v", bigWeb, err)
	}
	sessActive := true
	stream, err := h.opsSvc.OpenExportDownloadStream(ctx, *bigWeb.Result.ExportID, "01-object.md", func() bool { return sessActive })
	if err != nil {
		t.Fatal(err)
	}
	if _, done, err := stream.NextChunk(ctx); err != nil || done {
		t.Fatalf("expected non-final chunk 0, got done=%v err=%v", done, err)
	}
	sessActive = false
	if _, _, err := stream.NextChunk(ctx); err == nil {
		t.Fatal("expired session mid-stream must fail closed")
	}

	// Symlinked exports/ directory MUST be rejected!
	hSym := newGovHarness(t)
	symAtom := model.NewAtomID()
	hSym.seedAtom(symAtom, model.NewRevisionID(), "global", nil, "user_explicit", "sym", "body")
	outside := testkit.TempDir(t)
	if err := os.Symlink(outside, filepath.Join(hSym.env.DataDir, "exports")); err != nil {
		t.Fatal(err)
	}
	symRes, err := hSym.opsSvc.ExportForWeb(ctx, []ipc.HumanExportSelection{{ObjectRef: symAtom.String()}})
	if err != nil || symRes.Result.Status != ipc.HumanExportFailed {
		t.Fatalf("SECURITY VIOLATION: symlinked exports/ must fail closed, got %+v err=%v", symRes, err)
	}
}

func TestDoctorZeroSideEffectZeroCanaryLeakConfigPrecedenceAndFourELFBinaries(t *testing.T) {
	ctx := context.Background()
	bins := testkit.BuildBinaries(t)

	// 1. Verify all 4 compiled binaries are regular non-symlink ELF executables!
	elfMagic := []byte{0x7f, 'E', 'L', 'F'}
	for _, name := range []string{"evertrace", "evertraced", "evertrace-hook", "evertrace-mcp"} {
		p := bins.Require(t, name)
		fi, err := os.Lstat(p)
		if err != nil || !fi.Mode().IsRegular() || fi.Mode().Perm()&0o111 == 0 {
			t.Fatalf("binary %s (%s) must be regular executable: mode=%v err=%v", name, p, fi.Mode(), err)
		}
		f, err := os.Open(p)
		if err != nil {
			t.Fatal(err)
		}
		var hdr [4]byte
		_, _ = f.Read(hdr[:])
		_ = f.Close()
		if !bytes.Equal(hdr[:], elfMagic) {
			t.Fatalf("binary %s is not a valid ELF executable: hdr=%x", name, hdr)
		}
	}

	// 2. Real running daemon + sentinel host executable: plain --doctor MUST NOT execute host binary!
	env := testkit.NewEnv(t)
	hostMarker := filepath.Join(env.Root, "host-executed-marker")
	fakeBinDir := filepath.Join(env.Root, "fakebin")
	testkit.Mkdir700(t, fakeBinDir)
	fakeCodex := filepath.Join(fakeBinDir, "codex")
	testkit.WriteFile600(t, fakeCodex, []byte("#!/bin/sh\ntouch '"+hostMarker+"'\nexit 0\n"))
	if err := os.Chmod(fakeCodex, 0o700); err != nil {
		t.Fatal(err)
	}

	dp := testkit.StartDaemon(t, env, testkit.DaemonOptions{
		Binary: bins.Evertraced,
		Env:    []string{"PATH=" + fakeBinDir + ":" + os.Getenv("PATH")},
	})

	runCLI := func(extraEnv []string, args ...string) (int, string, string) {
		cmd := exec.CommandContext(ctx, bins.Evertrace, args...)
		cmd.Env = append([]string{
			"HOME=" + env.HomeDir,
			"PATH=" + fakeBinDir + ":" + os.Getenv("PATH"),
		}, extraEnv...)
		var out, errBuf bytes.Buffer
		cmd.Stdout = &out
		cmd.Stderr = &errBuf
		err := cmd.Run()
		code := 0
		if err != nil {
			var ee *exec.ExitError
			if errors.As(err, &ee) {
				code = ee.ExitCode()
			} else {
				t.Fatalf("exec evertrace %v: %v", args, err)
			}
		}
		return code, out.String(), errBuf.String()
	}

	code, out, errOut := runCLI(nil, "--config", env.ConfigPath, "--doctor")
	if code != 0 {
		t.Fatalf("plain --doctor with live daemon failed: code=%d out=%q err=%q", code, out, errOut)
	}
	if !strings.Contains(out, "config=valid") || !strings.Contains(out, "host_canary=not_run") {
		t.Fatalf("plain --doctor missing expected diagnostics:\n%s", out)
	}
	if _, err := os.Lstat(hostMarker); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("TRAP #24 VIOLATION: plain --doctor executed host binary!")
	}

	// Verify ClientKind::Hook cannot invoke RunHostCanary on the live daemon!
	hookCli, err := ipc.Connect(ctx, env.SocketPath, bins.BuildID, ipc.ClientHook, 2*time.Second)
	if err != nil {
		t.Fatalf("connect hook to live daemon: %v", err)
	}
	_, err = hookCli.Call(ctx, model.NewRequestID(), ipc.Command{
		Kind:          ipc.CommandRunHostCanary,
		RunHostCanary: &ipc.RunHostCanaryCommand{HostExecutable: fakeCodex},
	})
	_ = hookCli.Close()
	if c, ok := ipc.ErrorCodeOf(err); !ok || c != model.ErrorUntrusted {
		t.Fatalf("live daemon must forbid Hook->RunHostCanary with untrusted, got %v", err)
	}
	if _, err := os.Lstat(hostMarker); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("forbidden Hook->RunHostCanary still executed host binary!")
	}

	// 3. Stop daemon, widen cas/ and spool/ to 0770 -> --doctor reports private=false, exits non-zero, NEVER chmods!
	if err := dp.Stop(5 * time.Second); err != nil {
		t.Fatalf("stop daemon: %v", err)
	}
	for _, sub := range []string{"cas", "spool"} {
		dir := filepath.Join(env.DataDir, sub)
		if err := os.Chmod(dir, 0o770); err != nil {
			t.Fatal(err)
		}
		c, o, _ := runCLI(nil, "--config", env.ConfigPath, "--doctor")
		if c == 0 {
			t.Fatalf("--doctor with %s=0770 and daemon down must exit non-zero", sub)
		}
		if !strings.Contains(o, sub+"_metadata: expected_type=true private=false") {
			t.Fatalf("--doctor did not report private=false for %s:\n%s", sub, o)
		}
		st, err := os.Lstat(dir)
		if err != nil || st.Mode().Perm() != 0o770 {
			t.Fatalf("TRAP #24 VIOLATION: --doctor mutated %s permissions from 0770 to %#o", sub, st.Mode().Perm())
		}
		_ = os.Chmod(dir, 0o700)
	}

	// 4. Invalid TOML containing unique secret canary -> config=invalid_or_unreadable, 0 canary leaks in stdout/stderr/dataDir!
	const secretCanary = "ET_DOCTOR_CANARY_SECRET_TOKEN_994411"
	invalidCfgPath := filepath.Join(env.Root, "invalid-canary.toml")
	invalidBody := "broken = [toml\n# " + secretCanary + "\n"
	testkit.WriteFile600(t, invalidCfgPath, []byte(invalidBody))

	scanner := testkit.NewCanaryScanner(secretCanary)
	c, o, e := runCLI(nil, "--config", invalidCfgPath, "--doctor")
	if c == 0 {
		t.Fatal("invalid TOML --doctor must exit non-zero")
	}
	if !strings.Contains(o+e, "config=invalid_or_unreadable") {
		t.Fatalf("invalid TOML --doctor missing config=invalid_or_unreadable: out=%q err=%q", o, e)
	}
	if leaks := scanner.ScanString("doctor-stdout", o); len(leaks) > 0 {
		t.Fatalf("CANARY LEAK in --doctor stdout: %v", leaks)
	}
	if leaks := scanner.ScanString("doctor-stderr", e); len(leaks) > 0 {
		t.Fatalf("CANARY LEAK in --doctor stderr: %v", leaks)
	}
	if leaks, err := scanner.ScanDir(env.DataDir); err != nil || len(leaks) > 0 {
		t.Fatalf("CANARY LEAK in dataDir: leaks=%v err=%v", leaks, err)
	}
	afterRaw, err := os.ReadFile(invalidCfgPath)
	if err != nil || string(afterRaw) != invalidBody {
		t.Fatal("--doctor modified invalid config file")
	}

	// 5. Config resolution precedence: --config > EVERTRACE_CONFIG > ~/.evertrace/config.toml (explicitly ignoring XDG_CONFIG_HOME)!
	xdgDir := filepath.Join(env.Root, "xdg")
	testkit.Mkdir700(t, filepath.Join(xdgDir, "evertrace"))
	xdgCfg := filepath.Join(xdgDir, "evertrace", "config.toml")
	testkit.WriteFile600(t, xdgCfg, []byte("invalid = [xdg_must_be_ignored"))

	homeCfgDir := filepath.Join(env.HomeDir, ".evertrace")
	testkit.Mkdir700(t, homeCfgDir)
	homeCfg := filepath.Join(homeCfgDir, "config.toml")
	testkit.WriteFile600(t, homeCfg, []byte(fmt.Sprintf("config_version = 1\n[runtime]\ndata_dir = %q\n", env.DataDir)))

	// With XDG_CONFIG_HOME pointing to invalid TOML and NO --config / EVERTRACE_CONFIG -> uses ~/.evertrace/config.toml (valid)!
	_, oHome, _ := runCLI([]string{"XDG_CONFIG_HOME=" + xdgDir}, "--doctor")
	if !strings.Contains(oHome, "config=valid") {
		t.Fatalf("XDG_CONFIG_HOME must be ignored in favor of ~/.evertrace/config.toml:\n%s", oHome)
	}
	// EVERTRACE_CONFIG overrides ~/.evertrace/config.toml!
	_, oEnv, eEnv := runCLI([]string{"XDG_CONFIG_HOME=" + xdgDir, "EVERTRACE_CONFIG=" + invalidCfgPath}, "--doctor")
	if !strings.Contains(oEnv+eEnv, "config=invalid_or_unreadable") {
		t.Fatalf("EVERTRACE_CONFIG must override ~/.evertrace/config.toml: out=%q err=%q", oEnv, eEnv)
	}
	// Explicit --config overrides EVERTRACE_CONFIG!
	_, oFlag, _ := runCLI([]string{"XDG_CONFIG_HOME=" + xdgDir, "EVERTRACE_CONFIG=" + invalidCfgPath}, "--config", env.ConfigPath, "--doctor")
	if !strings.Contains(oFlag, "config=valid") {
		t.Fatalf("--config must override EVERTRACE_CONFIG:\n%s", oFlag)
	}
}

func copyDirPrivate(src, dst string) error {
	return filepath.Walk(src, func(path string, info os.FileInfo, err error) error {
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(src, path)
		if err != nil {
			return err
		}
		target := filepath.Join(dst, rel)
		if info.IsDir() {
			if err := os.MkdirAll(target, 0o700); err != nil {
				return err
			}
			return os.Chmod(target, 0o700)
		}
		data, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		return os.WriteFile(target, data, 0o600)
	})
}
