package config

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func setupManagerFixture(t *testing.T) (dir string, cfgPath string, initial *EffectiveConfig) {
	t.Helper()
	dir = t.TempDir()
	dataDir := filepath.Join(dir, "data")
	cfgPath = filepath.Join(dir, "config.toml")
	cfg := DefaultConfig()
	cfg.Runtime.DataDir = dataDir
	var err error
	initial, err = NewEffectiveConfig(cfg)
	if err != nil {
		t.Fatalf("NewEffectiveConfig: %v", err)
	}
	raw, err := initial.ToTOML()
	if err != nil {
		t.Fatalf("ToTOML: %v", err)
	}
	if err := os.WriteFile(cfgPath, []byte(raw), 0o600); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}
	return dir, cfgPath, initial
}

func TestManagerReloadStateMachineAndCallbacks(t *testing.T) {
	ctx := context.Background()
	dir, cfgPath, initial := setupManagerFixture(t)

	var (
		mu             sync.Mutex
		audits         []ReloadAudit
		publishedHash  [32]byte
		appliedHash    [32]byte
		schedulerWakes int
		breakerResets  int
	)

	hooks := ManagerHooks{
		PublishRuntime: func(_ context.Context, cfg *EffectiveConfig) error {
			mu.Lock()
			publishedHash = cfg.Hash()
			mu.Unlock()
			return nil
		},
		RollbackRuntime: func(_ context.Context, prev *EffectiveConfig) error {
			mu.Lock()
			publishedHash = prev.Hash()
			mu.Unlock()
			return nil
		},
		ApplyConfig: func(cfg *EffectiveConfig) {
			mu.Lock()
			appliedHash = cfg.Hash()
			mu.Unlock()
		},
		CommitAudit: func(_ context.Context, audit ReloadAudit) error {
			mu.Lock()
			audits = append(audits, audit)
			mu.Unlock()
			return nil
		},
	}

	mgr, err := NewManager(cfgPath, initial, hooks)
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}
	mgr.OnReload(func(cfg *EffectiveConfig) {
		// Callbacks must be able to call Admit()/Status() without deadlocking.
		if mgr.Admit().Hash() != cfg.Hash() {
			t.Errorf("callback saw stale Admit() hash")
		}
		mu.Lock()
		schedulerWakes++
		mu.Unlock()
	})
	mgr.OnReload(func(_ *EffectiveConfig) {
		mu.Lock()
		breakerResets++
		mu.Unlock()
	})

	if err := mgr.Initialize(ctx, nil); err != nil {
		t.Fatalf("Initialize: %v", err)
	}
	// WatchOnce right after Initialize sees no change.
	if res, err := mgr.WatchOnce(ctx); err != nil || res != nil {
		t.Fatalf("WatchOnce unchanged = (%v, %v), want (nil, nil)", res, err)
	}

	// 1. Valid hot reload -> Applied + callbacks invoked.
	oldSnap := mgr.Admit()
	hotCfg := initial.Config()
	hotCfg.Search.GetTokenBudget = 17
	hotCfg.Llm.DailyCallBudget = 4294967295
	hotEff, err := NewEffectiveConfig(hotCfg)
	if err != nil {
		t.Fatalf("NewEffectiveConfig hot: %v", err)
	}
	hotTOML, err := hotEff.ToTOML()
	if err != nil {
		t.Fatalf("ToTOML hot: %v", err)
	}
	if err := os.WriteFile(cfgPath, []byte(hotTOML), 0o600); err != nil {
		t.Fatalf("write hot: %v", err)
	}
	res, err := mgr.Reload(ctx, ReloadSourceCli)
	if err != nil {
		t.Fatalf("Reload hot: %v", err)
	}
	if res.Outcome != ReloadOutcomeApplied || res.ActiveHash != hotEff.Hash() || res.PendingHash != nil {
		t.Fatalf("unexpected hot reload result: %+v", res)
	}
	if oldSnap.Hash() != initial.Hash() {
		t.Fatal("old admitted snapshot was mutated")
	}
	if mgr.Admit().Hash() != hotEff.Hash() {
		t.Fatal("Admit did not advance to hot config")
	}
	mu.Lock()
	if publishedHash != hotEff.Hash() || appliedHash != hotEff.Hash() || schedulerWakes != 1 || breakerResets != 1 {
		t.Fatalf("hooks/callbacks mismatch: pub=%x app=%x wakes=%d resets=%d", publishedHash, appliedHash, schedulerWakes, breakerResets)
	}
	mu.Unlock()

	// 2. runtime.data_dir change -> RestartRequired, keep old active_hash, set pending_hash, NO callbacks.
	movedCfg := hotEff.Config()
	movedCfg.Runtime.DataDir = filepath.Join(dir, "other-data")
	movedEff, err := NewEffectiveConfig(movedCfg)
	if err != nil {
		t.Fatalf("NewEffectiveConfig moved: %v", err)
	}
	movedTOML, _ := movedEff.ToTOML()
	if err := os.WriteFile(cfgPath, []byte(movedTOML), 0o600); err != nil {
		t.Fatalf("write moved: %v", err)
	}
	res, err = mgr.Reload(ctx, ReloadSourceCli)
	if err != nil {
		t.Fatalf("Reload RestartRequired: %v", err)
	}
	if res.Outcome != ReloadOutcomeRestartRequired || res.ActiveHash != hotEff.Hash() || res.PendingHash == nil || *res.PendingHash != movedEff.Hash() {
		t.Fatalf("unexpected RestartRequired result: %+v", res)
	}
	activeH, pendingH := mgr.Status()
	if activeH != hotEff.Hash() || pendingH == nil || *pendingH != movedEff.Hash() {
		t.Fatalf("Status mismatch after RestartRequired: active=%x pending=%v", activeH, pendingH)
	}
	if mgr.Admit().Hash() != hotEff.Hash() {
		t.Fatal("RestartRequired must not mutate active config")
	}
	mu.Lock()
	if schedulerWakes != 1 || breakerResets != 1 {
		t.Fatal("RestartRequired must not fire reload callbacks")
	}
	mu.Unlock()

	// 3. Invalid TOML -> Rejected, keep last-good active_hash, withdraw pending_hash.
	if err := os.WriteFile(cfgPath, []byte("invalid = ["), 0o600); err != nil {
		t.Fatalf("write invalid: %v", err)
	}
	res, err = mgr.Reload(ctx, ReloadSourceCli)
	if err != nil {
		t.Fatalf("Reload invalid: %v", err)
	}
	if res.Outcome != ReloadOutcomeRejected || res.ActiveHash != hotEff.Hash() || res.PendingHash != nil {
		t.Fatalf("unexpected Rejected result: %+v", res)
	}
	activeH, pendingH = mgr.Status()
	if activeH != hotEff.Hash() || pendingH != nil {
		t.Fatalf("Rejected must clear pending_hash and keep active_hash")
	}

	// 4. Watcher detects atomic rename back to initial config.
	initTOML, _ := initial.ToTOML()
	tmpPath := filepath.Join(dir, ".config.atomic.tmp")
	if err := os.WriteFile(tmpPath, []byte(initTOML), 0o600); err != nil {
		t.Fatalf("write atomic tmp: %v", err)
	}
	if err := os.Rename(tmpPath, cfgPath); err != nil {
		t.Fatalf("rename: %v", err)
	}
	wRes, err := mgr.WatchOnce(ctx)
	if err != nil || wRes == nil || wRes.Outcome != ReloadOutcomeApplied || wRes.ActiveHash != initial.Hash() {
		t.Fatalf("WatchOnce atomic rename = (%+v, %v)", wRes, err)
	}
	if mgr.Admit().Hash() != initial.Hash() {
		t.Fatal("WatchOnce did not restore initial config")
	}
	mu.Lock()
	if schedulerWakes != 2 || breakerResets != 2 {
		t.Fatalf("expected 2 callback invocations, got wakes=%d resets=%d", schedulerWakes, breakerResets)
	}
	mu.Unlock()
}

func TestManagerAuditFailureRollbackAndConflict(t *testing.T) {
	ctx := context.Background()
	_, cfgPath, initial := setupManagerFixture(t)

	var (
		mu             sync.Mutex
		publishedHash  = initial.Hash()
		appliedHash    = initial.Hash()
		failNextAudit  = true
		callbackCount  int
		recordedAudits []ReloadAudit
	)

	errAuditBoom := errors.New("audit store unavailable")
	hooks := ManagerHooks{
		PublishRuntime: func(_ context.Context, cfg *EffectiveConfig) error {
			mu.Lock()
			publishedHash = cfg.Hash()
			mu.Unlock()
			return nil
		},
		RollbackRuntime: func(_ context.Context, prev *EffectiveConfig) error {
			mu.Lock()
			publishedHash = prev.Hash()
			mu.Unlock()
			return nil
		},
		ApplyConfig: func(cfg *EffectiveConfig) {
			mu.Lock()
			appliedHash = cfg.Hash()
			mu.Unlock()
		},
		CommitAudit: func(_ context.Context, audit ReloadAudit) error {
			mu.Lock()
			defer mu.Unlock()
			if audit.Outcome == ReloadOutcomeApplied && failNextAudit {
				failNextAudit = false
				return errAuditBoom
			}
			recordedAudits = append(recordedAudits, audit)
			return nil
		},
	}

	mgr, err := NewManager(cfgPath, initial, hooks, func(_ *EffectiveConfig) {
		mu.Lock()
		callbackCount++
		mu.Unlock()
	})
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}

	changedCfg := initial.Config()
	changedCfg.Search.FastCandidateLimit = 7
	changedEff, err := NewEffectiveConfig(changedCfg)
	if err != nil {
		t.Fatalf("NewEffectiveConfig: %v", err)
	}
	changedTOML, _ := changedEff.ToTOML()
	if err := os.WriteFile(cfgPath, []byte(changedTOML), 0o600); err != nil {
		t.Fatalf("write changed: %v", err)
	}

	// Audit commit fails -> MUST roll back both runtime snapshot and in-memory active config.
	if _, err := mgr.Reload(ctx, ReloadSourceCli); !errors.Is(err, errAuditBoom) {
		t.Fatalf("expected audit error, got %v", err)
	}
	if mgr.Admit().Hash() != initial.Hash() {
		t.Fatal("failed audit did not roll back active config")
	}
	mu.Lock()
	if publishedHash != initial.Hash() || appliedHash != initial.Hash() {
		t.Fatalf("rollback failed: pub=%x app=%x want=%x", publishedHash, appliedHash, initial.Hash())
	}
	if callbackCount != 0 {
		t.Fatalf("rollback must not invoke callbacks, got %d", callbackCount)
	}
	if len(recordedAudits) != 1 || recordedAudits[0].Outcome != ReloadOutcomeRejected {
		t.Fatalf("expected 1 best-effort Rejected audit after rollback, got %+v", recordedAudits)
	}
	mu.Unlock()

	// Concurrent file change before write-lock re-read -> ErrReloadConflict.
	mgr.beforeWriteLockReRead = func() {
		other := changedEff.Config()
		other.Search.FastCandidateLimit = 8
		otherEff, _ := NewEffectiveConfig(other)
		otherTOML, _ := otherEff.ToTOML()
		_ = os.WriteFile(cfgPath, []byte(otherTOML), 0o600)
	}
	_, err = mgr.Reload(ctx, ReloadSourceCli)
	mgr.beforeWriteLockReRead = nil
	if !errors.Is(err, ErrReloadConflict) {
		t.Fatalf("expected ErrReloadConflict on concurrent file mutation, got %v", err)
	}
	if mgr.Admit().Hash() != initial.Hash() {
		t.Fatal("conflict must preserve active config")
	}

	// Retry cleanly succeeds.
	res, err := mgr.Reload(ctx, ReloadSourceCli)
	if err != nil || res.Outcome != ReloadOutcomeApplied {
		t.Fatalf("clean retry failed: res=%+v err=%v", res, err)
	}
	mu.Lock()
	if callbackCount != 1 {
		t.Fatalf("expected 1 callback on clean retry, got %d", callbackCount)
	}
	mu.Unlock()
}

func TestManagerWriteOptimisticChecksRawFileSHA256Mode0600AndCap(t *testing.T) {
	ctx := context.Background()
	dir, cfgPath, initial := setupManagerFixture(t)

	var callbacks atomic.Int32
	mgr, err := NewManager(cfgPath, initial, ManagerHooks{}, func(_ *EffectiveConfig) {
		callbacks.Add(1)
	})
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}

	src, rawHash, err := mgr.ReadEditable(ctx)
	if err != nil {
		t.Fatalf("ReadEditable: %v", err)
	}
	rawSum := sha256.Sum256([]byte(src))
	if rawHash != hex.EncodeToString(rawSum[:]) {
		t.Fatalf("ReadEditable hash mismatch")
	}
	if rawHash == initial.HashHex() {
		t.Fatal("raw file SHA-256 must differ from ETC1 EffectiveConfig.Hash()")
	}

	hotCfg := initial.Config()
	hotCfg.Search.SearchTokenBudget = 900
	hotEff, _ := NewEffectiveConfig(hotCfg)
	hotTOML, _ := hotEff.ToTOML()

	// Passing EffectiveConfig.HashHex() instead of raw file SHA-256 MUST fail with ErrReloadConflict!
	if _, err := mgr.WriteOptimistic(ctx, hotTOML, initial.HashHex()); !errors.Is(err, ErrReloadConflict) {
		t.Fatalf("expected ErrReloadConflict when passing EffectiveConfig hash, got %v", err)
	}

	// Adding a comment changes raw file SHA-256 even though EffectiveConfig.Hash() is unchanged -> Conflict!
	commented := src + "\n# external owner comment\n"
	if err := os.WriteFile(cfgPath, []byte(commented), 0o600); err != nil {
		t.Fatalf("write commented: %v", err)
	}
	if _, err := mgr.WriteOptimistic(ctx, hotTOML, rawHash); !errors.Is(err, ErrReloadConflict) {
		t.Fatalf("expected ErrReloadConflict after comment edit, got %v", err)
	}
	// On-disk content must remain untouched on conflict.
	diskBytes, err := os.ReadFile(cfgPath)
	if err != nil || string(diskBytes) != commented {
		t.Fatal("conflict modified on-disk config")
	}

	// Invalid TOML is rejected before touching disk.
	_, freshHash, err := mgr.ReadEditable(ctx)
	if err != nil {
		t.Fatalf("ReadEditable fresh: %v", err)
	}
	if _, err := mgr.WriteOptimistic(ctx, "invalid = [", freshHash); !errors.Is(err, ErrReloadInvalid) {
		t.Fatalf("expected ErrReloadInvalid for broken TOML, got %v", err)
	}

	// Exceeding 128 KiB cap is rejected.
	oversized := hotTOML + "\n# " + strings.Repeat("x", MaxEditableConfigBytes)
	if len(oversized) <= MaxEditableConfigBytes {
		t.Fatal("test bug: oversized payload not > 128 KiB")
	}
	if _, err := mgr.WriteOptimistic(ctx, oversized, freshHash); !errors.Is(err, ErrReloadInvalid) {
		t.Fatalf("expected ErrReloadInvalid for >128 KiB payload, got %v", err)
	}

	// Exact 128 KiB payload with valid TOML succeeds and writes 0600 atomically with immediate Reload.
	padLen := MaxEditableConfigBytes - len(hotTOML) - 3
	exactMax := hotTOML + "\n# " + strings.Repeat("a", padLen)
	if len(exactMax) != MaxEditableConfigBytes {
		t.Fatalf("expected exact 128 KiB length, got %d", len(exactMax))
	}
	res, err := mgr.WriteOptimistic(ctx, exactMax, freshHash)
	if err != nil {
		t.Fatalf("WriteOptimistic exact 128 KiB failed: %v", err)
	}
	if res.Outcome != ReloadOutcomeApplied || res.ActiveHash != hotEff.Hash() {
		t.Fatalf("unexpected WriteOptimistic result: %+v", res)
	}
	if mgr.Admit().Hash() != hotEff.Hash() {
		t.Fatal("WriteOptimistic did not immediately reload active config")
	}
	if callbacks.Load() != 1 {
		t.Fatalf("expected 1 reload callback, got %d", callbacks.Load())
	}

	fi, err := os.Stat(cfgPath)
	if err != nil {
		t.Fatalf("stat config.toml: %v", err)
	}
	if fi.Mode().Perm() != 0o600 {
		t.Fatalf("config.toml mode = %04o, want 0600", fi.Mode().Perm())
	}

	// Concurrent edit right before rename must fail with ErrReloadConflict and leave zero stray .tmp files!
	_, maxHash, err := mgr.ReadEditable(ctx)
	if err != nil {
		t.Fatalf("ReadEditable max: %v", err)
	}
	mgr.beforeRenameReRead = func() {
		_ = os.WriteFile(cfgPath, []byte(hotTOML+"\n# race\n"), 0o600)
	}
	_, err = mgr.WriteOptimistic(ctx, hotTOML, maxHash)
	mgr.beforeRenameReRead = nil
	if !errors.Is(err, ErrReloadConflict) {
		t.Fatalf("expected ErrReloadConflict on pre-rename race, got %v", err)
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatalf("ReadDir: %v", err)
	}
	for _, ent := range entries {
		if strings.HasSuffix(ent.Name(), ".tmp") {
			t.Fatalf("stray temp file left behind: %s", ent.Name())
		}
	}
}

func TestManagerDualLockAdmissionPinningAndRaceStress(t *testing.T) {
	ctx := context.Background()
	_, cfgPath, initial := setupManagerFixture(t)

	mgr, err := NewManager(cfgPath, initial, ManagerHooks{})
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}

	// Verify Pin() blocks Reload()'s write lock until released.
	pinned, release := mgr.Pin()
	if pinned.Hash() != initial.Hash() {
		t.Fatal("unexpected pinned hash")
	}

	nextCfg := initial.Config()
	nextCfg.Search.GetTokenBudget = 777
	nextEff, _ := NewEffectiveConfig(nextCfg)
	nextTOML, _ := nextEff.ToTOML()
	if err := os.WriteFile(cfgPath, []byte(nextTOML), 0o600); err != nil {
		t.Fatalf("write next: %v", err)
	}

	done := make(chan error, 1)
	go func() {
		_, err := mgr.Reload(ctx, ReloadSourceCli)
		done <- err
	}()

	select {
	case err := <-done:
		t.Fatalf("Reload completed while admission read lock was pinned (err=%v)", err)
	case <-time.After(25 * time.Millisecond):
		// Expected: Reload is waiting on admission.Lock().
	}

	release()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("Reload after Pin release failed: %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("Reload did not unblock after Pin release")
	}
	if mgr.Admit().Hash() != nextEff.Hash() {
		t.Fatal("active config did not swap after Pin release")
	}

	// Concurrent stress under -race: readers, status checks, reloads, watches, and optimistic writes.
	var wg sync.WaitGroup
	stop := make(chan struct{})

	for i := 0; i < 6; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				select {
				case <-stop:
					return
				default:
					c := mgr.Admit()
					if c.Config().ConfigVersion != 1 {
						t.Errorf("invalid config version under race")
					}
					_, _ = mgr.Status()
				}
			}
		}()
	}

	for i := 0; i < 3; i++ {
		wg.Add(1)
		go func(worker int) {
			defer wg.Done()
			for j := 0; j < 8; j++ {
				_, rawHash, err := mgr.ReadEditable(ctx)
				if err != nil {
					continue
				}
				c := initial.Config()
				c.Search.SearchTokenBudget = uint32(100 + worker*20 + j)
				eff, err := NewEffectiveConfig(c)
				if err != nil {
					t.Errorf("NewEffectiveConfig: %v", err)
					return
				}
				doc, _ := eff.ToTOML()
				_, _ = mgr.WriteOptimisticWithSource(ctx, doc, rawHash, ReloadSourceWeb, "")
				_, _ = mgr.WatchOnce(ctx)
				_, _ = mgr.Reload(ctx, ReloadSourceCli)
			}
		}(i)
	}

	time.Sleep(50 * time.Millisecond)
	close(stop)
	wg.Wait()
}

func TestManagerIdempotencyReplay(t *testing.T) {
	ctx := context.Background()
	_, cfgPath, initial := setupManagerFixture(t)

	type recordedEntry struct {
		op          ReloadOperation
		fingerprint string
		res         ReloadResult
	}
	committed := make(map[string]recordedEntry)
	var mu sync.Mutex
	var commitCalls int
	var replayCalls int

	hooks := ManagerHooks{
		ReplayAudit: func(_ context.Context, req ReloadRequest) (*ReloadResult, error) {
			mu.Lock()
			defer mu.Unlock()
			replayCalls++
			entry, ok := committed[req.RequestID]
			if !ok {
				return nil, nil
			}
			if entry.op != req.Operation || entry.fingerprint != req.Fingerprint() {
				return nil, ErrReloadConflict
			}
			cp := entry.res
			return &cp, nil
		},
		CommitAudit: func(_ context.Context, audit ReloadAudit) error {
			mu.Lock()
			defer mu.Unlock()
			commitCalls++
			if audit.RequestID != "" {
				var pending *[32]byte
				active := audit.PreviousConfigHash
				if audit.Outcome == ReloadOutcomeApplied {
					active = audit.EffectiveConfigHash
				} else if audit.Outcome == ReloadOutcomeRestartRequired {
					cp := audit.EffectiveConfigHash
					pending = &cp
				}
				committed[audit.RequestID] = recordedEntry{
					op:          audit.Operation,
					fingerprint: audit.RequestFingerprint,
					res: ReloadResult{
						ActiveHash:  active,
						PendingHash: pending,
						Outcome:     audit.Outcome,
					},
				}
			}
			return nil
		},
	}

	mgr, err := NewManager(cfgPath, initial, hooks)
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}

	// 1. config_reload idempotent replay skips second commit.
	const reloadReqID = "01960000-0000-7000-8000-000000000099"
	res1, err := mgr.ReloadWithRequestID(ctx, ReloadSourceCli, reloadReqID)
	if err != nil || res1.Outcome != ReloadOutcomeApplied {
		t.Fatalf("first reload failed: %+v %v", res1, err)
	}
	res2, err := mgr.ReloadWithRequestID(ctx, ReloadSourceCli, reloadReqID)
	if err != nil || res2.Outcome != res1.Outcome || res2.ActiveHash != res1.ActiveHash {
		t.Fatalf("replayed reload mismatch: got %+v %v", res2, err)
	}
	if commitCalls != 1 {
		t.Fatalf("expected idempotent replay to skip second commit, got %d commits", commitCalls)
	}

	// 2. config_write with fresh request_id commits with ReloadOperationWrite and replays identically
	// even after the on-disk file hash has changed.
	_, origFileHash, err := mgr.ReadEditable(ctx)
	if err != nil {
		t.Fatalf("ReadEditable: %v", err)
	}
	cfgA := initial.Config()
	cfgA.Search.GetTokenBudget = 321
	effA, err := NewEffectiveConfig(cfgA)
	if err != nil {
		t.Fatalf("NewEffectiveConfig A: %v", err)
	}
	srcA, err := effA.ToTOML()
	if err != nil {
		t.Fatalf("ToTOML A: %v", err)
	}
	cfgB := initial.Config()
	cfgB.Search.GetTokenBudget = 654
	effB, err := NewEffectiveConfig(cfgB)
	if err != nil {
		t.Fatalf("NewEffectiveConfig B: %v", err)
	}
	srcB, err := effB.ToTOML()
	if err != nil {
		t.Fatalf("ToTOML B: %v", err)
	}

	const writeReqID = "01960000-0000-7000-8000-000000000100"
	w1, err := mgr.WriteOptimisticWithSource(ctx, srcA, origFileHash, ReloadSourceCli, writeReqID)
	if err != nil || w1.Outcome != ReloadOutcomeApplied || w1.ActiveHash != effA.Hash() {
		t.Fatalf("first WriteOptimisticWithSource failed: %+v %v", w1, err)
	}
	if commitCalls != 2 {
		t.Fatalf("expected 2 commits after first write, got %d", commitCalls)
	}
	wReplay, err := mgr.WriteOptimisticWithSource(ctx, srcA, origFileHash, ReloadSourceCli, writeReqID)
	if err != nil || wReplay.Outcome != w1.Outcome || wReplay.ActiveHash != w1.ActiveHash {
		t.Fatalf("identical WriteOptimisticWithSource replay failed: %+v %v", wReplay, err)
	}
	if commitCalls != 2 {
		t.Fatalf("expected identical write replay to skip commit, got %d", commitCalls)
	}

	// 3. Invalid TOML or malformed expected_file_hash MUST fail with ErrReloadInvalid BEFORE ReplayAudit.
	beforeInvalidReplays := replayCalls
	if _, err := mgr.WriteOptimisticWithSource(
		ctx, "broken = [", strings.Repeat("0", 64), ReloadSourceCli, writeReqID,
	); !errors.Is(err, ErrReloadInvalid) {
		t.Fatalf("expected ErrReloadInvalid for invalid TOML reusing request_id, got %v", err)
	}
	for _, badHash := range []string{"", "not-a-hash", strings.Repeat("A", 64), strings.Repeat("0", 63)} {
		if _, err := mgr.WriteOptimisticWithSource(ctx, srcA, badHash, ReloadSourceCli, writeReqID); !errors.Is(err, ErrReloadInvalid) {
			t.Fatalf("expected ErrReloadInvalid for malformed expected_file_hash %q, got %v", badHash, err)
		}
	}
	if replayCalls != beforeInvalidReplays {
		t.Fatalf("ReplayAudit must not be called for invalid inputs: calls %d -> %d", beforeInvalidReplays, replayCalls)
	}

	// 4. Valid conflicting payloads (different body, different expected_file_hash) MUST fail with ErrReloadConflict.
	if _, err := mgr.WriteOptimisticWithSource(ctx, srcB, origFileHash, ReloadSourceCli, writeReqID); !errors.Is(err, ErrReloadConflict) {
		t.Fatalf("expected ErrReloadConflict for differing body reusing request_id, got %v", err)
	}
	if _, err := mgr.WriteOptimisticWithSource(ctx, srcA, strings.Repeat("0", 64), ReloadSourceCli, writeReqID); !errors.Is(err, ErrReloadConflict) {
		t.Fatalf("expected ErrReloadConflict for differing expected_file_hash reusing request_id, got %v", err)
	}

	// 5. Cross-operation reuse (config_write <-> config_reload) MUST fail with ErrReloadConflict.
	if _, err := mgr.ReloadWithRequestID(ctx, ReloadSourceCli, writeReqID); !errors.Is(err, ErrReloadConflict) {
		t.Fatalf("expected ErrReloadConflict when config_reload reuses config_write request_id, got %v", err)
	}
	_, currentFileHash, err := mgr.ReadEditable(ctx)
	if err != nil {
		t.Fatalf("ReadEditable current: %v", err)
	}
	if _, err := mgr.WriteOptimisticWithSource(ctx, srcB, currentFileHash, ReloadSourceCli, reloadReqID); !errors.Is(err, ErrReloadConflict) {
		t.Fatalf("expected ErrReloadConflict when config_write reuses config_reload request_id, got %v", err)
	}
	if mgr.Admit().Hash() != effA.Hash() {
		t.Fatal("rejected/conflicting replay attempts mutated active config")
	}
}

func TestManagerRejectsSymlinkConfigAndPreservesLastGood(t *testing.T) {
	ctx := context.Background()
	dir, cfgPath, initial := setupManagerFixture(t)

	mgr, err := NewManager(cfgPath, initial, ManagerHooks{})
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}
	target := filepath.Join(dir, "real.toml")
	hotCfg := initial.Config()
	hotCfg.Search.SearchTokenBudget = 555
	hotEff, _ := NewEffectiveConfig(hotCfg)
	hotTOML, _ := hotEff.ToTOML()
	if err := os.WriteFile(target, []byte(hotTOML), 0o600); err != nil {
		t.Fatalf("write target: %v", err)
	}
	if err := os.Remove(cfgPath); err != nil {
		t.Fatalf("remove original: %v", err)
	}
	if err := os.Symlink(target, cfgPath); err != nil {
		t.Fatalf("symlink: %v", err)
	}

	res, err := mgr.Reload(ctx, ReloadSourceCli)
	if err != nil {
		t.Fatalf("Reload symlink returned error: %v", err)
	}
	if res.Outcome != ReloadOutcomeRejected || res.ActiveHash != initial.Hash() {
		t.Fatalf("expected Rejected on symlink config, got %+v", res)
	}
	if _, _, err := mgr.ReadEditable(ctx); !errors.Is(err, ErrReloadInvalid) {
		t.Fatalf("expected ErrReloadInvalid from ReadEditable on symlink, got %v", err)
	}
}
