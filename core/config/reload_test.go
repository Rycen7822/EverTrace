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

func mustBuildConfig(t *testing.T, base *EffectiveConfig, mutate func(*Config)) (*EffectiveConfig, string) {
	t.Helper()
	var cfg Config
	if base == nil {
		cfg = DefaultConfig()
	} else {
		cfg = base.Config()
	}
	if mutate != nil {
		mutate(&cfg)
	}
	eff, err := NewEffectiveConfig(cfg)
	if err != nil {
		t.Fatalf("NewEffectiveConfig: %v", err)
	}
	raw, err := eff.ToTOML()
	if err != nil {
		t.Fatalf("ToTOML: %v", err)
	}
	return eff, raw
}

func setupManagerFixture(t *testing.T) (dir string, cfgPath string, initial *EffectiveConfig) {
	t.Helper()
	dir = t.TempDir()
	cfgPath = filepath.Join(dir, "config.toml")
	eff, raw := mustBuildConfig(t, nil, func(c *Config) { c.Runtime.DataDir = filepath.Join(dir, "data") })
	mustWriteFile(t, cfgPath, []byte(raw))
	return dir, cfgPath, eff
}

type hookRecorder struct {
	mu            sync.Mutex
	publishedHash [32]byte
	appliedHash   [32]byte
	audits        []ReloadAudit
	failNextApply error
}

func (r *hookRecorder) hooks() ManagerHooks {
	return ManagerHooks{
		PublishRuntime: func(_ context.Context, cfg *EffectiveConfig) error {
			r.mu.Lock()
			r.publishedHash = cfg.Hash()
			r.mu.Unlock()
			return nil
		},
		RollbackRuntime: func(_ context.Context, prev *EffectiveConfig) error {
			r.mu.Lock()
			r.publishedHash = prev.Hash()
			r.mu.Unlock()
			return nil
		},
		ApplyConfig: func(cfg *EffectiveConfig) {
			r.mu.Lock()
			r.appliedHash = cfg.Hash()
			r.mu.Unlock()
		},
		CommitAudit: func(_ context.Context, audit ReloadAudit) error {
			r.mu.Lock()
			defer r.mu.Unlock()
			if audit.Outcome == ReloadOutcomeApplied && r.failNextApply != nil {
				err := r.failNextApply
				r.failNextApply = nil
				return err
			}
			r.audits = append(r.audits, audit)
			return nil
		},
	}
}

func TestManagerReloadStateMachineAndCallbacks(t *testing.T) {
	ctx := context.Background()
	dir, cfgPath, initial := setupManagerFixture(t)
	rec := &hookRecorder{}
	var wakes, resets atomic.Int32

	mgr, err := NewManager(cfgPath, initial, rec.hooks())
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}
	mgr.OnReload(func(cfg *EffectiveConfig) {
		if mgr.Admit().Hash() != cfg.Hash() {
			t.Errorf("callback saw stale Admit() hash")
		}
		wakes.Add(1)
	})
	mgr.OnReload(func(_ *EffectiveConfig) { resets.Add(1) })

	if err := mgr.Initialize(ctx, nil); err != nil {
		t.Fatalf("Initialize: %v", err)
	}
	if res, err := mgr.WatchOnce(ctx); err != nil || res != nil {
		t.Fatalf("WatchOnce unchanged = (%v, %v), want (nil, nil)", res, err)
	}

	oldSnap := mgr.Admit()
	hotEff, hotTOML := mustBuildConfig(t, initial, func(c *Config) {
		c.Search.GetTokenBudget = 17
		c.Llm.DailyCallBudget = 4294967295
	})
	mustWriteFile(t, cfgPath, []byte(hotTOML))
	res, err := mgr.Reload(ctx, ReloadSourceCli)
	if err != nil || res.Outcome != ReloadOutcomeApplied || res.ActiveHash != hotEff.Hash() || res.PendingHash != nil {
		t.Fatalf("Reload hot = (%+v, %v)", res, err)
	}
	if oldSnap.Hash() != initial.Hash() || mgr.Admit().Hash() != hotEff.Hash() {
		t.Fatal("snapshot immutability or Admit advance failed")
	}
	rec.mu.Lock()
	if rec.publishedHash != hotEff.Hash() || rec.appliedHash != hotEff.Hash() || wakes.Load() != 1 || resets.Load() != 1 {
		t.Fatalf("hooks/callbacks mismatch: pub=%x app=%x wakes=%d resets=%d", rec.publishedHash, rec.appliedHash, wakes.Load(), resets.Load())
	}
	rec.mu.Unlock()

	movedEff, movedTOML := mustBuildConfig(t, hotEff, func(c *Config) { c.Runtime.DataDir = filepath.Join(dir, "other-data") })
	mustWriteFile(t, cfgPath, []byte(movedTOML))
	res, err = mgr.Reload(ctx, ReloadSourceCli)
	if err != nil || res.Outcome != ReloadOutcomeRestartRequired || res.ActiveHash != hotEff.Hash() ||
		res.PendingHash == nil || *res.PendingHash != movedEff.Hash() {
		t.Fatalf("Reload RestartRequired = (%+v, %v)", res, err)
	}
	if activeH, pendingH := mgr.Status(); activeH != hotEff.Hash() || pendingH == nil || *pendingH != movedEff.Hash() ||
		mgr.Admit().Hash() != hotEff.Hash() || wakes.Load() != 1 || resets.Load() != 1 {
		t.Fatalf("RestartRequired mutated state or fired callbacks: active=%x pending=%v", activeH, pendingH)
	}

	mustWriteFile(t, cfgPath, []byte("invalid = ["))
	res, err = mgr.Reload(ctx, ReloadSourceCli)
	if err != nil || res.Outcome != ReloadOutcomeRejected || res.ActiveHash != hotEff.Hash() || res.PendingHash != nil {
		t.Fatalf("Reload invalid = (%+v, %v)", res, err)
	}
	if activeH, pendingH := mgr.Status(); activeH != hotEff.Hash() || pendingH != nil {
		t.Fatalf("Rejected must clear pending_hash and keep active_hash")
	}

	initTOML, _ := initial.ToTOML()
	tmpPath := filepath.Join(dir, ".config.atomic.tmp")
	mustWriteFile(t, tmpPath, []byte(initTOML))
	if err := os.Rename(tmpPath, cfgPath); err != nil {
		t.Fatalf("rename: %v", err)
	}
	wRes, err := mgr.WatchOnce(ctx)
	if err != nil || wRes == nil || wRes.Outcome != ReloadOutcomeApplied || wRes.ActiveHash != initial.Hash() ||
		mgr.Admit().Hash() != initial.Hash() || wakes.Load() != 2 || resets.Load() != 2 {
		t.Fatalf("WatchOnce atomic rename = (%+v, %v), wakes=%d resets=%d", wRes, err, wakes.Load(), resets.Load())
	}
}

func TestManagerAuditFailureRollbackAndConflict(t *testing.T) {
	ctx := context.Background()
	_, cfgPath, initial := setupManagerFixture(t)
	errAuditBoom := errors.New("audit store unavailable")
	rec := &hookRecorder{publishedHash: initial.Hash(), appliedHash: initial.Hash(), failNextApply: errAuditBoom}
	var callbackCount atomic.Int32

	mgr, err := NewManager(cfgPath, initial, rec.hooks(), func(_ *EffectiveConfig) { callbackCount.Add(1) })
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}
	_, changedTOML := mustBuildConfig(t, initial, func(c *Config) { c.Search.FastCandidateLimit = 7 })
	mustWriteFile(t, cfgPath, []byte(changedTOML))

	if _, err := mgr.Reload(ctx, ReloadSourceCli); !errors.Is(err, errAuditBoom) {
		t.Fatalf("expected audit error, got %v", err)
	}
	rec.mu.Lock()
	if mgr.Admit().Hash() != initial.Hash() || rec.publishedHash != initial.Hash() || rec.appliedHash != initial.Hash() ||
		callbackCount.Load() != 0 || len(rec.audits) != 1 || rec.audits[0].Outcome != ReloadOutcomeRejected {
		t.Fatalf("rollback mismatch: pub=%x app=%x cb=%d audits=%+v", rec.publishedHash, rec.appliedHash, callbackCount.Load(), rec.audits)
	}
	rec.mu.Unlock()

	if res, err := mgr.Reload(ctx, ReloadSourceCli); err != nil || res.Outcome != ReloadOutcomeApplied || callbackCount.Load() != 1 {
		t.Fatalf("clean retry failed: res=%+v err=%v cb=%d", res, err, callbackCount.Load())
	}
}

func TestManagerWriteOptimisticChecksRawFileSHA256Mode0600AndCap(t *testing.T) {
	ctx := context.Background()
	dir, cfgPath, initial := setupManagerFixture(t)
	var callbacks atomic.Int32

	mgr, err := NewManager(cfgPath, initial, ManagerHooks{}, func(_ *EffectiveConfig) { callbacks.Add(1) })
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}
	src, rawHash, err := mgr.ReadEditable(ctx)
	if err != nil {
		t.Fatalf("ReadEditable: %v", err)
	}
	rawSum := sha256.Sum256([]byte(src))
	if rawHash != hex.EncodeToString(rawSum[:]) || rawHash == initial.HashHex() {
		t.Fatalf("ReadEditable hash invariant failed: %s", rawHash)
	}

	hotEff, hotTOML := mustBuildConfig(t, initial, func(c *Config) { c.Search.SearchTokenBudget = 900 })
	if _, err := mgr.WriteOptimistic(ctx, hotTOML, initial.HashHex()); !errors.Is(err, ErrReloadConflict) {
		t.Fatalf("expected ErrReloadConflict for EffectiveConfig hash, got %v", err)
	}

	commented := src + "\n# external owner comment\n"
	mustWriteFile(t, cfgPath, []byte(commented))
	if _, err := mgr.WriteOptimistic(ctx, hotTOML, rawHash); !errors.Is(err, ErrReloadConflict) {
		t.Fatalf("expected ErrReloadConflict after comment edit, got %v", err)
	}
	if diskBytes, err := os.ReadFile(cfgPath); err != nil || string(diskBytes) != commented {
		t.Fatal("conflict modified on-disk config")
	}

	_, freshHash, err := mgr.ReadEditable(ctx)
	if err != nil {
		t.Fatalf("ReadEditable fresh: %v", err)
	}
	for _, bad := range []string{"invalid = [", hotTOML + "\n# " + strings.Repeat("x", MaxEditableConfigBytes)} {
		if _, err := mgr.WriteOptimistic(ctx, bad, freshHash); !errors.Is(err, ErrReloadInvalid) {
			t.Fatalf("expected ErrReloadInvalid, got %v", err)
		}
	}

	exactMax := hotTOML + "\n# " + strings.Repeat("a", MaxEditableConfigBytes-len(hotTOML)-3)
	if len(exactMax) != MaxEditableConfigBytes {
		t.Fatalf("expected exact 128 KiB length, got %d", len(exactMax))
	}
	res, err := mgr.WriteOptimistic(ctx, exactMax, freshHash)
	if err != nil || res.Outcome != ReloadOutcomeApplied || res.ActiveHash != hotEff.Hash() ||
		mgr.Admit().Hash() != hotEff.Hash() || callbacks.Load() != 1 {
		t.Fatalf("WriteOptimistic exact 128 KiB = (%+v, %v), cb=%d", res, err, callbacks.Load())
	}

	if fi, err := os.Stat(cfgPath); err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("config.toml stat = (%v, %v), want 0600", fi, err)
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

	nextEff, nextTOML := mustBuildConfig(t, initial, func(c *Config) { c.Search.GetTokenBudget = 777 })
	mustWriteFile(t, cfgPath, []byte(nextTOML))
	if _, err := mgr.Reload(ctx, ReloadSourceCli); err != nil || mgr.Admit().Hash() != nextEff.Hash() {
		t.Fatalf("Reload failed: %v", err)
	}

	var wg sync.WaitGroup
	stop := make(chan struct{})
	for range 6 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				select {
				case <-stop:
					return
				default:
					if mgr.Admit().Config().ConfigVersion != 1 {
						t.Errorf("invalid config version under race")
					}
					_, _ = mgr.Status()
				}
			}
		}()
	}
	for i := range 3 {
		wg.Add(1)
		go func(worker int) {
			defer wg.Done()
			for j := range 8 {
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
	var commitCalls, replayCalls int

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
					op: audit.Operation, fingerprint: audit.RequestFingerprint,
					res: ReloadResult{ActiveHash: active, PendingHash: pending, Outcome: audit.Outcome},
				}
			}
			return nil
		},
	}

	mgr, err := NewManager(cfgPath, initial, hooks)
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}

	const reloadReqID = "01960000-0000-7000-8000-000000000099"
	res1, err := mgr.ReloadWithRequestID(ctx, ReloadSourceCli, reloadReqID)
	if err != nil || res1.Outcome != ReloadOutcomeApplied {
		t.Fatalf("first reload failed: %+v %v", res1, err)
	}
	if res2, err := mgr.ReloadWithRequestID(ctx, ReloadSourceCli, reloadReqID); err != nil ||
		res2.Outcome != res1.Outcome || res2.ActiveHash != res1.ActiveHash || commitCalls != 1 {
		t.Fatalf("replayed reload mismatch: got %+v %v commits=%d", res2, err, commitCalls)
	}

	_, origFileHash, err := mgr.ReadEditable(ctx)
	if err != nil {
		t.Fatalf("ReadEditable: %v", err)
	}
	effA, srcA := mustBuildConfig(t, initial, func(c *Config) { c.Search.GetTokenBudget = 321 })
	_, srcB := mustBuildConfig(t, initial, func(c *Config) { c.Search.GetTokenBudget = 654 })

	const writeReqID = "01960000-0000-7000-8000-000000000100"
	w1, err := mgr.WriteOptimisticWithSource(ctx, srcA, origFileHash, ReloadSourceCli, writeReqID)
	if err != nil || w1.Outcome != ReloadOutcomeApplied || w1.ActiveHash != effA.Hash() || commitCalls != 2 {
		t.Fatalf("first write failed: %+v %v commits=%d", w1, err, commitCalls)
	}
	if wR, err := mgr.WriteOptimisticWithSource(ctx, srcA, origFileHash, ReloadSourceCli, writeReqID); err != nil ||
		wR.Outcome != w1.Outcome || wR.ActiveHash != w1.ActiveHash || commitCalls != 2 {
		t.Fatalf("identical write replay failed: %+v %v commits=%d", wR, err, commitCalls)
	}

	beforeInvalidReplays := replayCalls
	for _, tc := range []struct{ body, hash string }{
		{"broken = [", strings.Repeat("0", 64)},
		{srcA, ""}, {srcA, "not-a-hash"}, {srcA, strings.Repeat("A", 64)}, {srcA, strings.Repeat("0", 63)},
	} {
		if _, err := mgr.WriteOptimisticWithSource(ctx, tc.body, tc.hash, ReloadSourceCli, writeReqID); !errors.Is(err, ErrReloadInvalid) {
			t.Fatalf("expected ErrReloadInvalid for hash=%q, got %v", tc.hash, err)
		}
	}
	if replayCalls != beforeInvalidReplays {
		t.Fatalf("ReplayAudit must not be called for invalid inputs: %d -> %d", beforeInvalidReplays, replayCalls)
	}

	_, currentFileHash, err := mgr.ReadEditable(ctx)
	if err != nil {
		t.Fatalf("ReadEditable current: %v", err)
	}
	for _, tc := range []struct {
		name string
		fn   func() error
	}{
		{"diff_body", func() error {
			_, e := mgr.WriteOptimisticWithSource(ctx, srcB, origFileHash, ReloadSourceCli, writeReqID)
			return e
		}},
		{"diff_hash", func() error {
			_, e := mgr.WriteOptimisticWithSource(ctx, srcA, strings.Repeat("0", 64), ReloadSourceCli, writeReqID)
			return e
		}},
		{"reload_reuses_write", func() error { _, e := mgr.ReloadWithRequestID(ctx, ReloadSourceCli, writeReqID); return e }},
		{"write_reuses_reload", func() error {
			_, e := mgr.WriteOptimisticWithSource(ctx, srcB, currentFileHash, ReloadSourceCli, reloadReqID)
			return e
		}},
	} {
		if err := tc.fn(); !errors.Is(err, ErrReloadConflict) {
			t.Fatalf("%s: got %v, want ErrReloadConflict", tc.name, err)
		}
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
	_, hotTOML := mustBuildConfig(t, initial, func(c *Config) { c.Search.SearchTokenBudget = 555 })
	mustWriteFile(t, target, []byte(hotTOML))
	if err := os.Remove(cfgPath); err != nil {
		t.Fatalf("remove original: %v", err)
	}
	if err := os.Symlink(target, cfgPath); err != nil {
		t.Fatalf("symlink: %v", err)
	}

	if res, err := mgr.Reload(ctx, ReloadSourceCli); err != nil || res.Outcome != ReloadOutcomeRejected || res.ActiveHash != initial.Hash() {
		t.Fatalf("Reload symlink = (%+v, %v), want Rejected with initial hash", res, err)
	}
	if _, _, err := mgr.ReadEditable(ctx); !errors.Is(err, ErrReloadInvalid) {
		t.Fatalf("ReadEditable symlink got %v, want ErrReloadInvalid", err)
	}
}
