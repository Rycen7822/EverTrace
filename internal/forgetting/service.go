package forgetting

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"sync"
	"time"

	"evertrace/internal/config"
	"evertrace/internal/model"
	"evertrace/internal/sqliteutil"
	"evertrace/internal/store"
	"github.com/google/uuid"
	"github.com/ncruces/go-sqlite3"
)

// Compile-time check that *Engine satisfies the frozen Service interface.
var _ Service = (*Engine)(nil)

// Option configures an Engine instance.
type Option func(*Engine)

// WithClock overrides the clock used for deterministic timestamps (defaults to time.Now).
func WithClock(clock Clock) Option {
	return func(e *Engine) {
		if clock != nil {
			e.clock = clock
		}
	}
}

// Engine executes deterministic mechanical forgetting and vitality updates directly
// against unified evertrace.sqlite via *store.Store while keeping VitalityOverlay synced.
type Engine struct {
	store         *store.Store
	clock         Clock
	overlay       *VitalityOverlay
	writeMu       sync.Mutex // serializes Engine write-tx + overlay sync in exact commit order
	maxWeakStreak uint8
}

// New constructs a forgetting Engine and loads the initial VitalityOverlay from st.
func New(st *store.Store, opts ...Option) (*Engine, error) {
	if st == nil {
		return nil, fmt.Errorf("%w: nil store", store.ErrInvalidInput)
	}
	e := &Engine{
		store:         st,
		clock:         time.Now,
		overlay:       NewVitalityOverlay(),
		maxWeakStreak: DefaultWeakRefreshMaxStreak,
	}
	for _, opt := range opts {
		if opt != nil {
			opt(e)
		}
	}
	if err := e.Sync(context.Background()); err != nil {
		return nil, err
	}
	return e, nil
}

// Overlay returns the live RWMutex-protected VitalityOverlay read cache for zero-SQL lookups.
func (e *Engine) Overlay() *VitalityOverlay {
	return e.overlay
}

// OverlaySnapshot returns an immutable deep-copied Overlay snapshot.
func (e *Engine) OverlaySnapshot() Overlay {
	return e.overlay.Snapshot()
}

// NowUS returns the current timestamp in Unix microseconds from the injected Clock.
func (e *Engine) NowUS() int64 {
	return e.clock().UnixMicro()
}

func (e *Engine) resolveNowUS(nowUS int64) int64 {
	if nowUS > 0 {
		return nowUS
	}
	return e.NowUS()
}

// Sync reloads the in-memory VitalityOverlay from unified evertrace.sqlite.
func (e *Engine) Sync(ctx context.Context) error {
	e.writeMu.Lock()
	defer e.writeMu.Unlock()
	return e.store.WithReadTx(ctx, func(rx *store.ReadTx) error {
		return e.overlay.SyncFromReader(rx)
	})
}

// SyncVitalityOverlay synchronizes an already-committed memory_vitality row into
// the in-memory VitalityOverlay without opening a SQLite transaction. Intended for
// post-commit governance hooks (e.g. OpsService.WakeMemory, ReviewService.CorrectAtom)
// while preserving Forget > Wake overlay immutability.
func (e *Engine) SyncVitalityOverlay(v store.MemoryVitality) {
	if e == nil || e.overlay == nil || !validObjectKind(v.ObjectKind) || v.ObjectID == "" {
		return
	}
	e.overlay.upsertEntry(v)
}

// ShouldSweep reports whether forgetting is enabled and the sweep interval has elapsed.
func (e *Engine) ShouldSweep(cfg config.DreamingConfig, nowUS int64) bool {
	if !cfg.ForgettingEnabled {
		return false
	}
	at := e.resolveNowUS(nowUS)
	intervalUS := durationToUS(cfg.ForgettingSweepInterval)
	return satSubNonNegInt64(at, e.overlay.LastSweepAtUS()) >= intervalUS
}

// Sweep runs EvaluateAndApply using the injected Clock.
func (e *Engine) Sweep(ctx context.Context, cfg config.DreamingConfig) (SweepReport, error) {
	return e.EvaluateAndApply(ctx, cfg, e.NowUS())
}

// SweepIfDue runs EvaluateAndApply using the injected Clock only when cfg.ForgettingEnabled
// is true and at least cfg.ForgettingSweepInterval has elapsed since the last sweep.
func (e *Engine) SweepIfDue(ctx context.Context, cfg config.DreamingConfig) (SweepReport, bool, error) {
	if !cfg.ForgettingEnabled {
		return SweepReport{SkippedDisabled: true}, false, nil
	}
	nowUS := e.NowUS()
	if !e.ShouldSweep(cfg, nowUS) {
		return SweepReport{}, false, nil
	}
	rep, err := e.EvaluateAndApply(ctx, cfg, nowUS)
	if err != nil {
		return SweepReport{}, false, err
	}
	return rep, true, nil
}

// EvaluateAndApply runs the 4-class deterministic mechanical forgetting evaluation
// and atomically applies all proposal expirations, memory_vitality updates/prunes,
// proposal_audits prunes, deep_dream_negative_pairs prunes, and last_vitality_sweep_at_us
// in a single evertrace.sqlite transaction, then refreshes VitalityOverlay.
//
// Runs deterministically even when llm.enabled == false; returns a no-op report
// when cfg.ForgettingEnabled == false.
func (e *Engine) EvaluateAndApply(ctx context.Context, cfg config.DreamingConfig, nowUS int64) (SweepReport, error) {
	if !cfg.ForgettingEnabled {
		return SweepReport{SkippedDisabled: true}, nil
	}
	atUS := e.resolveNowUS(nowUS)

	e.writeMu.Lock()
	defer e.writeMu.Unlock()

	e.maxWeakStreak = cfg.ForgettingWeakRefreshMaxStreak

	var (
		report       SweepReport
		newEntries   map[Key]store.MemoryVitality
		newAudits    map[string]store.ProposalAudit
		newDeletions []store.ObjectDeletion
		newSupp      []string
		newLastSweep int64
	)

	err := e.store.WithWriteTx(ctx, func(tx *store.Tx) error {
		conn := tx.Conn()
		snap, deletions, suppHashes, prevLastSweep, err := loadSnapshotInput(tx.ReadTx)
		if err != nil {
			return err
		}

		plan := Evaluate(snap, cfg, atUS)

		// 1. Apply proposal expirations + governance audit records.
		for _, exp := range plan.ProposalExpirations {
			if err := tx.UpsertProposal(exp.Rejected); err != nil {
				return err
			}
			auditUUID, err := uuid.NewV7()
			if err != nil {
				return err
			}
			auditPayload, err := json.Marshal(struct {
				ProposalRevisionID string `json:"proposal_revision_id"`
				Reason             string `json:"reason"`
			}{
				ProposalRevisionID: exp.Rejected.ProposalRevisionID,
				Reason:             exp.Reason,
			})
			if err != nil {
				return err
			}
			if _, err := tx.InsertGovernanceAuditEvent(store.GovernanceAuditEvent{
				AuditID:      "audit:" + auditUUID.String(),
				RequestID:    "mechanical_forgetting:" + exp.Rejected.ProposalRevisionID,
				Actor:        "mechanical_forgetting",
				Action:       "reject",
				TargetKind:   "proposal",
				TargetID:     exp.Rejected.ProposalID,
				OccurredAtUS: atUS,
				PayloadJSON:  string(auditPayload),
			}); err != nil {
				return err
			}
		}

		// 2. Apply vitality updates & prunes.
		for _, v := range plan.VitalityUpdates {
			if err := tx.UpsertMemoryVitality(v); err != nil {
				return err
			}
		}
		for _, key := range plan.VitalityPrune {
			if err := deleteMemoryVitality(conn, key.ObjectKind, key.ObjectID); err != nil {
				return err
			}
		}

		// 3. Prune closed/expired proposal_audits (Deferred proposals are preserved).
		for _, propID := range plan.ProposalAuditPrune {
			if err := deleteProposalAudit(conn, propID); err != nil {
				return err
			}
		}

		// 4. Prune deep_dream_negative_pairs referencing non-live IDs.
		prunedPairs, err := pruneNegativePairsNotIn(conn, plan.LiveNegativePairIDs)
		if err != nil {
			return err
		}

		// 5. Advance store_meta.last_vitality_sweep_at_us monotonically.
		lastSweep := max(prevLastSweep, atUS)
		if err := tx.UpdateLastVitalitySweepAt(lastSweep); err != nil {
			return err
		}

		// Build post-commit cache image from the exact committed state.
		updatedEntries := make(map[Key]store.MemoryVitality, len(snap.ExistingVitality))
		for k, v := range snap.ExistingVitality {
			updatedEntries[k] = cloneVitality(v)
		}
		for _, v := range plan.VitalityUpdates {
			updatedEntries[Key{ObjectKind: v.ObjectKind, ObjectID: v.ObjectID}] = cloneVitality(v)
		}
		for _, k := range plan.VitalityPrune {
			delete(updatedEntries, k)
		}

		updatedAudits := make(map[string]store.ProposalAudit, len(snap.ExistingAudits))
		for id, a := range snap.ExistingAudits {
			updatedAudits[id] = a
		}
		for _, propID := range plan.ProposalAuditPrune {
			delete(updatedAudits, propID)
		}

		var dormantTotal, fadingTotal int
		for _, v := range updatedEntries {
			switch v.State {
			case StateDormant:
				dormantTotal++
			case StateFading:
				fadingTotal++
			}
		}

		newEntries = updatedEntries
		newAudits = updatedAudits
		newDeletions = deletions
		newSupp = suppHashes
		newLastSweep = lastSweep

		report = SweepReport{
			ExpiredProposals:    len(plan.ProposalExpirations),
			PrunedAudits:        len(plan.ProposalAuditPrune),
			PrunedNegativePairs: prunedPairs,
			Sweep: SweepStats{
				Updated:      len(plan.VitalityUpdates),
				Pruned:       len(plan.VitalityPrune),
				DormantTotal: dormantTotal,
				FadingTotal:  fadingTotal,
			},
		}
		return nil
	})
	if err != nil {
		return SweepReport{}, err
	}

	e.overlay.mu.Lock()
	e.overlay.replaceLocked(newEntries, newAudits, newDeletions, newSupp, newLastSweep)
	e.overlay.mu.Unlock()
	return report, nil
}

// errNoVitalityMutation aborts a write tx cleanly (rolling back seq_counter)
// when no memory_vitality rows actually changed.
var errNoVitalityMutation = errors.New("forgetting: no vitality mutation")

// verifyLiveObject checks that (kind, id) currently exists in atoms/procedures
// and that none of its controlling repositories (direct repository_id, worktree
// owner via worktrees, or 6-table task scope closure) are tombstoned in scope_purges.
func verifyLiveObject(ctx context.Context, rx *store.ReadTx, kind, id string) error {
	var (
		repoID *string
		wtID   *string
		taskID *string
		err    error
	)
	switch kind {
	case ObjectKindAtom:
		if atom, e := rx.GetCurrentAtom(id); e != nil {
			err = e
		} else {
			repoID = atom.RepositoryID
			wtID = atom.WorktreeID
			taskID = atom.TaskID
		}
	case ObjectKindProcedure:
		if proc, e := rx.GetCurrentProcedure(id); e != nil {
			err = e
		} else {
			repoID = proc.RepositoryID
			wtID = proc.WorktreeID
		}
	}
	if errors.Is(err, store.ErrNotFound) {
		return ErrMemoryNotFound
	}
	if err != nil {
		return err
	}
	if repoID != nil && *repoID != "" {
		purged, pErr := rx.IsRepositoryPurged(*repoID)
		if pErr != nil {
			return pErr
		}
		if purged {
			return ErrMemoryForgotten
		}
	}
	if wtID != nil && *wtID != "" {
		byWt, wErr := store.ResolveWorktreeReposBatch(ctx, rx, []string{*wtID})
		if wErr != nil {
			return wErr
		}
		for _, rid := range byWt[*wtID] {
			purged, pErr := rx.IsRepositoryPurged(rid)
			if pErr != nil {
				return pErr
			}
			if purged {
				return ErrMemoryForgotten
			}
		}
	}
	if taskID != nil && *taskID != "" {
		purged, tErr := rx.IsTaskPurged(*taskID)
		if tErr != nil {
			return tErr
		}
		if purged {
			return ErrMemoryForgotten
		}
	}
	return nil
}

// RecordWeakHits records MCP top-3 search weak hits for active/fading memories.
// Enforces:
//   - weak_streak capped at maxWeakStreak;
//   - weak hits NEVER wake dormant memories or mutate dormant state;
//   - forgotten (object_deletions), purged-repo (scope_purges), and non-live
//     objects are skipped without inserting orphan memory_vitality rows.
func (e *Engine) RecordWeakHits(ctx context.Context, kind string, ids []string, nowUS int64) error {
	e.writeMu.Lock()
	capStreak := e.maxWeakStreak
	e.writeMu.Unlock()
	return e.RecordWeakHitsWithCap(ctx, kind, ids, capStreak, nowUS)
}

// RecordWeakHitsWithCap records weak search hits using an explicit streak cap.
func (e *Engine) RecordWeakHitsWithCap(ctx context.Context, kind string, ids []string, maxStreak uint8, nowUS int64) error {
	if !validObjectKind(kind) {
		return fmt.Errorf("%w: %q", ErrInvalidObjectKind, kind)
	}
	if len(ids) == 0 || maxStreak == 0 {
		return nil
	}
	atUS := e.resolveNowUS(nowUS)

	e.writeMu.Lock()
	defer e.writeMu.Unlock()

	var (
		updated   []store.MemoryVitality
		forgotten []string
		missing   []string
	)
	err := e.store.WithWriteTx(ctx, func(tx *store.Tx) error {
		seen := make(map[string]struct{}, len(ids))
		for _, id := range ids {
			if id == "" {
				continue
			}
			if _, dup := seen[id]; dup {
				continue
			}
			seen[id] = struct{}{}

			isForgotten, err := store.IsObjectDeleted(tx, kind, id)
			if err != nil {
				return err
			}
			if isForgotten {
				forgotten = append(forgotten, id)
				continue
			}

			if err := verifyLiveObject(ctx, tx.ReadTx, kind, id); err != nil {
				switch {
				case errors.Is(err, ErrMemoryForgotten):
					forgotten = append(forgotten, id)
					continue
				case errors.Is(err, ErrMemoryNotFound):
					missing = append(missing, id)
					continue
				default:
					return err
				}
			}

			cur, err := loadOrFreshVitality(tx, kind, id, atUS)
			if err != nil {
				return err
			}
			if cur.State == StateDormant {
				// Invariant: weak hits NEVER wake dormant memories!
				continue
			}
			if cur.WeakStreak < int64(maxStreak) {
				cur.WeakStreak++
			}
			cur.LastWeakHitAtUS = max(cur.LastWeakHitAtUS, atUS)
			cur.UpdatedAtUS = max(cur.UpdatedAtUS, atUS)
			if err := tx.UpsertMemoryVitality(*cur); err != nil {
				return err
			}
			updated = append(updated, cloneVitality(*cur))
		}
		if len(updated) == 0 {
			return errNoVitalityMutation
		}
		return nil
	})
	if errors.Is(err, errNoVitalityMutation) {
		err = nil
	}
	if err != nil {
		return err
	}

	if len(forgotten) > 0 || len(missing) > 0 {
		e.overlay.mu.Lock()
		for _, id := range forgotten {
			e.overlay.markForgottenLocked(kind, id, nil, nil)
		}
		e.overlay.deleteEntriesLocked(kind, missing)
		e.overlay.mu.Unlock()
	}
	e.overlay.upsertEntries(updated)
	return nil
}

func loadOrFreshVitality(tx *store.Tx, kind, id string, atUS int64) (*store.MemoryVitality, error) {
	cur, err := tx.GetMemoryVitality(kind, id)
	if err != nil && !errors.Is(err, store.ErrNotFound) {
		return nil, err
	}
	if cur == nil {
		fresh := freshActiveVitality(kind, id, atUS)
		cur = &fresh
	}
	return cur, nil
}

func activateVitality(cur *store.MemoryVitality, atUS int64) {
	cur.State = StateActive
	cur.StrongUseCount++
	cur.WeakStreak = 0
	cur.DormantAtUS = nil
	cur.DormantReason = nil
	cur.FadeMultiplierBPS = int64(FullFadeBps)
	cur.UpdatedAtUS = max(cur.UpdatedAtUS, atUS)
}

func (e *Engine) mutateVitality(
	ctx context.Context,
	kind, id string,
	nowUS int64,
	apply func(cur *store.MemoryVitality, atUS int64) bool,
) error {
	if !validObjectKind(kind) {
		return fmt.Errorf("%w: %q", ErrInvalidObjectKind, kind)
	}
	if id == "" {
		return fmt.Errorf("%w: empty object_id", store.ErrInvalidInput)
	}
	atUS := e.resolveNowUS(nowUS)

	e.writeMu.Lock()
	defer e.writeMu.Unlock()

	var updated *store.MemoryVitality
	err := e.store.WithWriteTx(ctx, func(tx *store.Tx) error {
		del, err := store.IsObjectDeleted(tx, kind, id)
		if err != nil {
			return err
		}
		if del {
			return ErrMemoryForgotten
		}
		if err := verifyLiveObject(ctx, tx.ReadTx, kind, id); err != nil {
			return err
		}
		cur, err := loadOrFreshVitality(tx, kind, id, atUS)
		if err != nil {
			return err
		}
		if !apply(cur, atUS) {
			return errNoVitalityMutation
		}
		if err := tx.UpsertMemoryVitality(*cur); err != nil {
			return err
		}
		c := cloneVitality(*cur)
		updated = &c
		return nil
	})
	if errors.Is(err, errNoVitalityMutation) {
		return nil
	}
	if errors.Is(err, ErrMemoryForgotten) {
		e.overlay.MarkForgotten(kind, id, nil, nil)
		return ErrMemoryForgotten
	}
	if errors.Is(err, ErrMemoryNotFound) {
		e.overlay.deleteEntry(kind, id)
		return ErrMemoryNotFound
	}
	if err != nil {
		return err
	}
	if updated != nil {
		e.overlay.upsertEntry(*updated)
	}
	return nil
}

// RecordStrongUse records strong retrieval usage (MCP get / WebUI detail).
// Enforces Forget > Wake and live-object / non-purged-repo guards: returns
// ErrMemoryForgotten if forgotten or repo-purged, ErrMemoryNotFound if absent.
// When wakeDormant is false and the memory is currently dormant, leaves dormant state unchanged.
func (e *Engine) RecordStrongUse(ctx context.Context, kind, id string, wakeDormant bool, nowUS int64) error {
	return e.mutateVitality(ctx, kind, id, nowUS, func(cur *store.MemoryVitality, atUS int64) bool {
		if cur.State == StateDormant && !wakeDormant {
			return false
		}
		activateVitality(cur, atUS)
		cur.LastStrongUseAtUS = max(cur.LastStrongUseAtUS, atUS)
		return true
	})
}

// RecordCorroboration records extraction reconcile / Deep Dream corroboration and wakes dormant memories.
// Enforces Forget > Wake and live-object / non-purged-repo guards: returns
// ErrMemoryForgotten if forgotten or repo-purged, ErrMemoryNotFound if absent.
func (e *Engine) RecordCorroboration(ctx context.Context, kind, id string, nowUS int64) error {
	return e.mutateVitality(ctx, kind, id, nowUS, func(cur *store.MemoryVitality, atUS int64) bool {
		activateVitality(cur, atUS)
		cur.LastCorroboratedAtUS = max(cur.LastCorroboratedAtUS, atUS)
		return true
	})
}

// WakeManual executes a 1-click manual wake for (kind, id).
// Enforces Forget > Wake fail-closed:
//  1. Checks object_deletions first -> returns ErrMemoryForgotten ("memory_forgotten").
//  2. Verifies the target currently exists in atoms/procedures (and its repository is not purged)
//     -> returns ErrMemoryNotFound ("memory_not_found") if absent, or ErrMemoryForgotten if purged.
//  3. Transitions memory_vitality to active (fade_multiplier_bps=10000, manual_wake_at_us=nowUS,
//     last_strong_use_at_us=max(..., nowUS), strong_use_count++, weak_streak=0).
func (e *Engine) WakeManual(ctx context.Context, kind, id string, nowUS int64) error {
	return e.mutateVitality(ctx, kind, id, nowUS, func(cur *store.MemoryVitality, atUS int64) bool {
		activateVitality(cur, atUS)
		cur.ManualWakeAtUS = max(cur.ManualWakeAtUS, atUS)
		cur.LastStrongUseAtUS = max(cur.LastStrongUseAtUS, atUS)
		return true
	})
}

func (e *Engine) mutateProposalAudit(
	ctx context.Context,
	proposalID, proposalRevisionID string,
	nowUS int64,
	apply func(cur *store.ProposalAudit, existed bool, atUS int64) int64,
) (int64, error) {
	if proposalID == "" || proposalRevisionID == "" {
		return 0, fmt.Errorf("%w: proposal_id and proposal_revision_id required", store.ErrInvalidInput)
	}
	atUS := e.resolveNowUS(nowUS)

	e.writeMu.Lock()
	defer e.writeMu.Unlock()

	var (
		rec store.ProposalAudit
		ret int64
	)
	err := e.store.WithWriteTx(ctx, func(tx *store.Tx) error {
		cur, err := tx.GetProposalAudit(proposalID)
		if err != nil && !errors.Is(err, store.ErrNotFound) {
			return err
		}
		existed := cur != nil
		if cur == nil {
			cur = &store.ProposalAudit{
				ProposalID:         proposalID,
				ProposalRevisionID: proposalRevisionID,
			}
		}
		ret = apply(cur, existed, atUS)
		cur.UpdatedAtUS = max(cur.UpdatedAtUS, atUS)
		if err := tx.UpsertProposalAuditRaw(*cur); err != nil {
			return err
		}
		rec = *cur
		return nil
	})
	if err != nil {
		return 0, err
	}
	e.overlay.upsertProposalAudit(rec)
	return ret, nil
}

// IncrementProposalIgnore increments deep_dream_ignore_count for proposalID at proposalRevisionID
// (resetting to 1 if proposalRevisionID changed) and keeps VitalityOverlay synced.
func (e *Engine) IncrementProposalIgnore(ctx context.Context, proposalID, proposalRevisionID string, nowUS int64) (int64, error) {
	return e.mutateProposalAudit(ctx, proposalID, proposalRevisionID, nowUS, func(cur *store.ProposalAudit, existed bool, _ int64) int64 {
		if !existed || cur.ProposalRevisionID != proposalRevisionID {
			cur.ProposalRevisionID = proposalRevisionID
			cur.DeepDreamIgnoreCount = 1
		} else {
			cur.DeepDreamIgnoreCount++
		}
		return cur.DeepDreamIgnoreCount
	})
}

// RecordProposalRecurrence records proposal recurrence, resetting deep_dream_ignore_count to 0
// (even when proposal_revision_id is unchanged), incrementing recurrence_count, and advancing
// last_recurred_at_us monotonically so mechanical expiry resets age and defer history.
func (e *Engine) RecordProposalRecurrence(ctx context.Context, proposalID, proposalRevisionID string, nowUS int64) (int64, error) {
	return e.mutateProposalAudit(ctx, proposalID, proposalRevisionID, nowUS, func(cur *store.ProposalAudit, _ bool, atUS int64) int64 {
		cur.ProposalRevisionID = proposalRevisionID
		cur.DeepDreamIgnoreCount = 0
		cur.RecurrenceCount++
		cur.LastRecurredAtUS = max(cur.LastRecurredAtUS, atUS)
		return cur.RecurrenceCount
	})
}

// RecordNegativePairs upserts revision-scoped Deep Dream negative pairs into unified evertrace.sqlite
// while enforcing the 4096-entry LRU eviction cap.
func (e *Engine) RecordNegativePairs(ctx context.Context, pairs []NegativePair, nowUS int64) (int, error) {
	if len(pairs) == 0 {
		return 0, nil
	}
	atUS := e.resolveNowUS(nowUS)

	e.writeMu.Lock()
	defer e.writeMu.Unlock()

	written := 0
	err := e.store.WithWriteTx(ctx, func(tx *store.Tx) error {
		for _, p := range pairs {
			if p.IDA == "" || p.IDB == "" || p.IDA == p.IDB {
				continue
			}
			if err := tx.UpsertNegativePair(p.ScopeKind, p.IDA, p.RevA, p.IDB, p.RevB, atUS); err != nil {
				return err
			}
			written++
		}
		return nil
	})
	return written, err
}

// IsNegativePair checks whether (idA@revA, idB@revB) is currently recorded in deep_dream_negative_pairs.
func (e *Engine) IsNegativePair(ctx context.Context, scopeKind, idA, revA, idB, revB string) (bool, error) {
	if idA == "" || idB == "" || idA == idB {
		return false, nil
	}
	var matched bool
	err := e.store.WithReadTx(ctx, func(rx *store.ReadTx) error {
		var err error
		matched, err = rx.HasMatchingNegativePair(scopeKind, idA, revA, idB, revB)
		return err
	})
	return matched, err
}

// ============================================================================
// Direct Unified SQLite Helpers (evertrace.sqlite, zero vitality.sqlite sidecar)
// ============================================================================

func loadSnapshotInput(rx *store.ReadTx) (SnapshotInput, []store.ObjectDeletion, []string, int64, error) {
	conn := rx.Conn()
	proposals, err := loadCurrentProposals(conn)
	if err != nil {
		return SnapshotInput{}, nil, nil, 0, err
	}
	deferredTS, err := loadDeferredProposalTimestamps(conn)
	if err != nil {
		return SnapshotInput{}, nil, nil, 0, err
	}
	atoms, err := loadCurrentAtoms(conn)
	if err != nil {
		return SnapshotInput{}, nil, nil, 0, err
	}
	activeCoreAtoms := make(map[string]struct{})
	if err := sqliteutil.ForEach(conn, `
		SELECT DISTINCT a.atom_id
		FROM core_memberships cm
		JOIN atoms a ON a.revision_id = cm.atom_revision_id AND a.is_current = 1
		WHERE cm.is_current = 1 AND cm.active = 1
	`, func(stmt *sqlite3.Stmt) error {
		activeCoreAtoms[stmt.ColumnText(0)] = struct{}{}
		return nil
	}); err != nil {
		return SnapshotInput{}, nil, nil, 0, err
	}
	terminalTasks, err := loadTerminalTaskClosedAt(conn)
	if err != nil {
		return SnapshotInput{}, nil, nil, 0, err
	}
	closedWorktrees, err := loadClosedWorktreeTimestamps(conn)
	if err != nil {
		return SnapshotInput{}, nil, nil, 0, err
	}
	probProcs, searchableProcIDs, err := loadProbationaryAndSearchableProcedures(conn)
	if err != nil {
		return SnapshotInput{}, nil, nil, 0, err
	}
	deletions, err := rx.ListObjectDeletions()
	if err != nil {
		return SnapshotInput{}, nil, nil, 0, err
	}
	suppRows, err := rx.ListSuppressionHashes()
	if err != nil {
		return SnapshotInput{}, nil, nil, 0, err
	}
	suppHashes := make([]string, len(suppRows))
	for i, row := range suppRows {
		suppHashes[i] = row.RefHash
	}
	scopePurges, err := rx.ListScopePurges()
	if err != nil {
		return SnapshotInput{}, nil, nil, 0, err
	}
	purgedRepos := make(map[string]struct{}, len(scopePurges))
	for _, sp := range scopePurges {
		purgedRepos[sp.RepositoryID] = struct{}{}
	}
	existingVitality, err := loadAllMemoryVitality(conn)
	if err != nil {
		return SnapshotInput{}, nil, nil, 0, err
	}
	existingAudits, err := loadAllProposalAudits(conn)
	if err != nil {
		return SnapshotInput{}, nil, nil, 0, err
	}
	lastSweep, err := loadLastVitalitySweepAt(conn)
	if err != nil {
		return SnapshotInput{}, nil, nil, 0, err
	}

	deletedAtoms := make(map[string]struct{})
	deletedProcs := make(map[string]struct{})
	for _, d := range deletions {
		switch d.TargetKind {
		case ObjectKindAtom:
			deletedAtoms[d.TargetID] = struct{}{}
		case ObjectKindProcedure:
			deletedProcs[d.TargetID] = struct{}{}
		}
	}

	in := SnapshotInput{
		Proposals:          proposals,
		DeferredTimestamps: deferredTS,
		Atoms:              atoms,
		ActiveCoreAtoms:    activeCoreAtoms,
		TerminalTasks:      terminalTasks,
		ClosedWorktrees:    closedWorktrees,
		ProbationaryProcs:  probProcs,
		SearchableProcIDs:  searchableProcIDs,
		DeletedAtoms:       deletedAtoms,
		DeletedProcedures:  deletedProcs,
		PurgedRepositories: purgedRepos,
		ExistingVitality:   existingVitality,
		ExistingAudits:     existingAudits,
	}
	return in, deletions, suppHashes, lastSweep, nil
}

func loadCurrentProposals(conn *sqlite3.Conn) ([]store.Proposal, error) {
	return sqliteutil.QueryAll(conn, `
		SELECT proposal_revision_id, proposal_id, is_current, target_kind, target_id,
		       base_revision_id, operation, status, created_by, acceptance_authority,
		       review_reason, scope_kind, repository_id, worktree_id, task_id,
		       created_at_us, occurred_at_us, ingested_at_us, updated_seq, payload_json
		FROM proposals
		WHERE is_current = 1
		ORDER BY proposal_id ASC
	`, func(stmt *sqlite3.Stmt) (store.Proposal, error) {
		return store.Proposal{
			ProposalRevisionID:  stmt.ColumnText(0),
			ProposalID:          stmt.ColumnText(1),
			IsCurrent:           sqliteutil.ScanBool(stmt, 2),
			TargetKind:          stmt.ColumnText(3),
			TargetID:            sqliteutil.ScanNullText(stmt, 4),
			BaseRevisionID:      sqliteutil.ScanNullText(stmt, 5),
			Operation:           stmt.ColumnText(6),
			Status:              stmt.ColumnText(7),
			CreatedBy:           stmt.ColumnText(8),
			AcceptanceAuthority: sqliteutil.ScanNullText(stmt, 9),
			ReviewReason:        sqliteutil.ScanNullText(stmt, 10),
			ScopeKind:           sqliteutil.ScanNullText(stmt, 11),
			RepositoryID:        sqliteutil.ScanNullText(stmt, 12),
			WorktreeID:          sqliteutil.ScanNullText(stmt, 13),
			TaskID:              sqliteutil.ScanNullText(stmt, 14),
			CreatedAtUS:         stmt.ColumnInt64(15),
			OccurredAtUS:        stmt.ColumnInt64(16),
			IngestedAtUS:        stmt.ColumnInt64(17),
			UpdatedSeq:          stmt.ColumnInt64(18),
			PayloadJSON:         stmt.ColumnText(19),
		}, nil
	})
}

func loadDeferredProposalTimestamps(conn *sqlite3.Conn) (map[string]map[string]int64, error) {
	out := make(map[string]map[string]int64)
	err := sqliteutil.ForEach(conn,
		`SELECT proposal_id, proposal_revision_id, created_at_us FROM proposals WHERE status = 'deferred'`,
		func(stmt *sqlite3.Stmt) error {
			propID := stmt.ColumnText(0)
			revs := out[propID]
			if revs == nil {
				revs = make(map[string]int64)
				out[propID] = revs
			}
			revs[stmt.ColumnText(1)] = stmt.ColumnInt64(2)
			return nil
		})
	return out, err
}

// loadCurrentAtoms projects only the narrow metadata columns needed by Evaluate
// (skipping subject, predicate, text, and payload_json blobs).
func loadCurrentAtoms(conn *sqlite3.Conn) ([]store.Atom, error) {
	return sqliteutil.QueryAll(conn, `
		SELECT revision_id, atom_id, is_current, kind, scope_kind,
		       repository_id, worktree_id, task_id, lifecycle_status, authority, created_at_us
		FROM atoms
		WHERE is_current = 1
		ORDER BY atom_id ASC
	`, func(stmt *sqlite3.Stmt) (store.Atom, error) {
		return store.Atom{
			RevisionID:      stmt.ColumnText(0),
			AtomID:          stmt.ColumnText(1),
			IsCurrent:       sqliteutil.ScanBool(stmt, 2),
			Kind:            stmt.ColumnText(3),
			ScopeKind:       stmt.ColumnText(4),
			RepositoryID:    sqliteutil.ScanNullText(stmt, 5),
			WorktreeID:      sqliteutil.ScanNullText(stmt, 6),
			TaskID:          sqliteutil.ScanNullText(stmt, 7),
			LifecycleStatus: stmt.ColumnText(8),
			Authority:       stmt.ColumnText(9),
			CreatedAtUS:     stmt.ColumnInt64(10),
		}, nil
	})
}

func loadTerminalTaskClosedAt(conn *sqlite3.Conn) (map[string]int64, error) {
	out := make(map[string]int64)
	err := sqliteutil.ForEach(conn, `
		SELECT task_id, lifecycle, created_at_us, occurred_at_us, payload_json
		FROM tasks
		WHERE is_current = 1
		  AND lifecycle IN ('completed', 'abandoned', 'superseded')
	`, func(stmt *sqlite3.Stmt) error {
		if !isTerminalTaskLifecycle(stmt.ColumnText(1)) {
			return nil
		}
		if closedAt, ok := extractTaskClosedAt(stmt.ColumnText(4), stmt.ColumnInt64(3), stmt.ColumnInt64(2)); ok {
			out[stmt.ColumnText(0)] = closedAt
		}
		return nil
	})
	return out, err
}

func extractTaskClosedAt(payloadJSON string, occurredAtUS, createdAtUS int64) (int64, bool) {
	var raw map[string]json.RawMessage
	if err := json.Unmarshal([]byte(payloadJSON), &raw); err == nil {
		if field, hasKey := raw["closed_at_us"]; hasKey {
			var closedPtr *int64
			if err := json.Unmarshal(field, &closedPtr); err == nil {
				if closedPtr == nil {
					return 0, false
				}
				return *closedPtr, true
			}
		}
	}
	if occurredAtUS > 0 {
		return occurredAtUS, true
	}
	if createdAtUS > 0 {
		return createdAtUS, true
	}
	return 0, false
}

func loadClosedWorktreeTimestamps(conn *sqlite3.Conn) (map[string]int64, error) {
	out := make(map[string]int64)
	err := sqliteutil.ForEach(conn, `
		SELECT worktree_id, lifecycle, recorded_at_us
		FROM worktrees
		WHERE is_current = 1
		  AND lifecycle IN ('archived', 'removed', 'pruned')
	`, func(stmt *sqlite3.Stmt) error {
		if isClosedWorktreeLifecycle(stmt.ColumnText(1)) {
			out[stmt.ColumnText(0)] = stmt.ColumnInt64(2)
		}
		return nil
	})
	return out, err
}

// loadProbationaryAndSearchableProcedures projects only narrow procedure columns
// needed by Evaluate (skipping title, summary, and payload_json blobs).
func loadProbationaryAndSearchableProcedures(conn *sqlite3.Conn) ([]ProbationaryUsageSummary, map[string]struct{}, error) {
	allProcs, err := sqliteutil.QueryAll(conn, `
		SELECT p.revision_id, p.procedure_id, p.is_current, p.scope_kind, p.repository_id, p.worktree_id,
		       COALESCE(
		         (SELECT pse.to_state FROM procedure_state_events pse
		          WHERE pse.procedure_revision_id = p.revision_id AND pse.is_current = 1
		          ORDER BY pse.updated_seq DESC LIMIT 1),
		         p.publication_state
		       ) AS effective_state,
		       p.created_at_us
		FROM procedures p
		WHERE p.is_current = 1
		ORDER BY p.procedure_id ASC
	`, func(stmt *sqlite3.Stmt) (store.Procedure, error) {
		return store.Procedure{
			RevisionID:       stmt.ColumnText(0),
			ProcedureID:      stmt.ColumnText(1),
			IsCurrent:        sqliteutil.ScanBool(stmt, 2),
			ScopeKind:        stmt.ColumnText(3),
			RepositoryID:     sqliteutil.ScanNullText(stmt, 4),
			WorktreeID:       sqliteutil.ScanNullText(stmt, 5),
			PublicationState: stmt.ColumnText(6),
			CreatedAtUS:      stmt.ColumnInt64(7),
		}, nil
	})
	if err != nil {
		return nil, nil, err
	}

	var probList []store.Procedure
	searchable := make(map[string]struct{})
	for _, p := range allProcs {
		switch p.PublicationState {
		case string(model.ProcedureActiveProbationary):
			probList = append(probList, p)
			searchable[p.ProcedureID] = struct{}{}
		case string(model.ProcedureActiveStable):
			// Exemption #5: ActiveStable procedures never decay or go dormant.
			searchable[p.ProcedureID] = struct{}{}
		}
	}
	if len(probList) == 0 {
		return nil, searchable, nil
	}

	// Load current procedure_usages grouped by procedure_revision_id.
	type usageAgg struct {
		lastExecUS    int64
		executedCount uint32
		positiveCount uint32
	}
	aggs := make(map[string]*usageAgg)
	err = sqliteutil.ForEach(conn,
		`SELECT procedure_revision_id, outcome_supported, payload_json FROM procedure_usages WHERE is_current = 1`,
		func(stmt *sqlite3.Stmt) error {
			procRevID := stmt.ColumnText(0)
			outcomeCol := stmt.ColumnText(1)
			var parsed struct {
				Stage            model.ProcedureUsageStage `json:"stage"`
				OutcomeSupported model.ProcedureTruth      `json:"outcome_supported"`
				CreatedAtUS      int64                     `json:"created_at_us"`
			}
			_ = json.Unmarshal([]byte(stmt.ColumnText(2)), &parsed)

			agg := aggs[procRevID]
			if agg == nil {
				agg = &usageAgg{}
				aggs[procRevID] = agg
			}
			if parsed.Stage.Rank() >= model.UsageStageAction.Rank() {
				agg.executedCount++
				agg.lastExecUS = max(agg.lastExecUS, parsed.CreatedAtUS)
			}
			if outcomeCol == string(model.ProcTruthTrue) || parsed.OutcomeSupported == model.ProcTruthTrue {
				agg.positiveCount++
				agg.lastExecUS = max(agg.lastExecUS, parsed.CreatedAtUS)
			}
			return nil
		})
	if err != nil {
		return nil, nil, err
	}

	out := make([]ProbationaryUsageSummary, 0, len(probList))
	for _, p := range probList {
		sum := ProbationaryUsageSummary{Procedure: p}
		if agg := aggs[p.RevisionID]; agg != nil {
			sum.LastExecUS = agg.lastExecUS
			sum.ExecutedCount = agg.executedCount
			sum.PositiveCount = agg.positiveCount
		}
		out = append(out, sum)
	}
	return out, searchable, nil
}

func loadAllMemoryVitality(conn *sqlite3.Conn) (map[Key]store.MemoryVitality, error) {
	out := make(map[Key]store.MemoryVitality)
	err := sqliteutil.ForEach(conn, `
		SELECT object_kind, object_id, state, last_strong_use_at_us, strong_use_count,
		       last_weak_hit_at_us, weak_streak, last_corroborated_at_us, manual_wake_at_us,
		       dormant_at_us, dormant_reason, fade_multiplier_bps, updated_at_us
		FROM memory_vitality
	`, func(stmt *sqlite3.Stmt) error {
		v := store.ScanMemoryVitality(stmt)
		out[Key{ObjectKind: v.ObjectKind, ObjectID: v.ObjectID}] = v
		return nil
	})
	return out, err
}

func loadAllProposalAudits(conn *sqlite3.Conn) (map[string]store.ProposalAudit, error) {
	out := make(map[string]store.ProposalAudit)
	err := sqliteutil.ForEach(conn, `
		SELECT proposal_id, proposal_revision_id, deep_dream_ignore_count,
		       recurrence_count, last_recurred_at_us, updated_at_us
		FROM proposal_audits
	`, func(stmt *sqlite3.Stmt) error {
		a := store.ScanProposalAudit(stmt)
		out[a.ProposalID] = a
		return nil
	})
	return out, err
}

func loadLastVitalitySweepAt(conn *sqlite3.Conn) (int64, error) {
	val, err := sqliteutil.QuerySingleInt64(conn, `SELECT last_vitality_sweep_at_us FROM store_meta WHERE id = 1`)
	if errors.Is(err, sqliteutil.ErrNotFound) {
		return 0, nil
	}
	return val, err
}

func deleteMemoryVitality(conn *sqlite3.Conn, kind, objectID string) error {
	return sqliteutil.Exec(conn, `DELETE FROM memory_vitality WHERE object_kind = ? AND object_id = ?`, kind, objectID)
}

func deleteProposalAudit(conn *sqlite3.Conn, proposalID string) error {
	return sqliteutil.Exec(conn, `DELETE FROM proposal_audits WHERE proposal_id = ?`, proposalID)
}

func pruneNegativePairsNotIn(conn *sqlite3.Conn, liveIDs map[string]struct{}) (int, error) {
	var staleKeys []string
	err := sqliteutil.ForEach(conn, `SELECT pair_key, left_id, right_id FROM deep_dream_negative_pairs`,
		func(stmt *sqlite3.Stmt) error {
			_, leftLive := liveIDs[stmt.ColumnText(1)]
			_, rightLive := liveIDs[stmt.ColumnText(2)]
			if !leftLive || !rightLive {
				staleKeys = append(staleKeys, stmt.ColumnText(0))
			}
			return nil
		})
	if err != nil || len(staleKeys) == 0 {
		return 0, err
	}
	del, _, err := conn.Prepare(`DELETE FROM deep_dream_negative_pairs WHERE pair_key = ?`)
	if err != nil {
		return 0, err
	}
	defer del.Close()
	for _, key := range staleKeys {
		del.BindText(1, key)
		if err := del.Exec(); err != nil {
			return 0, err
		}
		if err := del.Reset(); err != nil {
			return 0, err
		}
	}
	return len(staleKeys), nil
}
