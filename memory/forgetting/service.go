package forgetting

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"time"

	"evertrace/core/codec"
	"evertrace/core/config"
	"evertrace/core/model"
	"evertrace/storage/sqlite"
	"evertrace/storage/store"
	"github.com/google/uuid"
	"github.com/ncruces/go-sqlite3"
)

type Option func(*Engine)

func WithClock(clock Clock) Option {
	return func(e *Engine) {
		if clock != nil {
			e.clock = clock
		}
	}
}

type Engine struct {
	store         *store.Store
	clock         Clock
	writeMu       sync.Mutex
	maxWeakStreak uint8
}

func New(st *store.Store, opts ...Option) (*Engine, error) {
	if st == nil {
		return nil, fmt.Errorf("%w: nil store", store.ErrInvalidInput)
	}
	e := &Engine{
		store:         st,
		clock:         time.Now,
		maxWeakStreak: DefaultWeakRefreshMaxStreak,
	}
	for _, opt := range opts {
		if opt != nil {
			opt(e)
		}
	}
	return e, nil
}

func (e *Engine) NowUS() int64 { return e.clock().UnixMicro() }

func (e *Engine) resolveNowUS(nowUS int64) int64 {
	if nowUS > 0 {
		return nowUS
	}
	return e.NowUS()
}

func (e *Engine) LastSweepAtUS() int64 {
	if e == nil || e.store == nil {
		return 0
	}
	var ts int64
	_ = e.store.WithReadTx(context.Background(), func(rx *store.ReadTx) error {
		v, err := loadLastVitalitySweepAt(rx.Conn())
		if err == nil {
			ts = v
		}
		return err
	})
	return ts
}

func (e *Engine) ShouldSweep(cfg config.DreamingConfig, nowUS int64) bool {
	if !cfg.ForgettingEnabled {
		return false
	}
	at := e.resolveNowUS(nowUS)
	return satSubNonNegInt64(at, e.LastSweepAtUS()) >= durationToUS(cfg.ForgettingSweepInterval)
}

func (e *Engine) DormantIDs(ctx context.Context) (map[string]struct{}, error) {
	out := make(map[string]struct{})
	if e == nil || e.store == nil {
		return out, nil
	}
	err := e.store.WithReadTx(ctx, func(rx *store.ReadTx) error {
		return sqlite.ForEach(rx.Conn(), `
			SELECT atom_id FROM atoms
			WHERE is_current = 1 AND vitality_state = 'dormant' AND vitality_updated_at_us > 0
			  AND NOT EXISTS (SELECT 1 FROM object_deletions od WHERE od.target_kind = 'atom' AND od.target_id = atoms.atom_id)
			UNION ALL
			SELECT procedure_id FROM procedures
			WHERE is_current = 1 AND vitality_state = 'dormant' AND vitality_updated_at_us > 0
			  AND NOT EXISTS (SELECT 1 FROM object_deletions od WHERE od.target_kind = 'procedure' AND od.target_id = procedures.procedure_id)
		`, func(stmt *sqlite3.Stmt) error {
			out[stmt.ColumnText(0)] = struct{}{}
			return nil
		})
	})
	return out, err
}

func (e *Engine) GetVitality(ctx context.Context, kind, id string) (store.MemoryVitality, bool, error) {
	if e == nil || e.store == nil || !validObjectKind(kind) || id == "" {
		return store.MemoryVitality{}, false, nil
	}
	var (
		got store.MemoryVitality
		ok  bool
	)
	err := e.store.WithReadTx(ctx, func(rx *store.ReadTx) error {
		del, err := store.IsObjectDeleted(rx, kind, id)
		if err != nil || del {
			return err
		}
		v, err := rx.GetMemoryVitality(kind, id)
		if errors.Is(err, store.ErrNotFound) {
			return nil
		}
		if err != nil {
			return err
		}
		got, ok = *v, true
		return nil
	})
	return got, ok, err
}

func (e *Engine) Sweep(ctx context.Context, cfg config.DreamingConfig) (SweepReport, error) {
	return e.EvaluateAndApply(ctx, cfg, e.NowUS())
}

const (
	governedAtomPredicate = `
		is_current = 1 AND lifecycle_status = 'active' AND authority = 'agent_inferred'
		AND scope_kind != 'global' AND kind IN ('fact', 'failure', 'claim', 'annotation')
		AND NOT EXISTS (SELECT 1 FROM core_memberships cm WHERE cm.atom_revision_id = atoms.revision_id AND cm.is_current = 1 AND cm.active = 1)
		AND NOT EXISTS (SELECT 1 FROM object_deletions od WHERE od.target_kind = 'atom' AND od.target_id = atoms.atom_id)
		AND (repository_id IS NULL OR NOT EXISTS (SELECT 1 FROM scope_purges sp WHERE sp.repository_id = atoms.repository_id))`

	governedProcPredicate = `
		is_current = 1 AND publication_state = 'active_probationary'
		AND NOT EXISTS (SELECT 1 FROM object_deletions od WHERE od.target_kind = 'procedure' AND od.target_id = procedures.procedure_id)
		AND (repository_id IS NULL OR NOT EXISTS (SELECT 1 FROM scope_purges sp WHERE sp.repository_id = procedures.repository_id))`
)

func (e *Engine) EvaluateAndApply(ctx context.Context, cfg config.DreamingConfig, nowUS int64) (SweepReport, error) {
	if !cfg.ForgettingEnabled {
		return SweepReport{SkippedDisabled: true}, nil
	}
	atUS := e.resolveNowUS(nowUS)

	e.writeMu.Lock()
	defer e.writeMu.Unlock()
	e.maxWeakStreak = cfg.ForgettingWeakRefreshMaxStreak

	var report SweepReport
	err := e.store.WithWriteTx(ctx, func(tx *store.Tx) error {
		conn := tx.Conn()

		expiredCount, err := expireProposalsTx(tx, cfg, atUS)
		if err != nil {
			return err
		}

		updatedCount, err := evaluateGovernedVitalityTx(tx, cfg, atUS)
		if err != nil {
			return err
		}

		prunedVitality, err := pruneNonGovernedVitalityTx(conn)
		if err != nil {
			return err
		}

		if err := sqlite.Exec(conn, `
			UPDATE proposals SET
				deep_dream_ignore_count = 0, recurrence_count = 0,
				last_recurred_at_us = 0, audit_updated_at_us = 0
			WHERE is_current = 1 AND audit_updated_at_us > 0
			  AND status NOT IN ('pending', 'validating', 'deferred')
		`); err != nil {
			return err
		}
		prunedAudits := expiredCount + int(conn.Changes())

		prunedPairs, err := pruneStaleNegativePairsTx(conn)
		if err != nil {
			return err
		}

		prevLastSweep, err := loadLastVitalitySweepAt(conn)
		if err != nil {
			return err
		}
		if err := tx.UpdateLastVitalitySweepAt(max(prevLastSweep, atUS)); err != nil {
			return err
		}

		dormantTotal, fadingTotal, err := countVitalityStatesTx(conn)
		if err != nil {
			return err
		}

		report = SweepReport{
			ExpiredProposals:    expiredCount,
			PrunedAudits:        prunedAudits,
			PrunedNegativePairs: prunedPairs,
			Sweep: SweepStats{
				Updated:      updatedCount,
				Pruned:       prunedVitality,
				DormantTotal: dormantTotal,
				FadingTotal:  fadingTotal,
			},
		}
		return nil
	})
	if err != nil {
		return SweepReport{}, err
	}
	return report, nil
}

func expireProposalsTx(tx *store.Tx, cfg config.DreamingConfig, atUS int64) (int, error) {
	conn := tx.Conn()
	deferredTS := make(map[string][]int64)
	if err := sqlite.ForEach(conn,
		`SELECT proposal_id, created_at_us FROM proposals WHERE status = 'deferred'`,
		func(stmt *sqlite3.Stmt) error {
			pid := stmt.ColumnText(0)
			deferredTS[pid] = append(deferredTS[pid], stmt.ColumnInt64(1))
			return nil
		}); err != nil {
		return 0, err
	}

	type propCand struct {
		prop           store.Proposal
		ignoreCount    int64
		lastRecurredUS int64
	}
	cands, err := sqlite.QueryAll(conn, `
		SELECT proposal_revision_id, proposal_id, is_current, target_kind, target_id,
		       base_revision_id, operation, status, created_by, acceptance_authority,
		       review_reason, scope_kind, repository_id, worktree_id, task_id,
		       created_at_us, occurred_at_us, ingested_at_us, updated_seq, payload_json,
		       deep_dream_ignore_count, last_recurred_at_us
		FROM proposals
		WHERE is_current = 1 AND created_by = 'agent' AND status IN ('pending', 'deferred')
		  AND (repository_id IS NULL OR NOT EXISTS (SELECT 1 FROM scope_purges sp WHERE sp.repository_id = proposals.repository_id))
		ORDER BY proposal_id ASC
	`, func(stmt *sqlite3.Stmt) (propCand, error) {
		return propCand{
			prop: store.Proposal{
				ProposalRevisionID:  stmt.ColumnText(0),
				ProposalID:          stmt.ColumnText(1),
				IsCurrent:           sqlite.ScanBool(stmt, 2),
				TargetKind:          stmt.ColumnText(3),
				TargetID:            sqlite.ScanNullText(stmt, 4),
				BaseRevisionID:      sqlite.ScanNullText(stmt, 5),
				Operation:           stmt.ColumnText(6),
				Status:              stmt.ColumnText(7),
				CreatedBy:           stmt.ColumnText(8),
				AcceptanceAuthority: sqlite.ScanNullText(stmt, 9),
				ReviewReason:        sqlite.ScanNullText(stmt, 10),
				ScopeKind:           sqlite.ScanNullText(stmt, 11),
				RepositoryID:        sqlite.ScanNullText(stmt, 12),
				WorktreeID:          sqlite.ScanNullText(stmt, 13),
				TaskID:              sqlite.ScanNullText(stmt, 14),
				CreatedAtUS:         stmt.ColumnInt64(15),
				OccurredAtUS:        stmt.ColumnInt64(16),
				IngestedAtUS:        stmt.ColumnInt64(17),
				UpdatedSeq:          stmt.ColumnInt64(18),
				PayloadJSON:         stmt.ColumnText(19),
			},
			ignoreCount:    stmt.ColumnInt64(20),
			lastRecurredUS: stmt.ColumnInt64(21),
		}, nil
	})
	if err != nil {
		return 0, err
	}

	maxDefers := int64(cfg.ForgettingProposalMaxDefers)
	expireAfterUS := durationToUS(cfg.ForgettingProposalExpireAfter)
	expired := 0

	for _, c := range cands {
		if expired >= MaxProposalExpirationsPerSweep {
			break
		}
		if isExplicitAgentAdd(c.prop) {
			continue
		}
		var deferredTimes int64
		for _, ts := range deferredTS[c.prop.ProposalID] {
			if ts > c.lastRecurredUS {
				deferredTimes++
			}
		}
		ageUS := satSubNonNegInt64(atUS, max(c.prop.CreatedAtUS, c.lastRecurredUS))
		var reason string
		if deferredTimes >= maxDefers || c.ignoreCount >= maxDefers {
			reason = model.MechanicalForgettingDeferredLimitReason
		} else if ageUS >= expireAfterUS {
			reason = model.MechanicalForgettingExpiredReason
		}
		if reason == "" {
			continue
		}
		closed, ok := buildMechanicalRejectSuccessor(c.prop, reason, atUS)
		if !ok {
			continue
		}
		if err := tx.UpsertProposal(closed); err != nil {
			return expired, err
		}
		if err := sqlite.Exec(conn, `
			UPDATE proposals SET deep_dream_ignore_count = 0, recurrence_count = 0,
				last_recurred_at_us = 0, audit_updated_at_us = 0
			WHERE proposal_id = ?`, closed.ProposalID); err != nil {
			return expired, err
		}
		auditUUID, err := uuid.NewV7()
		if err != nil {
			return expired, err
		}
		auditPayload, err := json.Marshal(struct {
			ProposalRevisionID string `json:"proposal_revision_id"`
			Reason             string `json:"reason"`
		}{ProposalRevisionID: closed.ProposalRevisionID, Reason: reason})
		if err != nil {
			return expired, err
		}
		if _, err := tx.InsertGovernanceAuditEvent(store.GovernanceAuditEvent{
			AuditID:      "audit:" + auditUUID.String(),
			RequestID:    "mechanical_forgetting:" + closed.ProposalRevisionID,
			Actor:        "mechanical_forgetting",
			Action:       "reject",
			TargetKind:   "proposal",
			TargetID:     closed.ProposalID,
			OccurredAtUS: atUS,
			PayloadJSON:  string(auditPayload),
		}); err != nil {
			return expired, err
		}
		expired++
	}
	return expired, nil
}

func evaluateGovernedVitalityTx(tx *store.Tx, cfg config.DreamingConfig, atUS int64) (int, error) {
	conn := tx.Conn()
	terminalTasks, err := loadTerminalTaskClosedAt(conn)
	if err != nil {
		return 0, err
	}
	closedWorktrees, err := loadClosedWorktreeTimestamps(conn)
	if err != nil {
		return 0, err
	}

	ephemeralDormantUS := durationToUS(cfg.ForgettingEphemeralDormantAfter)
	fadeAfterUS := durationToUS(cfg.ForgettingAtomFadeAfter)
	atomDormantUS := durationToUS(cfg.ForgettingAtomDormantAfter)
	extendedDormantUS := durationToUS(cfg.ForgettingAtomExtendedDormantAfter)
	probDormantUS := durationToUS(cfg.ForgettingProbationaryDormantAfter)
	weakBonusUS := durationToUS(cfg.ForgettingWeakRefreshBonus)
	maxStreak := int64(cfg.ForgettingWeakRefreshMaxStreak)
	maxPenaltyPct := cfg.ForgettingFadeMaxPenaltyPct
	minPenaltyBps := minPenaltyBpsForPct(maxPenaltyPct)

	type atomRow struct {
		scopeKind   string
		taskID      *string
		worktreeID  *string
		createdAtUS int64
		vit         store.MemoryVitality
	}
	atoms, err := sqlite.QueryAll(conn, `
		SELECT 'atom', atom_id, vitality_state, last_strong_use_at_us, strong_use_count,
		       last_weak_hit_at_us, weak_streak, last_corroborated_at_us, manual_wake_at_us,
		       dormant_at_us, dormant_reason, fade_multiplier_bps, vitality_updated_at_us,
		       scope_kind, task_id, worktree_id, created_at_us
		FROM atoms
		WHERE `+governedAtomPredicate+`
		ORDER BY atom_id ASC
	`, func(stmt *sqlite3.Stmt) (atomRow, error) {
		return atomRow{
			vit:         store.ScanMemoryVitality(stmt),
			scopeKind:   stmt.ColumnText(13),
			taskID:      sqlite.ScanNullText(stmt, 14),
			worktreeID:  sqlite.ScanNullText(stmt, 15),
			createdAtUS: stmt.ColumnInt64(16),
		}, nil
	})
	if err != nil {
		return 0, err
	}

	var updates []store.MemoryVitality
	for _, row := range atoms {
		hasPrev := row.vit.UpdatedAtUS > 0
		base := row.vit
		if !hasPrev {
			base = freshActiveVitality(ObjectKindAtom, row.vit.ObjectID, atUS)
		}
		var (
			closedAt       int64
			hasClosedScope bool
		)
		switch row.scopeKind {
		case string(model.ScopeTask):
			if row.taskID != nil {
				closedAt, hasClosedScope = terminalTasks[*row.taskID]
			}
		case string(model.ScopeWorktree):
			if row.worktreeID != nil {
				closedAt, hasClosedScope = closedWorktrees[*row.worktreeID]
			}
		}

		var next store.MemoryVitality
		if hasClosedScope {
			anchor := max(row.createdAtUS, closedAt, base.LastStrongUseAtUS, base.LastCorroboratedAtUS, base.ManualWakeAtUS)
			if satSubNonNegInt64(atUS, anchor) >= ephemeralDormantUS {
				next = transitionEntry(base, StateDormant, minPenaltyBps, ReasonScopeClosed, atUS)
			} else {
				next = transitionEntry(base, StateActive, FullFadeBps, "", atUS)
			}
		} else {
			effectiveIdle := computeEffectiveIdle(atUS, row.createdAtUS, base, maxStreak, weakBonusUS)
			dormantThreshold := atomDormantUS
			if base.StrongUseCount >= int64(cfg.ForgettingAtomExtensionMinStrongUses) {
				dormantThreshold = extendedDormantUS
			}
			next = evaluateIdleTransition(base, effectiveIdle, fadeAfterUS, dormantThreshold, maxPenaltyPct, minPenaltyBps, ReasonIdleExpired, atUS)
		}
		if shouldPersistVitality(hasPrev, row.vit, next) {
			updates = append(updates, next)
		}
	}

	type procRow struct {
		createdAtUS int64
		vit         store.MemoryVitality
	}
	procs, err := sqlite.QueryAll(conn, `
		SELECT 'procedure', procedure_id, vitality_state, last_strong_use_at_us, strong_use_count,
		       last_weak_hit_at_us, weak_streak, last_corroborated_at_us, manual_wake_at_us,
		       dormant_at_us, dormant_reason, fade_multiplier_bps, vitality_updated_at_us,
		       created_at_us
		FROM procedures
		WHERE `+governedProcPredicate+`
		ORDER BY procedure_id ASC
	`, func(stmt *sqlite3.Stmt) (procRow, error) {
		return procRow{vit: store.ScanMemoryVitality(stmt), createdAtUS: stmt.ColumnInt64(13)}, nil
	})
	if err != nil {
		return 0, err
	}

	for _, row := range procs {
		hasPrev := row.vit.UpdatedAtUS > 0
		base := row.vit
		if !hasPrev {
			base = freshActiveVitality(ObjectKindProcedure, row.vit.ObjectID, atUS)
		}
		effectiveIdle := computeEffectiveIdle(atUS, row.createdAtUS, base, maxStreak, weakBonusUS)
		next := evaluateIdleTransition(base, effectiveIdle, fadeAfterUS, probDormantUS, maxPenaltyPct, minPenaltyBps, ReasonProbationaryIdle, atUS)
		if shouldPersistVitality(hasPrev, row.vit, next) {
			updates = append(updates, next)
		}
	}

	for _, v := range updates {
		if err := tx.UpsertMemoryVitality(v); err != nil {
			return 0, err
		}
	}
	return len(updates), nil
}

func computeEffectiveIdle(atUS, createdAtUS int64, base store.MemoryVitality, maxStreak, weakBonusUS int64) int64 {
	anchor := max(createdAtUS, base.LastStrongUseAtUS, base.LastCorroboratedAtUS, base.ManualWakeAtUS)
	var weakCredit int64
	if base.State != StateDormant && maxStreak > 0 && base.WeakStreak > 0 {
		weakCredit = satMulInt64(min(base.WeakStreak, maxStreak), weakBonusUS)
	}
	return satSubNonNegInt64(satSubNonNegInt64(atUS, anchor), weakCredit)
}

func evaluateIdleTransition(
	base store.MemoryVitality,
	effectiveIdle, fadeAfterUS, dormantThreshold int64,
	maxPenaltyPct uint8,
	minPenaltyBps uint16,
	dormantReason string,
	atUS int64,
) store.MemoryVitality {
	if effectiveIdle >= dormantThreshold {
		return transitionEntry(base, StateDormant, minPenaltyBps, dormantReason, atUS)
	}
	if effectiveIdle >= fadeAfterUS {
		bps := max(ComputeFadeBps(effectiveIdle, fadeAfterUS, dormantThreshold, maxPenaltyPct), minPenaltyBps)
		return transitionEntry(base, StateFading, bps, "", atUS)
	}
	return transitionEntry(base, StateActive, FullFadeBps, "", atUS)
}

func pruneNonGovernedVitalityTx(conn *sqlite3.Conn) (int, error) {
	const resetCols = `
		vitality_state = 'active', last_strong_use_at_us = 0, strong_use_count = 0,
		last_weak_hit_at_us = 0, weak_streak = 0, last_corroborated_at_us = 0,
		manual_wake_at_us = 0, dormant_at_us = NULL, dormant_reason = NULL,
		fade_multiplier_bps = 10000, vitality_updated_at_us = 0`
	if err := sqlite.Exec(conn, `
		UPDATE atoms SET `+resetCols+`
		WHERE is_current = 1 AND vitality_updated_at_us > 0 AND NOT (`+governedAtomPredicate+`)
	`); err != nil {
		return 0, err
	}
	pruned := int(conn.Changes())
	if err := sqlite.Exec(conn, `
		UPDATE procedures SET `+resetCols+`
		WHERE is_current = 1 AND vitality_updated_at_us > 0 AND NOT (`+governedProcPredicate+`)
	`); err != nil {
		return pruned, err
	}
	return pruned + int(conn.Changes()), nil
}

func pruneStaleNegativePairsTx(conn *sqlite3.Conn) (int, error) {
	const liveIDsSQL = `
		SELECT proposal_id FROM proposals
		WHERE is_current = 1 AND status IN ('pending', 'validating', 'deferred')
		  AND (repository_id IS NULL OR NOT EXISTS (SELECT 1 FROM scope_purges sp WHERE sp.repository_id = proposals.repository_id))
		UNION
		SELECT atom_id FROM atoms
		WHERE is_current = 1 AND lifecycle_status = 'active'
		  AND NOT EXISTS (SELECT 1 FROM object_deletions od WHERE od.target_kind = 'atom' AND od.target_id = atoms.atom_id)
		  AND (repository_id IS NULL OR NOT EXISTS (SELECT 1 FROM scope_purges sp WHERE sp.repository_id = atoms.repository_id))
		UNION
		SELECT procedure_id FROM procedures
		WHERE is_current = 1 AND publication_state IN ('active_probationary', 'active_stable')
		  AND NOT EXISTS (SELECT 1 FROM object_deletions od WHERE od.target_kind = 'procedure' AND od.target_id = procedures.procedure_id)
	`
	if err := sqlite.Exec(conn, `
		WITH live(id) AS (`+liveIDsSQL+`)
		DELETE FROM deep_dream_negative_pairs
		WHERE left_id NOT IN (SELECT id FROM live) OR right_id NOT IN (SELECT id FROM live)
	`); err != nil {
		return 0, err
	}
	return int(conn.Changes()), nil
}

func countVitalityStatesTx(conn *sqlite3.Conn) (dormant, fading int, err error) {
	err = sqlite.ForEach(conn, `
		SELECT vitality_state FROM atoms WHERE is_current = 1 AND vitality_updated_at_us > 0 AND vitality_state IN ('dormant', 'fading')
		UNION ALL
		SELECT vitality_state FROM procedures WHERE is_current = 1 AND vitality_updated_at_us > 0 AND vitality_state IN ('dormant', 'fading')
	`, func(stmt *sqlite3.Stmt) error {
		switch stmt.ColumnText(0) {
		case StateDormant:
			dormant++
		case StateFading:
			fading++
		}
		return nil
	})
	return dormant, fading, err
}

var errNoVitalityMutation = errors.New("forgetting: no vitality mutation")

func verifyLiveObject(ctx context.Context, rx *store.ReadTx, kind, id string) error {
	var (
		repoID, wtID, taskID *string
		err                  error
	)
	switch kind {
	case ObjectKindAtom:
		if atom, e := rx.GetCurrentAtom(id); e != nil {
			err = e
		} else {
			repoID, wtID, taskID = atom.RepositoryID, atom.WorktreeID, atom.TaskID
		}
	case ObjectKindProcedure:
		if proc, e := rx.GetCurrentProcedure(id); e != nil {
			err = e
		} else {
			repoID, wtID = proc.RepositoryID, proc.WorktreeID
		}
	}
	if errors.Is(err, store.ErrNotFound) {
		return ErrMemoryNotFound
	}
	if err != nil {
		return err
	}
	if repoID != nil && *repoID != "" {
		if purged, pErr := rx.IsRepositoryPurged(*repoID); pErr != nil || purged {
			if pErr != nil {
				return pErr
			}
			return ErrMemoryForgotten
		}
	}
	if wtID != nil && *wtID != "" {
		byWt, wErr := store.ResolveWorktreeReposBatch(ctx, rx, []string{*wtID})
		if wErr != nil {
			return wErr
		}
		for _, rid := range byWt[*wtID] {
			if purged, pErr := rx.IsRepositoryPurged(rid); pErr != nil || purged {
				if pErr != nil {
					return pErr
				}
				return ErrMemoryForgotten
			}
		}
	}
	if taskID != nil && *taskID != "" {
		if purged, tErr := rx.IsTaskPurged(*taskID); tErr != nil || purged {
			if tErr != nil {
				return tErr
			}
			return ErrMemoryForgotten
		}
	}
	return nil
}

// RecordWeakHits increments weak_streak up to the configured cap for active/fading objects;
// dormant, forgotten, repo-purged, and non-live IDs are skipped without error or waking.
func (e *Engine) RecordWeakHits(ctx context.Context, kind string, ids []string, nowUS int64) error {
	e.writeMu.Lock()
	capStreak := e.maxWeakStreak
	e.writeMu.Unlock()
	return e.RecordWeakHitsWithCap(ctx, kind, ids, capStreak, nowUS)
}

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

	err := e.store.WithWriteTx(ctx, func(tx *store.Tx) error {
		seen := make(map[string]struct{}, len(ids))
		updated := 0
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
				continue
			}
			if err := verifyLiveObject(ctx, tx.ReadTx, kind, id); err != nil {
				if errors.Is(err, ErrMemoryForgotten) || errors.Is(err, ErrMemoryNotFound) {
					continue
				}
				return err
			}
			cur, err := loadOrFreshVitality(tx, kind, id, atUS)
			if err != nil {
				return err
			}
			if cur.State == StateDormant {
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
			updated++
		}
		if updated == 0 {
			return errNoVitalityMutation
		}
		return nil
	})
	if errors.Is(err, errNoVitalityMutation) {
		return nil
	}
	return err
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
		return tx.UpsertMemoryVitality(*cur)
	})
	if errors.Is(err, errNoVitalityMutation) {
		return nil
	}
	return err
}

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

func (e *Engine) RecordCorroboration(ctx context.Context, kind, id string, nowUS int64) error {
	return e.mutateVitality(ctx, kind, id, nowUS, func(cur *store.MemoryVitality, atUS int64) bool {
		activateVitality(cur, atUS)
		cur.LastCorroboratedAtUS = max(cur.LastCorroboratedAtUS, atUS)
		return true
	})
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

func freshActiveVitality(kind, objectID string, nowUS int64) store.MemoryVitality {
	return store.MemoryVitality{
		ObjectKind: kind, ObjectID: objectID, State: StateActive,
		FadeMultiplierBPS: int64(FullFadeBps), UpdatedAtUS: nowUS,
	}
}

func transitionEntry(entry store.MemoryVitality, state string, fadeBps uint16, dormantReason string, nowUS int64) store.MemoryVitality {
	out := entry
	if entry.DormantAtUS != nil {
		d := *entry.DormantAtUS
		out.DormantAtUS = &d
	}
	if entry.DormantReason != nil {
		r := *entry.DormantReason
		out.DormantReason = &r
	}
	if state == StateDormant {
		if out.State != StateDormant {
			ts := nowUS
			out.DormantAtUS = &ts
		}
		if dormantReason != "" {
			r := dormantReason
			out.DormantReason = &r
		}
	} else {
		out.DormantAtUS = nil
		out.DormantReason = nil
	}
	out.State = state
	out.FadeMultiplierBPS = int64(fadeBps)
	out.UpdatedAtUS = nowUS
	return out
}

func shouldPersistVitality(hasPrev bool, prev, next store.MemoryVitality) bool {
	if !hasPrev {
		return next.State != StateActive || next.FadeMultiplierBPS != int64(FullFadeBps) ||
			next.StrongUseCount > 0 || next.LastStrongUseAtUS > 0
	}
	sameReason := (prev.DormantReason == nil && next.DormantReason == nil) ||
		(prev.DormantReason != nil && next.DormantReason != nil && *prev.DormantReason == *next.DormantReason)
	return prev.State != next.State || prev.FadeMultiplierBPS != next.FadeMultiplierBPS ||
		!sameReason || prev.LastStrongUseAtUS != next.LastStrongUseAtUS ||
		prev.StrongUseCount != next.StrongUseCount || prev.WeakStreak != next.WeakStreak
}

func isAgentClaimedAtomCreate(ap *model.AtomProposalPayload) bool {
	return ap != nil && ap.Operation == model.ProposalOpCreate &&
		ap.Draft != nil && slices.Contains(ap.Draft.Provenance, model.ProvenanceAgentClaimed)
}

func isExplicitAgentAdd(prop store.Proposal) bool {
	if prop.TargetKind != string(model.ProposalTargetAtom) || prop.Operation != string(model.ProposalOpCreate) {
		return false
	}
	raw := strings.TrimSpace(prop.PayloadJSON)
	if raw == "" || raw == "{}" {
		return false
	}
	var full model.RevisionProposal
	if json.Unmarshal([]byte(raw), &full) == nil && full.Payload.Kind == model.ProposalTargetAtom {
		return isAgentClaimedAtomCreate(full.Payload.Atom)
	}
	var payload model.ProposalPayload
	if json.Unmarshal([]byte(raw), &payload) == nil && payload.Kind == model.ProposalTargetAtom {
		return isAgentClaimedAtomCreate(payload.Atom)
	}
	var atomPayload model.AtomProposalPayload
	if json.Unmarshal([]byte(raw), &atomPayload) == nil {
		return isAgentClaimedAtomCreate(&atomPayload)
	}
	return false
}

func buildMechanicalRejectSuccessor(prop store.Proposal, reason string, nowUS int64) (store.Proposal, bool) {
	if prop.CreatedBy != string(model.ProposalCreatedByAgent) {
		return store.Proposal{}, false
	}
	raw := strings.TrimSpace(prop.PayloadJSON)
	if raw == "" || raw == "{}" {
		return store.Proposal{}, false
	}
	var orig model.RevisionProposal
	if err := json.Unmarshal([]byte(raw), &orig); err != nil || orig.ProposalID == "" {
		return store.Proposal{}, false
	}
	newRevID := model.NewRevisionID()
	reviewedAt := max(nowUS, prop.CreatedAtUS)
	reasonCopy := reason
	parentRev := orig.ProposalRevisionID
	closed := orig
	closed.ProposalRevisionID = newRevID
	closed.ParentProposalRevisionID = &parentRev
	closed.Status = model.ProposalStatusRejected
	closed.WaitingOn = make(codec.NonNilSlice[model.ProposalWaitingOn], 0)
	closed.Acceptance = nil
	closed.ReviewReason = &reasonCopy
	closed.ReviewedAtUS = &reviewedAt
	if err := orig.ValidateSuccessor(closed); err != nil {
		return store.Proposal{}, false
	}
	encoded, err := codec.MarshalCanonical(closed)
	if err != nil {
		return store.Proposal{}, false
	}
	out := prop
	out.ProposalRevisionID = newRevID.String()
	out.IsCurrent = true
	out.Status = string(model.ProposalStatusRejected)
	out.AcceptanceAuthority = nil
	out.ReviewReason = &reasonCopy
	out.OccurredAtUS = max(nowUS, prop.OccurredAtUS)
	out.IngestedAtUS = nowUS
	out.UpdatedSeq = 0
	out.PayloadJSON = string(encoded)
	return out, true
}

func loadTerminalTaskClosedAt(conn *sqlite3.Conn) (map[string]int64, error) {
	out := make(map[string]int64)
	err := sqlite.ForEach(conn, `
		SELECT task_id, created_at_us, occurred_at_us, payload_json
		FROM tasks WHERE is_current = 1 AND lifecycle IN ('completed', 'abandoned', 'superseded')
	`, func(stmt *sqlite3.Stmt) error {
		var raw map[string]json.RawMessage
		if json.Unmarshal([]byte(stmt.ColumnText(3)), &raw) == nil {
			if field, ok := raw["closed_at_us"]; ok {
				var closedPtr *int64
				if json.Unmarshal(field, &closedPtr) == nil {
					if closedPtr != nil {
						out[stmt.ColumnText(0)] = *closedPtr
					}
					return nil
				}
			}
		}
		if ts := stmt.ColumnInt64(2); ts > 0 {
			out[stmt.ColumnText(0)] = ts
		} else if ts := stmt.ColumnInt64(1); ts > 0 {
			out[stmt.ColumnText(0)] = ts
		}
		return nil
	})
	return out, err
}

func loadClosedWorktreeTimestamps(conn *sqlite3.Conn) (map[string]int64, error) {
	out := make(map[string]int64)
	err := sqlite.ForEach(conn, `
		SELECT worktree_id, recorded_at_us
		FROM worktrees WHERE is_current = 1 AND lifecycle IN ('archived', 'removed', 'pruned')
	`, func(stmt *sqlite3.Stmt) error {
		out[stmt.ColumnText(0)] = stmt.ColumnInt64(1)
		return nil
	})
	return out, err
}

func loadLastVitalitySweepAt(conn *sqlite3.Conn) (int64, error) {
	val, err := sqlite.QuerySingleInt64(conn, `SELECT last_vitality_sweep_at_us FROM store_meta WHERE id = 1`)
	if errors.Is(err, sqlite.ErrNotFound) {
		return 0, nil
	}
	return val, err
}
