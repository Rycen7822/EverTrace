package scheduler

import (
	"context"
	"math"
	"sync"
	"time"

	"github.com/ncruces/go-sqlite3"

	"evertrace/core/config"
	"evertrace/core/model"
	"evertrace/memory/pipeline/dream"
	"evertrace/storage/sqlite"
	"evertrace/storage/store"
)

type episodeIdleMeta struct {
	repoID string
	closed bool
}

type IdleTracker struct {
	mu           sync.RWMutex
	lastFrontier int64
	hasRefreshed bool
	repoLastUS   map[string]int64
	episodes     map[string]episodeIdleMeta
}

func NewIdleTracker() *IdleTracker {
	return &IdleTracker{
		repoLastUS: make(map[string]int64),
		episodes:   make(map[string]episodeIdleMeta),
	}
}

func (t *IdleTracker) Refresh(ctx context.Context, st *store.Store) error {
	if t == nil || st == nil {
		return nil
	}
	return st.WithReadTx(ctx, t.RefreshFromReader)
}

func (t *IdleTracker) RefreshFromReader(rx *store.ReadTx) error {
	if t == nil || rx == nil {
		return nil
	}
	meta, err := rx.GetStoreMeta()
	if err != nil {
		return err
	}
	t.mu.RLock()
	if t.hasRefreshed && t.lastFrontier == meta.SeqCounter && meta.SeqCounter > 0 {
		t.mu.RUnlock()
		return nil
	}
	t.mu.RUnlock()

	repoLast := make(map[string]int64)
	if err := sqlite.ForEach(rx.Conn(),
		`SELECT repository_id, MAX(recorded_at_us) FROM source_records WHERE repository_id IS NOT NULL AND repository_id <> '' GROUP BY repository_id`,
		func(stmt *sqlite3.Stmt) error { repoLast[stmt.ColumnText(0)] = stmt.ColumnInt64(1); return nil },
	); err != nil {
		return err
	}

	episodes := make(map[string]episodeIdleMeta)
	if err := sqlite.ForEach(rx.Conn(),
		`SELECT revision_id, COALESCE(repository_id, ''), lifecycle_status FROM work_episodes WHERE is_current = 1 AND boundary_status <> 'workstream'`,
		func(stmt *sqlite3.Stmt) error {
			episodes[stmt.ColumnText(0)] = episodeIdleMeta{
				repoID: stmt.ColumnText(1),
				closed: model.EpisodeLifecycle(stmt.ColumnText(2)) == model.EpisodeClosed,
			}
			return nil
		},
	); err != nil {
		return err
	}

	t.mu.Lock()
	t.lastFrontier, t.hasRefreshed, t.repoLastUS, t.episodes = meta.SeqCounter, true, repoLast, episodes
	t.mu.Unlock()
	return nil
}

func (t *IdleTracker) JobReady(job store.Job, cfg config.DreamingConfig, nowUS int64) bool {
	switch job.Kind {
	case JobKindSessionSegmentation:
		return cfg.IdleEnabled
	case JobKindDeepDream:
		return dream.IsManualJob(job) || (cfg.IdleEnabled && cfg.DeepEnabled && t.repoIdle(job.TargetRevision, cfg, nowUS))
	case JobKindProcedureDistillation:
		return cfg.IdleEnabled && t.repoIdle(job.TargetRevision, cfg, nowUS)
	case JobKindSemanticSynthesis:
		if !cfg.IdleEnabled {
			return false
		}
		t.mu.RLock()
		ep, ok := t.episodes[job.TargetRevision]
		last, hasRepo := t.repoLastUS[ep.repoID]
		t.mu.RUnlock()
		return ok && (ep.closed || (hasRepo && remainingIdleDelay(last, cfg.IdleAfter, nowUS) == 0))
	default:
		return true
	}
}

func (t *IdleTracker) repoIdle(repoID string, cfg config.DreamingConfig, nowUS int64) bool {
	if repoID == "" {
		return false
	}
	t.mu.RLock()
	last, ok := t.repoLastUS[repoID]
	t.mu.RUnlock()
	return !ok || remainingIdleDelay(last, cfg.IdleAfter, nowUS) == 0
}

func (t *IdleTracker) NextIdleDelay(cfg config.DreamingConfig, nowUS int64) (time.Duration, bool) {
	if !cfg.IdleEnabled {
		return 0, false
	}
	t.mu.RLock()
	defer t.mu.RUnlock()
	var (
		best   time.Duration
		hasMin bool
	)
	for _, last := range t.repoLastUS {
		if d := remainingIdleDelay(last, cfg.IdleAfter, nowUS); d > 0 && (!hasMin || d < best) {
			best, hasMin = d, true
		}
	}
	return best, hasMin
}

func remainingIdleDelay(lastUS int64, idleAfter config.DurationValue, nowUS int64) time.Duration {
	idleUS := int64(math.MaxInt64)
	if s := idleAfter.Seconds(); s < uint64(math.MaxInt64/1_000_000) {
		idleUS = int64(s) * 1_000_000
	}
	dueUS := satAddI64(lastUS, idleUS)
	if dueUS <= nowUS {
		return 0
	}
	remUS := dueUS - nowUS
	if remUS > math.MaxInt64/int64(time.Microsecond) {
		return time.Duration(math.MaxInt64)
	}
	return time.Duration(remUS) * time.Microsecond
}
