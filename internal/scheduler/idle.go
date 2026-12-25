package scheduler

import (
	"context"
	"encoding/json"
	"math"
	"sync"
	"time"

	"evertrace/internal/config"
	"evertrace/internal/dream"
	"evertrace/internal/model"
	"evertrace/internal/pipeline/synthesis"
	"evertrace/internal/store"
)

type scopePair struct {
	repoID string
	wtID   string
}

// EpisodeIdleInfo captures the lightweight fields needed by IdleTracker without
// retaining full transcript bodies or snapshots in memory.
type EpisodeIdleInfo struct {
	EpisodeID         string
	RevisionID        string
	RepositoryID      string
	WorktreeID        string
	LifecycleStatus   model.EpisodeLifecycle
	SourceWatermark   uint64
	SemanticWatermark uint64
	HasSynthesisTrig  bool
}

// IdleTracker tracks latest source-receipt timestamps per (repo, worktree),
// repository, worktree, and episode using bounded SQLite aggregate queries
// refreshed only when store_meta.seq_counter advances.
//
// Invariant (Commit 800d3a56):
//   - Closed episodes ALWAYS return delay == 0 so closed segments synthesize
//     immediately even while their repository remains actively busy!
//   - Manual deep_dream_v1 jobs ALWAYS bypass idle gating.
type IdleTracker struct {
	mu           sync.RWMutex
	lastFrontier int64
	hasRefreshed bool

	scoped       map[scopePair]int64
	repositories map[string]int64
	worktrees    map[string]int64
	local        map[string]int64 // episode_id -> max recorded_at_us of its observations
	episodesByID map[string]EpisodeIdleInfo
	episodesByRv map[string]EpisodeIdleInfo
	sourceScopes map[scopePair]struct{}
}

// NewIdleTracker constructs an empty IdleTracker.
func NewIdleTracker() *IdleTracker {
	return &IdleTracker{
		scoped:       make(map[scopePair]int64),
		repositories: make(map[string]int64),
		worktrees:    make(map[string]int64),
		local:        make(map[string]int64),
		episodesByID: make(map[string]EpisodeIdleInfo),
		episodesByRv: make(map[string]EpisodeIdleInfo),
		sourceScopes: make(map[scopePair]struct{}),
	}
}

// Refresh reloads idle timestamps from SQLite if store_meta.seq_counter has changed.
func (t *IdleTracker) Refresh(ctx context.Context, st *store.Store) error {
	if t == nil || st == nil {
		return nil
	}
	return st.WithReadTx(ctx, func(rx *store.ReadTx) error {
		return t.RefreshFromReader(rx)
	})
}

// RefreshFromReader reloads idle timestamps from an open ReadTx if frontier changed.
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

	scoped := make(map[scopePair]int64)
	repos := make(map[string]int64)
	wts := make(map[string]int64)
	local := make(map[string]int64)
	epByID := make(map[string]EpisodeIdleInfo)
	epByRev := make(map[string]EpisodeIdleInfo)
	srcScopes := make(map[scopePair]struct{})

	// 1. Aggregate latest recorded_at_us per (repository_id, worktree_id) directly in SQL.
	aggStmt, _, err := rx.Conn().Prepare(`
		SELECT COALESCE(repository_id, ''), COALESCE(worktree_id, ''), MAX(recorded_at_us)
		FROM source_records
		WHERE repository_id IS NOT NULL OR worktree_id IS NOT NULL
		GROUP BY COALESCE(repository_id, ''), COALESCE(worktree_id, '')
	`)
	if err != nil {
		return err
	}
	for aggStmt.Step() {
		rID := aggStmt.ColumnText(0)
		wID := aggStmt.ColumnText(1)
		ts := aggStmt.ColumnInt64(2)
		if rID != "" || wID != "" {
			updateMax(scoped, scopePair{repoID: rID, wtID: wID}, ts)
		}
		if rID != "" {
			updateMax(repos, rID, ts)
		}
		if wID != "" {
			updateMax(wts, wID, ts)
		}
	}
	if err := aggStmt.Err(); err != nil {
		aggStmt.Close()
		return err
	}
	aggStmt.Close()

	// 2. Collect distinct session-transcript message (repo, worktree) scopes.
	scStmt, _, err := rx.Conn().Prepare(`
		SELECT DISTINCT repository_id, worktree_id
		FROM source_records
		WHERE repository_id IS NOT NULL
		  AND worktree_id IS NOT NULL
		  AND observation_role = 'message'
		  AND source_kind IN ('codex_session_jsonl', 'pi_session_jsonl', 'agy_session_jsonl', 'session_transcript')
	`)
	if err != nil {
		return err
	}
	for scStmt.Step() {
		srcScopes[scopePair{repoID: scStmt.ColumnText(0), wtID: scStmt.ColumnText(1)}] = struct{}{}
	}
	if err := scStmt.Err(); err != nil {
		scStmt.Close()
		return err
	}
	scStmt.Close()

	// 3. Load current work episodes and compute local max recorded_at_us for open episodes.
	epStmt, _, err := rx.Conn().Prepare(`
		SELECT episode_id, revision_id, COALESCE(repository_id, ''), COALESCE(worktree_id, ''),
		       lifecycle_status, source_watermark, semantic_watermark, payload_json
		FROM work_episodes
		WHERE is_current = 1
	`)
	if err != nil {
		return err
	}
	type openObsEntry struct {
		epID string
		refs []model.SourceObservationID
	}
	var openObs []openObsEntry
	for epStmt.Step() {
		epID := epStmt.ColumnText(0)
		revID := epStmt.ColumnText(1)
		repoID := epStmt.ColumnText(2)
		wtID := epStmt.ColumnText(3)
		life := model.EpisodeLifecycle(epStmt.ColumnText(4))
		srcWM := uint64(max(epStmt.ColumnInt64(5), 0))
		semWM := uint64(max(epStmt.ColumnInt64(6), 0))
		payload := epStmt.ColumnText(7)

		var hasTrig bool
		var ep model.WorkEpisode
		if json.Unmarshal([]byte(payload), &ep) == nil {
			_, hasTrig = synthesis.SynthesisTrigger(ep)
			if life == model.EpisodeOpen && len(ep.SourceObservationRefs) > 0 {
				openObs = append(openObs, openObsEntry{epID: epID, refs: ep.SourceObservationRefs})
			}
		}

		info := EpisodeIdleInfo{
			EpisodeID:         epID,
			RevisionID:        revID,
			RepositoryID:      repoID,
			WorktreeID:        wtID,
			LifecycleStatus:   life,
			SourceWatermark:   srcWM,
			SemanticWatermark: semWM,
			HasSynthesisTrig:  hasTrig,
		}
		epByID[epID] = info
		epByRev[revID] = info
	}
	if err := epStmt.Err(); err != nil {
		epStmt.Close()
		return err
	}
	epStmt.Close()

	// 4. For Open episodes, look up latest recorded_at_us across their source observations.
	if len(openObs) > 0 {
		obsStmt, _, err := rx.Conn().Prepare(`SELECT recorded_at_us FROM source_records WHERE source_observation_id = ?`)
		if err != nil {
			return err
		}
		for _, item := range openObs {
			for _, ref := range item.refs {
				obsStmt.BindText(1, ref.String())
				if obsStmt.Step() {
					updateMax(local, item.epID, obsStmt.ColumnInt64(0))
				}
				_ = obsStmt.Reset()
			}
		}
		obsStmt.Close()
	}

	t.mu.Lock()
	t.lastFrontier = meta.SeqCounter
	t.hasRefreshed = true
	t.scoped = scoped
	t.repositories = repos
	t.worktrees = wts
	t.local = local
	t.episodesByID = epByID
	t.episodesByRv = epByRev
	t.sourceScopes = srcScopes
	t.mu.Unlock()
	return nil
}

// RecordActivity records an in-memory activity timestamp (useful for unit tests
// and immediate observation accounting).
func (t *IdleTracker) RecordActivity(repoID, wtID, episodeID string, recordedAtUS int64) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if repoID != "" || wtID != "" {
		updateMax(t.scoped, scopePair{repoID: repoID, wtID: wtID}, recordedAtUS)
	}
	if repoID != "" {
		updateMax(t.repositories, repoID, recordedAtUS)
	}
	if wtID != "" {
		updateMax(t.worktrees, wtID, recordedAtUS)
	}
	if episodeID != "" {
		updateMax(t.local, episodeID, recordedAtUS)
	}
}

// RegisterEpisode registers an episode's idle metadata (useful for unit tests).
func (t *IdleTracker) RegisterEpisode(info EpisodeIdleInfo) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.episodesByID[info.EpisodeID] = info
	t.episodesByRv[info.RevisionID] = info
}

// EpisodeDelay computes the remaining idle wait before ep is ready for synthesis.
//
// CRITICAL (Commit 800d3a56): Closed episodes ALWAYS return (0, true) so a
// finalized episode synthesizes immediately even in a busy repository!
func (t *IdleTracker) EpisodeDelay(ep EpisodeIdleInfo, cfg config.DreamingConfig, nowUS int64) (time.Duration, bool) {
	if !cfg.IdleEnabled {
		return 0, false
	}
	if ep.LifecycleStatus == model.EpisodeClosed {
		return 0, true
	}

	t.mu.RLock()
	defer t.mu.RUnlock()
	return t.episodeDelayLocked(ep, cfg, nowUS)
}

func (t *IdleTracker) episodeDelayLocked(ep EpisodeIdleInfo, cfg config.DreamingConfig, nowUS int64) (time.Duration, bool) {
	if !cfg.IdleEnabled {
		return 0, false
	}
	if ep.LifecycleStatus == model.EpisodeClosed {
		return 0, true
	}

	var (
		last   int64
		hasVal bool
	)
	consider := func(v int64, ok bool) {
		if !ok {
			return
		}
		if !hasVal || v > last {
			last = v
			hasVal = true
		}
	}

	switch {
	case ep.RepositoryID != "" && ep.WorktreeID != "":
		v, ok := t.scoped[scopePair{repoID: ep.RepositoryID, wtID: ""}]
		consider(v, ok)
		v, ok = t.scoped[scopePair{repoID: ep.RepositoryID, wtID: ep.WorktreeID}]
		consider(v, ok)
		v, ok = t.scoped[scopePair{repoID: "", wtID: ep.WorktreeID}]
		consider(v, ok)
	case ep.RepositoryID != "":
		v, ok := t.repositories[ep.RepositoryID]
		consider(v, ok)
	case ep.WorktreeID != "":
		v, ok := t.worktrees[ep.WorktreeID]
		consider(v, ok)
	}
	if v, ok := t.local[ep.EpisodeID]; ok {
		consider(v, true)
	}
	if !hasVal {
		return 0, false
	}
	return remainingIdleDelay(last, cfg.IdleAfter, nowUS), true
}

// JobReady reports whether job satisfies idle gating under cfg at nowUS.
func (t *IdleTracker) JobReady(job store.Job, cfg config.DreamingConfig, nowUS int64) bool {
	if job.Kind == JobKindSessionSegmentation {
		return cfg.IdleEnabled
	}
	if job.Kind == JobKindDeepDream {
		if dream.IsManualJob(job) {
			return true
		}
		if !cfg.IdleEnabled || !cfg.DeepEnabled {
			return false
		}
		return t.repoIdle(job.TargetRevision, cfg, nowUS)
	}
	if job.Kind == JobKindProcedureDistillation {
		if !cfg.IdleEnabled {
			return false
		}
		return t.repoIdle(job.TargetRevision, cfg, nowUS)
	}
	if job.Kind == JobKindSemanticSynthesis || job.Kind == JobKindAssetExtraction {
		t.mu.RLock()
		ep, ok := t.episodesByRv[job.TargetRevision]
		if !ok {
			t.mu.RUnlock()
			return false
		}
		delay, valid := t.episodeDelayLocked(ep, cfg, nowUS)
		t.mu.RUnlock()
		return valid && delay == 0
	}
	return true
}

func (t *IdleTracker) repoIdle(repoID string, cfg config.DreamingConfig, nowUS int64) bool {
	if repoID == "" {
		return false
	}
	t.mu.RLock()
	last, ok := t.repositories[repoID]
	t.mu.RUnlock()
	if !ok {
		return true
	}
	return remainingIdleDelay(last, cfg.IdleAfter, nowUS) == 0
}

// NextIdleDelay returns the soonest non-zero idle delay across open episodes
// and active source scopes for NextWakeAt scheduling.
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
	consider := func(d time.Duration) {
		if d <= 0 {
			return
		}
		if !hasMin || d < best {
			best = d
			hasMin = true
		}
	}

	for _, ep := range t.episodesByID {
		if !ep.HasSynthesisTrig && !(ep.LifecycleStatus == model.EpisodeOpen && ep.SourceWatermark != 0) {
			continue
		}
		if d, ok := t.episodeDelayLocked(ep, cfg, nowUS); ok {
			consider(d)
		}
	}
	for sc := range t.sourceScopes {
		var last int64
		var hasVal bool
		for _, probe := range []scopePair{
			{repoID: sc.repoID, wtID: ""},
			{repoID: sc.repoID, wtID: sc.wtID},
			{repoID: "", wtID: sc.wtID},
		} {
			if v, ok := t.scoped[probe]; ok && (!hasVal || v > last) {
				last = v
				hasVal = true
			}
		}
		if hasVal {
			consider(remainingIdleDelay(last, cfg.IdleAfter, nowUS))
		}
	}
	return best, hasMin
}

func remainingIdleDelay(lastUS int64, idleAfter config.DurationValue, nowUS int64) time.Duration {
	idleSecs := idleAfter.Seconds()
	var idleUS int64
	if idleSecs >= uint64(math.MaxInt64/1_000_000) {
		idleUS = math.MaxInt64
	} else {
		idleUS = int64(idleSecs) * 1_000_000
	}
	var dueUS int64
	if idleUS > 0 && lastUS > math.MaxInt64-idleUS {
		dueUS = math.MaxInt64
	} else {
		dueUS = lastUS + idleUS
	}
	if dueUS <= nowUS {
		return 0
	}
	remUS := dueUS - nowUS
	if remUS > math.MaxInt64/int64(time.Microsecond) {
		return time.Duration(math.MaxInt64)
	}
	return time.Duration(remUS) * time.Microsecond
}

func updateMax[K comparable](m map[K]int64, k K, v int64) {
	if prev, ok := m[k]; !ok || v > prev {
		m[k] = v
	}
}
