package search

import (
	"context"

	"evertrace/storage/store"
)

type searchOverlayState struct {
	objectDeletionGen     int64
	scopePurgeGen         int64
	lastVitalitySweepAtUS int64
	dormantCount          int64
	dormantMaxUpdatedAtUS int64
	dormantMaxAtUS        int64
	dormantMinID          string
	dormantMaxID          string
	fadingCount           int64
	fadingFadeBPSSum      int64
	fadingMinID           string
	fadingMaxID           string
}

type searchWatermark struct {
	seqCounter int64
	overlay    searchOverlayState
}

const searchWatermarkSQL = `SELECT
  sm.seq_counter,
  sm.object_deletion_generation,
  sm.scope_purge_generation,
  sm.last_vitality_sweep_at_us,
  mv.dorm_cnt, mv.dorm_max_at, mv.dorm_max_dat, mv.dorm_min_id, mv.dorm_max_id,
  mv.fade_cnt, mv.fade_sum, mv.fade_min_id, mv.fade_max_id
FROM store_meta sm
CROSS JOIN (
  SELECT
    COALESCE(SUM(CASE WHEN state = 'dormant' THEN 1 ELSE 0 END), 0) AS dorm_cnt,
    COALESCE(MAX(CASE WHEN state = 'dormant' THEN updated_at_us END), 0) AS dorm_max_at,
    COALESCE(MAX(CASE WHEN state = 'dormant' THEN COALESCE(dormant_at_us, 0) END), 0) AS dorm_max_dat,
    COALESCE(MIN(CASE WHEN state = 'dormant' THEN object_id END), '') AS dorm_min_id,
    COALESCE(MAX(CASE WHEN state = 'dormant' THEN object_id END), '') AS dorm_max_id,
    COALESCE(SUM(CASE WHEN state = 'fading' THEN 1 ELSE 0 END), 0) AS fade_cnt,
    COALESCE(SUM(CASE WHEN state = 'fading' THEN fade_multiplier_bps ELSE 0 END), 0) AS fade_sum,
    COALESCE(MIN(CASE WHEN state = 'fading' THEN object_id END), '') AS fade_min_id,
    COALESCE(MAX(CASE WHEN state = 'fading' THEN object_id END), '') AS fade_max_id
  FROM memory_vitality
  WHERE state IN ('dormant', 'fading')
) mv
WHERE sm.id = 1`

func readSearchWatermark(rx *store.ReadTx) (searchWatermark, error) {
	if rx == nil {
		return searchWatermark{}, ErrStore
	}
	stmt, _, err := rx.Conn().Prepare(searchWatermarkSQL)
	if err != nil {
		return searchWatermark{}, err
	}
	defer stmt.Close()
	if !stmt.Step() {
		if sErr := stmt.Err(); sErr != nil {
			return searchWatermark{}, sErr
		}
		return searchWatermark{}, ErrStore
	}
	return searchWatermark{
		seqCounter: stmt.ColumnInt64(0),
		overlay: searchOverlayState{
			objectDeletionGen:     stmt.ColumnInt64(1),
			scopePurgeGen:         stmt.ColumnInt64(2),
			lastVitalitySweepAtUS: stmt.ColumnInt64(3),
			dormantCount:          stmt.ColumnInt64(4),
			dormantMaxUpdatedAtUS: stmt.ColumnInt64(5),
			dormantMaxAtUS:        stmt.ColumnInt64(6),
			dormantMinID:          stmt.ColumnText(7),
			dormantMaxID:          stmt.ColumnText(8),
			fadingCount:           stmt.ColumnInt64(9),
			fadingFadeBPSSum:      stmt.ColumnInt64(10),
			fadingMinID:           stmt.ColumnText(11),
			fadingMaxID:           stmt.ColumnText(12),
		},
	}, nil
}

func hasLiveWeakHitRow(rx *store.ReadTx, kind string, ids []string, minHitAtUS int64) (bool, error) {
	if rx == nil || len(ids) == 0 {
		return false, nil
	}
	stmt, _, err := rx.Conn().Prepare(
		`SELECT state, last_weak_hit_at_us FROM memory_vitality WHERE object_kind = ? AND object_id = ?`,
	)
	if err != nil {
		return false, err
	}
	defer stmt.Close()
	for _, id := range ids {
		if id == "" {
			continue
		}
		stmt.BindText(1, kind)
		stmt.BindText(2, id)
		if stmt.Step() {
			if stmt.ColumnText(0) != "dormant" && stmt.ColumnInt64(1) > 0 && stmt.ColumnInt64(1) >= minHitAtUS {
				return true, nil
			}
		}
		if err := stmt.Err(); err != nil {
			return false, err
		}
		if err := stmt.Reset(); err != nil {
			return false, err
		}
	}
	return false, nil
}

func (s *Service) recordWeakHitBatch(
	ctx context.Context,
	kind string,
	ids []string,
	nowUS int64,
	phase3WM searchWatermark,
	expectedSeq int64,
	canAdvance bool,
) (int64, bool) {
	if len(ids) == 0 {
		return expectedSeq, canAdvance
	}
	if err := s.VitalityRecorder.RecordWeakHits(ctx, kind, ids, nowUS); err != nil || !canAdvance {
		return expectedSeq, false
	}
	var (
		postWM  searchWatermark
		liveHit bool
	)
	err := s.Store.WithReadTx(ctx, func(rx *store.ReadTx) error {
		wm, wErr := readSearchWatermark(rx)
		if wErr != nil {
			return wErr
		}
		postWM = wm
		if wm.seqCounter != expectedSeq+1 || wm.overlay != phase3WM.overlay {
			return nil
		}
		hit, hErr := hasLiveWeakHitRow(rx, kind, ids, nowUS)
		if hErr != nil {
			return hErr
		}
		liveHit = hit
		return nil
	})
	if err != nil || postWM.overlay != phase3WM.overlay {
		return expectedSeq, false
	}
	if postWM.seqCounter == expectedSeq {
		return expectedSeq, true
	}
	if postWM.seqCounter == expectedSeq+1 && liveHit {
		return postWM.seqCounter, true
	}
	return expectedSeq, false
}

func (s *Service) recordWeakHitsAndAdvanceFrontier(ctx context.Context, e *searchExec, frontier int64) int64 {
	var atomIDs, procIDs []string
	for _, it := range e.items[:min(len(e.items), 3)] {
		if it.ObjectRef == "" {
			continue
		}
		if _, dormant := e.vitalitySnap.DormantIDs[it.ObjectRef]; dormant {
			continue
		}
		switch it.Kind {
		case "atom_revision":
			atomIDs = append(atomIDs, it.ObjectRef)
		case "procedure_revision":
			procIDs = append(procIDs, it.ObjectRef)
		}
	}
	if len(atomIDs) == 0 && len(procIDs) == 0 {
		return frontier
	}

	canAdvance := e.phase3WatermarkOK && e.phase3Watermark.seqCounter == e.phase1Seq
	expectedSeq := e.phase3Watermark.seqCounter
	if canAdvance {
		var preSeq int64
		err := s.Store.WithReadTx(ctx, func(rx *store.ReadTx) error {
			meta, mErr := rx.GetStoreMeta()
			if mErr != nil {
				return mErr
			}
			preSeq = meta.SeqCounter
			return nil
		})
		if err != nil || preSeq != expectedSeq {
			canAdvance = false
		}
	}

	expectedSeq, canAdvance = s.recordWeakHitBatch(
		ctx, "atom", atomIDs, e.nowUS, e.phase3Watermark, expectedSeq, canAdvance,
	)
	expectedSeq, canAdvance = s.recordWeakHitBatch(
		ctx, "procedure", procIDs, e.nowUS, e.phase3Watermark, expectedSeq, canAdvance,
	)
	if canAdvance && expectedSeq > frontier {
		return expectedSeq
	}
	return frontier
}
