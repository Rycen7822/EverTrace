package search

import (
	"context"

	"evertrace/internal/store"
	"github.com/ncruces/go-sqlite3"
)

// searchOverlayWatermark captures read-side access, deletion, purge,
// suppression, and vitality visibility/fade state that is snapshotted in
// Phase 1 and must remain invariant for Phase 8 frontier advancement.
// Self-writes from RecordWeakHits (active/fading weak_streak + updated_at_us)
// and RouteTracked (procedure_usages + governance_audit_events) do NOT alter
// any field in this watermark.
type searchOverlayWatermark struct {
	objectDeletionGen      int64
	scopePurgeGen          int64
	lastVitalitySweepAtUS  int64
	reposCount             int64
	reposMaxSeq            int64
	reposDisabledSum       int64
	reposRevokedSum        int64
	objectDeletionsCount   int64
	objectDeletionsMaxSeq  int64
	suppressionHashesCount int64
	scopePurgesCount       int64
	scopePurgesMaxSeq      int64
	dormantCount           int64
	dormantMaxUpdatedAtUS  int64
	dormantMaxAtUS         int64
	dormantIDLenSum        int64
	dormantMinID           string
	dormantMaxID           string
	fadingCount            int64
	fadingFadeBPSSum       int64
	fadingMinID            string
	fadingMaxID            string
}

// searchContentWatermark extends searchOverlayWatermark with retrieval content,
// worktree, rule, relation, digest, source, and quarantine table watermarks so
// Phase 8 only advances NextCursor past Phase 3's snapshot when no external
// search-visible mutation committed between Phase 3 and Phase 8.
type searchContentWatermark struct {
	overlay               searchOverlayWatermark
	searchDocsCount       int64
	searchDocsMaxSeq      int64
	searchDocsMinSeq      int64
	searchVectorsCount    int64
	searchVectorsMaxAtUS  int64
	atomsCount            int64
	atomsMaxSeq           int64
	proceduresCount       int64
	proceduresMaxSeq      int64
	worktreesCount        int64
	worktreesMaxSeq       int64
	coreMembershipsCount  int64
	coreMembershipsMaxSeq int64
	relationsCount        int64
	relationsMaxSeq       int64
	digestsCount          int64
	digestsMaxSeq         int64
	sourceRecordsCount    int64
	sourceRecordsMaxSeq   int64
	episodesCount         int64
	episodesMaxSeq        int64
	workstreamsCount      int64
	workstreamsMaxSeq     int64
	procNegEvidenceCount  int64
	procNegEvidenceMaxSeq int64
	tasksCount            int64
	tasksMaxSeq           int64
	workAttemptsCount     int64
	workAttemptsMaxSeq    int64
	workBindingsCount     int64
	workBindingsMaxSeq    int64
}

const searchOverlayWatermarkCols = `
  sm.object_deletion_generation,
  sm.scope_purge_generation,
  sm.last_vitality_sweep_at_us,
  rp.cnt, rp.max_seq, rp.dis_sum, rp.rev_sum,
  od.cnt, od.max_seq,
  sh.cnt,
  sp.cnt, sp.max_seq,
  mv.dorm_cnt, mv.dorm_max_at, mv.dorm_max_dat,
  mv.dorm_len_sum, mv.dorm_min_id, mv.dorm_max_id,
  mv.fade_cnt, mv.fade_sum, mv.fade_min_id, mv.fade_max_id`

const searchOverlayWatermarkJoins = `
CROSS JOIN (
  SELECT COUNT(*) AS cnt,
         COALESCE(MAX(updated_seq), 0) AS max_seq,
         COALESCE(SUM(user_disabled), 0) AS dis_sum,
         COALESCE(SUM(trust_revoked), 0) AS rev_sum
  FROM repositories
) rp
CROSS JOIN (
  SELECT COUNT(*) AS cnt, COALESCE(MAX(updated_seq), 0) AS max_seq
  FROM object_deletions
) od
CROSS JOIN (SELECT COUNT(*) AS cnt FROM suppression_hashes) sh
CROSS JOIN (
  SELECT COUNT(*) AS cnt, COALESCE(MAX(updated_seq), 0) AS max_seq
  FROM scope_purges
) sp
CROSS JOIN (
  SELECT
    COALESCE(SUM(CASE WHEN state = 'dormant' THEN 1 ELSE 0 END), 0) AS dorm_cnt,
    COALESCE(MAX(CASE WHEN state = 'dormant' THEN updated_at_us END), 0) AS dorm_max_at,
    COALESCE(MAX(CASE WHEN state = 'dormant' THEN COALESCE(dormant_at_us, 0) END), 0) AS dorm_max_dat,
    COALESCE(SUM(CASE WHEN state = 'dormant' THEN LENGTH(object_id) ELSE 0 END), 0) AS dorm_len_sum,
    COALESCE(MIN(CASE WHEN state = 'dormant' THEN object_id END), '') AS dorm_min_id,
    COALESCE(MAX(CASE WHEN state = 'dormant' THEN object_id END), '') AS dorm_max_id,
    COALESCE(SUM(CASE WHEN state = 'fading' THEN 1 ELSE 0 END), 0) AS fade_cnt,
    COALESCE(SUM(CASE WHEN state = 'fading' THEN fade_multiplier_bps ELSE 0 END), 0) AS fade_sum,
    COALESCE(MIN(CASE WHEN state = 'fading' THEN object_id END), '') AS fade_min_id,
    COALESCE(MAX(CASE WHEN state = 'fading' THEN object_id END), '') AS fade_max_id
  FROM memory_vitality
  WHERE state IN ('dormant', 'fading')
) mv`

const searchOverlayWatermarkSQL = `SELECT` + searchOverlayWatermarkCols + `
FROM store_meta sm` + searchOverlayWatermarkJoins + `
WHERE sm.id = 1`

const searchContentWatermarkSQL = `SELECT
  sm.seq_counter,` + searchOverlayWatermarkCols + `,
  sd.cnt, sd.max_seq, sd.min_seq,
  sv.cnt, sv.max_at,
  at.cnt, at.max_seq,
  pr.cnt, pr.max_seq,
  wt.cnt, wt.max_seq,
  cm.cnt, cm.max_seq,
  rl.cnt, rl.max_seq,
  dg.cnt, dg.max_seq,
  sr.cnt, sr.max_seq,
  ep.cnt, ep.max_seq,
  ws.cnt, ws.max_seq,
  pn.cnt, pn.max_seq,
  tk.cnt, tk.max_seq,
  wa.cnt, wa.max_seq,
  wb.cnt, wb.max_seq
FROM store_meta sm` + searchOverlayWatermarkJoins + `
CROSS JOIN (
  SELECT COUNT(*) AS cnt,
         COALESCE(MAX(updated_seq), 0) AS max_seq,
         COALESCE(MIN(updated_seq), 0) AS min_seq
  FROM search_docs
) sd
CROSS JOIN (
  SELECT COUNT(*) AS cnt, COALESCE(MAX(updated_at_us), 0) AS max_at
  FROM search_vectors
) sv
CROSS JOIN (
  SELECT COUNT(*) AS cnt, COALESCE(MAX(updated_seq), 0) AS max_seq
  FROM atoms
) at
CROSS JOIN (
  SELECT COUNT(*) AS cnt, COALESCE(MAX(updated_seq), 0) AS max_seq
  FROM procedures
) pr
CROSS JOIN (
  SELECT COUNT(*) AS cnt, COALESCE(MAX(updated_seq), 0) AS max_seq
  FROM worktrees
) wt
CROSS JOIN (
  SELECT COUNT(*) AS cnt, COALESCE(MAX(updated_seq), 0) AS max_seq
  FROM core_memberships
) cm
CROSS JOIN (
  SELECT COUNT(*) AS cnt, COALESCE(MAX(updated_seq), 0) AS max_seq
  FROM relations
) rl
CROSS JOIN (
  SELECT COUNT(*) AS cnt, COALESCE(MAX(updated_seq), 0) AS max_seq
  FROM semantic_digests
) dg
CROSS JOIN (
  SELECT COUNT(*) AS cnt, COALESCE(MAX(updated_seq), 0) AS max_seq
  FROM source_records
) sr
CROSS JOIN (
  SELECT COUNT(*) AS cnt, COALESCE(MAX(updated_seq), 0) AS max_seq
  FROM work_episodes
) ep
CROSS JOIN (
  SELECT COUNT(*) AS cnt, COALESCE(MAX(updated_seq), 0) AS max_seq
  FROM workstreams
) ws
CROSS JOIN (
  SELECT COUNT(*) AS cnt, COALESCE(MAX(updated_seq), 0) AS max_seq
  FROM procedure_negative_evidence
) pn
CROSS JOIN (
  SELECT COUNT(*) AS cnt, COALESCE(MAX(updated_seq), 0) AS max_seq
  FROM tasks
) tk
CROSS JOIN (
  SELECT COUNT(*) AS cnt, COALESCE(MAX(updated_seq), 0) AS max_seq
  FROM work_attempts
) wa
CROSS JOIN (
  SELECT COUNT(*) AS cnt, COALESCE(MAX(updated_seq), 0) AS max_seq
  FROM work_bindings
) wb
WHERE sm.id = 1`

func scanSearchOverlayWatermark(stmt *sqlite3.Stmt, base int) searchOverlayWatermark {
	return searchOverlayWatermark{
		objectDeletionGen:      stmt.ColumnInt64(base + 0),
		scopePurgeGen:          stmt.ColumnInt64(base + 1),
		lastVitalitySweepAtUS:  stmt.ColumnInt64(base + 2),
		reposCount:             stmt.ColumnInt64(base + 3),
		reposMaxSeq:            stmt.ColumnInt64(base + 4),
		reposDisabledSum:       stmt.ColumnInt64(base + 5),
		reposRevokedSum:        stmt.ColumnInt64(base + 6),
		objectDeletionsCount:   stmt.ColumnInt64(base + 7),
		objectDeletionsMaxSeq:  stmt.ColumnInt64(base + 8),
		suppressionHashesCount: stmt.ColumnInt64(base + 9),
		scopePurgesCount:       stmt.ColumnInt64(base + 10),
		scopePurgesMaxSeq:      stmt.ColumnInt64(base + 11),
		dormantCount:           stmt.ColumnInt64(base + 12),
		dormantMaxUpdatedAtUS:  stmt.ColumnInt64(base + 13),
		dormantMaxAtUS:         stmt.ColumnInt64(base + 14),
		dormantIDLenSum:        stmt.ColumnInt64(base + 15),
		dormantMinID:           stmt.ColumnText(base + 16),
		dormantMaxID:           stmt.ColumnText(base + 17),
		fadingCount:            stmt.ColumnInt64(base + 18),
		fadingFadeBPSSum:       stmt.ColumnInt64(base + 19),
		fadingMinID:            stmt.ColumnText(base + 20),
		fadingMaxID:            stmt.ColumnText(base + 21),
	}
}

func readSearchOverlayWatermark(rx *store.ReadTx) (searchOverlayWatermark, error) {
	if rx == nil {
		return searchOverlayWatermark{}, ErrStore
	}
	stmt, _, err := rx.Conn().Prepare(searchOverlayWatermarkSQL)
	if err != nil {
		return searchOverlayWatermark{}, err
	}
	defer stmt.Close()
	if !stmt.Step() {
		if sErr := stmt.Err(); sErr != nil {
			return searchOverlayWatermark{}, sErr
		}
		return searchOverlayWatermark{}, ErrStore
	}
	return scanSearchOverlayWatermark(stmt, 0), nil
}

func readStoreMetaFrontierAndWatermark(rx *store.ReadTx) (int64, searchContentWatermark, error) {
	if rx == nil {
		return 0, searchContentWatermark{}, ErrStore
	}
	stmt, _, err := rx.Conn().Prepare(searchContentWatermarkSQL)
	if err != nil {
		return 0, searchContentWatermark{}, err
	}
	defer stmt.Close()
	if !stmt.Step() {
		if sErr := stmt.Err(); sErr != nil {
			return 0, searchContentWatermark{}, sErr
		}
		return 0, searchContentWatermark{}, ErrStore
	}
	seq := stmt.ColumnInt64(0)
	wm := searchContentWatermark{
		overlay:               scanSearchOverlayWatermark(stmt, 1),
		searchDocsCount:       stmt.ColumnInt64(23),
		searchDocsMaxSeq:      stmt.ColumnInt64(24),
		searchDocsMinSeq:      stmt.ColumnInt64(25),
		searchVectorsCount:    stmt.ColumnInt64(26),
		searchVectorsMaxAtUS:  stmt.ColumnInt64(27),
		atomsCount:            stmt.ColumnInt64(28),
		atomsMaxSeq:           stmt.ColumnInt64(29),
		proceduresCount:       stmt.ColumnInt64(30),
		proceduresMaxSeq:      stmt.ColumnInt64(31),
		worktreesCount:        stmt.ColumnInt64(32),
		worktreesMaxSeq:       stmt.ColumnInt64(33),
		coreMembershipsCount:  stmt.ColumnInt64(34),
		coreMembershipsMaxSeq: stmt.ColumnInt64(35),
		relationsCount:        stmt.ColumnInt64(36),
		relationsMaxSeq:       stmt.ColumnInt64(37),
		digestsCount:          stmt.ColumnInt64(38),
		digestsMaxSeq:         stmt.ColumnInt64(39),
		sourceRecordsCount:    stmt.ColumnInt64(40),
		sourceRecordsMaxSeq:   stmt.ColumnInt64(41),
		episodesCount:         stmt.ColumnInt64(42),
		episodesMaxSeq:        stmt.ColumnInt64(43),
		workstreamsCount:      stmt.ColumnInt64(44),
		workstreamsMaxSeq:     stmt.ColumnInt64(45),
		procNegEvidenceCount:  stmt.ColumnInt64(46),
		procNegEvidenceMaxSeq: stmt.ColumnInt64(47),
		tasksCount:            stmt.ColumnInt64(48),
		tasksMaxSeq:           stmt.ColumnInt64(49),
		workAttemptsCount:     stmt.ColumnInt64(50),
		workAttemptsMaxSeq:    stmt.ColumnInt64(51),
		workBindingsCount:     stmt.ColumnInt64(52),
		workBindingsMaxSeq:    stmt.ColumnInt64(53),
	}
	return seq, wm, nil
}

func (s *Service) readStoreMetaFrontierAndWatermark(
	ctx context.Context,
) (int64, searchContentWatermark, error) {
	var (
		seq int64
		wm  searchContentWatermark
	)
	err := s.Store.WithReadTx(ctx, func(rx *store.ReadTx) error {
		var rErr error
		seq, wm, rErr = readStoreMetaFrontierAndWatermark(rx)
		return rErr
	})
	return seq, wm, err
}
