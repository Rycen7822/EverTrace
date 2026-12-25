package vector

import (
	"context"
	"fmt"
	"math"
	"strings"

	"github.com/ncruces/go-sqlite3"
)

const sqlBatchChunkSize = 256

type storeMetaVector struct {
	model         string
	dim           uint32
	seqCounter    int64
	objDelGen     int64
	scopePurgeGen int64
}

type vectorDigest struct {
	sum1 uint64
	sum2 uint64
}

func rowDigest(docID, objectKind, repoID, wtID, taskID string, scale float32, rawVec []byte) (uint64, uint64) {
	const (
		offset64 = 14695981039346656037
		prime64  = 1099511628211
	)
	h := uint64(offset64)
	mixStr := func(s string) {
		h ^= uint64(len(s))
		h *= prime64
		for i := range len(s) {
			h ^= uint64(s[i])
			h *= prime64
		}
	}
	mixStr(docID)
	mixStr(objectKind)
	mixStr(repoID)
	mixStr(wtID)
	mixStr(taskID)
	h ^= uint64(math.Float32bits(scale))
	h *= prime64
	h ^= uint64(len(rawVec))
	h *= prime64
	for _, b := range rawVec {
		h ^= uint64(b)
		h *= prime64
	}
	z1 := h + 0x9e3779b97f4a7c15
	z1 = (z1 ^ (z1 >> 30)) * 0xbf58476d1ce4e5b9
	z1 = (z1 ^ (z1 >> 27)) * 0x94d049bb133111eb
	z1 ^= z1 >> 31

	z2 := (h ^ 0x517cc1b727220a95) + 0x9e3779b97f4a7c15
	z2 = (z2 ^ (z2 >> 30)) * 0xbf58476d1ce4e5b9
	z2 = (z2 ^ (z2 >> 27)) * 0x94d049bb133111eb
	z2 ^= z2 >> 31
	return z1, z2
}

type preparedEntry struct {
	docID       string
	contentHash string
	objectKind  string
	repoID      string
	wtID        string
	taskID      string
	scale       float32
	vecSQ8      []int8
}

// withInterrupt binds ctx to conn via ncruces/go-sqlite3's Conn.SetInterrupt
// and restores the prior context on return.
func withInterrupt(ctx context.Context, conn *sqlite3.Conn) (restore func(), err error) {
	if conn == nil {
		return nil, ErrNilConn
	}
	if ctx != nil {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		old := conn.SetInterrupt(ctx)
		return func() { conn.SetInterrupt(old) }, nil
	}
	return func() {}, nil
}

func readStoreMeta(conn *sqlite3.Conn) (storeMetaVector, error) {
	stmt, _, err := conn.Prepare(
		`SELECT vector_model, vector_dimension, seq_counter, object_deletion_generation, scope_purge_generation
		 FROM store_meta WHERE id = 1`,
	)
	if err != nil {
		return storeMetaVector{}, fmt.Errorf("vector: prepare read store_meta: %w", err)
	}
	defer stmt.Close()

	if !stmt.Step() {
		if err := stmt.Err(); err != nil {
			return storeMetaVector{}, fmt.Errorf("vector: step read store_meta: %w", err)
		}
		return storeMetaVector{}, ErrStoreMetaMissing
	}
	dim64 := stmt.ColumnInt64(1)
	if dim64 < 0 || dim64 > math.MaxUint32 {
		return storeMetaVector{}, fmt.Errorf("%w: invalid store_meta.vector_dimension=%d", ErrCorruptVector, dim64)
	}
	return storeMetaVector{
		model:         stmt.ColumnText(0),
		dim:           uint32(dim64),
		seqCounter:    stmt.ColumnInt64(2),
		objDelGen:     stmt.ColumnInt64(3),
		scopePurgeGen: stmt.ColumnInt64(4),
	}, nil
}

func readDataVersion(conn *sqlite3.Conn) (int64, error) {
	stmt, _, err := conn.Prepare(`PRAGMA data_version`)
	if err != nil {
		return 0, fmt.Errorf("vector: prepare data_version: %w", err)
	}
	defer stmt.Close()
	if !stmt.Step() {
		if err := stmt.Err(); err != nil {
			return 0, fmt.Errorf("vector: step data_version: %w", err)
		}
		return 0, nil
	}
	return stmt.ColumnInt64(0), nil
}

func countVectors(conn *sqlite3.Conn, model string, dim uint32) (int64, error) {
	stmt, _, err := conn.Prepare(
		`SELECT COUNT(*) FROM search_vectors WHERE model = ? AND dimension = ?`,
	)
	if err != nil {
		return 0, fmt.Errorf("vector: prepare count search_vectors: %w", err)
	}
	defer stmt.Close()
	stmt.BindText(1, model)
	stmt.BindInt64(2, int64(dim))
	if !stmt.Step() {
		if err := stmt.Err(); err != nil {
			return 0, fmt.Errorf("vector: step count search_vectors: %w", err)
		}
		return 0, nil
	}
	return stmt.ColumnInt64(0), nil
}

type arenaSnapshot struct {
	slab         *arena
	meta         storeMetaVector
	metaMatched  bool
	dataVersion  int64
	totalChanges int64
	digest       vectorDigest
}

type probeResult struct {
	fresh    bool
	hasMeta  bool
	meta     storeMetaVector
	hasCount bool
	count    int64
}

func connDBPath(conn *sqlite3.Conn) string {
	if conn == nil {
		return ""
	}
	fn := conn.Filename("main")
	if fn == nil {
		return ""
	}
	return fn.String()
}

func scanVectorDigest(conn *sqlite3.Conn, model string, dim uint32) (vectorDigest, int64, error) {
	stmt, _, err := conn.Prepare(
		`SELECT doc_id, object_kind, repository_id, worktree_id, task_id, scale_f32, vec_sq8
		 FROM search_vectors
		 WHERE model = ? AND dimension = ?`,
	)
	if err != nil {
		return vectorDigest{}, 0, fmt.Errorf("vector: prepare digest search_vectors: %w", err)
	}
	defer stmt.Close()
	stmt.BindText(1, model)
	stmt.BindInt64(2, int64(dim))

	var d vectorDigest
	var n int64
	dimInt := int(dim)
	for stmt.Step() {
		docID := stmt.ColumnText(0)
		objectKind := stmt.ColumnText(1)
		repoID := stmt.ColumnText(2)
		wtID := stmt.ColumnText(3)
		taskID := stmt.ColumnText(4)
		scale64 := stmt.ColumnFloat(5)
		rawVec := stmt.ColumnRawBlob(6)
		if len(rawVec) != dimInt {
			return vectorDigest{}, 0, fmt.Errorf("%w: doc_id=%q vec_sq8 len=%d want=%d", ErrCorruptVector, docID, len(rawVec), dimInt)
		}
		z1, z2 := rowDigest(docID, objectKind, repoID, wtID, taskID, float32(scale64), rawVec)
		d.sum1 += z1
		d.sum2 += z2
		n++
	}
	if err := stmt.Err(); err != nil {
		return vectorDigest{}, 0, fmt.Errorf("vector: step digest search_vectors: %w", err)
	}
	return d, n, nil
}

// probeLiveSnapshot verifies whether a pinned TXN_READ snapshot still matches
// the current committed database tip using a short-lived OPEN_READONLY conn
// that is unconditionally closed before returning.
func probeLiveSnapshot(
	ctx context.Context,
	dbPath string,
	model string,
	dim uint32,
	snap arenaSnapshot,
	needContentCheck bool,
) (probeResult, error) {
	if ctx != nil {
		if err := ctx.Err(); err != nil {
			return probeResult{}, err
		}
	}
	probe, openErr := sqlite3.OpenFlags(dbPath, sqlite3.OPEN_READONLY|sqlite3.OPEN_NOFOLLOW)
	if openErr != nil {
		if ctx != nil && ctx.Err() != nil {
			return probeResult{}, ctx.Err()
		}
		// Fail safe: treat snapshot as unverified so caller still gets local
		// results without risking clobbering the shared arena.
		return probeResult{}, nil
	}
	defer func() {
		probe.SetInterrupt(context.Background())
		_ = probe.Close()
	}()

	if err := probe.Exec(`PRAGMA query_only = ON; PRAGMA busy_timeout = 2000;`); err != nil {
		if ctx != nil && ctx.Err() != nil {
			return probeResult{}, ctx.Err()
		}
		return probeResult{}, nil
	}

	restore, err := withInterrupt(ctx, probe)
	if err != nil {
		return probeResult{}, err
	}

	tx := probe.Begin()
	var txErr error
	defer func() {
		restore()
		tx.End(&txErr)
	}()

	meta, err := readStoreMeta(probe)
	if err != nil {
		txErr = err
		if ctx != nil && ctx.Err() != nil {
			return probeResult{}, ctx.Err()
		}
		return probeResult{}, nil
	}
	res := probeResult{hasMeta: true, meta: meta}
	if meta != snap.meta {
		return res, nil
	}
	if !snap.metaMatched {
		res.fresh = true
		return res, nil
	}

	liveCount, err := countVectors(probe, model, dim)
	if err != nil {
		txErr = err
		if ctx != nil && ctx.Err() != nil {
			return probeResult{}, ctx.Err()
		}
		return res, nil
	}
	res.hasCount = true
	res.count = liveCount

	snapCount := int64(0)
	if snap.slab != nil {
		snapCount = int64(snap.slab.count())
	}
	if liveCount != snapCount {
		return res, nil
	}
	if liveCount == 0 {
		res.fresh = true
		return res, nil
	}
	if needContentCheck {
		digest, scanN, err := scanVectorDigest(probe, model, dim)
		if err != nil {
			txErr = err
			if ctx != nil && ctx.Err() != nil {
				return probeResult{}, ctx.Err()
			}
			return res, nil
		}
		if scanN != snapCount || digest != snap.digest {
			return res, nil
		}
	}
	res.fresh = true
	return res, nil
}

// loadArena hydrates a contiguous SQ8 arena from search_vectors for (model, dim).
// Returns a nil slab when zero matching rows exist (or store_meta mismatches)
// so idle/empty corpora hold 0 B RAM.
// When conn is in autocommit mode, wraps store_meta, PRAGMA data_version,
// COUNT(*), and SELECT inside a single read-only snapshot transaction so the
// recorded dataVersion/totalChanges watermark corresponds to the exact SQLite
// WAL snapshot that the arena was loaded from (never a post-commit watermark).
func loadArena(
	ctx context.Context,
	conn *sqlite3.Conn,
	model string,
	dim uint32,
	afterReadHook func(),
) (arenaSnapshot, error) {
	restore, err := withInterrupt(ctx, conn)
	if err != nil {
		return arenaSnapshot{}, err
	}

	var endTx func(*error)
	if conn.GetAutocommit() {
		tx := conn.Begin()
		endTx = tx.End
	}
	var retErr error
	defer func() {
		// Restore interrupt before ending the read transaction so a cancelled
		// context never aborts ROLLBACK/COMMIT cleanup.
		restore()
		if endTx != nil {
			endTx(&retErr)
		}
	}()

	// First SELECT binds SQLite's WAL read snapshot for this transaction.
	meta, err := readStoreMeta(conn)
	if err != nil {
		retErr = err
		return arenaSnapshot{}, err
	}

	// Capture data_version + TotalChanges INSIDE the active read snapshot tx
	// (after readStoreMeta pinned the WAL read mark) so concurrent commits that
	// land during SELECT never contaminate this snapshot's watermark.
	snapDV, err := readDataVersion(conn)
	if err != nil {
		retErr = err
		return arenaSnapshot{}, err
	}
	snapChanges := conn.TotalChanges()

	if meta.model != model || meta.dim == 0 || meta.dim != dim {
		return arenaSnapshot{
			meta:         meta,
			metaMatched:  false,
			dataVersion:  snapDV,
			totalChanges: snapChanges,
		}, nil
	}

	n64, err := countVectors(conn, model, dim)
	if err != nil {
		retErr = err
		return arenaSnapshot{}, err
	}
	if n64 == 0 {
		if afterReadHook != nil {
			afterReadHook()
		}
		return arenaSnapshot{
			meta:         meta,
			metaMatched:  true,
			dataVersion:  snapDV,
			totalChanges: snapChanges,
		}, nil
	}

	dimInt := int(dim)
	a := newArena(model, dimInt, int(n64), meta.objDelGen, meta.scopePurgeGen)

	stmt, _, err := conn.Prepare(
		`SELECT doc_id, object_kind, repository_id, worktree_id, task_id, scale_f32, vec_sq8
		 FROM search_vectors
		 WHERE model = ? AND dimension = ?`,
	)
	if err != nil {
		retErr = fmt.Errorf("vector: prepare load search_vectors: %w", err)
		return arenaSnapshot{}, retErr
	}
	defer stmt.Close()

	stmt.BindText(1, model)
	stmt.BindInt64(2, int64(dim))

	var digest vectorDigest
	for stmt.Step() {
		docID := stmt.ColumnText(0)
		objectKind := stmt.ColumnText(1)
		repoID := stmt.ColumnText(2)
		wtID := stmt.ColumnText(3)
		taskID := stmt.ColumnText(4)
		scale64 := stmt.ColumnFloat(5)
		if scale64 <= 0 || math.IsNaN(scale64) || math.IsInf(scale64, 0) {
			retErr = fmt.Errorf("%w: doc_id=%q invalid scale_f32=%v", ErrCorruptVector, docID, scale64)
			return arenaSnapshot{}, retErr
		}
		rawVec := stmt.ColumnRawBlob(6)
		if len(rawVec) != dimInt {
			retErr = fmt.Errorf("%w: doc_id=%q vec_sq8 len=%d want=%d", ErrCorruptVector, docID, len(rawVec), dimInt)
			return arenaSnapshot{}, retErr
		}
		scale32 := float32(scale64)
		z1, z2 := rowDigest(docID, objectKind, repoID, wtID, taskID, scale32, rawVec)
		digest.sum1 += z1
		digest.sum2 += z2
		a.appendRaw(docID, objectKind, repoID, wtID, taskID, scale32, rawVec)
	}
	if err := stmt.Err(); err != nil {
		retErr = fmt.Errorf("vector: step load search_vectors: %w", err)
		return arenaSnapshot{}, retErr
	}
	if afterReadHook != nil {
		afterReadHook()
	}
	if a.count() == 0 {
		return arenaSnapshot{
			meta:         meta,
			metaMatched:  true,
			dataVersion:  snapDV,
			totalChanges: snapChanges,
		}, nil
	}
	return arenaSnapshot{
		slab:         a,
		meta:         meta,
		metaMatched:  true,
		dataVersion:  snapDV,
		totalChanges: snapChanges,
		digest:       digest,
	}, nil
}

// runAtomic wraps fn in BEGIN IMMEDIATE when conn is in autocommit mode, or a
// SAVEPOINT when conn already has an active outer transaction.
func runAtomic(conn *sqlite3.Conn, fn func() error) (wasAutocommit bool, err error) {
	if conn.GetAutocommit() {
		tx, err := conn.BeginImmediate()
		if err != nil {
			return true, fmt.Errorf("vector: begin immediate: %w", err)
		}
		defer tx.End(&err)
		if err = fn(); err != nil {
			return true, err
		}
		return true, nil
	}
	sp := conn.Savepoint()
	defer sp.Release(&err)
	if err = fn(); err != nil {
		return false, err
	}
	return false, nil
}

func upsertSQLite(
	ctx context.Context,
	conn *sqlite3.Conn,
	model string,
	dim uint32,
	prepared []preparedEntry,
	nowUS int64,
) (wasAutocommit bool, drifted bool, metaAfter storeMetaVector, err error) {
	restore, err := withInterrupt(ctx, conn)
	if err != nil {
		return false, false, storeMetaVector{}, err
	}
	defer restore()

	wasAutocommit, err = runAtomic(conn, func() error {
		meta, err := readStoreMeta(conn)
		if err != nil {
			return err
		}
		if meta.model != model || meta.dim != dim {
			drifted = true
			if err := conn.Exec(`DELETE FROM search_vectors`); err != nil {
				return fmt.Errorf("vector: clear search_vectors on model/dim drift: %w", err)
			}
			upd, _, err := conn.Prepare(
				`UPDATE store_meta SET vector_model = ?, vector_dimension = ? WHERE id = 1`,
			)
			if err != nil {
				return fmt.Errorf("vector: prepare update store_meta: %w", err)
			}
			upd.BindText(1, model)
			upd.BindInt64(2, int64(dim))
			uErr := upd.Exec()
			upd.Close()
			if uErr != nil {
				return fmt.Errorf("vector: update store_meta: %w", uErr)
			}
			meta.model = model
			meta.dim = dim
		}
		metaAfter = meta

		if len(prepared) == 0 {
			return nil
		}

		stmt, _, err := conn.Prepare(
			`INSERT INTO search_vectors (
				doc_id, model, dimension, content_hash,
				object_kind, repository_id, worktree_id, task_id,
				scale_f32, vec_sq8, updated_at_us
			) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
			ON CONFLICT(doc_id) DO UPDATE SET
				model         = excluded.model,
				dimension     = excluded.dimension,
				content_hash  = excluded.content_hash,
				object_kind   = excluded.object_kind,
				repository_id = excluded.repository_id,
				worktree_id   = excluded.worktree_id,
				task_id       = excluded.task_id,
				scale_f32     = excluded.scale_f32,
				vec_sq8       = excluded.vec_sq8,
				updated_at_us = excluded.updated_at_us`,
		)
		if err != nil {
			return fmt.Errorf("vector: prepare upsert search_vectors: %w", err)
		}
		defer stmt.Close()

		for i := range prepared {
			e := &prepared[i]
			stmt.BindText(1, e.docID)
			stmt.BindText(2, model)
			stmt.BindInt64(3, int64(dim))
			stmt.BindText(4, e.contentHash)
			stmt.BindText(5, e.objectKind)
			stmt.BindText(6, e.repoID)
			stmt.BindText(7, e.wtID)
			stmt.BindText(8, e.taskID)
			stmt.BindFloat(9, float64(e.scale))
			stmt.BindBlob(10, int8SliceAsBytes(e.vecSQ8))
			stmt.BindInt64(11, nowUS)

			if err := stmt.Exec(); err != nil {
				return fmt.Errorf("vector: upsert doc_id=%q: %w", e.docID, err)
			}
			if err := stmt.Reset(); err != nil {
				return fmt.Errorf("vector: reset upsert stmt: %w", err)
			}
		}
		return nil
	})
	return wasAutocommit, drifted, metaAfter, err
}

func deleteSQLite(ctx context.Context, conn *sqlite3.Conn, docIDs []string) (wasAutocommit bool, seqCounter int64, err error) {
	restore, err := withInterrupt(ctx, conn)
	if err != nil {
		return false, 0, err
	}
	defer restore()

	wasAutocommit, err = runAtomic(conn, func() error {
		for start := 0; start < len(docIDs); start += sqlBatchChunkSize {
			end := start + sqlBatchChunkSize
			if end > len(docIDs) {
				end = len(docIDs)
			}
			chunk := docIDs[start:end]
			sql := "DELETE FROM search_vectors WHERE doc_id IN (" + placeholders(len(chunk)) + ")"
			stmt, _, err := conn.Prepare(sql)
			if err != nil {
				return fmt.Errorf("vector: prepare delete search_vectors: %w", err)
			}
			for i, id := range chunk {
				stmt.BindText(i+1, id)
			}
			execErr := stmt.Exec()
			stmt.Close()
			if execErr != nil {
				return fmt.Errorf("vector: delete search_vectors: %w", execErr)
			}
		}
		if meta, mErr := readStoreMeta(conn); mErr == nil {
			seqCounter = meta.seqCounter
		}
		return nil
	})
	return wasAutocommit, seqCounter, err
}

func existingHashesSQLite(
	ctx context.Context,
	conn *sqlite3.Conn,
	model string,
	dim uint32,
	docIDs []string,
) (map[string]string, error) {
	restore, err := withInterrupt(ctx, conn)
	if err != nil {
		return nil, err
	}
	defer restore()

	out := make(map[string]string)
	meta, err := readStoreMeta(conn)
	if err != nil {
		return nil, err
	}
	if meta.model != model || meta.dim != dim {
		return out, nil
	}

	for start := 0; start < len(docIDs); start += sqlBatchChunkSize {
		end := start + sqlBatchChunkSize
		if end > len(docIDs) {
			end = len(docIDs)
		}
		chunk := docIDs[start:end]
		sql := "SELECT doc_id, content_hash FROM search_vectors WHERE model = ? AND dimension = ? AND doc_id IN (" +
			placeholders(len(chunk)) + ")"
		stmt, _, err := conn.Prepare(sql)
		if err != nil {
			return nil, fmt.Errorf("vector: prepare existing_hashes: %w", err)
		}
		stmt.BindText(1, model)
		stmt.BindInt64(2, int64(dim))
		for i, id := range chunk {
			stmt.BindText(i+3, id)
		}
		for stmt.Step() {
			out[stmt.ColumnText(0)] = stmt.ColumnText(1)
		}
		stepErr := stmt.Err()
		stmt.Close()
		if stepErr != nil {
			return nil, fmt.Errorf("vector: step existing_hashes: %w", stepErr)
		}
	}
	return out, nil
}

func placeholders(n int) string {
	if n <= 0 {
		return ""
	}
	var b strings.Builder
	b.Grow(n*2 - 1)
	b.WriteByte('?')
	for i := 1; i < n; i++ {
		b.WriteString(",?")
	}
	return b.String()
}
