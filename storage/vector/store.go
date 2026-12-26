package vector

import (
	"context"
	"errors"
	"fmt"
	"math"

	"github.com/ncruces/go-sqlite3"

	"evertrace/storage/sqlite"
)

const sqlBatchChunkSize = 256

type preparedEntry struct {
	entry  *UpsertEntry
	scale  float32
	vecSQ8 []int8
}

func withInterrupt(ctx context.Context, conn *sqlite3.Conn) (func(), error) {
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

func readStoreMeta(conn *sqlite3.Conn) (arenaKey, error) {
	key, err := sqlite.QueryOne(conn,
		`SELECT vector_model, vector_dimension, seq_counter, object_deletion_generation, scope_purge_generation
		 FROM store_meta WHERE id = 1`,
		func(stmt *sqlite3.Stmt) (arenaKey, error) {
			dim64 := stmt.ColumnInt64(1)
			if dim64 < 0 || dim64 > math.MaxUint32 {
				return arenaKey{}, fmt.Errorf("%w: invalid store_meta.vector_dimension=%d", ErrCorruptVector, dim64)
			}
			return arenaKey{
				model:         stmt.ColumnText(0),
				dim:           uint32(dim64),
				seqCounter:    stmt.ColumnInt64(2),
				objDelGen:     stmt.ColumnInt64(3),
				scopePurgeGen: stmt.ColumnInt64(4),
			}, nil
		},
	)
	if errors.Is(err, sqlite.ErrNotFound) {
		return arenaKey{}, ErrStoreMetaMissing
	}
	if err != nil {
		return arenaKey{}, fmt.Errorf("vector: read store_meta: %w", err)
	}
	return key, nil
}

func loadArena(ctx context.Context, conn *sqlite3.Conn, model string, dim uint32) (slab *arena, key arenaKey, metaMatched bool, err error) {
	restore, err := withInterrupt(ctx, conn)
	if err != nil {
		return nil, arenaKey{}, false, err
	}

	var endTx func(*error)
	if conn.GetAutocommit() {
		tx := conn.Begin()
		endTx = tx.End
	}
	defer func() {
		restore()
		if endTx != nil {
			endTx(&err)
		}
	}()

	key, err = readStoreMeta(conn)
	if err != nil {
		return nil, arenaKey{}, false, err
	}
	if key.model != model || key.dim == 0 || key.dim != dim {
		return nil, key, false, nil
	}

	n64, err := sqlite.QuerySingleInt64(conn,
		`SELECT COUNT(*) FROM search_vectors WHERE model = ? AND dimension = ?`,
		model, int64(dim),
	)
	if err != nil {
		return nil, arenaKey{}, false, fmt.Errorf("vector: count search_vectors: %w", err)
	}
	if n64 == 0 {
		return nil, key, true, nil
	}

	a := newArena(key, int(n64))
	dimInt := int(dim)
	err = sqlite.ForEach(conn,
		`SELECT doc_id, object_kind, repository_id, worktree_id, task_id, scale_f32, vec_sq8
		 FROM search_vectors WHERE model = ? AND dimension = ?`,
		func(stmt *sqlite3.Stmt) error {
			docID := stmt.ColumnText(0)
			scale64 := stmt.ColumnFloat(5)
			if scale64 <= 0 || math.IsNaN(scale64) || math.IsInf(scale64, 0) {
				return fmt.Errorf("%w: doc_id=%q invalid scale_f32=%v", ErrCorruptVector, docID, scale64)
			}
			rawVec := stmt.ColumnRawBlob(6)
			if len(rawVec) != dimInt {
				return fmt.Errorf("%w: doc_id=%q vec_sq8 len=%d want=%d", ErrCorruptVector, docID, len(rawVec), dimInt)
			}
			a.appendRaw(docID, stmt.ColumnText(1), stmt.ColumnText(2), stmt.ColumnText(3), stmt.ColumnText(4), float32(scale64), rawVec)
			return nil
		},
		model, int64(dim),
	)
	if err != nil {
		return nil, arenaKey{}, false, fmt.Errorf("vector: load search_vectors: %w", err)
	}
	if len(a.docs) == 0 {
		return nil, key, true, nil
	}
	return a, key, true, nil
}

func runAtomic(conn *sqlite3.Conn, fn func() error) (wasAutocommit bool, err error) {
	if conn.GetAutocommit() {
		tx, err := conn.BeginImmediate()
		if err != nil {
			return true, fmt.Errorf("vector: begin immediate: %w", err)
		}
		defer tx.End(&err)
		return true, fn()
	}
	sp := conn.Savepoint()
	defer sp.Release(&err)
	return false, fn()
}

func upsertSQLite(
	ctx context.Context, conn *sqlite3.Conn, model string, dim uint32, prepared []preparedEntry, nowUS int64,
) (bool, error) {
	restore, err := withInterrupt(ctx, conn)
	if err != nil {
		return false, err
	}
	defer restore()

	return runAtomic(conn, func() error {
		meta, err := readStoreMeta(conn)
		if err != nil {
			return err
		}
		if meta.model != model || meta.dim != dim {
			if err := conn.Exec(`DELETE FROM search_vectors`); err != nil {
				return fmt.Errorf("vector: clear search_vectors on model/dim drift: %w", err)
			}
			if err := sqlite.Exec(conn,
				`UPDATE store_meta SET vector_model = ?, vector_dimension = ? WHERE id = 1`,
				model, int64(dim),
			); err != nil {
				return fmt.Errorf("vector: update store_meta: %w", err)
			}
		}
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
			p := &prepared[i]
			e := p.entry
			if err := sqlite.BindArgs(stmt,
				e.DocID, model, int64(dim), e.ContentHash,
				e.ObjectKind, e.RepoID, e.WtID, e.TaskID,
				float64(p.scale), int8SliceAsBytes(p.vecSQ8), nowUS,
			); err != nil {
				return fmt.Errorf("vector: bind doc_id=%q: %w", e.DocID, err)
			}
			if err := stmt.Exec(); err != nil {
				return fmt.Errorf("vector: upsert doc_id=%q: %w", e.DocID, err)
			}
			if err := stmt.Reset(); err != nil {
				return fmt.Errorf("vector: reset upsert stmt: %w", err)
			}
		}
		return nil
	})
}

func existingHashesSQLite(ctx context.Context, conn *sqlite3.Conn, model string, dim uint32, docIDs []string) (map[string]string, error) {
	restore, err := withInterrupt(ctx, conn)
	if err != nil {
		return nil, err
	}
	defer restore()

	out := make(map[string]string)
	meta, err := readStoreMeta(conn)
	if err != nil || meta.model != model || meta.dim != dim {
		return out, err
	}

	for start := 0; start < len(docIDs); start += sqlBatchChunkSize {
		chunk := docIDs[start:min(start+sqlBatchChunkSize, len(docIDs))]
		args := make([]any, 0, len(chunk)+2)
		args = append(args, model, int64(dim))
		for _, id := range chunk {
			args = append(args, id)
		}
		query := "SELECT doc_id, content_hash FROM search_vectors WHERE model = ? AND dimension = ? AND doc_id IN (" +
			sqlite.Placeholders(len(chunk)) + ")"
		if err := sqlite.ForEach(conn, query, func(stmt *sqlite3.Stmt) error {
			out[stmt.ColumnText(0)] = stmt.ColumnText(1)
			return nil
		}, args...); err != nil {
			return nil, fmt.Errorf("vector: existing_hashes: %w", err)
		}
	}
	return out, nil
}
