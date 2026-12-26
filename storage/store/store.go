package store

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"time"

	"evertrace/storage/sqlite"
	"evertrace/storage/vector"
	"github.com/ncruces/go-sqlite3"
)

const (
	storeSubdirName = "store"
	dbFileName      = "evertrace.sqlite"
)

type Option func(*storeConfig)

type storeConfig struct {
	vectorIndex *vector.SQ8Index
	clock       func() time.Time
}

func WithVectorIndex(idx *vector.SQ8Index) Option {
	return func(c *storeConfig) {
		c.vectorIndex = idx
	}
}

func WithClock(fn func() time.Time) Option {
	return func(c *storeConfig) {
		if fn != nil {
			c.clock = fn
		}
	}
}

type Reader interface {
	Conn() *sqlite3.Conn
	Context() context.Context
	readTx() *ReadTx
}

type ReadTx struct {
	ctx   context.Context
	conn  *sqlite3.Conn
	store *Store
}

func (r *ReadTx) Conn() *sqlite3.Conn { return r.conn }

func (r *ReadTx) Context() context.Context { return r.ctx }

func (r *ReadTx) readTx() *ReadTx { return r }

type Tx struct {
	*ReadTx
	seq               int64
	invalidateVectors bool
}

func (tx *Tx) Seq() int64 { return tx.seq }

func (tx *Tx) MarkVectorsDirty() { tx.invalidateVectors = true }

type Store struct {
	dataDir     string
	storeDir    string
	dbPath      string
	lock        *SiblingWriterLock
	clock       func() time.Time
	vectorIndex *vector.SQ8Index

	fence      sync.RWMutex
	writerMu   sync.Mutex
	writer     *sqlite3.Conn
	closed     atomic.Bool
	writeEpoch atomic.Uint64
	roPool     *sqlite.PooledRO
}

func Open(dataDir string, opts ...Option) (*Store, error) {
	return OpenWriter(dataDir, opts...)
}

func OpenWriter(dataDir string, opts ...Option) (*Store, error) {
	ensureFTS5Registered()

	cfg := storeConfig{clock: time.Now}
	for _, opt := range opts {
		if opt != nil {
			opt(&cfg)
		}
	}

	lock, err := AcquireSiblingWriterLock(dataDir)
	if err != nil {
		return nil, err
	}

	s := &Store{
		dataDir:     lock.DataDir(),
		storeDir:    filepath.Join(lock.DataDir(), storeSubdirName),
		dbPath:      filepath.Join(lock.DataDir(), storeSubdirName, dbFileName),
		lock:        lock,
		clock:       cfg.clock,
		vectorIndex: cfg.vectorIndex,
	}

	roPool, err := sqlite.NewPooledRO(s.dbPath, sqlite.ROPoolConfig{
		Capacity:      DefaultReaderPoolCap,
		BusyTimeoutMs: ReaderBusyTimeoutMs,
		OnOpen:        applyReaderPragmas,
		Epoch:         s.writeEpoch.Load,
		PinReadTx:     true,
		SkipPathCheck: true,
	})
	if err != nil {
		_ = lock.Close()
		return nil, err
	}
	s.roPool = roPool

	if err := s.openWriterConnLocked(); err != nil {
		_ = roPool.Close()
		_ = lock.Close()
		return nil, err
	}
	return s, nil
}

func (s *Store) DataDir() string { return s.dataDir }

func (s *Store) DBPath() string { return s.dbPath }

func (s *Store) nowUS() int64 { return s.clock().UnixMicro() }

func (s *Store) openWriterConnLocked() error {
	if err := os.MkdirAll(s.storeDir, 0o700); err != nil {
		return fmt.Errorf("store: mkdir store dir: %w", err)
	}
	_ = os.Chmod(s.storeDir, 0o700)

	if fi, err := os.Lstat(s.dbPath); err == nil {
		if !fi.Mode().IsRegular() {
			return fmt.Errorf("%w: db file is not a regular file", ErrUnsafePath)
		}
	} else if errors.Is(err, os.ErrNotExist) {
		f, cErr := os.OpenFile(s.dbPath, os.O_RDWR|os.O_CREATE|os.O_EXCL, 0o600)
		if cErr != nil {
			return fmt.Errorf("store: pre-create db file: %w", cErr)
		}
		_ = f.Close()
	} else {
		return fmt.Errorf("%w: stat db file: %v", ErrUnsafePath, err)
	}

	writerURI := (&url.URL{
		Scheme:   "file",
		Path:     s.dbPath,
		RawQuery: fmt.Sprintf("_pragma=busy_timeout(%d)", WriterBusyTimeoutMs),
	}).String()
	conn, err := sqlite3.OpenFlags(writerURI, sqlite3.OPEN_READWRITE|sqlite3.OPEN_URI|sqlite3.OPEN_NOFOLLOW)
	if err != nil {
		return fmt.Errorf("%w: open writer sqlite: %v", ErrUnsafePath, err)
	}

	if err := applyWriterPragmas(conn); err != nil {
		_ = conn.Close()
		return err
	}
	if err := initOrValidateSchema(conn); err != nil {
		_ = conn.Close()
		return err
	}

	s.writer = conn
	s.writeEpoch.Add(1)
	return nil
}

func (s *Store) runWriterMaintenance(ctx context.Context, needFence bool, fn func(context.Context) error) error {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if s.closed.Load() {
		return ErrStoreClosed
	}
	if needFence {
		s.fence.Lock()
		defer s.fence.Unlock()
	}
	s.writerMu.Lock()
	defer s.writerMu.Unlock()

	if err := ctx.Err(); err != nil {
		return err
	}
	if s.closed.Load() || s.writer == nil {
		return ErrStoreClosed
	}
	return fn(ctx)
}

func (s *Store) WithWriteTx(ctx context.Context, fn func(tx *Tx) error) error {
	return s.runWriterMaintenance(ctx, false, func(ctx context.Context) error {
		oldCtx := s.writer.SetInterrupt(ctx)
		defer func() {
			if s.writer != nil {
				s.writer.SetInterrupt(context.Background())
				if !s.writer.GetAutocommit() {
					_ = s.writer.Exec(`ROLLBACK`)
				}
				s.writer.SetInterrupt(oldCtx)
			}
		}()

		if err := s.writer.Exec(`BEGIN IMMEDIATE`); err != nil {
			s.writer.SetInterrupt(context.Background())
			if !s.writer.GetAutocommit() {
				_ = s.writer.Exec(`ROLLBACK`)
			}
			if errors.Is(err, sqlite3.INTERRUPT) && ctx.Err() != nil {
				return fmt.Errorf("store: begin immediate: %w (%w)", ctx.Err(), err)
			}
			return fmt.Errorf("store: begin immediate: %w", err)
		}

		seq, err := bumpSeqCounter(s.writer)
		if err != nil {
			s.writer.SetInterrupt(context.Background())
			if !s.writer.GetAutocommit() {
				_ = s.writer.Exec(`ROLLBACK`)
			}
			if errors.Is(err, sqlite3.INTERRUPT) && ctx.Err() != nil {
				return fmt.Errorf("store: bump seq: %w (%w)", ctx.Err(), err)
			}
			return err
		}

		tx := &Tx{
			ReadTx: &ReadTx{ctx: ctx, conn: s.writer, store: s},
			seq:    seq,
		}
		if fnErr := fn(tx); fnErr != nil {
			s.writer.SetInterrupt(context.Background())
			if !s.writer.GetAutocommit() {
				_ = s.writer.Exec(`ROLLBACK`)
			}
			if errors.Is(fnErr, sqlite3.INTERRUPT) && ctx.Err() != nil {
				return fmt.Errorf("%w (%w)", ctx.Err(), fnErr)
			}
			return fnErr
		}

		s.writer.SetInterrupt(context.Background())
		if err := s.writer.Exec(`COMMIT`); err != nil {
			if !s.writer.GetAutocommit() {
				_ = s.writer.Exec(`ROLLBACK`)
			}
			return fmt.Errorf("store: commit: %w", err)
		}
		s.writeEpoch.Add(1)

		if s.vectorIndex != nil {
			if tx.invalidateVectors {
				s.vectorIndex.InvalidateSeq(tx.seq)
			} else {
				s.vectorIndex.ObserveSeq(tx.seq)
			}
		}
		return nil
	})
}

func bumpStoreMetaCounter(conn *sqlite3.Conn, col string) (int64, error) {
	switch col {
	case "seq_counter", "object_deletion_generation", "scope_purge_generation":
	default:
		return 0, fmt.Errorf("%w: unsupported store_meta counter %q", ErrInvalidInput, col)
	}
	v, err := sqlite.QuerySingleInt64(conn, `UPDATE store_meta SET `+col+` = `+col+` + 1 WHERE id = 1 RETURNING `+col)
	if err != nil {
		if errors.Is(err, sqlite.ErrNotFound) {
			return 0, fmt.Errorf("%w: store_meta singleton missing", ErrStoreCorrupt)
		}
		return 0, fmt.Errorf("store: bump %s: %w", col, err)
	}
	return v, nil
}

func bumpSeqCounter(conn *sqlite3.Conn) (int64, error) {
	return bumpStoreMetaCounter(conn, "seq_counter")
}

func (s *Store) WithReadTx(ctx context.Context, fn func(rx *ReadTx) error) error {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if s.closed.Load() {
		return ErrStoreClosed
	}

	s.fence.RLock()
	defer s.fence.RUnlock()

	if err := ctx.Err(); err != nil {
		return err
	}
	if s.closed.Load() {
		return ErrStoreClosed
	}

	return s.roPool.WithConn(ctx, func(conn *sqlite3.Conn) error {
		return fn(&ReadTx{ctx: ctx, conn: conn, store: s})
	})
}

func (s *Store) Close() error {
	if !s.closed.CompareAndSwap(false, true) {
		return nil
	}

	s.fence.Lock()
	s.writerMu.Lock()

	var firstErr error
	if s.roPool != nil {
		if err := s.roPool.Close(); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	if s.writer != nil {
		if err := s.writer.Close(); err != nil && firstErr == nil {
			firstErr = err
		}
		s.writer = nil
	}

	s.writerMu.Unlock()
	s.fence.Unlock()

	if s.lock != nil {
		if err := s.lock.Close(); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	return firstErr
}
