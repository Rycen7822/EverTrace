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

	"evertrace/internal/vector"
	"github.com/ncruces/go-sqlite3"
	"golang.org/x/sys/unix"
)

const (
	storeSubdirName = "store"
	dbFileName      = "evertrace.sqlite"
)

// Option configures Store creation.
type Option func(*storeConfig)

type storeConfig struct {
	readerPoolCap int
	vectorIndex   *vector.SQ8Index
	clock         func() time.Time
}

// WithReaderPoolCapacity sets the bounded read-only SQLite connection pool size (default 4).
func WithReaderPoolCapacity(cap int) Option {
	return func(c *storeConfig) {
		if cap > 0 {
			c.readerPoolCap = cap
		}
	}
}

// WithVectorIndex attaches a shared lazy SQ8 vector index so destructive
// operations (DeleteSearchDoc, ForgetObject, PurgeRepository) keep the arena synced.
func WithVectorIndex(idx *vector.SQ8Index) Option {
	return func(c *storeConfig) {
		c.vectorIndex = idx
	}
}

// WithClock overrides the wall clock used for default timestamps.
func WithClock(fn func() time.Time) Option {
	return func(c *storeConfig) {
		if fn != nil {
			c.clock = fn
		}
	}
}

// Reader is the read-only handle interface satisfied by both *ReadTx and *Tx.
type Reader interface {
	Conn() *sqlite3.Conn
	Context() context.Context
	readTx() *ReadTx
}

// ReadTx executes read-only queries against a validated RO connection (or the
// writer connection when embedded inside *Tx).
type ReadTx struct {
	ctx   context.Context
	conn  *sqlite3.Conn
	store *Store
}

// Conn returns the underlying direct ncruces/go-sqlite3 connection.
func (r *ReadTx) Conn() *sqlite3.Conn { return r.conn }

// Context returns the context bound to this transaction.
func (r *ReadTx) Context() context.Context { return r.ctx }

func (r *ReadTx) readTx() *ReadTx { return r }

// Tx is a serialized single-writer SQLite transaction (BEGIN IMMEDIATE) with a
// monotonically increasing transaction sequence allocated from store_meta.seq_counter.
type Tx struct {
	*ReadTx
	seq               int64
	invalidateVectors bool
}

// Seq returns the monotonic transaction sequence allocated for this write transaction.
func (tx *Tx) Seq() int64 { return tx.seq }

// MarkVectorsDirty schedules an invalidation of any attached vector.SQ8Index upon commit.
func (tx *Tx) MarkVectorsDirty() { tx.invalidateVectors = true }

// PinnedReadLease holds fence.RLock() and a dedicated read-only connection
// pinned to a single WAL read snapshot WITHOUT consuming a readerPool permit,
// preventing pool starvation during multi-step pinned search snapshots while
// still blocking QuiesceForBackup.
type PinnedReadLease struct {
	store    *Store
	mu       sync.Mutex
	conn     *sqlite3.Conn
	released atomic.Bool
}

// Conn returns the dedicated read-only SQLite connection for this lease.
func (p *PinnedReadLease) Conn() *sqlite3.Conn {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.conn
}

// ReadTx returns a *ReadTx bound to ctx on this pinned lease's connection.
// The caller must invoke the returned restore func when the read finishes;
// restore only resets the interrupt context and preserves the lease's pinned
// WAL read transaction until Release is called.
func (p *PinnedReadLease) ReadTx(ctx context.Context) (*ReadTx, func(), error) {
	if p.released.Load() {
		return nil, nil, ErrStoreClosed
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return nil, nil, err
	}
	p.mu.Lock()
	if p.released.Load() || p.conn == nil {
		p.mu.Unlock()
		return nil, nil, ErrStoreClosed
	}
	conn := p.conn
	old := conn.SetInterrupt(ctx)
	p.mu.Unlock()

	rx := &ReadTx{ctx: ctx, conn: conn, store: p.store}
	var restored atomic.Bool
	restore := func() {
		if !restored.CompareAndSwap(false, true) {
			return
		}
		p.mu.Lock()
		if p.conn != nil {
			p.conn.SetInterrupt(old)
		}
		p.mu.Unlock()
	}
	return rx, restore, nil
}

// Release rolls back the pinned WAL read transaction, closes the dedicated
// RO connection, and releases fence.RLock().
func (p *PinnedReadLease) Release() error {
	if !p.released.CompareAndSwap(false, true) {
		return nil
	}
	p.mu.Lock()
	err := rollbackAndCloseReader(p.conn)
	p.conn = nil
	p.mu.Unlock()
	p.store.fence.RUnlock()
	return err
}

type pooledReader struct {
	conn       *sqlite3.Conn
	dataVer    int64
	writeEpoch uint64
}

// Store is the single-writer, bounded-reader EverTrace v2 storage engine backed
// directly by ncruces/go-sqlite3 (zero database/sql pool, zero CGO).
type Store struct {
	dataDir     string
	storeDir    string
	dbPath      string
	lock        *SiblingWriterLock
	clock       func() time.Time
	vectorIndex *vector.SQ8Index

	// Lock ordering invariant (strictly acyclic):
	//   1. fence (RLock for readers & pinned leases; Lock for Quiesce/Compact/Close)
	//   2. writerMu (for writer connection mutations & Quiesce/Compact/Close)
	//   3. readerSem (pool permit acquired ONLY after fence.RLock)
	//   4. readerMu (guards idleReaders slice)
	fence             sync.RWMutex
	writerMu          sync.Mutex
	writer            *sqlite3.Conn
	dataVer           int64
	sidecarsTightened bool
	poisoned          atomic.Bool
	closed            atomic.Bool
	quiesced          atomic.Bool
	writeEpoch        atomic.Uint64

	readerSem   chan struct{}
	readerMu    sync.Mutex
	idleReaders []pooledReader
}

// Open opens or initializes the single-writer EverTrace v2 store at dataDir.
func Open(dataDir string, opts ...Option) (*Store, error) {
	return OpenWriter(dataDir, opts...)
}

// OpenWriter opens or initializes the single-writer EverTrace v2 store at dataDir.
func OpenWriter(dataDir string, opts ...Option) (*Store, error) {
	ensureFTS5Registered()

	cfg := storeConfig{
		readerPoolCap: DefaultReaderPoolCap,
		clock:         time.Now,
	}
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
		readerSem:   make(chan struct{}, cfg.readerPoolCap),
		idleReaders: make([]pooledReader, 0, cfg.readerPoolCap),
	}

	if err := s.openWriterConnLocked(); err != nil {
		_ = lock.Close()
		return nil, err
	}
	return s, nil
}

// DataDir returns the canonical data directory path.
func (s *Store) DataDir() string { return s.dataDir }

// DBPath returns `<data_dir>/store/evertrace.sqlite`.
func (s *Store) DBPath() string { return s.dbPath }

// LockPath returns `<parent>/<data_dir>.writer.lock`.
func (s *Store) LockPath() string { return s.lock.LockPath() }

// VectorIndex returns the attached lazy SQ8 vector index, if any.
func (s *Store) VectorIndex() *vector.SQ8Index { return s.vectorIndex }

// Poisoned reports whether the writer handle was poisoned by an external write
// or uncertain commit/rollback failure.
func (s *Store) Poisoned() bool { return s.poisoned.Load() }

func (s *Store) nowUS() int64 {
	return s.clock().UnixMicro()
}

// openWriterConnLocked validates/creates store/ (0700) and pre-creates
// evertrace.sqlite with O_CREAT|O_EXCL 0600 before SQLite opens it (so SQLite's
// derived -wal/-shm files inherit 0600), opens the direct *sqlite3.Conn with
// OPEN_READWRITE|OPEN_NOFOLLOW, applies PRAGMAs, initializes/validates schema,
// and captures the baseline PRAGMA data_version.
func (s *Store) openWriterConnLocked() error {
	euid := uint32(os.Geteuid())

	// Open data_dir without following symlinks and verify identity.
	dataFD, err := unix.Open(s.dataDir, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return fmt.Errorf("%w: open data_dir: %v", ErrUnsafePath, err)
	}
	defer unix.Close(dataFD)

	if _, err := ensurePrivateDirAt(dataFD, storeSubdirName, euid); err != nil {
		return err
	}

	storeFD, err := unix.Openat(dataFD, storeSubdirName, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return fmt.Errorf("%w: open store dir: %v", ErrUnsafePath, err)
	}
	defer unix.Close(storeFD)

	// Pre-create evertrace.sqlite via O_CREAT|O_EXCL 0600 before SQLite opens it.
	if err := ensurePrivateDBFileAt(storeFD, dbFileName, euid); err != nil {
		return err
	}
	// Validate pre-existing sidecars before SQLite opens them, tightening safe
	// same-UID non-writable modes (e.g. 0644 from an external RO reader) to 0600.
	for _, suffix := range []string{"-wal", "-shm"} {
		if err := validateOptionalSidecarAt(storeFD, dbFileName+suffix, euid); err != nil {
			return err
		}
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

	// ncruces/go-sqlite3's Go VFS creates -wal/-shm with 0666&^umask inside our
	// 0700 store dir; explicitly tighten them to 0600 via O_NOFOLLOW+Fchmod.
	bothPresent, err := tightenSidecars0600At(storeFD, euid)
	if err != nil {
		_ = conn.Close()
		return err
	}

	dv, err := queryPragmaInt64(conn, `PRAGMA data_version`)
	if err != nil {
		_ = conn.Close()
		return err
	}

	s.writer = conn
	s.dataVer = dv
	s.sidecarsTightened = bothPresent
	s.writeEpoch.Add(1)
	return nil
}

func ensurePrivateDBFileAt(storeFD int, name string, euid uint32) error {
	var st unix.Stat_t
	err := unix.Fstatat(storeFD, name, &st, unix.AT_SYMLINK_NOFOLLOW)
	if err != nil {
		if !errors.Is(err, unix.ENOENT) {
			return fmt.Errorf("%w: stat db file: %v", ErrUnsafePath, err)
		}
		fd, createErr := unix.Openat(storeFD, name, unix.O_RDWR|unix.O_CREAT|unix.O_EXCL|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0o600)
		if createErr != nil {
			return fmt.Errorf("%w: pre-create db file: %v", ErrUnsafePath, createErr)
		}
		chmodErr := unix.Fchmod(fd, 0o600)
		syncErr := unix.Fsync(fd)
		closeErr := unix.Close(fd)
		if chmodErr != nil || syncErr != nil || closeErr != nil {
			return fmt.Errorf("store: finalize pre-created db file: chmod=%v sync=%v close=%v", chmodErr, syncErr, closeErr)
		}
		_ = unix.Fsync(storeFD)
		return nil
	}
	if st.Mode&unix.S_IFMT != unix.S_IFREG {
		return fmt.Errorf("%w: db file is not a regular file", ErrUnsafePath)
	}
	if st.Uid != euid {
		return fmt.Errorf("%w: db file wrong owner %d", ErrUnsafePath, st.Uid)
	}
	if st.Mode&0o077 != 0 {
		return fmt.Errorf("%w: db file mode %#o allows group/other access", ErrUnsafePath, st.Mode&0o777)
	}
	return nil
}

func validateOptionalSidecarAt(storeFD int, name string, euid uint32) error {
	fd, err := unix.Openat(storeFD, name, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
	if err != nil {
		if errors.Is(err, unix.ENOENT) {
			return nil
		}
		return fmt.Errorf("%w: open sidecar %s: %v", ErrUnsafePath, name, err)
	}
	defer unix.Close(fd)

	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		return fmt.Errorf("%w: fstat sidecar %s: %v", ErrUnsafePath, name, err)
	}
	if st.Mode&unix.S_IFMT != unix.S_IFREG {
		return fmt.Errorf("%w: sidecar %s is not a regular file", ErrUnsafePath, name)
	}
	if st.Uid != euid {
		return fmt.Errorf("%w: sidecar %s wrong owner %d", ErrUnsafePath, name, st.Uid)
	}
	if st.Mode&0o022 != 0 {
		return fmt.Errorf("%w: sidecar %s mode %#o allows group/other write", ErrUnsafePath, name, st.Mode&0o777)
	}
	if st.Mode&0o077 != 0 {
		if err := unix.Fchmod(fd, 0o600); err != nil {
			return fmt.Errorf("store: chmod sidecar %s: %w", name, err)
		}
	}
	return nil
}

func tightenSidecars0600At(storeFD int, euid uint32) (bothPresent bool, err error) {
	presentCount := 0
	for _, suffix := range []string{"-wal", "-shm"} {
		name := dbFileName + suffix
		fd, openErr := unix.Openat(storeFD, name, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
		if openErr != nil {
			if errors.Is(openErr, unix.ENOENT) {
				continue
			}
			return false, fmt.Errorf("%w: open sidecar %s: %v", ErrUnsafePath, name, openErr)
		}
		var st unix.Stat_t
		statErr := unix.Fstat(fd, &st)
		if statErr != nil {
			_ = unix.Close(fd)
			return false, fmt.Errorf("%w: fstat sidecar %s: %v", ErrUnsafePath, name, statErr)
		}
		if st.Mode&unix.S_IFMT != unix.S_IFREG || st.Uid != euid {
			_ = unix.Close(fd)
			return false, fmt.Errorf("%w: sidecar %s invalid type or owner", ErrUnsafePath, name)
		}
		if st.Mode&0o777 != 0o600 {
			if chErr := unix.Fchmod(fd, 0o600); chErr != nil {
				_ = unix.Close(fd)
				return false, fmt.Errorf("store: chmod sidecar %s: %w", name, chErr)
			}
		}
		_ = unix.Close(fd)
		presentCount++
	}
	return presentCount == 2, nil
}

func (s *Store) tightenSidecarsIfNeededLocked() error {
	if s.sidecarsTightened {
		return nil
	}
	storeFD, err := unix.Open(s.storeDir, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return fmt.Errorf("%w: open store dir: %v", ErrUnsafePath, err)
	}
	defer unix.Close(storeFD)
	bothPresent, err := tightenSidecars0600At(storeFD, uint32(os.Geteuid()))
	if err != nil {
		return err
	}
	s.sidecarsTightened = bothPresent
	return nil
}

func isContextInterruptErr(err error) bool {
	return errors.Is(err, sqlite3.INTERRUPT) ||
		errors.Is(err, context.Canceled) ||
		errors.Is(err, context.DeadlineExceeded)
}

func (s *Store) poisonWriterLocked(cause error) error {
	s.poisoned.Store(true)
	if s.writer != nil {
		_ = s.writer.Close()
		s.writer = nil
	}
	if cause == nil {
		return ErrStoreCorrupt
	}
	if errors.Is(cause, ErrStoreCorrupt) {
		return cause
	}
	return fmt.Errorf("%w: %v", ErrStoreCorrupt, cause)
}

func (s *Store) checkDataVersionLocked() error {
	if s.writer == nil {
		return ErrStoreCorrupt
	}
	// Run internal PRAGMA data_version under a clean interrupt context so routine
	// caller cancellation can never abort housekeeping and poison the store.
	oldCtx := s.writer.SetInterrupt(context.Background())
	dv, err := queryPragmaInt64(s.writer, `PRAGMA data_version`)
	s.writer.SetInterrupt(oldCtx)
	if err != nil {
		if isContextInterruptErr(err) {
			return err
		}
		return s.poisonWriterLocked(err)
	}
	if dv != s.dataVer {
		return s.poisonWriterLocked(fmt.Errorf("external write detected: data_version changed %d -> %d", s.dataVer, dv))
	}
	return nil
}

// runWriterMaintenance validates ctx/store health, acquires locks in strict
// acyclic order (fence.Lock() when needFence is true, then writerMu.Lock()),
// re-checks closed/poisoned/SiblingWriterLock/data_version, and invokes fn.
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
	if s.poisoned.Load() {
		return ErrStoreCorrupt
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
	if s.closed.Load() {
		return ErrStoreClosed
	}
	if s.poisoned.Load() || s.writer == nil {
		return ErrStoreCorrupt
	}
	if err := s.lock.ValidateHeld(); err != nil {
		return s.poisonWriterLocked(err)
	}
	if err := s.checkDataVersionLocked(); err != nil {
		return err
	}
	return fn(ctx)
}

// WithWriteTx executes fn inside a serialized BEGIN IMMEDIATE transaction,
// allocates a monotonic int64 seq from store_meta.seq_counter, verifies
// SiblingWriterLock + PRAGMA data_version before and after commit, and poisons
// the writer handle fail-closed on external writes or uncertain commit/rollback.
func (s *Store) WithWriteTx(ctx context.Context, fn func(tx *Tx) error) error {
	return s.runWriterMaintenance(ctx, false, func(ctx context.Context) error {
		oldCtx := s.writer.SetInterrupt(ctx)
		defer func() {
			if s.writer != nil {
				s.writer.SetInterrupt(context.Background())
				if !s.writer.GetAutocommit() {
					if rbErr := s.writer.Exec(`ROLLBACK`); rbErr != nil {
						_ = s.poisonWriterLocked(fmt.Errorf("rollback in defer failed: %v", rbErr))
					}
				}
				if s.writer != nil {
					s.writer.SetInterrupt(oldCtx)
				}
			}
		}()

		if err := s.writer.Exec(`BEGIN IMMEDIATE`); err != nil {
			s.writer.SetInterrupt(context.Background())
			if !s.writer.GetAutocommit() {
				if rbErr := s.writer.Exec(`ROLLBACK`); rbErr != nil {
					return s.poisonWriterLocked(fmt.Errorf("rollback after begin immediate failed: %v (orig: %v)", rbErr, err))
				}
			}
			if errors.Is(err, sqlite3.INTERRUPT) && ctx.Err() != nil {
				return fmt.Errorf("store: begin immediate: %w (%w)", ctx.Err(), err)
			}
			return fmt.Errorf("store: begin immediate: %w", err)
		}

		// Re-check PRAGMA data_version inside BEGIN IMMEDIATE (after SQLite refreshes
		// WAL index header) under a clean interrupt context to catch external writes
		// that raced right before BEGIN without letting caller cancellation poison s.
		s.writer.SetInterrupt(context.Background())
		if err := s.checkDataVersionLocked(); err != nil {
			if s.writer != nil && !s.writer.GetAutocommit() {
				_ = s.writer.Exec(`ROLLBACK`)
			}
			return err
		}
		if err := ctx.Err(); err != nil {
			if !s.writer.GetAutocommit() {
				if rbErr := s.writer.Exec(`ROLLBACK`); rbErr != nil {
					return s.poisonWriterLocked(fmt.Errorf("rollback after ctx cancel failed: %v (orig: %v)", rbErr, err))
				}
			}
			return err
		}
		s.writer.SetInterrupt(ctx)

		seq, err := bumpSeqCounter(s.writer)
		if err != nil {
			// Clear interrupt before rollback so cancelled ctx never aborts ROLLBACK.
			s.writer.SetInterrupt(context.Background())
			if !s.writer.GetAutocommit() {
				if rbErr := s.writer.Exec(`ROLLBACK`); rbErr != nil {
					return s.poisonWriterLocked(fmt.Errorf("rollback after seq bump failed: %v (orig: %v)", rbErr, err))
				}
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

		fnErr := fn(tx)
		if fnErr != nil {
			// Clear interrupt before rollback so cancelled ctx never aborts ROLLBACK.
			s.writer.SetInterrupt(context.Background())
			if !s.writer.GetAutocommit() {
				if rbErr := s.writer.Exec(`ROLLBACK`); rbErr != nil {
					return s.poisonWriterLocked(fmt.Errorf("rollback failed: %v (orig: %v)", rbErr, fnErr))
				}
			}
			if errors.Is(fnErr, sqlite3.INTERRUPT) && ctx.Err() != nil {
				return fmt.Errorf("%w (%w)", ctx.Err(), fnErr)
			}
			return fnErr
		}

		// Commit with clean context so a last-microsecond cancel doesn't leave an uncertain commit.
		s.writer.SetInterrupt(context.Background())
		if err := s.writer.Exec(`COMMIT`); err != nil {
			if !s.writer.GetAutocommit() {
				_ = s.writer.Exec(`ROLLBACK`)
			}
			return s.poisonWriterLocked(fmt.Errorf("commit failed: %v", err))
		}
		s.writeEpoch.Add(1)

		if err := s.lock.ValidateHeld(); err != nil {
			return s.poisonWriterLocked(err)
		}
		if err := s.checkDataVersionLocked(); err != nil {
			return err
		}
		if err := s.tightenSidecarsIfNeededLocked(); err != nil {
			return err
		}

		if tx.invalidateVectors && s.vectorIndex != nil {
			s.vectorIndex.Invalidate()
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
	v, err := queryOne(conn,
		`UPDATE store_meta SET `+col+` = `+col+` + 1 WHERE id = 1 RETURNING `+col,
		func(stmt *sqlite3.Stmt) (int64, error) { return stmt.ColumnInt64(0), nil },
	)
	if err != nil {
		if errors.Is(err, ErrNotFound) {
			return 0, fmt.Errorf("%w: store_meta singleton missing", ErrStoreCorrupt)
		}
		return 0, fmt.Errorf("store: bump %s: %w", col, err)
	}
	return v, nil
}

func bumpSeqCounter(conn *sqlite3.Conn) (int64, error) {
	return bumpStoreMetaCounter(conn, "seq_counter")
}

// WithReadTx executes fn inside a deferred SQLite read transaction
// (BEGIN DEFERRED) on a pooled read-only connection under fence.RLock(),
// providing WAL snapshot isolation across all queries executed inside fn.
// Strict lock order: fence.RLock() BEFORE readerSem permit acquisition.
// Context cancellation is wired via conn.SetInterrupt(ctx).
//
// Pooled RO connections are recycled whenever the store's writeEpoch or the
// connection's pinned PRAGMA data_version has changed since the connection was
// opened, preventing SQLite FTS5 from retaining stale cached structure across
// writer commits (e.g. false checksum mismatches on PRAGMA integrity_check).
func (s *Store) WithReadTx(ctx context.Context, fn func(rx *ReadTx) error) (retErr error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if s.closed.Load() {
		return ErrStoreClosed
	}

	// Strict lock order: fence.RLock() BEFORE pool permit!
	s.fence.RLock()
	defer s.fence.RUnlock()

	if err := ctx.Err(); err != nil {
		return err
	}
	if s.closed.Load() {
		return ErrStoreClosed
	}

	select {
	case s.readerSem <- struct{}{}:
		defer func() { <-s.readerSem }()
	case <-ctx.Done():
		return ctx.Err()
	}

	pc, err := s.checkoutPinnedReader(ctx)
	if err != nil {
		return err
	}

	conn := pc.conn
	oldCtx := conn.SetInterrupt(ctx)
	var (
		completed bool
		discard   bool
	)
	defer func() {
		// Clear interrupt before ROLLBACK so a cancelled ctx cannot abort
		// cleanup and leave a WAL read mark pinned.
		conn.SetInterrupt(context.Background())
		var rbErr error
		if !conn.GetAutocommit() {
			rbErr = conn.Exec(`ROLLBACK`)
		}
		conn.SetInterrupt(oldCtx)
		if !completed || discard || rbErr != nil || !conn.GetAutocommit() {
			// Discard panicked, interrupted, or dirty connections rather than
			// returning them to the pool with active statements or an open tx.
			_ = conn.Close()
			if completed && retErr == nil && rbErr != nil {
				retErr = fmt.Errorf("store: rollback read tx: %w", rbErr)
			}
			return
		}
		s.releasePooledReader(pc)
	}()

	rx := &ReadTx{ctx: ctx, conn: conn, store: s}
	fnErr := fn(rx)
	completed = true
	if fnErr != nil && (errors.Is(fnErr, sqlite3.INTERRUPT) || ctx.Err() != nil) {
		discard = true
		if errors.Is(fnErr, sqlite3.INTERRUPT) && ctx.Err() != nil {
			return fmt.Errorf("%w (%w)", ctx.Err(), fnErr)
		}
	}
	return fnErr
}

// AcquirePinnedReadLease acquires a dedicated read-only connection pinned to
// a WAL read snapshot (BEGIN DEFERRED + PRAGMA data_version) and holding
// fence.RLock() WITHOUT consuming a readerSem pool token.
func (s *Store) AcquirePinnedReadLease(ctx context.Context) (*PinnedReadLease, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if s.closed.Load() {
		return nil, ErrStoreClosed
	}

	s.fence.RLock()
	if err := ctx.Err(); err != nil {
		s.fence.RUnlock()
		return nil, err
	}
	if s.closed.Load() {
		s.fence.RUnlock()
		return nil, ErrStoreClosed
	}

	conn, err := s.openReaderConn()
	if err != nil {
		s.fence.RUnlock()
		return nil, err
	}
	if _, err := beginPinnedReadTx(ctx, conn); err != nil {
		_ = rollbackAndCloseReader(conn)
		s.fence.RUnlock()
		if errors.Is(err, sqlite3.INTERRUPT) && ctx.Err() != nil {
			return nil, fmt.Errorf("store: begin pinned read tx: %w (%w)", ctx.Err(), err)
		}
		return nil, fmt.Errorf("store: begin pinned read tx: %w", err)
	}
	return &PinnedReadLease{store: s, conn: conn}, nil
}

// checkoutPinnedReader obtains a read-only connection already inside an active
// BEGIN DEFERRED transaction whose WAL snapshot has been pinned by
// PRAGMA data_version, ensuring any reused pooled connection sees the exact
// same database version as when its cached FTS5 structures were built.
func (s *Store) checkoutPinnedReader(ctx context.Context) (pooledReader, error) {
	for {
		pc, ok := s.popMatchingIdleReader()
		if !ok {
			break
		}
		curDV, err := beginPinnedReadTx(ctx, pc.conn)
		if err != nil {
			_ = rollbackAndCloseReader(pc.conn)
			if ctx.Err() != nil {
				if errors.Is(err, sqlite3.INTERRUPT) {
					return pooledReader{}, fmt.Errorf("store: begin read tx: %w (%w)", ctx.Err(), err)
				}
				return pooledReader{}, ctx.Err()
			}
			continue
		}
		if curDV == pc.dataVer {
			return pc, nil
		}
		// Database changed since pc was opened (e.g. concurrent commit raced with
		// writeEpoch or an external connection wrote): roll back and recycle.
		_ = rollbackAndCloseReader(pc.conn)
	}

	if err := ctx.Err(); err != nil {
		return pooledReader{}, err
	}
	epoch := s.writeEpoch.Load()
	conn, err := s.openReaderConn()
	if err != nil {
		return pooledReader{}, err
	}
	dv, err := beginPinnedReadTx(ctx, conn)
	if err != nil {
		_ = rollbackAndCloseReader(conn)
		if errors.Is(err, sqlite3.INTERRUPT) && ctx.Err() != nil {
			return pooledReader{}, fmt.Errorf("store: begin read tx: %w (%w)", ctx.Err(), err)
		}
		return pooledReader{}, fmt.Errorf("store: begin read tx: %w", err)
	}
	return pooledReader{
		conn:       conn,
		dataVer:    dv,
		writeEpoch: epoch,
	}, nil
}

func beginPinnedReadTx(ctx context.Context, conn *sqlite3.Conn) (int64, error) {
	oldCtx := conn.SetInterrupt(ctx)
	defer conn.SetInterrupt(oldCtx)

	if err := conn.Exec(`BEGIN DEFERRED`); err != nil {
		return 0, err
	}
	// Querying PRAGMA data_version inside BEGIN DEFERRED acquires and pins the
	// WAL read snapshot atomically with checking the connection's data_version.
	dv, err := queryPragmaInt64(conn, `PRAGMA data_version`)
	if err != nil {
		conn.SetInterrupt(context.Background())
		if !conn.GetAutocommit() {
			_ = conn.Exec(`ROLLBACK`)
		}
		return 0, err
	}
	return dv, nil
}

func rollbackAndCloseReader(conn *sqlite3.Conn) error {
	if conn == nil {
		return nil
	}
	conn.SetInterrupt(context.Background())
	var rbErr error
	if !conn.GetAutocommit() {
		rbErr = conn.Exec(`ROLLBACK`)
	}
	closeErr := conn.Close()
	if rbErr != nil {
		if closeErr != nil {
			return errors.Join(fmt.Errorf("store: rollback read tx: %w", rbErr), closeErr)
		}
		return fmt.Errorf("store: rollback read tx: %w", rbErr)
	}
	return closeErr
}

func (s *Store) popMatchingIdleReader() (pooledReader, bool) {
	curEpoch := s.writeEpoch.Load()
	var stale []*sqlite3.Conn

	s.readerMu.Lock()
	var matched pooledReader
	found := false
	for len(s.idleReaders) > 0 {
		n := len(s.idleReaders)
		pc := s.idleReaders[n-1]
		s.idleReaders = s.idleReaders[:n-1]
		if pc.writeEpoch == curEpoch {
			matched = pc
			found = true
			break
		}
		stale = append(stale, pc.conn)
	}
	s.readerMu.Unlock()

	for _, c := range stale {
		_ = c.Close()
	}
	return matched, found
}

func (s *Store) releasePooledReader(pc pooledReader) {
	s.readerMu.Lock()
	if s.closed.Load() || s.quiesced.Load() || len(s.idleReaders) >= cap(s.readerSem) {
		s.readerMu.Unlock()
		_ = pc.conn.Close()
		return
	}
	s.idleReaders = append(s.idleReaders, pc)
	s.readerMu.Unlock()
}

func (s *Store) openReaderConn() (*sqlite3.Conn, error) {
	readerURI := (&url.URL{
		Scheme:   "file",
		Path:     s.dbPath,
		RawQuery: fmt.Sprintf("_pragma=busy_timeout(%d)", ReaderBusyTimeoutMs),
	}).String()
	conn, err := sqlite3.OpenFlags(readerURI, sqlite3.OPEN_READONLY|sqlite3.OPEN_URI|sqlite3.OPEN_NOFOLLOW)
	if err != nil {
		return nil, fmt.Errorf("%w: open reader sqlite: %v", ErrUnsafePath, err)
	}
	if err := applyReaderPragmas(conn); err != nil {
		_ = conn.Close()
		return nil, err
	}
	return conn, nil
}

func (s *Store) closeAllIdleReaders() error {
	s.readerMu.Lock()
	conns := s.idleReaders
	s.idleReaders = nil
	s.readerMu.Unlock()

	var firstErr error
	for _, pc := range conns {
		if err := pc.conn.Close(); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	return firstErr
}

// Close shuts down the store in strict drop order:
//  1. Wait for active readers/leases via fence.Lock() and close all RO conns.
//  2. Close writer conn WITHOUT blocking on wal_checkpoint(TRUNCATE) so an
//     external third-party reader cannot deadlock terminal process exit.
//  3. Release SiblingWriterLock LAST (respecting ownerPID fork guard).
func (s *Store) Close() error {
	if !s.closed.CompareAndSwap(false, true) {
		return nil
	}

	s.fence.Lock()
	s.writerMu.Lock()

	var firstErr error
	if err := s.closeAllIdleReaders(); err != nil && firstErr == nil {
		firstErr = err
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
