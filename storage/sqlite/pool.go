package sqlite

import (
	"context"
	"errors"
	"fmt"
	"math"
	"net/url"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/ncruces/go-sqlite3"
)

var (
	ErrUnsafePath = errors.New("sqliteutil: unsafe database or sidecar path")
	ErrDatabase   = errors.New("sqliteutil: sqlite open or pragma failed")
	ErrPoolClosed = errors.New("sqliteutil: pooled reader is closed")
)

// CheckRegularPrivateDB verifies dbPath exists as a non-symlink regular file without group/other write bits,
// and that any present -wal/-shm sidecars are also regular files without group/other write bits.
func CheckRegularPrivateDB(dbPath string) error {
	if dbPath == "" || !filepath.IsAbs(dbPath) {
		return ErrUnsafePath
	}
	fi, err := os.Lstat(dbPath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return os.ErrNotExist
		}
		return ErrUnsafePath
	}
	if !fi.Mode().IsRegular() || fi.Mode().Perm()&0o022 != 0 {
		return ErrUnsafePath
	}
	for _, suf := range []string{"-wal", "-shm"} {
		sfi, err := os.Lstat(dbPath + suf)
		if err != nil {
			if errors.Is(err, os.ErrNotExist) {
				continue
			}
			return ErrUnsafePath
		}
		if !sfi.Mode().IsRegular() || sfi.Mode().Perm()&0o022 != 0 {
			return ErrUnsafePath
		}
	}
	return nil
}

// OpenReadOnly opens a SQLite database read-only with busy_timeout and query_only=ON.
func OpenReadOnly(path string, busyTimeoutMs int) (*sqlite3.Conn, error) {
	if err := CheckRegularPrivateDB(path); err != nil {
		return nil, err
	}
	return openReadOnlyRaw(path, busyTimeoutMs, nil)
}

func openReadOnlyRaw(path string, busyTimeoutMs int, onOpen func(*sqlite3.Conn) error) (*sqlite3.Conn, error) {
	if busyTimeoutMs < 0 {
		busyTimeoutMs = 0
	}
	if busyTimeoutMs > math.MaxInt32 {
		busyTimeoutMs = math.MaxInt32
	}
	uri := (&url.URL{
		Scheme:   "file",
		Path:     path,
		RawQuery: fmt.Sprintf("_pragma=busy_timeout(%d)", busyTimeoutMs),
	}).String()
	conn, err := sqlite3.OpenFlags(uri, sqlite3.OPEN_READONLY|sqlite3.OPEN_URI|sqlite3.OPEN_NOFOLLOW)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrDatabase, err)
	}
	if err := conn.BusyTimeout(time.Duration(busyTimeoutMs) * time.Millisecond); err != nil {
		_ = conn.Close()
		return nil, fmt.Errorf("%w: %v", ErrDatabase, err)
	}
	if onOpen != nil {
		if err := onOpen(conn); err != nil {
			_ = conn.Close()
			return nil, err
		}
		return conn, nil
	}
	if err := conn.Exec(`PRAGMA query_only = ON;`); err != nil {
		_ = conn.Close()
		return nil, fmt.Errorf("%w: %v", ErrDatabase, err)
	}
	return conn, nil
}

type ROPoolConfig struct {
	Capacity      int
	BusyTimeoutMs int
	OnOpen        func(*sqlite3.Conn) error
	Epoch         func() uint64
	PinReadTx     bool
	SkipPathCheck bool
}

type pooledConn struct {
	conn       *sqlite3.Conn
	dataVer    int64
	writeEpoch uint64
}

type PooledRO struct {
	dbPath string
	cfg    ROPoolConfig
	sem    chan struct{}

	mu     sync.Mutex
	closed bool
	idle   []pooledConn
}

func NewPooledRO(dbPath string, cfg ROPoolConfig) (*PooledRO, error) {
	if dbPath == "" || !filepath.IsAbs(dbPath) {
		return nil, ErrUnsafePath
	}
	if cfg.Capacity <= 0 {
		cfg.Capacity = 4
	}
	if cfg.BusyTimeoutMs < 0 {
		cfg.BusyTimeoutMs = 100
	}
	return &PooledRO{
		dbPath: dbPath,
		cfg:    cfg,
		sem:    make(chan struct{}, cfg.Capacity),
		idle:   make([]pooledConn, 0, cfg.Capacity),
	}, nil
}

func (p *PooledRO) WithConn(ctx context.Context, fn func(conn *sqlite3.Conn) error) (retErr error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	select {
	case p.sem <- struct{}{}:
		defer func() { <-p.sem }()
	case <-ctx.Done():
		return ctx.Err()
	}

	if !p.cfg.SkipPathCheck {
		if err := CheckRegularPrivateDB(p.dbPath); err != nil {
			p.EvictAll()
			return err
		}
	}

	pc, err := p.acquire(ctx)
	if err != nil {
		return err
	}

	oldCtx := pc.conn.SetInterrupt(ctx)
	panicked := true
	var interrupted bool
	defer func() {
		pc.conn.SetInterrupt(context.Background())
		var rbErr error
		if !pc.conn.GetAutocommit() {
			rbErr = pc.conn.Exec(`ROLLBACK`)
		}
		dirty := panicked || interrupted || ctx.Err() != nil ||
			rbErr != nil || !pc.conn.GetAutocommit() || hasOpenStmts(pc.conn)
		pc.conn.SetInterrupt(oldCtx)
		if dirty {
			closeConn(pc.conn)
			if !panicked && retErr == nil && rbErr != nil {
				retErr = fmt.Errorf("sqliteutil: rollback read tx: %w", rbErr)
			}
			return
		}
		p.release(pc)
	}()

	fnErr := fn(pc.conn)
	panicked = false
	if fnErr != nil && (errors.Is(fnErr, sqlite3.INTERRUPT) || ctx.Err() != nil) {
		interrupted = true
		if errors.Is(fnErr, sqlite3.INTERRUPT) && ctx.Err() != nil {
			return fmt.Errorf("%w (%w)", ctx.Err(), fnErr)
		}
	}
	return fnErr
}

func (p *PooledRO) acquire(ctx context.Context) (pooledConn, error) {
	curEpoch := uint64(0)
	if p.cfg.Epoch != nil {
		curEpoch = p.cfg.Epoch()
	}
	for {
		pc, ok, err := p.popIdle(curEpoch)
		if err != nil {
			return pooledConn{}, err
		}
		if !ok {
			break
		}
		if !p.cfg.PinReadTx {
			return pc, nil
		}
		curDV, err := beginPinnedReadTx(ctx, pc.conn)
		if err != nil {
			closeConn(pc.conn)
			if ctx.Err() != nil {
				if errors.Is(err, sqlite3.INTERRUPT) {
					return pooledConn{}, fmt.Errorf("sqliteutil: begin read tx: %w (%w)", ctx.Err(), err)
				}
				return pooledConn{}, ctx.Err()
			}
			continue
		}
		if curDV == pc.dataVer {
			return pc, nil
		}
		closeConn(pc.conn)
	}

	if err := ctx.Err(); err != nil {
		return pooledConn{}, err
	}
	if p.cfg.Epoch != nil {
		curEpoch = p.cfg.Epoch()
	}
	conn, err := openReadOnlyRaw(p.dbPath, p.cfg.BusyTimeoutMs, p.cfg.OnOpen)
	if err != nil {
		return pooledConn{}, err
	}
	var dv int64
	if p.cfg.PinReadTx {
		dv, err = beginPinnedReadTx(ctx, conn)
		if err != nil {
			closeConn(conn)
			if errors.Is(err, sqlite3.INTERRUPT) && ctx.Err() != nil {
				return pooledConn{}, fmt.Errorf("sqliteutil: begin read tx: %w (%w)", ctx.Err(), err)
			}
			return pooledConn{}, fmt.Errorf("sqliteutil: begin read tx: %w", err)
		}
	}
	return pooledConn{conn: conn, dataVer: dv, writeEpoch: curEpoch}, nil
}

func beginPinnedReadTx(ctx context.Context, conn *sqlite3.Conn) (int64, error) {
	oldCtx := conn.SetInterrupt(ctx)
	defer conn.SetInterrupt(oldCtx)
	if err := conn.Exec(`BEGIN DEFERRED`); err != nil {
		return 0, err
	}
	dv, err := QuerySingleInt64(conn, `PRAGMA data_version`)
	if err != nil {
		conn.SetInterrupt(context.Background())
		if !conn.GetAutocommit() {
			_ = conn.Exec(`ROLLBACK`)
		}
		return 0, err
	}
	return dv, nil
}

func (p *PooledRO) popIdle(curEpoch uint64) (pooledConn, bool, error) {
	var stale []*sqlite3.Conn
	p.mu.Lock()
	if p.closed {
		p.mu.Unlock()
		return pooledConn{}, false, ErrPoolClosed
	}
	var matched pooledConn
	found := false
	for len(p.idle) > 0 {
		last := p.idle[len(p.idle)-1]
		p.idle = p.idle[:len(p.idle)-1]
		if p.cfg.Epoch == nil || last.writeEpoch == curEpoch {
			matched = last
			found = true
			break
		}
		stale = append(stale, last.conn)
	}
	p.mu.Unlock()
	for _, c := range stale {
		_ = c.Close()
	}
	return matched, found, nil
}

func (p *PooledRO) release(pc pooledConn) {
	p.mu.Lock()
	if p.closed || len(p.idle) >= cap(p.sem) || (p.cfg.Epoch != nil && pc.writeEpoch != p.cfg.Epoch()) {
		p.mu.Unlock()
		_ = pc.conn.Close()
		return
	}
	p.idle = append(p.idle, pc)
	p.mu.Unlock()
}

func (p *PooledRO) EvictAll() {
	p.mu.Lock()
	conns := p.idle
	p.idle = nil
	p.mu.Unlock()
	for _, pc := range conns {
		_ = pc.conn.Close()
	}
}

func (p *PooledRO) Close() error {
	p.mu.Lock()
	if p.closed {
		p.mu.Unlock()
		return nil
	}
	p.closed = true
	conns := p.idle
	p.idle = nil
	p.mu.Unlock()

	var firstErr error
	for _, pc := range conns {
		if err := pc.conn.Close(); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	return firstErr
}

func hasOpenStmts(conn *sqlite3.Conn) bool {
	for range conn.Stmts() {
		return true
	}
	return false
}

func closeConn(conn *sqlite3.Conn) {
	var dangling []*sqlite3.Stmt
	for stmt := range conn.Stmts() {
		dangling = append(dangling, stmt)
	}
	for _, stmt := range dangling {
		_ = stmt.Close()
	}
	if !conn.GetAutocommit() {
		conn.SetInterrupt(context.Background())
		_ = conn.Exec(`ROLLBACK`)
	}
	_ = conn.Close()
}

type multiPoolEntry struct {
	path string
	pool *PooledRO
}

type MultiPool struct {
	mu            sync.Mutex
	maxOpen       int
	busyTimeoutMs int
	closed        bool
	entries       []*multiPoolEntry
}

func NewMultiPool(maxOpen, busyTimeoutMs int) *MultiPool {
	if maxOpen <= 0 {
		maxOpen = 4
	}
	if busyTimeoutMs < 0 {
		busyTimeoutMs = 100
	}
	return &MultiPool{
		maxOpen:       maxOpen,
		busyTimeoutMs: busyTimeoutMs,
		entries:       make([]*multiPoolEntry, 0, maxOpen),
	}
}

func (m *MultiPool) Get(path string) (*PooledRO, error) {
	m.mu.Lock()
	if m.closed {
		m.mu.Unlock()
		return nil, ErrPoolClosed
	}
	for i, e := range m.entries {
		if e.path == path {
			if i != len(m.entries)-1 {
				copy(m.entries[i:], m.entries[i+1:])
				m.entries[len(m.entries)-1] = e
			}
			pool := e.pool
			m.mu.Unlock()
			return pool, nil
		}
	}
	pool, err := NewPooledRO(path, ROPoolConfig{Capacity: 1, BusyTimeoutMs: m.busyTimeoutMs})
	if err != nil {
		m.mu.Unlock()
		return nil, err
	}
	var evicted *PooledRO
	if len(m.entries) >= m.maxOpen {
		evicted = m.entries[0].pool
		copy(m.entries, m.entries[1:])
		m.entries = m.entries[:len(m.entries)-1]
	}
	m.entries = append(m.entries, &multiPoolEntry{path: path, pool: pool})
	m.mu.Unlock()

	if evicted != nil {
		_ = evicted.Close()
	}
	return pool, nil
}

func (m *MultiPool) Evict(path string) {
	m.mu.Lock()
	var evicted *PooledRO
	for i, e := range m.entries {
		if e.path == path {
			evicted = e.pool
			copy(m.entries[i:], m.entries[i+1:])
			m.entries = m.entries[:len(m.entries)-1]
			break
		}
	}
	m.mu.Unlock()
	if evicted != nil {
		_ = evicted.Close()
	}
}

func (m *MultiPool) Close() error {
	m.mu.Lock()
	if m.closed {
		m.mu.Unlock()
		return nil
	}
	m.closed = true
	entries := m.entries
	m.entries = nil
	m.mu.Unlock()

	var firstErr error
	for _, e := range entries {
		if err := e.pool.Close(); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	return firstErr
}
