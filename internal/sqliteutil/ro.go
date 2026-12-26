package sqliteutil

import (
	"context"
	"errors"
	"fmt"
	"math"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"evertrace/internal/security"

	"github.com/ncruces/go-sqlite3"
	"golang.org/x/sys/unix"
)

var (
	ErrUnsafePath = errors.New("sqliteutil: unsafe database or sidecar path")
	ErrDatabase   = errors.New("sqliteutil: sqlite open or pragma failed")
	ErrPoolClosed = errors.New("sqliteutil: pooled reader is closed")
)

// SidecarStamp records the validated identities of a SQLite DB and its optional
// -wal and -shm sidecars for cache invalidation and permission checks.
type SidecarStamp struct {
	DB     security.FileIdentity
	WAL    security.FileIdentity
	SHM    security.FileIdentity
	HasWAL bool
	HasSHM bool
}

// WALSHMStamp validates the ancestor chain (no symlinks), parent directory
// ownership/permissions (uid == euid, mode&0o022 == 0), and regular-file ownership
// and permissions of dbPath and any present -wal / -shm sidecars.
// Returns os.ErrNotExist (wrapped) if dbPath itself does not exist.
func WALSHMStamp(dbPath string) (SidecarStamp, error) {
	stamp, _, err := walSHMStampWithPrivacy(dbPath)
	return stamp, err
}

func openValidatedParentDir(dbPath string, uid uint32) (int, unix.Stat_t, string, error) {
	parts, err := security.ValidateLexicalAbsolutePath(dbPath)
	if err != nil || len(parts) == 0 {
		return -1, unix.Stat_t{}, "", ErrUnsafePath
	}
	curFD, parentSt, err := security.OpenNoSymlinkDir(filepath.Dir(dbPath))
	if err != nil {
		if errors.Is(err, unix.ENOENT) {
			return -1, unix.Stat_t{}, "", os.ErrNotExist
		}
		return -1, unix.Stat_t{}, "", ErrUnsafePath
	}
	if parentSt.Mode&unix.S_IFMT != unix.S_IFDIR || parentSt.Uid != uid || parentSt.Mode&0o022 != 0 {
		_ = unix.Close(curFD)
		return -1, unix.Stat_t{}, "", ErrUnsafePath
	}
	return curFD, parentSt, filepath.Base(dbPath), nil
}

func walSHMStampWithPrivacy(dbPath string) (SidecarStamp, bool, error) {
	uid := uint32(os.Geteuid())
	dirFD, parentSt, base, err := openValidatedParentDir(dbPath, uid)
	if err != nil {
		return SidecarStamp{}, false, err
	}
	defer unix.Close(dirFD)

	dbID, exists, err := statSafeRegularAt(dirFD, base, uid)
	if err != nil {
		return SidecarStamp{}, false, err
	}
	if !exists {
		return SidecarStamp{}, false, os.ErrNotExist
	}

	walID, hasWAL, err := statSafeRegularAt(dirFD, base+"-wal", uid)
	if err != nil {
		return SidecarStamp{}, false, err
	}
	shmID, hasSHM, err := statSafeRegularAt(dirFD, base+"-shm", uid)
	if err != nil {
		return SidecarStamp{}, false, err
	}

	parentPrivate := parentSt.Uid == uid && parentSt.Mode&0o777 == 0o700
	return SidecarStamp{
		DB:     dbID,
		WAL:    walID,
		SHM:    shmID,
		HasWAL: hasWAL,
		HasSHM: hasSHM,
	}, parentPrivate, nil
}

func tightenPrivateSidecars0600(dbPath string) error {
	uid := uint32(os.Geteuid())
	dirFD, parentSt, base, err := openValidatedParentDir(dbPath, uid)
	if err != nil {
		return err
	}
	defer unix.Close(dirFD)
	if parentSt.Uid != uid || parentSt.Mode&0o777 != 0o700 {
		return nil
	}
	return tightenPrivateSidecars0600At(dirFD, base, uid)
}

// TightenPrivateSidecars0600At validates any existing "<baseName>-wal" and
// "<baseName>-shm" sidecars under dirFD (regular files owned by the current
// EUID with mode&0o022 == 0, failing closed before chmod if group/other write
// bits are set) and tightens group/other bits to 0600 via FchmodNoEINTR.
func TightenPrivateSidecars0600At(dirFD int, baseName string) error {
	return tightenPrivateSidecars0600At(dirFD, baseName, uint32(os.Geteuid()))
}

func tightenPrivateSidecars0600At(dirFD int, base string, uid uint32) error {
	if base == "" || base == "." || base == ".." || strings.ContainsAny(base, "/\x00") {
		return ErrUnsafePath
	}
	for _, suffix := range []string{"-wal", "-shm"} {
		name := base + suffix
		var pre unix.Stat_t
		if err := security.FstatatNoEINTR(dirFD, name, &pre, unix.AT_SYMLINK_NOFOLLOW); err != nil {
			if errors.Is(err, unix.ENOENT) {
				continue
			}
			return ErrUnsafePath
		}
		if pre.Mode&unix.S_IFMT != unix.S_IFREG || pre.Uid != uid || pre.Mode&0o022 != 0 {
			return ErrUnsafePath
		}
		if pre.Mode&0o077 == 0 {
			continue
		}
		fd, err := security.OpenatNoEINTR(dirFD, name, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
		if err != nil {
			if errors.Is(err, unix.ENOENT) {
				continue
			}
			return ErrUnsafePath
		}
		var st unix.Stat_t
		statErr := security.FstatNoEINTR(fd, &st)
		if statErr != nil || st.Mode&unix.S_IFMT != unix.S_IFREG || st.Uid != uid || st.Mode&0o022 != 0 {
			_ = unix.Close(fd)
			return ErrUnsafePath
		}
		if st.Mode&0o077 != 0 {
			if chErr := security.FchmodNoEINTR(fd, 0o600); chErr != nil {
				_ = unix.Close(fd)
				return fmt.Errorf("sqliteutil: chmod sidecar %s: %w", name, chErr)
			}
		}
		_ = unix.Close(fd)
	}
	return nil
}

func statSafeRegularAt(dirFD int, name string, uid uint32) (security.FileIdentity, bool, error) {
	var st unix.Stat_t
	if err := security.FstatatNoEINTR(dirFD, name, &st, unix.AT_SYMLINK_NOFOLLOW); err != nil {
		if errors.Is(err, unix.ENOENT) {
			return security.FileIdentity{}, false, nil
		}
		return security.FileIdentity{}, false, ErrUnsafePath
	}
	if st.Mode&unix.S_IFMT != unix.S_IFREG || st.Uid != uid || st.Mode&0o022 != 0 {
		return security.FileIdentity{}, false, ErrUnsafePath
	}
	return security.FileIdentityFromStat(&st), true, nil
}

// OpenReadOnlyNoFollow validates non-symlink ancestors, owner UID, and
// mode&0o022 == 0 on the DB and any -wal/-shm sidecars, opens path with
// OPEN_READONLY|OPEN_URI|OPEN_NOFOLLOW, configures busy_timeout BEFORE any
// schema-reading extension init or PRAGMA query_only = ON, and tightens any
// same-UID -wal/-shm sidecars inside an euid-owned 0700 parent dir to 0600.
func OpenReadOnlyNoFollow(path string, busyTimeoutMs int) (*sqlite3.Conn, error) {
	conn, _, err := openReadOnlyNoFollowStamped(path, busyTimeoutMs)
	return conn, err
}

func openReadOnlyNoFollowStamped(path string, busyTimeoutMs int) (*sqlite3.Conn, SidecarStamp, error) {
	before, parentPrivate, err := walSHMStampWithPrivacy(path)
	if err != nil {
		return nil, SidecarStamp{}, err
	}
	if busyTimeoutMs < 0 {
		busyTimeoutMs = 0
	}
	if busyTimeoutMs > math.MaxInt32 {
		busyTimeoutMs = math.MaxInt32
	}
	// Pass _pragma=busy_timeout via OPEN_URI so go-sqlite3 configures busy_timeout
	// BEFORE running AutoExtension callbacks (e.g. fts5.Register) on open.
	uri := (&url.URL{
		Scheme:   "file",
		Path:     path,
		RawQuery: fmt.Sprintf("_pragma=busy_timeout(%d)", busyTimeoutMs),
	}).String()
	conn, err := sqlite3.OpenFlags(uri, sqlite3.OPEN_READONLY|sqlite3.OPEN_URI|sqlite3.OPEN_NOFOLLOW)
	if err != nil {
		if parentPrivate {
			_ = tightenPrivateSidecars0600(path)
		}
		return nil, SidecarStamp{}, fmt.Errorf("%w: %v", ErrDatabase, err)
	}
	if err := conn.BusyTimeout(time.Duration(busyTimeoutMs) * time.Millisecond); err != nil {
		_ = conn.Close()
		if parentPrivate {
			_ = tightenPrivateSidecars0600(path)
		}
		return nil, SidecarStamp{}, fmt.Errorf("%w: %v", ErrDatabase, err)
	}
	if err := conn.Exec(`PRAGMA query_only = ON;`); err != nil {
		_ = conn.Close()
		if parentPrivate {
			_ = tightenPrivateSidecars0600(path)
		}
		return nil, SidecarStamp{}, fmt.Errorf("%w: %v", ErrDatabase, err)
	}
	if parentPrivate {
		// Materialize any lazy WAL/SHM sidecars now so they are tightened to
		// 0600 inside the 0700 parent dir before returning the connection.
		if err := conn.Exec(`PRAGMA data_version;`); err != nil {
			_ = conn.Close()
			_ = tightenPrivateSidecars0600(path)
			return nil, SidecarStamp{}, fmt.Errorf("%w: %v", ErrDatabase, err)
		}
		if err := tightenPrivateSidecars0600(path); err != nil {
			_ = conn.Close()
			return nil, SidecarStamp{}, err
		}
	}
	after, err := WALSHMStamp(path)
	if err != nil || !after.DB.SameFile(before.DB) {
		_ = conn.Close()
		if err != nil {
			return nil, SidecarStamp{}, err
		}
		return nil, SidecarStamp{}, ErrUnsafePath
	}
	return conn, after, nil
}

type pooledConn struct {
	conn  *sqlite3.Conn
	stamp SidecarStamp
}

// PooledRO manages a bounded pool of validated read-only SQLite connections
// that automatically invalidate when DB, -wal, or -shm stamps change.
type PooledRO struct {
	dbPath        string
	busyTimeoutMs int
	sem           chan struct{}

	mu     sync.Mutex
	closed bool
	idle   []pooledConn
}

// OpenPooledRO creates a bounded read-only connection pool for dbPath.
// capacity defaults to 4 when <= 0; busyTimeoutMs defaults to 100 when < 0.
func OpenPooledRO(dbPath string, capacity int, busyTimeoutMs int) (*PooledRO, error) {
	if _, err := security.ValidateLexicalAbsolutePath(dbPath); err != nil {
		return nil, ErrUnsafePath
	}
	if capacity <= 0 {
		capacity = 4
	}
	if busyTimeoutMs < 0 {
		busyTimeoutMs = 100
	}
	return &PooledRO{
		dbPath:        dbPath,
		busyTimeoutMs: busyTimeoutMs,
		sem:           make(chan struct{}, capacity),
		idle:          make([]pooledConn, 0, capacity),
	}, nil
}

// WithConn validates the current WAL/SHM stamp, checks out or opens a matching
// read-only connection, attaches ctx interruption via SetInterrupt, and invokes fn.
// Any transaction left open by fn is rolled back before returning the connection
// to the idle pool; panicked, interrupted, or dirty connections are closed and
// discarded.
func (p *PooledRO) WithConn(ctx context.Context, fn func(conn *sqlite3.Conn) error) (retErr error) {
	if ctx == nil {
		ctx = context.Background()
	}
	select {
	case p.sem <- struct{}{}:
		defer func() { <-p.sem }()
	case <-ctx.Done():
		return ctx.Err()
	}

	stamp, parentPrivate, err := walSHMStampWithPrivacy(p.dbPath)
	if err != nil {
		p.evictAll()
		return err
	}

	pc, err := p.acquire(stamp)
	if err != nil {
		return err
	}

	oldCtx := pc.conn.SetInterrupt(ctx)
	panicked := true
	var interrupted bool
	defer func() {
		// Clear interrupt before ROLLBACK so a cancelled ctx cannot abort
		// cleanup and leave a WAL read mark pinned.
		pc.conn.SetInterrupt(context.Background())
		var rbErr error
		if !pc.conn.GetAutocommit() {
			rbErr = pc.conn.Exec(`ROLLBACK`)
		}
		var tightenErr error
		if parentPrivate {
			tightenErr = tightenPrivateSidecars0600(p.dbPath)
			if errors.Is(tightenErr, os.ErrNotExist) {
				tightenErr = nil
			}
		}
		dirty := panicked || interrupted || ctx.Err() != nil ||
			rbErr != nil || tightenErr != nil || !pc.conn.GetAutocommit() || hasOpenStmts(pc.conn)
		pc.conn.SetInterrupt(oldCtx)
		if dirty {
			closeConn(pc.conn)
			if !panicked && retErr == nil {
				if rbErr != nil {
					retErr = fmt.Errorf("sqliteutil: rollback read tx: %w", rbErr)
				} else if tightenErr != nil {
					retErr = tightenErr
				}
			}
			return
		}
		p.release(pc)
	}()

	fnErr := fn(pc.conn)
	panicked = false
	if fnErr != nil && errors.Is(fnErr, sqlite3.INTERRUPT) {
		interrupted = true
	}
	return fnErr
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
	if len(dangling) > 0 && !conn.GetAutocommit() {
		conn.SetInterrupt(context.Background())
		_ = conn.Exec(`ROLLBACK`)
	}
	_ = conn.Close()
}

func (p *PooledRO) acquire(stamp SidecarStamp) (pooledConn, error) {
	p.mu.Lock()
	if p.closed {
		p.mu.Unlock()
		return pooledConn{}, ErrPoolClosed
	}
	for len(p.idle) > 0 {
		last := p.idle[len(p.idle)-1]
		p.idle = p.idle[:len(p.idle)-1]
		if last.stamp == stamp {
			p.mu.Unlock()
			return last, nil
		}
		_ = last.conn.Close()
	}
	p.mu.Unlock()

	conn, postStamp, err := openReadOnlyNoFollowStamped(p.dbPath, p.busyTimeoutMs)
	if err != nil {
		return pooledConn{}, err
	}
	return pooledConn{conn: conn, stamp: postStamp}, nil
}

func (p *PooledRO) release(pc pooledConn) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.closed || len(p.idle) >= cap(p.sem) {
		_ = pc.conn.Close()
		return
	}
	p.idle = append(p.idle, pc)
}

func (p *PooledRO) evictAll() {
	p.mu.Lock()
	conns := p.idle
	p.idle = nil
	p.mu.Unlock()
	for _, pc := range conns {
		_ = pc.conn.Close()
	}
}

// Close closes all idle connections and rejects future checkouts.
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

type multiPoolEntry struct {
	path string
	pool *PooledRO
}

// MultiPool manages a bounded LRU cache of *PooledRO pools keyed by absolute DB path.
type MultiPool struct {
	mu            sync.Mutex
	maxOpen       int
	busyTimeoutMs int
	closed        bool
	entries       []*multiPoolEntry // most-recently-used at the back
}

// NewMultiPool creates a bounded LRU MultiPool (maxOpen defaults to 4 when <= 0;
// busyTimeoutMs defaults to 100 when < 0).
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

// Get returns the cached *PooledRO for path (marking it most-recently-used), or
// creates one via OpenPooledRO, evicting and closing the least-recently-used pool
// if the cache is full.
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
	pool, err := OpenPooledRO(path, m.maxOpen, m.busyTimeoutMs)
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

// Evict removes and closes the cached pool for path, if present.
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

// Close closes all cached pools and rejects future Get calls with ErrPoolClosed.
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
