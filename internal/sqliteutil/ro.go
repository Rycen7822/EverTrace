package sqliteutil

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"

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
	parts, err := security.ValidateLexicalAbsolutePath(dbPath)
	if err != nil || len(parts) == 0 {
		return SidecarStamp{}, ErrUnsafePath
	}
	uid := uint32(os.Geteuid())

	// Walk every ancestor directory from / without following symlinks.
	curFD, err := unix.Open("/", unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return SidecarStamp{}, ErrUnsafePath
	}
	defer func() {
		if curFD >= 0 {
			_ = unix.Close(curFD)
		}
	}()
	for _, comp := range parts[:len(parts)-1] {
		nextFD, err := unix.Openat(curFD, comp, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
		_ = unix.Close(curFD)
		curFD = -1
		if err != nil {
			if errors.Is(err, unix.ENOENT) {
				return SidecarStamp{}, os.ErrNotExist
			}
			return SidecarStamp{}, ErrUnsafePath
		}
		curFD = nextFD
	}

	var parentSt unix.Stat_t
	if err := unix.Fstat(curFD, &parentSt); err != nil {
		return SidecarStamp{}, ErrUnsafePath
	}
	if parentSt.Mode&unix.S_IFMT != unix.S_IFDIR || parentSt.Uid != uid || parentSt.Mode&0o022 != 0 {
		return SidecarStamp{}, ErrUnsafePath
	}

	base := filepath.Base(dbPath)
	dbID, exists, err := statSafeRegularAt(curFD, base, uid)
	if err != nil {
		return SidecarStamp{}, err
	}
	if !exists {
		return SidecarStamp{}, os.ErrNotExist
	}

	walID, hasWAL, err := statSafeRegularAt(curFD, base+"-wal", uid)
	if err != nil {
		return SidecarStamp{}, err
	}
	shmID, hasSHM, err := statSafeRegularAt(curFD, base+"-shm", uid)
	if err != nil {
		return SidecarStamp{}, err
	}

	return SidecarStamp{
		DB:     dbID,
		WAL:    walID,
		SHM:    shmID,
		HasWAL: hasWAL,
		HasSHM: hasSHM,
	}, nil
}

func statSafeRegularAt(dirFD int, name string, uid uint32) (security.FileIdentity, bool, error) {
	var st unix.Stat_t
	if err := unix.Fstatat(dirFD, name, &st, unix.AT_SYMLINK_NOFOLLOW); err != nil {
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
// OPEN_READONLY|OPEN_NOFOLLOW, and configures PRAGMA query_only = ON and
// PRAGMA busy_timeout.
func OpenReadOnlyNoFollow(path string, busyTimeoutMs int) (*sqlite3.Conn, error) {
	before, err := WALSHMStamp(path)
	if err != nil {
		return nil, err
	}
	if busyTimeoutMs < 0 {
		busyTimeoutMs = 0
	}
	conn, err := sqlite3.OpenFlags(path, sqlite3.OPEN_READONLY|sqlite3.OPEN_NOFOLLOW)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrDatabase, err)
	}
	if err := conn.Exec(fmt.Sprintf("PRAGMA query_only = ON; PRAGMA busy_timeout = %d;", busyTimeoutMs)); err != nil {
		_ = conn.Close()
		return nil, fmt.Errorf("%w: %v", ErrDatabase, err)
	}
	after, err := WALSHMStamp(path)
	if err != nil || !after.DB.SameFile(before.DB) {
		_ = conn.Close()
		if err != nil {
			return nil, err
		}
		return nil, ErrUnsafePath
	}
	return conn, nil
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

	stamp, err := WALSHMStamp(p.dbPath)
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

	conn, err := OpenReadOnlyNoFollow(p.dbPath, p.busyTimeoutMs)
	if err != nil {
		return pooledConn{}, err
	}
	return pooledConn{conn: conn, stamp: stamp}, nil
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
