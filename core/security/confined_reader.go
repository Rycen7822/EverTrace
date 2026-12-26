package security

import (
	"context"

	"golang.org/x/sys/unix"
)

type ConfinedRangeReader struct {
	root      *ConfinedRoot
	parentFD  int
	leaf      string
	parents   []string
	parentIDs []FileIdentity
	fd        int
	expected  FileIdentity
	closed    bool
}

func (r *ConfinedRoot) OpenRangeReader(ctx context.Context, rel string, expect FileIdentity) (*ConfinedRangeReader, error) {
	if err := checkContext(ctx); err != nil {
		return nil, err
	}
	r.mu.RLock()
	defer r.mu.RUnlock()
	if r.closed {
		return nil, ErrClosed
	}
	components, err := ValidateStrictRelativePath(rel)
	if err != nil {
		return nil, err
	}
	parents := components[:len(components)-1]
	leaf := components[len(components)-1]

	parentFD, parentIDs, exists, err := r.openDirectoryChainIfExistsLocked(ctx, parents)
	if err != nil {
		return nil, err
	}
	if !exists {
		return nil, ErrIO
	}
	fd, err := OpenatNoEINTR(parentFD, leaf, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
	if err != nil {
		_ = unix.Close(parentFD)
		return nil, mapOpenError(err)
	}
	var before unix.Stat_t
	if err := FstatNoEINTR(fd, &before); err != nil {
		_ = unix.Close(fd)
		_ = unix.Close(parentFD)
		return nil, ErrIO
	}
	if err := r.validateExternalEntry(&before); err != nil {
		_ = unix.Close(fd)
		_ = unix.Close(parentFD)
		return nil, err
	}
	if before.Mode&unix.S_IFMT != unix.S_IFREG || !FileIdentityFromStat(&before).MatchesExpected(expect) {
		_ = unix.Close(fd)
		_ = unix.Close(parentFD)
		return nil, ErrChanged
	}
	return &ConfinedRangeReader{
		root:      r,
		parentFD:  parentFD,
		leaf:      leaf,
		parents:   parents,
		parentIDs: parentIDs,
		fd:        fd,
		expected:  expect,
	}, nil
}

func (rr *ConfinedRangeReader) ReadRange(ctx context.Context, offset int64, maxBytes int) ([]byte, bool, error) {
	if rr.closed {
		return nil, false, ErrClosed
	}
	if maxBytes <= 0 || offset < 0 {
		return nil, false, ErrInvalidPath
	}
	if err := checkContext(ctx); err != nil {
		return nil, false, err
	}
	if offset > rr.expected.Size {
		return nil, false, ErrChanged
	}
	remaining := rr.expected.Size - offset
	if remaining == 0 {
		if rr.root.mode == ConfineExternalSource {
			if err := rr.checkOpenFile(); err != nil {
				return nil, false, err
			}
		}
		return []byte{}, true, nil
	}
	want := int64(maxBytes)
	if remaining < want {
		want = remaining
	}
	buf := make([]byte, int(want))
	n, err := PreadNoEINTR(rr.fd, buf, offset)
	if err != nil {
		return nil, false, ErrIO
	}
	if n == 0 {
		return nil, false, ErrChanged
	}
	buf = buf[:n]
	if err := checkContext(ctx); err != nil {
		return nil, false, err
	}
	if err := rr.checkOpenFile(); err != nil {
		return nil, false, err
	}
	nextOffset := offset + int64(n)
	return buf, nextOffset == rr.expected.Size, nil
}

func (rr *ConfinedRangeReader) Revalidate(ctx context.Context) error {
	if rr.closed {
		return ErrClosed
	}
	if err := checkContext(ctx); err != nil {
		return err
	}
	if err := rr.checkOpenFile(); err != nil {
		return err
	}
	rr.root.mu.RLock()
	defer rr.root.mu.RUnlock()
	if rr.root.closed {
		return ErrClosed
	}
	if err := rr.root.validateDirectoryChainLocked(ctx, rr.parents, rr.parentIDs); err != nil {
		return err
	}
	return rr.root.revalidateRootLocked(true)
}

func (rr *ConfinedRangeReader) checkOpenFile() error {
	var after, entry unix.Stat_t
	if err := FstatNoEINTR(rr.fd, &after); err != nil {
		return ErrIO
	}
	if err := FstatatNoEINTR(rr.parentFD, rr.leaf, &entry, unix.AT_SYMLINK_NOFOLLOW); err != nil {
		return ErrIO
	}
	if err := rr.root.validateExternalEntry(&after); err != nil {
		return err
	}
	if err := rr.root.validateExternalEntry(&entry); err != nil {
		return err
	}
	if !FileIdentityFromStat(&after).MatchesExpected(rr.expected) || !FileIdentityFromStat(&entry).MatchesExpected(rr.expected) {
		return ErrChanged
	}
	return nil
}

func (rr *ConfinedRangeReader) Close() error {
	if rr.closed {
		return nil
	}
	rr.closed = true
	var firstErr error
	if rr.fd >= 0 {
		if err := unix.Close(rr.fd); err != nil {
			firstErr = err
		}
		rr.fd = -1
	}
	if rr.parentFD >= 0 {
		if err := unix.Close(rr.parentFD); err != nil && firstErr == nil {
			firstErr = err
		}
		rr.parentFD = -1
	}
	return firstErr
}
