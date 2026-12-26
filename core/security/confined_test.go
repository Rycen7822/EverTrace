package security

import (
	"context"
	"errors"
	"net"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

func mkdirMode(t *testing.T, path string, mode os.FileMode) {
	t.Helper()
	if err := os.MkdirAll(path, mode); err != nil {
		t.Fatalf("mkdir %s: %v", path, err)
	}
	mustChmod(t, path, mode)
}

func mustChmod(t *testing.T, path string, mode os.FileMode) {
	t.Helper()
	if err := os.Chmod(path, mode); err != nil {
		t.Fatalf("chmod %s %o: %v", path, mode, err)
	}
}

func mustWrite(t *testing.T, path, body string, mode os.FileMode) {
	t.Helper()
	if err := os.WriteFile(path, []byte(body), mode); err != nil {
		t.Fatalf("write %s: %v", path, err)
	}
}

func mustSymlink(t *testing.T, oldname, newname string) {
	t.Helper()
	if err := os.Symlink(oldname, newname); err != nil {
		t.Fatalf("symlink %s -> %s: %v", newname, oldname, err)
	}
}

func mkTmpDir(t *testing.T, prefix string, mode os.FileMode) string {
	t.Helper()
	dir, err := os.MkdirTemp("/tmp", prefix)
	if err != nil {
		t.Fatalf("mkdirtemp %s: %v", prefix, err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	if mode != 0 {
		mustChmod(t, dir, mode)
	}
	return dir
}

func mustOpenExternal(t *testing.T, path string) *ConfinedRoot {
	t.Helper()
	r, err := OpenExternalSource(path)
	if err != nil {
		t.Fatalf("OpenExternalSource(%s): %v", path, err)
	}
	t.Cleanup(func() { r.Close() })
	return r
}

func mustOpenOwned(t *testing.T, path string) *ConfinedRoot {
	t.Helper()
	r, err := OpenOwnedPrivate(path)
	if err != nil {
		t.Fatalf("OpenOwnedPrivate(%s): %v", path, err)
	}
	t.Cleanup(func() { r.Close() })
	return r
}

func TestConfinedRootSymlinkFIFOAncestorTOCTOU(t *testing.T) {
	ctx := context.Background()
	base := mkTmpDir(t, "et-confine-", 0o755)
	stickyParent := filepath.Join(base, "sticky")
	mkdirMode(t, stickyParent, 0o777|os.ModeSticky)
	privDir := filepath.Join(stickyParent, "private")
	mkdirMode(t, privDir, 0o700)
	extRootPath := filepath.Join(privDir, "sessions")
	mkdirMode(t, extRootPath, 0o755)
	subDir := filepath.Join(extRootPath, "2026")
	mkdirMode(t, subDir, 0o755)
	mustWrite(t, filepath.Join(subDir, "rollout.jsonl"), "line1\nline2\n", 0o644)

	extRoot := mustOpenExternal(t, extRootPath)
	mustWrite(t, filepath.Join(extRootPath, "sibling.tmp"), "x", 0o600)
	if err := extRoot.Revalidate(); err != nil {
		t.Fatalf("external root Revalidate should ignore root mtime/ctime change, got %v", err)
	}

	mustChmod(t, privDir, 0o755)
	if err := extRoot.Revalidate(); !errors.Is(err, ErrUnsupportedType) {
		t.Fatalf("expected ErrUnsupportedType after loosening private ancestor, got %v", err)
	}
	mustChmod(t, privDir, 0o700)
	if err := extRoot.Revalidate(); err != nil {
		t.Fatalf("Revalidate after restoring 0700: %v", err)
	}

	basicRoot, err := OpenConfinedBasic(extRootPath)
	if err != nil {
		t.Fatalf("OpenConfinedBasic: %v", err)
	}
	defer basicRoot.Close()
	if _, _, err := basicRoot.ReadFileBounded(ctx, "../secret.txt", 64, LimitSingleFile); !errors.Is(err, ErrInvalidPath) {
		t.Fatalf("expected ErrInvalidPath on basicRoot escape, got %v", err)
	}

	data, id, err := extRoot.ReadFileBounded(ctx, "2026/rollout.jsonl", 1024, LimitSingleFile)
	if err != nil || string(data) != "line1\nline2\n" || id.Size != 12 {
		t.Fatalf("ReadFileBounded = (%q, %+v, %v)", data, id, err)
	}
	rem := 64
	if firstRec, err := extRoot.ReadFirstRecord(ctx, "2026/rollout.jsonl", id, 32, &rem); err != nil || string(firstRec) != "line1" || rem >= 64 {
		t.Fatalf("ReadFirstRecord = (%q, rem=%d, err=%v)", firstRec, rem, err)
	}

	worldParent := filepath.Join(base, "world")
	mkdirMode(t, worldParent, 0o777)
	worldPriv := filepath.Join(worldParent, "private")
	mkdirMode(t, worldPriv, 0o700)
	publicOnly := filepath.Join(stickyParent, "pub1", "pub2")
	mkdirMode(t, publicOnly, 0o755)
	mustChmod(t, filepath.Join(stickyParent, "pub1"), 0o755)
	for _, badRoot := range []string{worldPriv, publicOnly} {
		if r, err := OpenExternalSource(badRoot); err == nil {
			r.Close()
			t.Fatalf("expected OpenExternalSource(%s) to fail", badRoot)
		} else if !errors.Is(err, ErrUnsupportedType) {
			t.Fatalf("OpenExternalSource(%s) got %v, want ErrUnsupportedType", badRoot, err)
		}
	}

	outside := filepath.Join(base, "secret.txt")
	mustWrite(t, outside, "top-secret", 0o600)
	mustSymlink(t, outside, filepath.Join(extRootPath, "leaf-link"))
	mustSymlink(t, base, filepath.Join(extRootPath, "dir-link"))

	for _, bad := range []string{"", "/", "/etc/passwd", "../secret.txt", "2026/../secret.txt", "2026//rollout.jsonl", "2026/", "./2026/rollout.jsonl", "a\x00b"} {
		if _, _, err := extRoot.ReadFileBounded(ctx, bad, 1024, LimitSingleFile); !errors.Is(err, ErrInvalidPath) {
			t.Fatalf("expected ErrInvalidPath for %q, got %v", bad, err)
		}
	}
	for _, sym := range []string{"leaf-link", "dir-link/secret.txt"} {
		if _, _, err := extRoot.ReadFileBounded(ctx, sym, 1024, LimitSingleFile); !errors.Is(err, ErrUnsupportedType) {
			t.Fatalf("expected ErrUnsupportedType on %s, got %v", sym, err)
		}
	}

	if err := unix.Mkfifo(filepath.Join(extRootPath, "trap.fifo"), 0o600); err != nil {
		t.Fatalf("mkfifo: %v", err)
	}
	done := make(chan error, 1)
	go func() {
		_, _, err := extRoot.ReadFileBounded(ctx, "trap.fifo", 1024, LimitSingleFile)
		done <- err
	}()
	select {
	case err := <-done:
		if !errors.Is(err, ErrUnsupportedType) {
			t.Fatalf("expected ErrUnsupportedType on FIFO, got %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatalf("ReadFileBounded hung on FIFO (missing O_NONBLOCK)")
	}

	for _, missing := range []string{"2026/missing.jsonl", "no-such-dir/missing.jsonl"} {
		if got, err := extRoot.ProbeRegularFile(ctx, missing); err != nil || got != nil {
			t.Fatalf("ProbeRegularFile(%s) = (%+v, %v), want (nil, nil)", missing, got, err)
		}
	}
	for _, badProbe := range []string{"trap.fifo", "leaf-link", "2026/rollout.jsonl/child"} {
		if _, err := extRoot.ProbeRegularFile(ctx, badProbe); !errors.Is(err, ErrUnsupportedType) {
			t.Fatalf("ProbeRegularFile(%s) got %v, want ErrUnsupportedType", badProbe, err)
		}
	}

	if _, _, err := extRoot.ReadFile(ctx, "2026/rollout.jsonl", ReadLimits{12, 100, 100}); err != nil {
		t.Fatalf("exact budget should succeed, got %v", err)
	}
	for _, tc := range []struct {
		name   string
		limits ReadLimits
		want   LimitKind
	}{
		{"single", ReadLimits{11, 100, 100}, LimitSingleFile},
		{"untracked", ReadLimits{100, 11, 100}, LimitUntrackedTotal},
		{"bundle", ReadLimits{100, 100, 11}, LimitBundle},
	} {
		_, _, err := extRoot.ReadFile(ctx, "2026/rollout.jsonl", tc.limits)
		var le *LimitExceededError
		if !errors.As(err, &le) || !errors.Is(err, ErrLimitExceeded) || le.Kind != tc.want {
			t.Fatalf("%s budget: got %v, want LimitExceeded(%v)", tc.name, err, tc.want)
		}
	}

	canceledCtx, cancel := context.WithCancel(ctx)
	cancel()
	if _, _, err := extRoot.ReadFileBounded(canceledCtx, "2026/rollout.jsonl", 1024, LimitSingleFile); !errors.Is(err, ErrDeadline) {
		t.Fatalf("expected ErrDeadline on canceled ctx, got %v", err)
	}

	growFile := filepath.Join(extRootPath, "growing.txt")
	mustWrite(t, growFile, "hello", 0o600)
	_, _, err = extRoot.readFileImpl(ctx, "growing.txt", ReadLimits{100, 100, 100}, true, func() {
		if f, err := os.OpenFile(growFile, os.O_WRONLY|os.O_APPEND, 0); err == nil {
			_, _ = f.WriteString("-grown")
			_ = f.Close()
		}
	})
	if !errors.Is(err, ErrChanged) {
		t.Fatalf("expected ErrChanged on mid-read growth, got %v", err)
	}

	abaParent := filepath.Join(privDir, "aba-host")
	mkdirMode(t, abaParent, 0o755)
	abaRoot := mustOpenExternal(t, abaParent)
	if err := os.Rename(abaParent, filepath.Join(privDir, "aba-moved")); err != nil {
		t.Fatalf("rename away: %v", err)
	}
	mkdirMode(t, abaParent, 0o755)
	if err := abaRoot.Revalidate(); !errors.Is(err, ErrChanged) {
		t.Fatalf("expected ErrChanged on ABA root swap, got %v", err)
	}

	ownedParentPath := filepath.Join(base, "owned-parent")
	mkdirMode(t, ownedParentPath, 0o700)
	ownedParent := mustOpenOwned(t, ownedParentPath)

	if _, err := OpenOwnedPrivate("relative/path"); !errors.Is(err, ErrInvalidPath) {
		t.Fatalf("expected ErrInvalidPath on relative owned path, got %v", err)
	}
	unsafeOwned := filepath.Join(base, "owned-770")
	mkdirMode(t, unsafeOwned, 0o770)
	if r, err := OpenOwnedPrivate(unsafeOwned); err == nil {
		r.Close()
		t.Fatalf("expected OpenOwnedPrivate to reject 0770 dir")
	} else if !errors.Is(err, ErrUnsupportedType) {
		t.Fatalf("expected ErrUnsupportedType on 0770 owned dir, got %v", err)
	}

	srcDirPath := filepath.Join(ownedParentPath, "staging")
	mkdirMode(t, srcDirPath, 0o700)
	srcDir := mustOpenOwned(t, srcDirPath)
	mkdirMode(t, filepath.Join(ownedParentPath, "taken"), 0o700)
	if err := ownedParent.PublishDirectoryNoReplace(srcDir, "taken"); err == nil {
		t.Fatalf("expected PublishDirectoryNoReplace to reject existing target")
	}
	if err := ownedParent.PublishDirectoryNoReplace(srcDir, "published"); err != nil {
		t.Fatalf("PublishDirectoryNoReplace failed: %v", err)
	}
	if _, err := os.Stat(filepath.Join(ownedParentPath, "published")); err != nil {
		t.Fatalf("published dir missing: %v", err)
	}

	listDir := filepath.Join(ownedParentPath, "items")
	mkdirMode(t, listDir, 0o700)
	for _, name := range []string{"a.txt", "b.txt", "c.txt", "d.txt"} {
		mustWrite(t, filepath.Join(listDir, name), name, 0o600)
	}
	listRoot := mustOpenOwned(t, listDir)
	page1, more1, err := listRoot.ListDirectoryWindow(ctx, "", "", 2, nil)
	if err != nil || !more1 || len(page1) != 2 || page1[0].Name != "a.txt" || page1[1].Name != "b.txt" {
		t.Fatalf("unexpected page1: entries=%+v more=%v err=%v", page1, more1, err)
	}
	page2, more2, err := listRoot.ListDirectoryWindow(ctx, "", page1[1].Name, 2, nil)
	if err != nil || more2 || len(page2) != 2 || page2[0].Name != "c.txt" || page2[1].Name != "d.txt" {
		t.Fatalf("unexpected page2: entries=%+v more=%v err=%v", page2, more2, err)
	}

	var wg sync.WaitGroup
	for range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if b, _, err := listRoot.ReadFileBounded(ctx, "a.txt", 64, LimitSingleFile); err != nil || string(b) != "a.txt" {
				t.Errorf("concurrent read failed: b=%q err=%v", b, err)
			}
		}()
	}
	wg.Wait()
}

func TestPeerCredAndProcInspection(t *testing.T) {
	sockPath := filepath.Join(mkTmpDir(t, "et-peer-", 0), "p.sock")
	ln, err := net.ListenUnix("unix", &net.UnixAddr{Name: sockPath, Net: "unix"})
	if err != nil {
		t.Fatalf("ListenUnix: %v", err)
	}
	defer ln.Close()

	srvCh := make(chan *net.UnixConn, 1)
	go func() {
		if c, err := ln.AcceptUnix(); err == nil {
			srvCh <- c
		}
	}()
	cli, err := net.DialUnix("unix", nil, &net.UnixAddr{Name: sockPath, Net: "unix"})
	if err != nil {
		t.Fatalf("DialUnix: %v", err)
	}
	defer cli.Close()
	srv := <-srvCh
	defer srv.Close()

	if cred, err := ReadPeerCred(srv); err != nil || int(cred.PID) != os.Getpid() || cred.UID != uint32(os.Geteuid()) {
		t.Fatalf("ReadPeerCred = (%+v, %v)", cred, err)
	}
}

func TestExternalSourceSubdirSiblingMutationAndABADirSwap(t *testing.T) {
	ctx := context.Background()
	base := mkTmpDir(t, "et-ext-subdir-", 0o755)
	privDir := filepath.Join(base, "private")
	mkdirMode(t, privDir, 0o700)
	extRootPath := filepath.Join(privDir, "sessions")
	dateDir := filepath.Join(extRootPath, "2026", "06", "03")
	mkdirMode(t, dateDir, 0o755)
	mustChmod(t, extRootPath, 0o755)

	relA := "2026/06/03/rolloutA.jsonl"
	wantBody := "header\nbody-line\n"
	mustWrite(t, filepath.Join(dateDir, "rolloutA.jsonl"), wantBody, 0o600)

	extRoot := mustOpenExternal(t, extRootPath)
	idA, err := extRoot.ProbeRegularFile(ctx, relA)
	if err != nil || idA == nil {
		t.Fatalf("ProbeRegularFile(fileA): (%+v, %v)", idA, err)
	}
	rr, err := extRoot.OpenRangeReader(ctx, relA, *idA)
	if err != nil {
		t.Fatalf("OpenRangeReader(fileA): %v", err)
	}
	defer rr.Close()
	if chunk, eof, err := rr.ReadRange(ctx, 0, len(wantBody)); err != nil || !eof || string(chunk) != wantBody {
		t.Fatalf("ReadRange(fileA): chunk=%q eof=%v err=%v", chunk, eof, err)
	}

	siblingB, siblingC := filepath.Join(dateDir, "rolloutB.jsonl"), filepath.Join(dateDir, "rolloutC.jsonl")
	mustWrite(t, siblingB, "sibling\n", 0o600)
	if err := os.Rename(siblingB, siblingC); err != nil {
		t.Fatalf("rename sibling: %v", err)
	}
	if err := os.Remove(siblingC); err != nil {
		t.Fatalf("remove sibling: %v", err)
	}
	mkdirMode(t, filepath.Join(extRootPath, "2026", "06", "04"), 0o755)
	future := time.Now().Add(5 * time.Second)
	_ = os.Chtimes(dateDir, future, future)
	_ = os.Chtimes(filepath.Dir(dateDir), future, future)

	if err := rr.Revalidate(ctx); err != nil {
		t.Fatalf("rr.Revalidate after sibling mutation: got %v, want nil", err)
	}
	f, openID, err := extRoot.OpenRegularFile(relA)
	if err != nil || !openID.SameStamp(*idA) {
		t.Fatalf("OpenRegularFile after sibling mutation: (%+v, %v)", openID, err)
	}
	_ = f.Close()

	gotBytes, _, err := extRoot.readFileImpl(ctx, relA, ReadLimits{1024, 1024, 1024}, true, func() {
		sib := filepath.Join(dateDir, "mid-read-sibling.jsonl")
		_ = os.WriteFile(sib, []byte("s"), 0o600)
		_ = os.Remove(sib)
		next := future.Add(5 * time.Second)
		_ = os.Chtimes(dateDir, next, next)
	})
	if err != nil || string(gotBytes) != wantBody {
		t.Fatalf("readFileImpl during sibling mutation: got (%q, %v)", gotBytes, err)
	}

	fileT, relT := filepath.Join(dateDir, "target-mut.jsonl"), "2026/06/03/target-mut.jsonl"
	mustWrite(t, fileT, "v1\n", 0o600)
	idT, err := extRoot.ProbeRegularFile(ctx, relT)
	if err != nil || idT == nil {
		t.Fatalf("ProbeRegularFile(target-mut): (%+v, %v)", idT, err)
	}
	rrT, err := extRoot.OpenRangeReader(ctx, relT, *idT)
	if err != nil {
		t.Fatalf("OpenRangeReader(target-mut): %v", err)
	}
	defer rrT.Close()
	mustWrite(t, fileT, "v2-changed\n", 0o600)
	if err := rrT.Revalidate(ctx); !errors.Is(err, ErrChanged) {
		t.Fatalf("rr.Revalidate after target mutation: got %v, want ErrChanged", err)
	}

	if err := os.Rename(dateDir, filepath.Join(extRootPath, "2026", "06", "03-old")); err != nil {
		t.Fatalf("rename dateDir away: %v", err)
	}
	mkdirMode(t, dateDir, 0o755)
	mustWrite(t, filepath.Join(dateDir, "rolloutA.jsonl"), wantBody, 0o600)
	if err := rr.Revalidate(ctx); !errors.Is(err, ErrChanged) {
		t.Fatalf("rr.Revalidate after ABA subdir swap: got %v, want ErrChanged", err)
	}

	_, _, err = extRoot.readFileImpl(ctx, relA, ReadLimits{1024, 1024, 1024}, true, func() {
		_ = os.Rename(dateDir, filepath.Join(extRootPath, "2026", "06", "03-old2"))
		_ = os.Mkdir(dateDir, 0o755)
		_ = os.WriteFile(filepath.Join(dateDir, "rolloutA.jsonl"), []byte(wantBody), 0o600)
	})
	if !errors.Is(err, ErrChanged) {
		t.Fatalf("readFileImpl after mid-read ABA subdir swap: got %v, want ErrChanged", err)
	}

	idNew, err := extRoot.ProbeRegularFile(ctx, relA)
	if err != nil || idNew == nil {
		t.Fatalf("ProbeRegularFile after recreate: (%+v, %v)", idNew, err)
	}
	rrSym, err := extRoot.OpenRangeReader(ctx, relA, *idNew)
	if err != nil {
		t.Fatalf("OpenRangeReader before symlink swap: %v", err)
	}
	defer rrSym.Close()
	moved3 := filepath.Join(extRootPath, "2026", "06", "03-old3")
	if err := os.Rename(dateDir, moved3); err != nil {
		t.Fatalf("rename dateDir: %v", err)
	}
	mustSymlink(t, moved3, dateDir)
	if err := rrSym.Revalidate(ctx); !errors.Is(err, ErrUnsupportedType) {
		t.Fatalf("rr.Revalidate after symlink subdir swap: got %v, want ErrUnsupportedType", err)
	}

	ownedRootPath := filepath.Join(privDir, "owned")
	ownedSub := filepath.Join(ownedRootPath, "sub")
	mkdirMode(t, ownedSub, 0o700)
	mustChmod(t, ownedRootPath, 0o700)
	mustWrite(t, filepath.Join(ownedSub, "a.txt"), "hello\n", 0o600)
	ownedRoot := mustOpenOwned(t, ownedRootPath)
	ownedID, err := ownedRoot.ProbeRegularFile(ctx, "sub/a.txt")
	if err != nil || ownedID == nil {
		t.Fatalf("ProbeRegularFile owned: (%+v, %v)", ownedID, err)
	}
	rrOwned, err := ownedRoot.OpenRangeReader(ctx, "sub/a.txt", *ownedID)
	if err != nil {
		t.Fatalf("OpenRangeReader owned: %v", err)
	}
	defer rrOwned.Close()
	mustWrite(t, filepath.Join(ownedSub, "sib.txt"), "x", 0o600)
	futureOwned := time.Now().Add(10 * time.Second)
	_ = os.Chtimes(ownedSub, futureOwned, futureOwned)
	if err := rrOwned.Revalidate(ctx); !errors.Is(err, ErrChanged) {
		t.Fatalf("ConfineOwnedPrivate rr.Revalidate after subdir mtime change: got %v, want ErrChanged", err)
	}
}

func TestOpenNoSymlinkDirAndReadRegularNoFollowBounded(t *testing.T) {
	base := t.TempDir()
	realDir := filepath.Join(base, "real")
	mkdirMode(t, realDir, 0o700)
	symDir := filepath.Join(base, "symdir")
	mustSymlink(t, realDir, symDir)

	fd, st, err := OpenNoSymlinkDir(realDir)
	if err != nil || st.Mode&unix.S_IFMT != unix.S_IFDIR {
		t.Fatalf("OpenNoSymlinkDir(realDir) = (%#o, %v)", st.Mode, err)
	}
	_ = unix.Close(fd)
	if err := FsyncDir(realDir); err != nil {
		t.Fatalf("FsyncDir(realDir): %v", err)
	}

	for _, tc := range []struct {
		path  string
		wants []error
	}{
		{symDir, []error{unix.ELOOP, unix.ENOTDIR}},
		{filepath.Join(base, "missing"), []error{unix.ENOENT}},
		{"relative/path", []error{ErrInvalidPath}},
	} {
		badFD, _, err := OpenNoSymlinkDir(tc.path)
		if badFD >= 0 {
			_ = unix.Close(badFD)
		}
		matched := false
		for _, w := range tc.wants {
			if errors.Is(err, w) {
				matched = true
			}
		}
		if !matched {
			t.Fatalf("OpenNoSymlinkDir(%s) got %v, want one of %v", tc.path, err, tc.wants)
		}
	}

	filePath := filepath.Join(realDir, "ok.txt")
	mustWrite(t, filePath, "hello", 0o600)
	if got, err := ReadRegularNoFollowBounded(filePath, 5); err != nil || string(got) != "hello" {
		t.Fatalf("ReadRegularNoFollowBounded exact = (%q, %v)", got, err)
	}

	symFile := filepath.Join(realDir, "link.txt")
	mustSymlink(t, filePath, symFile)
	fifoPath := filepath.Join(realDir, "pipe.fifo")
	if err := unix.Mkfifo(fifoPath, 0o600); err != nil {
		t.Fatalf("mkfifo: %v", err)
	}
	for _, tc := range []struct {
		path string
		cap  int64
		want error
	}{
		{filePath, 4, ErrLimitExceeded},
		{realDir, 64, ErrUnsupportedType},
		{symFile, 64, unix.ELOOP},
		{fifoPath, 64, ErrUnsupportedType},
	} {
		if _, err := ReadRegularNoFollowBounded(tc.path, tc.cap); !errors.Is(err, tc.want) {
			t.Fatalf("ReadRegularNoFollowBounded(%s, %d) got %v, want %v", tc.path, tc.cap, err, tc.want)
		}
	}

	_, missingErr := ReadRegularNoFollowBounded(filepath.Join(realDir, "missing.txt"), 64)
	var pe *os.PathError
	if !errors.Is(missingErr, os.ErrNotExist) || !errors.As(missingErr, &pe) {
		t.Fatalf("ReadRegularNoFollowBounded missing got %T (%v), want *os.PathError wrapping os.ErrNotExist", missingErr, missingErr)
	}
}
