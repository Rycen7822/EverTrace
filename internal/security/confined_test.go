package security

import (
	"bytes"
	"context"
	"errors"
	"fmt"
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
	if err := os.Chmod(path, mode); err != nil {
		t.Fatalf("chmod %s %o: %v", path, mode, err)
	}
}

// TestConfinedRootSymlinkFIFOAncestorTOCTOU covers T-07 confinement invariants.
func TestConfinedRootSymlinkFIFOAncestorTOCTOU(t *testing.T) {
	// 1. Sticky 01777 parent -> 0700 private user dir -> 0755 external root -> 0644 file succeeds.
	// Create directly under /tmp (01777) with mode 0755 so there is no hidden 0700 parent
	// from t.TempDir()'s outer directory; tests below control the exact private boundary.
	base, err := os.MkdirTemp("/tmp", "et-confine-")
	if err != nil {
		t.Fatalf("mkdirtemp: %v", err)
	}
	defer os.RemoveAll(base)
	if err := os.Chmod(base, 0o755); err != nil {
		t.Fatalf("chmod base 0755: %v", err)
	}
	stickyParent := filepath.Join(base, "sticky")
	mkdirMode(t, stickyParent, 0o777|os.ModeSticky)
	privDir := filepath.Join(stickyParent, "private")
	mkdirMode(t, privDir, 0o700)
	extRootPath := filepath.Join(privDir, "sessions")
	mkdirMode(t, extRootPath, 0o755)
	subDir := filepath.Join(extRootPath, "2026")
	mkdirMode(t, subDir, 0o755)
	targetFile := filepath.Join(subDir, "rollout.jsonl")
	if err := os.WriteFile(targetFile, []byte("line1\nline2\n"), 0o644); err != nil {
		t.Fatalf("write target: %v", err)
	}

	extRoot, err := OpenExternalSource(extRootPath)
	if err != nil {
		t.Fatalf("OpenExternalSource under sticky+0700 failed: %v", err)
	}
	defer extRoot.Close()

	// Sibling file write bumps external root mtime/ctime, which MUST be ignored by Revalidate().
	if err := os.WriteFile(filepath.Join(extRootPath, "sibling.tmp"), []byte("x"), 0o600); err != nil {
		t.Fatalf("write sibling: %v", err)
	}
	if err := extRoot.Revalidate(); err != nil {
		t.Fatalf("external root Revalidate should ignore root mtime/ctime change, got %v", err)
	}
	if extRoot.OSRoot() == nil {
		t.Fatalf("expected non-nil os.Root handle")
	}

	// Loosening the sole private ancestor from 0700 -> 0755 MUST fail Revalidate closed.
	if err := os.Chmod(privDir, 0o755); err != nil {
		t.Fatalf("chmod privDir 0755: %v", err)
	}
	if err := extRoot.Revalidate(); !errors.Is(err, ErrUnsupportedType) {
		t.Fatalf("expected ErrUnsupportedType after loosening private ancestor, got %v", err)
	}
	if err := os.Chmod(privDir, 0o700); err != nil {
		t.Fatalf("restore privDir 0700: %v", err)
	}
	if err := extRoot.Revalidate(); err != nil {
		t.Fatalf("Revalidate after restoring 0700: %v", err)
	}

	// ConfineBasic opens via canonical path + os.Root and enforces relative confinement.
	basicRoot, err := OpenConfinedBasic(extRootPath)
	if err != nil {
		t.Fatalf("OpenConfinedBasic: %v", err)
	}
	defer basicRoot.Close()
	if basicRoot.OSRoot() == nil {
		t.Fatalf("expected non-nil os.Root on basicRoot")
	}
	if _, _, err := basicRoot.ReadFileBounded(context.Background(), "../secret.txt", 64, LimitSingleFile); !errors.Is(err, ErrInvalidPath) {
		t.Fatalf("expected ErrInvalidPath on basicRoot escape, got %v", err)
	}

	// Valid read succeeds and returns exact FileIdentity.
	data, id, err := extRoot.ReadFileBounded(context.Background(), "2026/rollout.jsonl", 1024, LimitSingleFile)
	if err != nil {
		t.Fatalf("ReadFileBounded failed: %v", err)
	}
	if string(data) != "line1\nline2\n" || id.Size != 12 {
		t.Fatalf("unexpected read result: data=%q id=%+v", data, id)
	}

	// Range read with Pread matches and catches stale expected identity.
	chunk, err := extRoot.ReadRangeAt(context.Background(), "2026/rollout.jsonl", 6, 6, id)
	if err != nil || string(chunk) != "line2\n" {
		t.Fatalf("ReadRangeAt failed: chunk=%q err=%v", chunk, err)
	}
	staleID := id
	staleID.Size++
	if _, err := extRoot.ReadRangeAt(context.Background(), "2026/rollout.jsonl", 0, 5, staleID); !errors.Is(err, ErrChanged) {
		t.Fatalf("expected ErrChanged on stale identity, got %v", err)
	}

	// ReadFirstRecord reads line1 without '\n' and deducts bytes from remaining budget.
	rem := 64
	firstRec, err := extRoot.ReadFirstRecord(context.Background(), "2026/rollout.jsonl", id, 32, &rem)
	if err != nil || string(firstRec) != "line1" {
		t.Fatalf("ReadFirstRecord: got %q err=%v", firstRec, err)
	}
	if rem >= 64 {
		t.Fatalf("expected remaining budget to decrease, still %d", rem)
	}

	// 2. Non-sticky 0777 ancestor above 0700 private dir MUST be rejected!
	worldParent := filepath.Join(base, "world")
	mkdirMode(t, worldParent, 0o777)
	worldPriv := filepath.Join(worldParent, "private")
	mkdirMode(t, worldPriv, 0o700)
	if r, err := OpenExternalSource(worldPriv); err == nil {
		r.Close()
		t.Fatalf("expected OpenExternalSource to reject non-sticky 0777 ancestor")
	} else if !errors.Is(err, ErrUnsupportedType) {
		t.Fatalf("expected ErrUnsupportedType for 0777 ancestor, got %v", err)
	}

	// 3. Missing private ancestor (all 0755 under sticky parent) MUST be rejected!
	publicOnly := filepath.Join(stickyParent, "pub1", "pub2")
	mkdirMode(t, publicOnly, 0o755)
	if err := os.Chmod(filepath.Join(stickyParent, "pub1"), 0o755); err != nil {
		t.Fatalf("chmod pub1: %v", err)
	}
	if r, err := OpenExternalSource(publicOnly); err == nil {
		r.Close()
		t.Fatalf("expected OpenExternalSource to require at least one 0700 private ancestor")
	} else if !errors.Is(err, ErrUnsupportedType) {
		t.Fatalf("expected ErrUnsupportedType when no private ancestor, got %v", err)
	}

	// 4. Strict relative path validation & symlink rejection.
	outside := filepath.Join(base, "secret.txt")
	if err := os.WriteFile(outside, []byte("top-secret"), 0o600); err != nil {
		t.Fatalf("write outside: %v", err)
	}
	if err := os.Symlink(outside, filepath.Join(extRootPath, "leaf-link")); err != nil {
		t.Fatalf("symlink leaf: %v", err)
	}
	if err := os.Symlink(base, filepath.Join(extRootPath, "dir-link")); err != nil {
		t.Fatalf("symlink dir: %v", err)
	}

	for _, bad := range []string{"", "/", "/etc/passwd", "../secret.txt", "2026/../secret.txt", "2026//rollout.jsonl", "2026/", "./2026/rollout.jsonl", "a\x00b"} {
		if _, _, err := extRoot.ReadFileBounded(context.Background(), bad, 1024, LimitSingleFile); !errors.Is(err, ErrInvalidPath) {
			t.Fatalf("expected ErrInvalidPath for %q, got %v", bad, err)
		}
	}
	if _, _, err := extRoot.ReadFileBounded(context.Background(), "leaf-link", 1024, LimitSingleFile); !errors.Is(err, ErrUnsupportedType) {
		t.Fatalf("expected ErrUnsupportedType on leaf symlink, got %v", err)
	}
	if _, _, err := extRoot.ReadFileBounded(context.Background(), "dir-link/secret.txt", 1024, LimitSingleFile); !errors.Is(err, ErrUnsupportedType) {
		t.Fatalf("expected ErrUnsupportedType on intermediate symlink, got %v", err)
	}

	// 5. FIFO (named pipe) MUST fail immediately with ErrUnsupportedType (O_NONBLOCK prevents hang!).
	fifoPath := filepath.Join(extRootPath, "trap.fifo")
	if err := unix.Mkfifo(fifoPath, 0o600); err != nil {
		t.Fatalf("mkfifo: %v", err)
	}
	done := make(chan error, 1)
	go func() {
		_, _, err := extRoot.ReadFileBounded(context.Background(), "trap.fifo", 1024, LimitSingleFile)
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
	if _, err := extRoot.ProbeRegularFile(context.Background(), "trap.fifo"); !errors.Is(err, ErrUnsupportedType) {
		t.Fatalf("expected ErrUnsupportedType probing FIFO, got %v", err)
	}
	if f, _, err := OpenRegularNoFollow(fifoPath); err == nil {
		f.Close()
		t.Fatalf("expected OpenRegularNoFollow to reject FIFO")
	} else if !errors.Is(err, ErrUnsupportedType) {
		t.Fatalf("expected ErrUnsupportedType from OpenRegularNoFollow on FIFO, got %v", err)
	}

	// 6. ProbeRegularFile returns (nil, nil) ONLY on confirmed ENOENT; errors on symlink/non-dir.
	if got, err := extRoot.ProbeRegularFile(context.Background(), "2026/missing.jsonl"); err != nil || got != nil {
		t.Fatalf("expected (nil, nil) on ENOENT, got (%+v, %v)", got, err)
	}
	if got, err := extRoot.ProbeRegularFile(context.Background(), "no-such-dir/missing.jsonl"); err != nil || got != nil {
		t.Fatalf("expected (nil, nil) on missing subdir ENOENT, got (%+v, %v)", got, err)
	}
	if _, err := extRoot.ProbeRegularFile(context.Background(), "leaf-link"); !errors.Is(err, ErrUnsupportedType) {
		t.Fatalf("expected error probing leaf symlink, got %v", err)
	}
	if _, err := extRoot.ProbeRegularFile(context.Background(), "2026/rollout.jsonl/child"); !errors.Is(err, ErrUnsupportedType) {
		t.Fatalf("expected error probing beneath non-dir, got %v", err)
	}

	// 7. Closed byte budgets: exact == limit succeeds, limit + 1 fails with exact LimitKind.
	if _, _, err := extRoot.ReadFile(context.Background(), "2026/rollout.jsonl", ReadLimits{
		SingleFileRemaining:     12,
		UntrackedTotalRemaining: 100,
		BundleRemaining:         100,
	}); err != nil {
		t.Fatalf("exact budget should succeed, got %v", err)
	}
	for _, tc := range []struct {
		name   string
		limits ReadLimits
		want   LimitKind
	}{
		{"single", ReadLimits{SingleFileRemaining: 11, UntrackedTotalRemaining: 100, BundleRemaining: 100}, LimitSingleFile},
		{"untracked", ReadLimits{SingleFileRemaining: 100, UntrackedTotalRemaining: 11, BundleRemaining: 100}, LimitUntrackedTotal},
		{"bundle", ReadLimits{SingleFileRemaining: 100, UntrackedTotalRemaining: 100, BundleRemaining: 11}, LimitBundle},
	} {
		_, _, err := extRoot.ReadFile(context.Background(), "2026/rollout.jsonl", tc.limits)
		var le *LimitExceededError
		if !errors.As(err, &le) || !errors.Is(err, ErrLimitExceeded) || le.Kind != tc.want {
			t.Fatalf("%s budget: got %v, want LimitExceeded(%v)", tc.name, err, tc.want)
		}
	}

	// 8. Expired context deadline fails closed with ErrDeadline.
	canceledCtx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, _, err := extRoot.ReadFileBounded(canceledCtx, "2026/rollout.jsonl", 1024, LimitSingleFile); !errors.Is(err, ErrDeadline) {
		t.Fatalf("expected ErrDeadline on canceled ctx, got %v", err)
	}

	// 9. Mid-read TOCTOU file growth / replacement is caught by beforeReadHook!
	growFile := filepath.Join(extRootPath, "growing.txt")
	if err := os.WriteFile(growFile, []byte("hello"), 0o600); err != nil {
		t.Fatalf("write growing: %v", err)
	}
	_, _, err = extRoot.readFileImpl(context.Background(), "growing.txt", ReadLimits{
		SingleFileRemaining:     100,
		UntrackedTotalRemaining: 100,
		BundleRemaining:         100,
	}, true, func() {
		f, err := os.OpenFile(growFile, os.O_WRONLY|os.O_APPEND, 0)
		if err == nil {
			_, _ = f.WriteString("-grown")
			_ = f.Close()
		}
	})
	if !errors.Is(err, ErrChanged) {
		t.Fatalf("expected ErrChanged on mid-read growth, got %v", err)
	}

	// 10. ABA root swap detection on external root (rename away + recreate at same path).
	abaParent := filepath.Join(privDir, "aba-host")
	mkdirMode(t, abaParent, 0o755)
	abaRoot, err := OpenExternalSource(abaParent)
	if err != nil {
		t.Fatalf("OpenExternalSource aba: %v", err)
	}
	defer abaRoot.Close()
	movedAway := filepath.Join(privDir, "aba-moved")
	if err := os.Rename(abaParent, movedAway); err != nil {
		t.Fatalf("rename away: %v", err)
	}
	mkdirMode(t, abaParent, 0o755)
	if err := abaRoot.Revalidate(); !errors.Is(err, ErrChanged) {
		t.Fatalf("expected ErrChanged on ABA root swap, got %v", err)
	}

	// 11. OpenOwnedPrivate enforces mode&0o022==0, rejects relative/symlink, supports Renameat2(RENAME_NOREPLACE).
	ownedParentPath := filepath.Join(base, "owned-parent")
	mkdirMode(t, ownedParentPath, 0o700)
	ownedParent, err := OpenOwnedPrivate(ownedParentPath)
	if err != nil {
		t.Fatalf("OpenOwnedPrivate: %v", err)
	}
	defer ownedParent.Close()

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
	srcDir, err := OpenOwnedPrivate(srcDirPath)
	if err != nil {
		t.Fatalf("open staging: %v", err)
	}
	defer srcDir.Close()

	existingDst := filepath.Join(ownedParentPath, "taken")
	mkdirMode(t, existingDst, 0o700)
	if err := ownedParent.PublishDirectoryNoReplace(srcDir, "taken"); err == nil {
		t.Fatalf("expected PublishDirectoryNoReplace to reject existing target")
	}
	if err := ownedParent.PublishDirectoryNoReplace(srcDir, "published"); err != nil {
		t.Fatalf("PublishDirectoryNoReplace to fresh target failed: %v", err)
	}
	if _, err := os.Stat(filepath.Join(ownedParentPath, "published")); err != nil {
		t.Fatalf("published dir missing: %v", err)
	}

	// 12. ListDirectory & ListDirectoryWindow pagination + concurrent reads under -race.
	listDir := filepath.Join(ownedParentPath, "items")
	mkdirMode(t, listDir, 0o700)
	for _, name := range []string{"a.txt", "b.txt", "c.txt", "d.txt"} {
		if err := os.WriteFile(filepath.Join(listDir, name), []byte(name), 0o600); err != nil {
			t.Fatalf("write %s: %v", name, err)
		}
	}
	listRoot, err := OpenOwnedPrivate(listDir)
	if err != nil {
		t.Fatalf("OpenOwnedPrivate listDir: %v", err)
	}
	defer listRoot.Close()

	page1, more1, err := listRoot.ListDirectoryWindow(context.Background(), "", "", 2, nil)
	if err != nil || !more1 || len(page1) != 2 || page1[0].Name != "a.txt" || page1[1].Name != "b.txt" {
		t.Fatalf("unexpected page1: entries=%+v more=%v err=%v", page1, more1, err)
	}
	page2, more2, err := listRoot.ListDirectoryWindow(context.Background(), "", page1[1].Name, 2, nil)
	if err != nil || more2 || len(page2) != 2 || page2[0].Name != "c.txt" || page2[1].Name != "d.txt" {
		t.Fatalf("unexpected page2: entries=%+v more=%v err=%v", page2, more2, err)
	}

	var wg sync.WaitGroup
	for range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			b, _, err := listRoot.ReadFileBounded(context.Background(), "a.txt", 64, LimitSingleFile)
			if err != nil || string(b) != "a.txt" {
				t.Errorf("concurrent read failed: b=%q err=%v", b, err)
			}
		}()
	}
	wg.Wait()
}

func TestPeerCredAndProcInspection(t *testing.T) {
	// Use a short /tmp path so sun_path stays well under Linux's 108-byte limit.
	sockDir, err := os.MkdirTemp("/tmp", "et-peer-")
	if err != nil {
		t.Fatalf("mkdirtemp: %v", err)
	}
	defer os.RemoveAll(sockDir)
	sockPath := filepath.Join(sockDir, "p.sock")

	ln, err := net.ListenUnix("unix", &net.UnixAddr{Name: sockPath, Net: "unix"})
	if err != nil {
		t.Fatalf("ListenUnix: %v", err)
	}
	defer ln.Close()

	srvCh := make(chan *net.UnixConn, 1)
	go func() {
		c, err := ln.AcceptUnix()
		if err == nil {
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

	euid := uint32(os.Geteuid())
	cred, err := ReadPeerCred(srv)
	if err != nil {
		t.Fatalf("ReadPeerCred: %v", err)
	}
	if int(cred.PID) != os.Getpid() || cred.UID != euid {
		t.Fatalf("unexpected peer cred: %+v", cred)
	}

	peer, err := VerifyPeerCred(srv, euid)
	if err != nil {
		t.Fatalf("VerifyPeerCred: %v", err)
	}
	if int(peer.Cred.PID) != os.Getpid() || int(peer.PPID) != os.Getppid() || len(peer.Cmdline) == 0 || peer.ExePath == "" {
		t.Fatalf("unexpected PeerIdentity: %+v", peer)
	}

	// Foreign UID must be rejected.
	if _, err := VerifyPeerCred(srv, euid+1); !errors.Is(err, ErrPeerUnauthorized) {
		t.Fatalf("expected ErrPeerUnauthorized for foreign UID, got %v", err)
	}

	// InspectPeerAndParent verifies both peer and direct parent process (same UID/ns).
	if childPeer, parentPeer, err := InspectPeerAndParent(srv, euid); err == nil {
		if childPeer.PPID != parentPeer.Cred.PID || len(parentPeer.Cmdline) == 0 {
			t.Fatalf("unexpected parent peer inspection: child=%+v parent=%+v", childPeer, parentPeer)
		}
	}

	// Direct parent inspection (self & parent share UID in test runner).
	proc, err := InspectProcess(int32(os.Getpid()))
	if err != nil {
		t.Fatalf("InspectProcess(self): %v", err)
	}
	defer proc.Close()
	if err := proc.Revalidate(); err != nil {
		t.Fatalf("ProcessInfo.Revalidate: %v", err)
	}
	cwd, err := proc.ReadCwd()
	if err != nil || cwd == "" {
		t.Fatalf("ReadCwd: %q err=%v", cwd, err)
	}
	envBytes, err := proc.ReadEnviron()
	if err != nil || len(envBytes) == 0 {
		t.Fatalf("ReadEnviron: len=%d err=%v", len(envBytes), err)
	}
	if _, _, err := LookupEnvValue(envBytes, "PATH"); err != nil {
		t.Fatalf("LookupEnvValue(PATH): %v", err)
	}

	// Pure parser edge cases: comm containing spaces and nested parens.
	statLine := fmt.Sprintf("4242 (my (weird) proc) S 1001 4242 1001 0 -1 4194304 1 0 0 0 0 0 0 0 20 0 1 0 987654321 0 0")
	ppid, startTime, err := ParseProcStat([]byte(statLine))
	if err != nil || ppid != 1001 || startTime != 987654321 {
		t.Fatalf("ParseProcStat failed: ppid=%d start=%d err=%v", ppid, startTime, err)
	}

	args, err := ParseProcCmdline([]byte("prog\x00--flag\x00val\x00"))
	if err != nil || len(args) != 3 || args[0] != "prog" || args[2] != "val" {
		t.Fatalf("ParseProcCmdline: args=%v err=%v", args, err)
	}
	if _, err := ParseProcCmdline([]byte("no-nul-terminator")); err == nil {
		t.Fatalf("expected error on non-NUL-terminated cmdline")
	}

	// LookupEnvValue fails closed on duplicate keys.
	dupEnv := bytes.Join([][]byte{[]byte("HOME=/a"), []byte("HOME=/b"), {}}, []byte{0})
	if _, _, err := LookupEnvValue(dupEnv, "HOME"); err == nil {
		t.Fatalf("expected error on duplicate env key")
	}
}
