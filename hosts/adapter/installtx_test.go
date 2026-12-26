package adapter

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"golang.org/x/sys/unix"
)

func TestInstallFilePublishRollbackAndTOCTOU(t *testing.T) {
	base := t.TempDir()
	dir := filepath.Join(base, "cfg")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatalf("chmod: %v", err)
	}

	target := filepath.Join(dir, "config.toml")
	orig := []byte("user_key = \"original\"\n")
	if err := os.WriteFile(target, orig, 0o644); err != nil {
		t.Fatalf("write target: %v", err)
	}
	if err := os.Chmod(target, 0o644); err != nil {
		t.Fatalf("chmod target 0644: %v", err)
	}

	f, err := OpenInstallFile(target)
	if err != nil {
		t.Fatalf("OpenInstallFile: %v", err)
	}
	defer f.Close()

	gotOrig, existed := f.Original()
	if !existed || !bytes.Equal(gotOrig, orig) {
		t.Fatalf("unexpected Original: existed=%v bytes=%q", existed, gotOrig)
	}

	updated := []byte("user_key = \"original\"\n# managed\n")
	f.SetDesired(updated)
	if err := f.Publish(); err != nil {
		t.Fatalf("Publish: %v", err)
	}
	if !f.IsChanged() || f.BackupPath() == "" {
		t.Fatalf("expected changed=true and non-empty backup")
	}
	var bakSt unix.Stat_t
	if err := unix.Lstat(f.BackupPath(), &bakSt); err != nil || bakSt.Mode&0o777 != 0o600 {
		t.Fatalf("backup must be 0600, got mode=%o err=%v", bakSt.Mode&0o777, err)
	}
	onDisk, err := os.ReadFile(target)
	if err != nil || !bytes.Equal(onDisk, updated) {
		t.Fatalf("target after publish: %q err=%v", onDisk, err)
	}

	if err := f.Rollback(); err != nil {
		t.Fatalf("Rollback: %v", err)
	}
	restored, err := os.ReadFile(target)
	if err != nil || !bytes.Equal(restored, orig) {
		t.Fatalf("target after rollback: %q err=%v", restored, err)
	}
	var restSt unix.Stat_t
	if err := unix.Lstat(target, &restSt); err != nil || restSt.Mode&0o777 != 0o644 {
		t.Fatalf("expected original 0644 mode restored, got %o err=%v", restSt.Mode&0o777, err)
	}

	f2, err := OpenInstallFile(target)
	if err != nil {
		t.Fatalf("OpenInstallFile f2: %v", err)
	}
	defer f2.Close()
	f2.SetDesired([]byte("installer-write"))
	userEditBefore := []byte("user-concurrent-edit-before-publish\n")
	if err := os.WriteFile(target, userEditBefore, 0o600); err != nil {
		t.Fatalf("concurrent write before publish: %v", err)
	}
	if err := f2.Publish(); !errors.Is(err, ErrInstallConcurrentEdit) {
		t.Fatalf("expected ErrInstallConcurrentEdit before publish, got %v", err)
	}
	if got, _ := os.ReadFile(target); !bytes.Equal(got, userEditBefore) {
		t.Fatalf("Publish clobbered concurrent user edit: got %q", got)
	}

	f3, err := OpenInstallFile(target)
	if err != nil {
		t.Fatalf("OpenInstallFile f3: %v", err)
	}
	defer f3.Close()
	f3.SetDesired([]byte("installed-v2\n"))
	if err := f3.Publish(); err != nil {
		t.Fatalf("f3 Publish: %v", err)
	}
	userEditAfter := []byte("user-edited-after-publish-must-survive\n")
	if err := os.WriteFile(target, userEditAfter, 0o600); err != nil {
		t.Fatalf("user edit after publish: %v", err)
	}
	if err := f3.Rollback(); !errors.Is(err, ErrInstallConcurrentEdit) {
		t.Fatalf("expected ErrInstallConcurrentEdit on rollback, got %v", err)
	}
	if got, _ := os.ReadFile(target); !bytes.Equal(got, userEditAfter) {
		t.Fatalf("Rollback clobbered concurrent user edit! got %q", got)
	}
	if _, err := os.Stat(f3.BackupPath()); err != nil {
		t.Fatalf("backup should remain preserved when rollback refuses clobber: %v", err)
	}

	symTarget := filepath.Join(dir, "sym.toml")
	if err := os.Symlink(target, symTarget); err != nil {
		t.Fatalf("symlink: %v", err)
	}
	if fSym, err := OpenInstallFile(symTarget); err == nil {
		fSym.Close()
		t.Fatalf("expected symlink target rejection")
	} else if !errors.Is(err, ErrInstallInvalidType) {
		t.Fatalf("expected ErrInstallInvalidType on symlink, got %v", err)
	}

	bigTarget := filepath.Join(dir, "huge.toml")
	if err := os.WriteFile(bigTarget, bytes.Repeat([]byte("a"), int(MaxInstallFileBytes)+1), 0o600); err != nil {
		t.Fatalf("write huge: %v", err)
	}
	if fBig, err := OpenInstallFile(bigTarget); err == nil {
		fBig.Close()
		t.Fatalf("expected >1MiB file rejection")
	} else if !errors.Is(err, ErrInstallResourceExhausted) {
		t.Fatalf("expected ErrInstallResourceExhausted, got %v", err)
	}

	unsafeDir := filepath.Join(base, "unsafe-770")
	if err := os.MkdirAll(unsafeDir, 0o770); err != nil {
		t.Fatalf("mkdir unsafe: %v", err)
	}
	if err := os.Chmod(unsafeDir, 0o770); err != nil {
		t.Fatalf("chmod unsafe: %v", err)
	}
	if fUnsafe, err := OpenInstallFile(filepath.Join(unsafeDir, "a.toml")); err == nil {
		fUnsafe.Close()
		t.Fatalf("expected 0770 parent rejection")
	} else if !errors.Is(err, ErrInstallInvalidPermissions) {
		t.Fatalf("expected ErrInstallInvalidPermissions, got %v", err)
	}
}

func TestEnsureInstallParentAndShellQuotePath(t *testing.T) {
	base := t.TempDir()
	dir := filepath.Join(base, "txdir")
	if err := EnsureInstallParent(dir); err != nil {
		t.Fatalf("EnsureInstallParent: %v", err)
	}
	exists, err := DirExistsNoSymlink(dir)
	if err != nil || !exists {
		t.Fatalf("DirExistsNoSymlink: exists=%v err=%v", exists, err)
	}

	if q, err := ShellQuotePath("/opt/my'bin/hook"); err != nil || q != `'/opt/my'\''bin/hook'` {
		t.Fatalf("ShellQuotePath: q=%q err=%v", q, err)
	}
	if _, err := ShellQuotePath("relative/bin"); !errors.Is(err, ErrInstallInvalidType) {
		t.Fatalf("expected error on relative path")
	}
	if _, err := ShellQuotePath("/bad\npath"); !errors.Is(err, ErrInstallInvalidType) {
		t.Fatalf("expected error on control char path")
	}
}
