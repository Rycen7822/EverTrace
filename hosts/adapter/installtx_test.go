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
		t.Fatal(err)
	}
	_ = os.Chmod(dir, 0o700)

	target := filepath.Join(dir, "config.toml")
	orig := []byte("user_key = \"original\"\n")
	if err := os.WriteFile(target, orig, 0o644); err != nil {
		t.Fatal(err)
	}
	_ = os.Chmod(target, 0o644)

	f, err := OpenInstallFile(target)
	if err != nil {
		t.Fatalf("OpenInstallFile: %v", err)
	}
	defer f.Close()
	if gotOrig, existed := f.Original(); !existed || !bytes.Equal(gotOrig, orig) {
		t.Fatalf("Original = (%v, %q)", existed, gotOrig)
	}

	updated := []byte("user_key = \"original\"\n# managed\n")
	f.SetDesired(updated)
	if err := f.Publish(); err != nil || !f.IsChanged() || f.BackupPath() == "" {
		t.Fatalf("Publish: err=%v changed=%v bak=%q", err, f.IsChanged(), f.BackupPath())
	}
	var st unix.Stat_t
	if err := unix.Lstat(f.BackupPath(), &st); err != nil || st.Mode&0o777 != 0o600 {
		t.Fatalf("backup mode=%o err=%v, want 0600", st.Mode&0o777, err)
	}
	if onDisk, err := os.ReadFile(target); err != nil || !bytes.Equal(onDisk, updated) {
		t.Fatalf("target after publish: %q err=%v", onDisk, err)
	}

	if err := f.Rollback(); err != nil {
		t.Fatalf("Rollback: %v", err)
	}
	if restored, err := os.ReadFile(target); err != nil || !bytes.Equal(restored, orig) {
		t.Fatalf("target after rollback: %q err=%v", restored, err)
	}
	if err := unix.Lstat(target, &st); err != nil || st.Mode&0o777 != 0o644 {
		t.Fatalf("rollback mode=%o err=%v, want 0644", st.Mode&0o777, err)
	}

	f2, err := OpenInstallFile(target)
	if err != nil {
		t.Fatal(err)
	}
	defer f2.Close()
	f2.SetDesired([]byte("installer-write"))
	userEditBefore := []byte("user-concurrent-edit-before-publish\n")
	_ = os.WriteFile(target, userEditBefore, 0o600)
	if err := f2.Publish(); !errors.Is(err, ErrInstallConcurrentEdit) {
		t.Fatalf("Publish concurrent edit got %v, want ErrInstallConcurrentEdit", err)
	}
	if got, _ := os.ReadFile(target); !bytes.Equal(got, userEditBefore) {
		t.Fatalf("Publish clobbered concurrent edit: %q", got)
	}

	f3, err := OpenInstallFile(target)
	if err != nil {
		t.Fatal(err)
	}
	defer f3.Close()
	f3.SetDesired([]byte("installed-v2\n"))
	if err := f3.Publish(); err != nil {
		t.Fatalf("f3 Publish: %v", err)
	}
	userEditAfter := []byte("user-edited-after-publish-must-survive\n")
	_ = os.WriteFile(target, userEditAfter, 0o600)
	if err := f3.Rollback(); !errors.Is(err, ErrInstallConcurrentEdit) {
		t.Fatalf("Rollback concurrent edit got %v, want ErrInstallConcurrentEdit", err)
	}
	if got, _ := os.ReadFile(target); !bytes.Equal(got, userEditAfter) {
		t.Fatalf("Rollback clobbered concurrent edit: %q", got)
	}
	if _, err := os.Stat(f3.BackupPath()); err != nil {
		t.Fatalf("backup not preserved: %v", err)
	}

	symTarget := filepath.Join(dir, "sym.toml")
	_ = os.Symlink(target, symTarget)
	bigTarget := filepath.Join(dir, "huge.toml")
	_ = os.WriteFile(bigTarget, bytes.Repeat([]byte("a"), int(MaxInstallFileBytes)+1), 0o600)
	unsafeDir := filepath.Join(base, "unsafe-770")
	_ = os.MkdirAll(unsafeDir, 0o770)
	_ = os.Chmod(unsafeDir, 0o770)

	for _, tc := range []struct {
		path string
		want error
	}{
		{symTarget, ErrInstallInvalidType},
		{bigTarget, ErrInstallResourceExhausted},
		{filepath.Join(unsafeDir, "a.toml"), ErrInstallInvalidPermissions},
	} {
		if fBad, err := OpenInstallFile(tc.path); err == nil {
			fBad.Close()
			t.Fatalf("OpenInstallFile(%s) succeeded, want %v", tc.path, tc.want)
		} else if !errors.Is(err, tc.want) {
			t.Fatalf("OpenInstallFile(%s) got %v, want %v", tc.path, err, tc.want)
		}
	}
}

func TestEnsureInstallParentAndShellQuotePath(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "txdir")
	if err := EnsureInstallParent(dir); err != nil {
		t.Fatalf("EnsureInstallParent: %v", err)
	}
	if exists, err := DirExistsNoSymlink(dir); err != nil || !exists {
		t.Fatalf("DirExistsNoSymlink = (%v, %v)", exists, err)
	}
	if q, err := ShellQuotePath("/opt/my'bin/hook"); err != nil || q != `'/opt/my'\''bin/hook'` {
		t.Fatalf("ShellQuotePath = (%q, %v)", q, err)
	}
	for _, bad := range []string{"relative/bin", "/bad\npath"} {
		if _, err := ShellQuotePath(bad); !errors.Is(err, ErrInstallInvalidType) {
			t.Fatalf("ShellQuotePath(%q) got %v, want ErrInstallInvalidType", bad, err)
		}
	}
}
