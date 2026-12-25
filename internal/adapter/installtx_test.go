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

	// 1. Existing file: atomic publish creates 0600 backup and Rollback restores bytes & perms.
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

	// 2. Concurrent edit BEFORE Publish must abort Publish without clobbering user's edit.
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

	// 3. Concurrent user edit AFTER Publish MUST prevent Rollback from clobbering user's edit!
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

	// 4. Reject symlink target, symlink ancestor, unsafe parent permissions, >1 MiB target.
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

func TestTxReverseRollbackAndPreservesConcurrentEdit(t *testing.T) {
	base := t.TempDir()
	dir := filepath.Join(base, "txdir")
	if err := EnsureInstallParent(dir); err != nil {
		t.Fatalf("EnsureInstallParent: %v", err)
	}
	exists, err := DirExistsNoSymlink(dir)
	if err != nil || !exists {
		t.Fatalf("DirExistsNoSymlink: exists=%v err=%v", exists, err)
	}

	f1Path := filepath.Join(dir, "one.json")
	f2Path := filepath.Join(dir, "two.json") // newly created
	f3Path := filepath.Join(dir, "three.json")
	if err := os.WriteFile(f1Path, []byte(`{"v":1}`), 0o600); err != nil {
		t.Fatalf("write f1: %v", err)
	}
	if err := os.WriteFile(f3Path, []byte(`{"v":3}`), 0o600); err != nil {
		t.Fatalf("write f3: %v", err)
	}

	// Case A: postPublish fails -> all 3 files roll back cleanly (f1 & f3 restored, f2 removed).
	txA := NewTx()
	defer txA.Close()
	if _, err := txA.Stage(f1Path, []byte(`{"v":11}`)); err != nil {
		t.Fatalf("stage f1: %v", err)
	}
	if _, err := txA.Stage(f2Path, []byte(`{"v":22}`)); err != nil {
		t.Fatalf("stage f2: %v", err)
	}
	if _, err := txA.StageDelete(f3Path); err != nil {
		t.Fatalf("stage delete f3: %v", err)
	}

	hookErr := errors.New("simulated systemd failure")
	_, err = txA.Commit(func() error { return hookErr })
	var txErr *TxError
	if !errors.As(err, &txErr) || !errors.Is(err, hookErr) {
		t.Fatalf("expected TxError wrapping hookErr, got %v", err)
	}
	if len(txErr.RollbackErrors) != 0 {
		t.Fatalf("expected clean rollback, got rollback errors: %v", txErr.RollbackErrors)
	}
	if b, _ := os.ReadFile(f1Path); string(b) != `{"v":1}` {
		t.Fatalf("f1 not restored: %q", b)
	}
	if _, err := os.Lstat(f2Path); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("f2 should have been removed on rollback, err=%v", err)
	}
	if b, _ := os.ReadFile(f3Path); string(b) != `{"v":3}` {
		t.Fatalf("deleted f3 not restored on rollback: %q", b)
	}

	// Case B: User concurrently edits f2 during postPublish before postPublish fails.
	// Reverse rollback must restore f3 and f1, while REFUSING to clobber user's edit on f2!
	txB := NewTx()
	defer txB.Close()
	if _, err := txB.Stage(f1Path, []byte(`{"v":100}`)); err != nil {
		t.Fatalf("stage f1: %v", err)
	}
	if _, err := txB.Stage(f2Path, []byte(`{"v":200}`)); err != nil {
		t.Fatalf("stage f2: %v", err)
	}
	if _, err := txB.Stage(f3Path, []byte(`{"v":300}`)); err != nil {
		t.Fatalf("stage f3: %v", err)
	}

	userEdit := []byte(`{"user":"concurrent-keep"}`)
	_, err = txB.Commit(func() error {
		if err := os.WriteFile(f2Path, userEdit, 0o600); err != nil {
			t.Fatalf("simulate concurrent user edit: %v", err)
		}
		return hookErr
	})
	var txErrB *TxError
	if !errors.As(err, &txErrB) {
		t.Fatalf("expected TxError, got %v", err)
	}
	if b, _ := os.ReadFile(f1Path); string(b) != `{"v":1}` {
		t.Fatalf("f1 should still roll back: %q", b)
	}
	if b, _ := os.ReadFile(f3Path); string(b) != `{"v":3}` {
		t.Fatalf("f3 should still roll back: %q", b)
	}
	if b, _ := os.ReadFile(f2Path); !bytes.Equal(b, userEdit) {
		t.Fatalf("tx rollback clobbered concurrent user edit on f2: got %q", b)
	}
	foundF2 := false
	for _, p := range txErrB.Preserved {
		if p == f2Path {
			foundF2 = true
			break
		}
	}
	if !foundF2 {
		t.Fatalf("expected f2 in TxError.Preserved, got %v", txErrB.Preserved)
	}

	// ShellQuotePath checks.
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
