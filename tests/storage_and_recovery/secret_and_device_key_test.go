//go:build linux

package storage_and_recovery_test

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"evertrace/internal/security"
	"evertrace/internal/testkit"
)

func TestSecretRedactionNonUTF8OverlapJSONPreviewAndKeyedDigest(t *testing.T) {
	t.Parallel()
	env := testkit.NewEnv(t)
	key, err := security.NewDeviceKeyStore(env.KeysDir).LoadOrCreate()
	if err != nil {
		t.Fatalf("LoadOrCreate key: %v", err)
	}

	// 1. Non-UTF-8 byte stream redaction (T-08, secret_cas.rs:28).
	rawNonUTF8 := []byte("prefix\xff token=secretTokenValue123456 suffix")
	res := security.Protect(rawNonUTF8, key)
	if len(res.Spans) == 0 {
		t.Fatalf("expected secret detected in non-UTF-8 byte stream")
	}
	if bytes.Contains(res.Protected, []byte("secretTokenValue123456")) {
		t.Fatalf("raw secret leaked in non-UTF-8 protected output: %q", res.Protected)
	}
	if !bytes.Contains(res.Protected, []byte("[REDACTED]")) {
		t.Fatalf("expected [REDACTED] marker in protected output: %q", res.Protected)
	}
	if err := security.VerifyRedactionIntegrity(res.Protected, res.Spans); err != nil {
		t.Fatalf("VerifyRedactionIntegrity: %v", err)
	}

	// 2. Overlap priority is deterministic and spans are sorted & non-overlapping (secret_cas.rs:57).
	overlapInput := []byte("Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.payload.sig12345\n" +
		"-----BEGIN RSA PRIVATE KEY-----\napi_key=SuperSecretApiKey987654\n-----END RSA PRIVATE KEY-----\n")
	ov := security.Protect(overlapInput, key)
	if len(ov.Spans) < 2 {
		t.Fatalf("expected >=2 resolved spans, got %+v", ov.Spans)
	}
	for i := 1; i < len(ov.Spans); i++ {
		if ov.Spans[i].Start < ov.Spans[i-1].End {
			t.Fatalf("overlapping/unsorted spans: %+v", ov.Spans)
		}
	}
	if ov.Spans[0].Kind != security.SecretAuthorizationBearer {
		t.Fatalf("expected AuthorizationBearer priority on first span, got %+v", ov.Spans[0])
	}
	if ov.Spans[1].Kind != security.SecretPemPrivateKey {
		t.Fatalf("expected PEMPrivateKey priority over inner api_key, got %+v", ov.Spans[1])
	}

	// 3. JSON escape-aware redaction preserves valid JSON syntax.
	jsonInput := []byte(`{"api_key":"sk-live-secret\u0031\u0032\u0033\u0034\u0035\u0036","ok":true}`)
	jRes := security.Protect(jsonInput, key)
	if len(jRes.Spans) == 0 || bytes.Contains(jRes.Protected, []byte("sk-live-secret")) {
		t.Fatalf("JSON secret not redacted: %q", jRes.Protected)
	}
	var parsed map[string]any
	if err := json.Unmarshal(jRes.Protected, &parsed); err != nil {
		t.Fatalf("redacted JSON is no longer valid JSON: %v (%s)", err, string(jRes.Protected))
	}

	// 4. Preview truncation never cuts `[REDACTED]` in half.
	sample := "hello [REDACTED] world"
	for maxBytes := 1; maxBytes <= len(sample); maxBytes++ {
		trunc := security.TruncatePreviewSafe(sample, maxBytes)
		if strings.Contains(trunc, "[RED") && !strings.Contains(trunc, "[REDACTED]") {
			t.Fatalf("TruncatePreviewSafe(max=%d) split [REDACTED]: %q", maxBytes, trunc)
		}
	}

	// 5. Keyed digest distinguishes two different secrets that redact identically (secret_cas.rs:78).
	rA := security.Protect([]byte("api_key=AAAAAAAAAAAAAAAA1111"), key)
	rB := security.Protect([]byte("api_key=BBBBBBBBBBBBBBBB2222"), key)
	if !bytes.Equal(rA.Protected, rB.Protected) {
		t.Fatalf("expected identical redacted text: %q vs %q", rA.Protected, rB.Protected)
	}
	if len(rA.SecretDigest) == 0 || bytes.Equal(rA.SecretDigest, rB.SecretDigest) {
		t.Fatalf("keyed secret digest must distinguish distinct secrets with equal redactions")
	}
}

func TestDeviceKeyConcurrencyReloadRotationBackupExclusionAndFailClosed(t *testing.T) {
	t.Parallel()
	env := testkit.NewEnv(t)
	ks := security.NewDeviceKeyStore(env.KeysDir)

	// Concurrent LoadOrCreate converges on a single DeviceKey.
	const workers = 8
	keys := make([]*security.DeviceKey, workers)
	errs := make([]error, workers)
	var wg sync.WaitGroup
	wg.Add(workers)
	for i := 0; i < workers; i++ {
		go func(idx int) {
			defer wg.Done()
			keys[idx], errs[idx] = ks.LoadOrCreate()
		}(i)
	}
	wg.Wait()
	for i := 0; i < workers; i++ {
		if errs[i] != nil {
			t.Fatalf("worker %d LoadOrCreate failed: %v", i, errs[i])
		}
		if !keys[0].Equal(keys[i]) {
			t.Fatalf("worker %d converged to different key than worker 0", i)
		}
	}

	// Permissions & ordinary backup exclusion.
	fi, err := os.Lstat(ks.ActivePath())
	if err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("active.key mode=%v err=%v want 0600", fi.Mode().Perm(), err)
	}
	if ks.OrdinaryBackupIncludes(ks.ActivePath()) {
		t.Fatalf("OrdinaryBackupIncludes must return false for active.key")
	}

	// Rotation increments generation & produces distinct key material.
	rotated, err := ks.Rotate()
	if err != nil {
		t.Fatalf("Rotate: %v", err)
	}
	if rotated.Generation() != keys[0].Generation()+1 || rotated.Equal(keys[0]) {
		t.Fatalf("rotated key did not advance cleanly: gen=%d", rotated.Generation())
	}
	reloaded, err := ks.Load()
	if err != nil || !reloaded.Equal(rotated) {
		t.Fatalf("reload after Rotate mismatch: err=%v", err)
	}

	// Fail-closed checks: permissive mode, symlink, corrupt bytes.
	t.Run("fail_closed_permissions_symlink_corruption", func(t *testing.T) {
		root := testkit.TempDir(t)

		// Wrong permissions (0644) on active.key.
		badPermDir := filepath.Join(root, "k-perm")
		testkit.Mkdir700(t, badPermDir)
		ksPerm := security.NewDeviceKeyStore(badPermDir)
		if _, err := ksPerm.LoadOrCreate(); err != nil {
			t.Fatalf("seed perm key: %v", err)
		}
		if err := os.Chmod(ksPerm.ActivePath(), 0o644); err != nil {
			t.Fatalf("chmod 0644: %v", err)
		}
		if _, err := ksPerm.Load(); !errors.Is(err, security.ErrKeyWrongPermissions) {
			t.Fatalf("0644 active.key err=%v want ErrKeyWrongPermissions", err)
		}

		// Symlink active.key.
		symDir := filepath.Join(root, "k-sym")
		testkit.Mkdir700(t, symDir)
		target := filepath.Join(root, "dummy")
		testkit.WriteFile600(t, target, []byte("not-a-key"))
		if err := os.Symlink(target, filepath.Join(symDir, security.ActiveKeyFilename)); err != nil {
			t.Fatalf("symlink: %v", err)
		}
		if _, err := security.NewDeviceKeyStore(symDir).Load(); !errors.Is(err, security.ErrKeyInvalidType) {
			t.Fatalf("symlink active.key err=%v want ErrKeyInvalidType", err)
		}

		// Corrupt bytes in active.key.
		corruptDir := filepath.Join(root, "k-corrupt")
		testkit.Mkdir700(t, corruptDir)
		testkit.WriteFile600(t, filepath.Join(corruptDir, security.ActiveKeyFilename), []byte("corrupt-key-bytes"))
		if _, err := security.NewDeviceKeyStore(corruptDir).Load(); !errors.Is(err, security.ErrKeyCorrupt) {
			t.Fatalf("corrupt active.key err=%v want ErrKeyCorrupt", err)
		}
	})
}

func TestSecretCanaryNeverLeaksInFormattersLogsOrDisk(t *testing.T) {
	t.Parallel()
	env := testkit.NewEnv(t)
	canary := "CANARY_SECRET_TOKEN_9f8e7d6c5b4a3210"
	scanner := testkit.NewCanaryScanner(canary)

	key, err := security.NewDeviceKeyStore(env.KeysDir).LoadOrCreate()
	if err != nil {
		t.Fatalf("LoadOrCreate: %v", err)
	}

	raw := []byte("Authorization: Bearer " + canary + "\n")
	res := security.Protect(raw, key)

	// String(), GoString(), fmt %v/%#v must never leak raw canary or device key.
	scanner.AssertNoLeaksInStrings(t, map[string]string{
		"ProtectResult.String":   res.String(),
		"ProtectResult.GoString": res.GoString(),
		"ProtectResult.fmt":      fmt.Sprintf("%v %#v", res, res),
		"ProtectedBytes":         string(res.Protected),
		"DeviceKey.String":       key.String(),
		"DeviceKey.GoString":     key.GoString(),
	})

	// Persisting protected payload to disk never leaks canary anywhere under env.DataDir.
	testkit.WriteFile600(t, filepath.Join(env.DataDir, "protected.txt"), res.Protected)
	scanner.AssertNoLeaksInDir(t, env.DataDir)
}
