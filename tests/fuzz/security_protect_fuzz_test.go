package fuzz_test

import (
	"bytes"
	"context"
	"encoding/json"
	"math"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"unicode/utf8"

	"evertrace/core/security"
	"evertrace/hosts/adapter/agy"
)

func FuzzSecurityProtect(f *testing.F) {
	key, keyHex := mustTestDeviceKey(f)

	tmpBase := f.TempDir()
	const outsideCanary = "OUTSIDE_CONFINED_CANARY_DO_NOT_LEAK"
	outsideFile := filepath.Join(tmpBase, "outside.txt")
	if err := os.WriteFile(outsideFile, []byte(outsideCanary), 0o600); err != nil {
		f.Fatalf("write outside canary: %v", err)
	}
	rootDir := filepath.Join(tmpBase, "root")
	if err := os.Mkdir(rootDir, 0o700); err != nil {
		f.Fatalf("mkdir root: %v", err)
	}
	if err := os.WriteFile(filepath.Join(rootDir, "allowed.txt"), []byte("safe"), 0o600); err != nil {
		f.Fatalf("write allowed.txt: %v", err)
	}
	_ = os.Symlink(outsideFile, filepath.Join(rootDir, "leaf-link"))
	_ = os.Symlink(tmpBase, filepath.Join(rootDir, "dir-link"))
	confined, err := security.OpenConfinedBasic(rootDir)
	if err != nil {
		f.Fatalf("OpenConfinedBasic: %v", err)
	}
	f.Cleanup(func() { _ = confined.Close() })

	bs40k := strings.Repeat(`\`, 40000)
	for _, s := range []struct {
		raw   []byte
		path  string
		limit int
	}{
		{[]byte(``), "", 0},
		{[]byte(`api_key="S04_CANARY_SECRET_123456"`), "allowed.txt", 12},
		{[]byte(`api_key = "` + bs40k + `"`), "../outside.txt", 15},
		{[]byte("prefix\xff\xfe token=abcdefgh1234 suffix"), "leaf-link", 18},
		{[]byte("-----BEGIN PRIVATE KEY-----\n" + strings.Repeat("A", 256) + "\n-----END PRIVATE KEY-----"), "dir-link/outside.txt", 7},
		{[]byte(`{"type":"PLANNER_RESPONSE","thinking":"secret","content":"api_key=secret1234567890"}`), "/etc/passwd", 64},
		{
			[]byte(`{"type":"USER_INPUT","content":"<ADDITIONAL_METADATA>m</ADDITIONAL_METADATA><USER_REQUEST>token=abcdefgh123456</USER_REQUEST>"}`),
			"a/../b", 64,
		},
		{[]byte(strings.Repeat("中", 90) + " password=super_secret_pw_123"), "..", math.MaxInt},
	} {
		f.Add(s.raw, s.path, s.limit)
	}

	ctx := context.Background()
	f.Fuzz(func(t *testing.T, raw []byte, pathInput string, previewLimit int) {
		res := security.Protect(raw, key)
		resNoKey := security.Protect(raw, nil)

		if !bytes.Equal(res.Protected, resNoKey.Protected) || len(res.Spans) != len(resNoKey.Spans) {
			t.Fatalf("key changed redaction output")
		}
		if err := security.VerifyRedactionIntegrity(res.Protected, res.Spans); err != nil {
			t.Fatalf("VerifyRedactionIntegrity: %v", err)
		}
		if strings.Contains(res.String(), keyHex) || strings.Contains(res.GoString(), keyHex) {
			t.Fatalf("ProtectResult leaked device key hex")
		}

		if utf8.Valid(res.Protected) {
			protStr := string(res.Protected)
			out := security.TruncatePreviewSafe(protStr, previewLimit)
			if !strings.HasPrefix(protStr, out) || !utf8.ValidString(out) || endsMidRedactionToken(protStr, len(out)) {
				t.Fatalf("TruncatePreviewSafe(%d) violated safety invariant: %q", previewLimit, out)
			}
			if pres := security.BuildProtectedPresentation(res.Protected, 0, previewLimit); pres.Kind == security.PresentationPreview {
				if !utf8.ValidString(pres.Text) || endsMidRedactionToken(protStr, len(pres.Text)) {
					t.Fatalf("BuildProtectedPresentation violated safety invariant")
				}
			}
		}

		title := security.SanitizeMetadataTitle(string(raw))
		if !utf8.ValidString(title) || len(title) > security.MaxMetadataTitleBytes {
			t.Fatalf("SanitizeMetadataTitle violated UTF-8/byte budget: len=%d", len(title))
		}
		_ = security.NormalizeAGYUserInput(string(raw))

		surfLimit := previewLimit
		if surfLimit > security.MaxEvidenceSurfaceBytes {
			surfLimit = (surfLimit % security.MaxEvidenceSurfaceBytes) + 1
		}
		if surf, _ := security.SanitizePiSurface(res.Protected, surfLimit); surf != nil {
			if surfLimit <= 0 || len(surf) > surfLimit || !json.Valid(surf) {
				t.Fatalf("SanitizePiSurface contract violated")
			}
		}
		if surf, _ := agy.SanitizeForSurface(res.Protected, surfLimit); surf != nil {
			if surfLimit <= 0 || len(surf) > surfLimit || !utf8.Valid(surf) || !json.Valid(surf) {
				t.Fatalf("agy.SanitizeForSurface contract violated")
			}
		}

		_, _ = security.ValidateStrictRelativePath(pathInput)
		_, _ = security.ValidateLexicalAbsolutePath(pathInput)
		_, _ = confined.ProbeRegularFile(ctx, pathInput)
		if readBytes, _, err := confined.ReadFileBounded(ctx, pathInput, 64, security.LimitSingleFile); err == nil {
			if bytes.Contains(readBytes, []byte(outsideCanary)) || string(readBytes) != "safe" {
				t.Fatalf("ConfinedRoot escaped confinement for %q", pathInput)
			}
		}
	})
}
