package fuzz_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"math"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"unicode"
	"unicode/utf8"

	"evertrace/internal/adapter/agy"
	"evertrace/internal/security"
)

func FuzzSecurityProtect(f *testing.F) {
	key, keyHex := mustTestDeviceKey(f)

	// Set up a single read-only ConfinedRoot fixture in TempDir with an outside canary file and symlink traps.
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
	if err := os.Symlink(outsideFile, filepath.Join(rootDir, "leaf-link")); err != nil {
		f.Fatalf("symlink leaf-link: %v", err)
	}
	if err := os.Symlink(tmpBase, filepath.Join(rootDir, "dir-link")); err != nil {
		f.Fatalf("symlink dir-link: %v", err)
	}
	confined, err := security.OpenConfinedBasic(rootDir)
	if err != nil {
		f.Fatalf("OpenConfinedBasic: %v", err)
	}
	f.Cleanup(func() {
		_ = confined.Close()
	})

	// Seed from capture/s04 and parity/fts5_cjk_and_protect_golden.json fixtures.
	for _, s := range loadS04Inputs(f) {
		f.Add([]byte(s), "allowed.txt", 16)
	}
	protectInputs, titleInputs, _ := loadProtectGoldenInputs(f)
	for _, raw := range protectInputs {
		f.Add(raw, "../outside.txt", 24)
	}
	for _, title := range titleInputs {
		f.Add([]byte(title), "dir-link/outside.txt", 32)
	}

	// Hostile & boundary seeds.
	bs40k := repeatBackslashes(40000)
	seeds := []struct {
		raw   []byte
		path  string
		limit int
	}{
		{[]byte(``), "", 0},
		{[]byte(`api_key="S04_CANARY_SECRET_123456"`), "allowed.txt", 12},
		{[]byte(`api_key = "` + bs40k + `"`), "../outside.txt", 15},
		{[]byte(`{"api_key":"` + bs40k + `"}`), "leaf-link", 20},
		{[]byte(`{"msg":"emoji \ud83d\ude00 api_key=secret123456 end"}`), "dir-link/outside.txt", 30},
		{[]byte(`{"msg":"lone \ud800 api_key=secret123456"}`), "/etc/passwd", 25},
		{[]byte(`{"msg":"lone \udc00 token=12345678"}`), "a//b", 10},
		{[]byte("prefix\xff\xfe token=abcdefgh1234 suffix"), "a/./b", 18},
		{[]byte("-----BEGIN RSA PRIVATE KEY-----\napi_key=abcdefgh\n-----END RSA PRIVATE KEY-----"), "a/../b", 5},
		{[]byte("-----BEGIN PRIVATE KEY-----\n" + strings.Repeat("A", 512) + "\n-----END PRIVATE KEY-----"), "a\x00b", 7},
		{[]byte(`{"type":"PLANNER_RESPONSE","thinking":"secret","media":[1],"content":"prefix api_key=secret1234567890 suffix ` + strings.Repeat("x", 512) + `"}`), "/", 128},
		{[]byte(`{"type":"PLANNER_RESPONSE","tool_calls":[{"name":"read_file","args":{"p":"/tmp/a"}}],"content":"prefix api_key=secret1234567890 suffix ` + strings.Repeat("x", 256) + `"}`), "/", 128},
		{[]byte(`{"type":"USER_INPUT","content":"<ADDITIONAL_METADATA>m</ADDITIONAL_METADATA><USER_REQUEST>token=abcdefgh123456</USER_REQUEST>"}`), "/a/b/c", 64},
		{[]byte(`{"type":"message","message":{"thinking":"x","signature":"s","content":[{"type":"thinking","thinking":"y"},{"data":"IMG","type":"image"},{"type":"text","text":"api_key=abcdefgh1234"}]}}`), "sub/", 128},
		{[]byte(strings.Repeat("a", 105) + " api_key=secret_boundary_12345"), ".", -1},
		{[]byte(strings.Repeat("中", 90) + " password=super_secret_pw_123"), "..", math.MaxInt},
		{[]byte(`"nested \"'quotes'\" api_key=\"abc\\\"defg1234\""`), "a/b/c", 19},
		{[]byte("Authorization: Bearer " + strings.Repeat("z", 128)), "/canonical/abs/path", 26},
	}
	for _, s := range seeds {
		f.Add(s.raw, s.path, s.limit)
	}

	ctx := context.Background()

	f.Fuzz(func(t *testing.T, raw []byte, pathInput string, previewLimit int) {
		// 1. Protect with and without DeviceKey.
		res := security.Protect(raw, key)
		resNoKey := security.Protect(raw, nil)

		if res.RawLength != int64(len(raw)) {
			t.Fatalf("RawLength=%d want %d", res.RawLength, len(raw))
		}
		if res.DetectorRevision != security.DetectorRevision || res.RedactionRevision != security.RedactionRevision {
			t.Fatalf("unexpected revisions: (%d, %d)", res.DetectorRevision, res.RedactionRevision)
		}
		if !bytes.Equal(res.Protected, resNoKey.Protected) || len(res.Spans) != len(resNoKey.Spans) {
			t.Fatalf("key changed redaction output")
		}
		if resNoKey.SecretDigest != nil {
			t.Fatalf("nil key produced non-nil SecretDigest")
		}
		if err := security.VerifyRedactionIntegrity(res.Protected, res.Spans); err != nil {
			t.Fatalf("VerifyRedactionIntegrity failed: %v", err)
		}

		// Span ordering, bounds, non-overlap, and mode invariants.
		prevEnd := 0
		for i, sp := range res.Spans {
			if sp.Start < 0 || sp.End <= sp.Start || sp.End > len(raw) {
				t.Fatalf("span[%d] out of bounds: %+v len=%d", i, sp, len(raw))
			}
			if sp.Start < prevEnd {
				t.Fatalf("span[%d] overlaps previous end %d: %+v", i, prevEnd, sp)
			}
			prevEnd = sp.End
		}
		if len(res.Spans) == 0 {
			if res.ArchiveMode != security.ArchiveExact || !bytes.Equal(res.Protected, raw) || res.SecretDigest != nil {
				t.Fatalf("ArchiveExact invariant violated: mode=%q digestLen=%d", res.ArchiveMode, len(res.SecretDigest))
			}
		} else {
			if res.ArchiveMode != security.ArchiveRedacted || len(res.SecretDigest) != 32 {
				t.Fatalf("ArchiveRedacted invariant violated: mode=%q digestLen=%d", res.ArchiveMode, len(res.SecretDigest))
			}
			if !bytes.Contains(res.Protected, []byte(security.RedactionToken)) {
				t.Fatalf("ArchiveRedacted output missing %s", security.RedactionToken)
			}
		}

		// Metadata formatters must never leak key material.
		for _, meta := range []string{res.String(), res.GoString()} {
			if strings.Contains(meta, keyHex) {
				t.Fatalf("ProtectResult leaked key hex")
			}
		}

		// 2. TruncatePreviewSafe and BuildProtectedPresentation MUST never panic,
		//    never split UTF-8, and NEVER bisect [REDACTED].
		if utf8.Valid(res.Protected) {
			protStr := string(res.Protected)
			checkTruncate := func(limit int) {
				out := security.TruncatePreviewSafe(protStr, limit)
				if !strings.HasPrefix(protStr, out) {
					t.Fatalf("TruncatePreviewSafe(%d) not a prefix", limit)
				}
				if limit <= 0 {
					if out != "" {
						t.Fatalf("TruncatePreviewSafe(%d) = %q, want empty", limit, out)
					}
				} else if len(out) > limit {
					t.Fatalf("TruncatePreviewSafe(%d) exceeded limit: len=%d", limit, len(out))
				}
				if !utf8.ValidString(out) {
					t.Fatalf("TruncatePreviewSafe(%d) split UTF-8", limit)
				}
				if endsMidRedactionToken(protStr, len(out)) {
					t.Fatalf("TruncatePreviewSafe(%d) bisected %s: out=%q", limit, security.RedactionToken, out)
				}

				pres := security.BuildProtectedPresentation(res.Protected, 0, limit)
				if pres.Kind == security.PresentationPreview {
					if !strings.HasPrefix(protStr, pres.Text) || !utf8.ValidString(pres.Text) {
						t.Fatalf("BuildProtectedPresentation preview invalid prefix/UTF-8")
					}
					if limit > 0 && len(pres.Text) > limit {
						t.Fatalf("BuildProtectedPresentation exceeded preview limit: %d > %d", len(pres.Text), limit)
					}
					if endsMidRedactionToken(protStr, len(pres.Text)) {
						t.Fatalf("BuildProtectedPresentation(%d) bisected %s: text=%q", limit, security.RedactionToken, pres.Text)
					}
				}
			}

			checkTruncate(previewLimit)
			// Actively torture-test cut points inside the first and last [REDACTED] occurrences.
			if idx := strings.Index(protStr, security.RedactionToken); idx >= 0 {
				checkTruncate(idx + 1)
				checkTruncate(idx + 5)
				checkTruncate(idx + len(security.RedactionToken) - 1)
			}
			if idx := strings.LastIndex(protStr, security.RedactionToken); idx >= 0 {
				checkTruncate(idx + 1)
				checkTruncate(idx + 5)
				checkTruncate(idx + len(security.RedactionToken) - 1)
			}
		} else {
			pres := security.BuildProtectedPresentation(res.Protected, 1024, 256)
			if pres.Kind != security.PresentationUnavailable || pres.UnavailableReason != security.PresentationReasonNonText {
				t.Fatalf("invalid UTF-8 must be PresentationUnavailable(non_text), got %+v", pres)
			}
		}

		// 3. SanitizeMetadataTitle invariants.
		title := security.SanitizeMetadataTitle(string(raw))
		if !utf8.ValidString(title) {
			t.Fatalf("SanitizeMetadataTitle returned invalid UTF-8")
		}
		if len(title) > security.MaxMetadataTitleBytes {
			t.Fatalf("SanitizeMetadataTitle exceeded byte budget: %d > %d", len(title), security.MaxMetadataTitleBytes)
		}
		if utf8.RuneCountInString(title) > security.MaxMetadataTitleChars {
			t.Fatalf("SanitizeMetadataTitle exceeded rune budget: %d > %d", utf8.RuneCountInString(title), security.MaxMetadataTitleChars)
		}
		if title != "" {
			if strings.HasPrefix(title, " ") || strings.HasSuffix(title, " ") || strings.Contains(title, "  ") {
				t.Fatalf("SanitizeMetadataTitle whitespace invariant violated: %q", title)
			}
			for _, r := range title {
				if unicode.IsControl(r) || (unicode.IsSpace(r) && r != ' ') {
					t.Fatalf("SanitizeMetadataTitle contains forbidden rune %U in %q", r, title)
				}
			}
		}

		// 4. Surface sanitizers (Pi + AGY).
		_ = security.NormalizeAGYUserInput(string(raw))
		surfLimit := previewLimit
		if surfLimit > security.MaxEvidenceSurfaceBytes {
			surfLimit = (surfLimit % security.MaxEvidenceSurfaceBytes) + 1
		}
		if surf, _ := security.SanitizePiSurface(res.Protected, surfLimit); surf != nil {
			if surfLimit <= 0 || len(surf) > surfLimit || !json.Valid(surf) {
				t.Fatalf("SanitizePiSurface contract violated: len=%d limit=%d validJSON=%v", len(surf), surfLimit, json.Valid(surf))
			}
		}
		if surf, changed := agy.SanitizeForSurface(res.Protected, surfLimit); surf != nil {
			if surfLimit <= 0 || len(surf) > surfLimit || !utf8.Valid(surf) || !json.Valid(surf) {
				t.Fatalf("agy.SanitizeForSurface contract violated: len=%d limit=%d validJSON=%v", len(surf), surfLimit, json.Valid(surf))
			}
			if changed {
				verifyAGYSurfaceNoRedactionBisect(t, res.Protected, surf)
			}
		}

		// 5. ConfinedRoot path validation & confinement invariants.
		checkConfinedPath := func(p string) {
			relParts, relErr := security.ValidateStrictRelativePath(p)
			if relErr == nil {
				if p == "" || p[0] == '/' || p[len(p)-1] == '/' || strings.Contains(p, "//") || strings.IndexByte(p, 0) >= 0 {
					t.Fatalf("ValidateStrictRelativePath accepted bad path %q", p)
				}
				if strings.Join(relParts, "/") != p {
					t.Fatalf("ValidateStrictRelativePath parts mismatch: %v vs %q", relParts, p)
				}
				for _, part := range relParts {
					if part == "" || part == "." || part == ".." {
						t.Fatalf("ValidateStrictRelativePath accepted bad segment %q in %q", part, p)
					}
				}
			}

			absParts, absErr := security.ValidateLexicalAbsolutePath(p)
			if absErr == nil {
				if p == "" || p[0] != '/' || strings.IndexByte(p, 0) >= 0 {
					t.Fatalf("ValidateLexicalAbsolutePath accepted bad path %q", p)
				}
				if p == "/" {
					if len(absParts) != 0 {
						t.Fatalf("ValidateLexicalAbsolutePath('/') returned %v", absParts)
					}
				} else {
					if p[len(p)-1] == '/' || strings.Contains(p, "//") || "/"+strings.Join(absParts, "/") != p {
						t.Fatalf("ValidateLexicalAbsolutePath mismatch for %q -> %v", p, absParts)
					}
					for _, part := range absParts {
						if part == "" || part == "." || part == ".." {
							t.Fatalf("ValidateLexicalAbsolutePath accepted bad segment %q in %q", part, p)
						}
					}
				}
			}

			_, probeErr := confined.ProbeRegularFile(ctx, p)
			if relErr != nil && !errors.Is(probeErr, security.ErrInvalidPath) {
				t.Fatalf("ProbeRegularFile(%q) got %v, want ErrInvalidPath", p, probeErr)
			}
			readBytes, _, readErr := confined.ReadFileBounded(ctx, p, 64, security.LimitSingleFile)
			if relErr != nil && !errors.Is(readErr, security.ErrInvalidPath) {
				t.Fatalf("ReadFileBounded(%q) got %v, want ErrInvalidPath", p, readErr)
			}
			if readErr == nil {
				if bytes.Contains(readBytes, []byte(outsideCanary)) || string(readBytes) != "safe" {
					t.Fatalf("ConfinedRoot escaped confinement for %q: got %q", p, readBytes)
				}
			}
		}

		checkConfinedPath(pathInput)
		if len(raw) <= 512 {
			checkConfinedPath(string(raw))
		}
	})
}

func verifyAGYSurfaceNoRedactionBisect(t *testing.T, origProtected, compacted []byte) {
	t.Helper()
	var origMap, compMap map[string]json.RawMessage
	if json.Unmarshal(origProtected, &origMap) != nil || json.Unmarshal(compacted, &compMap) != nil {
		return
	}
	var recType string
	if rt, ok := origMap["type"]; ok {
		_ = json.Unmarshal(rt, &recType)
	}
	for _, field := range []string{"content", "error"} {
		origRaw, ok1 := origMap[field]
		compRaw, ok2 := compMap[field]
		if !ok1 || !ok2 {
			continue
		}
		var origStr, compStr string
		if json.Unmarshal(origRaw, &origStr) != nil || json.Unmarshal(compRaw, &compStr) != nil {
			continue
		}
		if field == "content" && recType == "USER_INPUT" {
			origStr = security.NormalizeAGYUserInput(origStr)
		}
		if compStr == origStr {
			continue
		}
		if prefix, ok := strings.CutSuffix(compStr, "..."); ok && strings.HasPrefix(origStr, prefix) {
			if endsMidRedactionToken(origStr, len(prefix)) {
				t.Fatalf("agy.SanitizeForSurface bisected %s in %s: %q", security.RedactionToken, field, compStr)
			}
		}
	}
}
