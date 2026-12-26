package security

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"unicode/utf8"

	"golang.org/x/sys/unix"
)

func testKey(t *testing.T, offset byte) (*DeviceKey, [DeviceKeyLength]byte) {
	t.Helper()
	var raw [DeviceKeyLength]byte
	for i := range raw {
		raw[i] = byte(i) + offset
	}
	k, err := DeviceKeyFromBytes(1, raw)
	if err != nil {
		t.Fatalf("DeviceKeyFromBytes: %v", err)
	}
	return k, raw
}

func TestDetectorCasesFixture(t *testing.T) {
	fixturePath := filepath.Join("..", "..", "fixtures", "security", "detector_cases.json")
	raw, err := os.ReadFile(fixturePath)
	if err != nil {
		t.Fatalf("read detector fixture %s: %v", fixturePath, err)
	}
	var cases []struct {
		Name     string `json:"name"`
		Input    string `json:"input"`
		Redacted bool   `json:"redacted"`
	}
	if err := json.Unmarshal(raw, &cases); err != nil || len(cases) == 0 {
		t.Fatalf("unmarshal detector fixture: len=%d err=%v", len(cases), err)
	}
	key, _ := testKey(t, 0)

	for _, tc := range cases {
		t.Run(tc.Name, func(t *testing.T) {
			res := Protect([]byte(tc.Input), key)
			if (len(res.Spans) > 0) != tc.Redacted {
				t.Fatalf("got redacted=%v (spans=%+v), want %v", len(res.Spans) > 0, res.Spans, tc.Redacted)
			}
			if tc.Redacted {
				if res.ArchiveMode != ArchiveRedacted || strings.Contains(string(res.Protected), "S04_CANARY_SECRET") || len(res.SecretDigest) != 32 {
					t.Fatalf("bad redacted result: mode=%q lenDig=%d out=%q", res.ArchiveMode, len(res.SecretDigest), res.Protected)
				}
				if err := VerifyRedactionIntegrity(res.Protected, res.Spans); err != nil {
					t.Fatalf("VerifyRedactionIntegrity failed: %v", err)
				}
			} else if res.ArchiveMode != ArchiveExact || string(res.Protected) != tc.Input || res.SecretDigest != nil {
				t.Fatalf("unexpected mutation on non-redacted input: mode=%q out=%q", res.ArchiveMode, res.Protected)
			}
		})
	}
}

type goldenProtectSpan struct {
	Start int        `json:"start"`
	End   int        `json:"end"`
	Kind  SecretKind `json:"kind"`
}

type goldenProtectCase struct {
	Name                     string              `json:"name"`
	InputHex                 string              `json:"input_hex"`
	ProtectedHex             string              `json:"protected_hex"`
	ArchiveMode              ArchiveMode         `json:"archive_mode"`
	RawLength                int64               `json:"raw_length"`
	DetectorRevision         uint32              `json:"detector_revision"`
	RedactionRevision        uint32              `json:"redaction_revision"`
	KeyGeneration            uint64              `json:"key_generation"`
	ProtectedSecretDigestHex *string             `json:"protected_secret_digest_hex"`
	Spans                    []goldenProtectSpan `json:"spans"`
}

type goldenProtectFixture struct {
	Protect struct {
		TestDeviceKey struct {
			Generation uint64 `json:"generation"`
			KeyHex     string `json:"key_hex"`
		} `json:"test_device_key"`
		DeviceKeyTokens struct {
			MCPCallAuthTag struct {
				InputUTF8 string `json:"input_utf8"`
				TagHex    string `json:"tag_hex"`
			} `json:"mcp_call_auth_tag"`
		} `json:"device_key_tokens"`
		DetectorCases []goldenProtectCase `json:"detector_cases_from_s04_fixture"`
		ExtendedCases []goldenProtectCase `json:"extended_protect_cases"`
		NonUTF8Cases  []goldenProtectCase `json:"non_utf8_protect_cases"`
		TitleCases    []struct {
			Name          string  `json:"name"`
			Input         string  `json:"input"`
			Output        *string `json:"output"`
			OutputByteLen *int    `json:"output_byte_len"`
			OutputCharLen *int    `json:"output_char_len"`
		} `json:"sanitize_metadata_title_cases"`
	} `json:"protect"`
}

func TestGoldenProtectVectors(t *testing.T) {
	foundPath := filepath.Join("..", "..", "fixtures", "golden", "fts5_cjk_and_protect_golden.json")
	raw, err := os.ReadFile(foundPath)
	if err != nil {
		t.Skip("golden protect fixture not present in worktree")
	}
	var fx goldenProtectFixture
	if err := json.Unmarshal(raw, &fx); err != nil {
		t.Fatalf("unmarshal %s: %v", foundPath, err)
	}
	keySlice, err := hex.DecodeString(fx.Protect.TestDeviceKey.KeyHex)
	if err != nil || len(keySlice) != DeviceKeyLength {
		t.Fatalf("decode test_device_key: %v", err)
	}
	var keyArr [DeviceKeyLength]byte
	copy(keyArr[:], keySlice)
	key, err := DeviceKeyFromBytes(fx.Protect.TestDeviceKey.Generation, keyArr)
	if err != nil {
		t.Fatalf("DeviceKeyFromBytes: %v", err)
	}

	mcpIn := []byte(fx.Protect.DeviceKeyTokens.MCPCallAuthTag.InputUTF8)
	mcpTag := MCPCallAuthTag(mcpIn, key)
	if got := hex.EncodeToString(mcpTag[:]); got != fx.Protect.DeviceKeyTokens.MCPCallAuthTag.TagHex || !VerifyMCPCallAuthTag(mcpIn, key, mcpTag) {
		t.Fatalf("mcp_call_auth_tag mismatch: got %s want %s", got, fx.Protect.DeviceKeyTokens.MCPCallAuthTag.TagHex)
	}

	allProtect := append(append(append([]goldenProtectCase{}, fx.Protect.DetectorCases...), fx.Protect.ExtendedCases...), fx.Protect.NonUTF8Cases...)
	for _, tc := range allProtect {
		t.Run("protect/"+tc.Name, func(t *testing.T) {
			inBytes, err := hex.DecodeString(tc.InputHex)
			if err != nil {
				t.Fatalf("decode input_hex: %v", err)
			}
			wantProtected, err := hex.DecodeString(tc.ProtectedHex)
			if err != nil {
				t.Fatalf("decode protected_hex: %v", err)
			}
			res := Protect(inBytes, key)
			if !bytes.Equal(res.Protected, wantProtected) || res.ArchiveMode != tc.ArchiveMode ||
				res.RawLength != tc.RawLength || res.DetectorRevision != tc.DetectorRevision ||
				res.RedactionRevision != tc.RedactionRevision || res.KeyGeneration != tc.KeyGeneration ||
				len(res.Spans) != len(tc.Spans) {
				t.Fatalf("mismatch:\ngot  %+v (%q)\nwant mode=%q rawLen=%d rev=(%d,%d) gen=%d spans=%+v (%q)",
					res, res.Protected, tc.ArchiveMode, tc.RawLength, tc.DetectorRevision, tc.RedactionRevision, tc.KeyGeneration, tc.Spans, wantProtected)
			}
			for i, w := range tc.Spans {
				if g := res.Spans[i]; g.Start != w.Start || g.End != w.End || g.Kind != w.Kind {
					t.Fatalf("span[%d]: got %+v want %+v", i, g, w)
				}
			}
			if tc.ProtectedSecretDigestHex == nil {
				if res.SecretDigest != nil {
					t.Fatalf("expected nil digest, got %x", res.SecretDigest)
				}
			} else if got := hex.EncodeToString(res.SecretDigest); got != *tc.ProtectedSecretDigestHex {
				t.Fatalf("digest mismatch: got %s want %s", got, *tc.ProtectedSecretDigestHex)
			}
			if err := VerifyRedactionIntegrity(res.Protected, res.Spans); err != nil {
				t.Fatalf("VerifyRedactionIntegrity: %v", err)
			}
		})
	}

	for _, tc := range fx.Protect.TitleCases {
		t.Run("title/"+tc.Name, func(t *testing.T) {
			got := SanitizeMetadataTitle(tc.Input)
			if tc.Output == nil {
				if got != "" {
					t.Fatalf("expected empty title, got %q", got)
				}
				return
			}
			if got != *tc.Output ||
				(tc.OutputByteLen != nil && len(got) != *tc.OutputByteLen) ||
				(tc.OutputCharLen != nil && utf8.RuneCountInString(got) != *tc.OutputCharLen) {
				t.Fatalf("title mismatch: got %q (bytes=%d runes=%d) want %q", got, len(got), utf8.RuneCountInString(got), *tc.Output)
			}
		})
	}
}

func TestRedactNonUTF8JSONPreviewDeviceKeyAndZeroCanary(t *testing.T) {
	key, rawKey := testKey(t, 0)

	for _, tc := range []struct {
		name     string
		in, want string
		kind     SecretKind
		dig      string
	}{
		{"api_key_quoted", `api_key = "S04_CANARY_SECRET_123456"`, `api_key = "[REDACTED]"`, SecretApiKey, "09ba5ca0523a48a462a1df85fe261e07afc5fb2e634ac6ff35a0424d8a76d910"},
		{"apikey_colon", `apikey:abcdefgh1234`, `apikey:[REDACTED]`, SecretApiKey, ""},
		{"access_token_single_quote", `access_token='tok_12345678'`, `access_token='[REDACTED]'`, SecretToken, ""},
		{"token_exact_8", `token=12345678`, `token=[REDACTED]`, SecretToken, ""},
		{"password_unquoted_semicolon", `password=my_secret_pw; next=ok`, `password=[REDACTED]; next=ok`, SecretCredential, ""},
		{"credential_upper", `CREDENTIAL = "cred_value_9999"`, `CREDENTIAL = "[REDACTED]"`, SecretCredential, ""},
		{"secret_key_escaped_quote", `secret_key="abc\"defg1234" tail`, `secret_key="[REDACTED]" tail`, SecretCredential, ""},
		{"bearer_case_insensitive", `authorization: "bearer secret_bearer_99"`, `authorization: "bearer [REDACTED]"`, SecretAuthorizationBearer, ""},
		{"pem_overrides_inner_assignment", "-----BEGIN RSA PRIVATE KEY-----\napi_key=abcdefgh\n-----END RSA PRIVATE KEY-----", "[REDACTED]", SecretPemPrivateKey, ""},
		{"json_numeric_token_quoted", `{"token":1234567890}`, `{"token":"[REDACTED]"}`, SecretToken, ""},
		{"json_surrogate_pair_offset_mapping", `{"msg":"emoji \ud83d\ude00 api_key=secret123456 end"}`, `{"msg":"emoji \ud83d\ude00 api_key=[REDACTED] end"}`, SecretApiKey, "d19e298a3c4a6084265af3ffa375e7a4c2942e60c052ffece47fdf832f8054b6"},
		{"json_cjk_escape_offset_mapping", `{"msg":"prefix \u4e2d\u6587 api_key=secret123456 suffix"}`, `{"msg":"prefix \u4e2d\u6587 api_key=[REDACTED] suffix"}`, SecretApiKey, ""},
		{"json_escaped_key", `{"\u0061pi_key":"escaped_key_secret_1"}`, `{"\u0061pi_key":"[REDACTED]"}`, SecretApiKey, ""},
		{"non_utf8_ff_prefix", "prefix\xff token=abcdefgh suffix", "prefix\xff token=[REDACTED] suffix", SecretToken, "635b99ddadd5d1e2d9678759eac4ec15ec888a03d3e3b12e547ed3498524e612"},
		{"non_utf8_invalid_json_prefix", "{\"k\":\"\xff\" api_key=secret999999}", "{\"k\":\"\xff\" api_key=[REDACTED]", SecretApiKey, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			res := Protect([]byte(tc.in), key)
			if string(res.Protected) != tc.want || len(res.Spans) != 1 || res.Spans[0].Kind != tc.kind {
				t.Fatalf("got (%q, %+v), want (%q, %q)", res.Protected, res.Spans, tc.want, tc.kind)
			}
			if tc.dig != "" && hex.EncodeToString(res.SecretDigest) != tc.dig {
				t.Fatalf("digest mismatch: got %x want %s", res.SecretDigest, tc.dig)
			}
			if strings.HasPrefix(tc.name, "json_") && !json.Valid(res.Protected) {
				t.Fatalf("redacted JSON is no longer valid JSON: %s", res.Protected)
			}
		})
	}

	for _, in := range [][]byte{
		[]byte("token=1234567"), []byte("my_api_key=abcdefgh1234 api_key_id=abcdefgh1234"),
		[]byte("Authorization: Bearer 1234567"), []byte(`{"Authorization":"Basic dXNlcjpwYXNz"}`),
		[]byte(`{"api_key":"short77"}`), {0x80, 0x81, 'o', 'k', 0xff},
	} {
		if res := Protect(in, key); len(res.Spans) != 0 || !bytes.Equal(res.Protected, in) || res.SecretDigest != nil {
			t.Fatalf("expected exact passthrough for %q, got %+v", in, res)
		}
	}

	r1 := Protect([]byte("api_key=CANARY_SECRET_AAAA1111"), key)
	r2 := Protect([]byte("api_key=CANARY_SECRET_BBBB2222"), key)
	if !bytes.Equal(r1.Protected, r2.Protected) || bytes.Equal(r1.SecretDigest, r2.SecretDigest) {
		t.Fatalf("expected identical redacted output and distinct digests")
	}

	mcpInput := []byte(`{"action":"search","input":"needle","workspace":"@active"}`)
	mcpTag := MCPCallAuthTag(mcpInput, key)
	badTag := mcpTag
	badTag[0] ^= 0xff
	if hex.EncodeToString(mcpTag[:]) != "ffd8dfb375166e684fa7962b97c31a007de2b42ef63fc0c7200a9f90a2639fe5" ||
		!VerifyMCPCallAuthTag(mcpInput, key, mcpTag) || VerifyMCPCallAuthTag(mcpInput, key, badTag) {
		t.Fatalf("MCPCallAuthTag verification failed: %x", mcpTag)
	}
	if err := VerifyRedactionIntegrity([]byte("tampered"), r1.Spans); !errors.Is(err, ErrRedactionIntegrity) {
		t.Fatalf("expected ErrRedactionIntegrity, got %v", err)
	}

	for _, tc := range []struct {
		in         []byte
		wantKind   PresentationKind
		wantText   string
		wantReason PresentationUnavailableReason
	}{
		{[]byte("small"), PresentationInline, "small", ""},
		{[]byte(strings.Repeat("a", 255) + "界" + strings.Repeat("z", 1024)), PresentationPreview, strings.Repeat("a", 255), ""},
		{[]byte(strings.Repeat("a", 252) + "[REDACTED]" + strings.Repeat("z", 1024)), PresentationPreview, strings.Repeat("a", 252), ""},
		{[]byte{0xff, 0}, PresentationUnavailable, "", PresentationReasonNonText},
		{[]byte("bad\x07ctrl"), PresentationUnavailable, "", PresentationReasonNonText},
	} {
		p := BuildProtectedPresentation(tc.in, 1024, 256)
		if p.Kind != tc.wantKind || p.Text != tc.wantText || (tc.wantReason != "" && p.UnavailableReason != tc.wantReason) {
			t.Fatalf("BuildProtectedPresentation = %+v, want kind=%v text=%q reason=%v", p, tc.wantKind, tc.wantText, tc.wantReason)
		}
	}

	if got := SanitizeMetadataTitle("   \n\t\r\x00  "); got != "" {
		t.Fatalf("expected empty title, got %q", got)
	}
	if got := SanitizeMetadataTitle("Fix\tlogin\napi_key=CANARY_TITLE_SECRET_99\nok"); got != "Fix login api_key=[REDACTED] ok" {
		t.Fatalf("unexpected title redaction: %q", got)
	}
	trunc := SanitizeMetadataTitle(strings.Repeat("中文会话标题测试", 20))
	if !strings.HasSuffix(trunc, "…") || len(trunc) > MaxMetadataTitleBytes || utf8.RuneCountInString(trunc) > MaxMetadataTitleChars {
		t.Fatalf("bad CJK title truncation: len=%d runes=%d val=%q", len(trunc), utf8.RuneCountInString(trunc), trunc)
	}

	hexKey := hex.EncodeToString(rawKey[:])
	var logBuf bytes.Buffer
	slog.New(slog.NewTextHandler(&logBuf, nil)).Info("key", "k", key)
	for _, s := range []string{key.String(), key.GoString(), fmt.Sprintf("%#v", key), fmt.Sprintf("%v", key.LogValue()), r1.String(), r1.GoString(), logBuf.String()} {
		if strings.Contains(s, hexKey) || strings.Contains(s, "CANARY_SECRET") {
			t.Fatalf("sensitive material leaked in formatted representation: %s", s)
		}
	}
}

func TestPiAndAGYSurfaceSanitizers(t *testing.T) {
	cleanPi := []byte(`{"type":"message","id":"m0","message":{"role":"user","content":[{"type":"text","text":"plain"}]}}`)
	if surf, changed := SanitizePiSurface(cleanPi, MaxEvidenceSurfaceBytes); changed || !bytes.Equal(surf, cleanPi) {
		t.Fatalf("expected clean Pi passthrough, got changed=%v surf=%q", changed, surf)
	}

	dirtyPi := []byte(
		`{"type":"message","id":"m1","content":[{"type":"redacted_thinking","data":"X"},"keep"],` +
			`"message":{"role":"assistant","thinking":"SECRET_TOP","thinkingSignature":"SIG1","signature":"SIG2",` +
			`"content":[{"type":"thinking","thinking":"SECRET_BLK","signature":"SIG3"},` +
			`{"data":"BASE64_IMG_BLOB","mimeType":"image/png","type":"image"},` +
			`{"type":"text","text":"Visible answer.","signature":"SIG4"}]}}`,
	)
	sanPi, changed := SanitizePiSurface(dirtyPi, MaxEvidenceSurfaceBytes)
	if !changed || sanPi == nil || !bytes.Contains(sanPi, []byte("Visible answer.")) || !bytes.Contains(sanPi, []byte(`"keep"`)) {
		t.Fatalf("bad Pi sanitization: changed=%v sanPi=%s", changed, sanPi)
	}
	for _, forbidden := range []string{"SECRET_TOP", "SECRET_BLK", "SIG1", "SIG2", "SIG3", "SIG4", "BASE64_IMG_BLOB", "redacted_thinking"} {
		if bytes.Contains(sanPi, []byte(forbidden)) {
			t.Fatalf("Pi sanitizer leaked %q in %s", forbidden, sanPi)
		}
	}

	bigPi := []byte(fmt.Sprintf(`{"type":"message","id":"m2","message":{"role":"assistant","content":[{"type":"thinking","thinking":"SECRET_LARGE"},{"type":"text","text":"%s"}]}}`, strings.Repeat("x", MaxEvidenceSurfaceBytes+256)))
	if bigSurf, bigChanged := SanitizePiSurface(bigPi, MaxEvidenceSurfaceBytes); !bigChanged || bigSurf != nil {
		t.Fatalf("oversized Pi record must return (nil, true), got (len=%d, %v)", len(bigSurf), bigChanged)
	}

	wrapped := `<ADDITIONAL_METADATA>meta</ADDITIONAL_METADATA><USER_SETTINGS_CHANGE>cfg</USER_SETTINGS_CHANGE><USER_REQUEST>User wrote <ADDITIONAL_METADATA>literal</ADDITIONAL_METADATA> here</USER_REQUEST><ADDITIONAL_METADATA>tail`
	if got := NormalizeAGYUserInput(wrapped); got != "User wrote <ADDITIONAL_METADATA>literal</ADDITIONAL_METADATA> here" {
		t.Fatalf("NormalizeAGYUserInput failed: %q", got)
	}
}

func TestTruncatePreviewSafeBoundaryRegression(t *testing.T) {
	if got := BuildProtectedPresentation([]byte("abc"), 0, 10); got.Kind != PresentationPreview || got.Text != "abc" {
		t.Fatalf("BuildProtectedPresentation(\"abc\", 0, 10) = %+v, want Preview(\"abc\")", got)
	}

	for _, tc := range []struct {
		text, want string
		maxBytes   int
	}{
		{"", "", -1}, {"", "", 0}, {"", "", 1},
		{"a", "", 0}, {"a", "a", 1}, {"a", "a", 2},
		{"abc", "", 0}, {"abc", "a", 1}, {"abc", "ab", 2}, {"abc", "abc", 3}, {"abc", "abc", 4},
		{"é", "", 0}, {"é", "", 1}, {"é", "é", 2}, {"é", "é", 3},
		{"界", "", 1}, {"界", "", 2}, {"界", "界", 3}, {"界", "界", 4},
		{"😀", "", 3}, {"😀", "😀", 4}, {"😀", "😀", 5},
		{"a界b", "a", 3}, {"a界b", "a界", 4}, {"a界b", "a界b", 5}, {"a界b", "a界b", 6},
		{"界[REDACTED]😀", "界", 8}, {"界[REDACTED]😀", "界[REDACTED]", 13},
		{"界[REDACTED]😀", "界[REDACTED]", 16}, {"界[REDACTED]😀", "界[REDACTED]😀", 17}, {"界[REDACTED]😀", "界[REDACTED]😀", 18},
	} {
		got := TruncatePreviewSafe(tc.text, tc.maxBytes)
		if got != tc.want || !utf8.ValidString(got) || (tc.maxBytes >= 0 && len(got) > tc.maxBytes) {
			t.Fatalf("TruncatePreviewSafe(%q, %d) = %q, want %q", tc.text, tc.maxBytes, got, tc.want)
		}
	}

	sweep := "a界[REDACTED]😀z"
	for maxBytes := -1; maxBytes <= len(sweep)+2; maxBytes++ {
		got := TruncatePreviewSafe(sweep, maxBytes)
		if !utf8.ValidString(got) || !strings.HasPrefix(sweep, got) ||
			(maxBytes <= 0 && got != "") || (maxBytes > 0 && len(got) > maxBytes) ||
			(maxBytes >= len(sweep) && got != sweep) || (len(got) > 4 && len(got) < 14) {
			t.Fatalf("sweep maxBytes=%d produced bad prefix %q", maxBytes, got)
		}
		if pres := BuildProtectedPresentation([]byte(sweep), 0, maxBytes); pres.Kind != PresentationPreview || pres.Text != got {
			t.Fatalf("BuildProtectedPresentation sweep maxBytes=%d = %+v, want Preview(%q)", maxBytes, pres, got)
		}
	}
}

func TestDeviceKeyStoreLifecycleAndPermissions(t *testing.T) {
	base := t.TempDir()
	keysDir := filepath.Join(base, "keys")
	activePath := filepath.Join(keysDir, ActiveKeyFilename)
	store := NewDeviceKeyStore(keysDir)

	const workers = 8
	results := make([]*DeviceKey, workers)
	errs := make([]error, workers)
	var wg sync.WaitGroup
	for i := range workers {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			results[idx], errs[idx] = NewDeviceKeyStore(keysDir).LoadOrCreate()
		}(i)
	}
	wg.Wait()
	for i := range workers {
		if errs[i] != nil || results[i].Generation() != 1 || !results[i].Equal(results[0]) {
			t.Fatalf("worker %d LoadOrCreate failed: key=%v err=%v", i, results[i], errs[i])
		}
	}

	var dirSt, fileSt unix.Stat_t
	if err := unix.Lstat(keysDir, &dirSt); err != nil || dirSt.Mode&0o7777 != 0o700 {
		t.Fatalf("keysDir mode=%o err=%v, want 0700", dirSt.Mode&0o7777, err)
	}
	if err := unix.Lstat(activePath, &fileSt); err != nil || fileSt.Mode&0o7777 != 0o600 || fileSt.Size != int64(DeviceKeyFileLength) {
		t.Fatalf("active.key mode=%o size=%d err=%v", fileSt.Mode&0o7777, fileSt.Size, err)
	}
	k1 := results[0]
	if loaded, err := store.TryLoad(); err != nil || !loaded.Equal(k1) {
		t.Fatalf("TryLoad mismatch: err=%v", err)
	}
	if loaded, err := store.Load(); err != nil || !loaded.Equal(k1) {
		t.Fatalf("Load mismatch: err=%v", err)
	}

	for _, tc := range []struct {
		target        string
		badM, restore os.FileMode
	}{
		{activePath, 0o644, 0o600},
		{keysDir, 0o755, 0o700},
	} {
		if err := os.Chmod(tc.target, tc.badM); err != nil {
			t.Fatalf("chmod %s %o: %v", tc.target, tc.badM, err)
		}
		if _, err := store.Load(); !errors.Is(err, ErrKeyWrongPermissions) {
			t.Fatalf("expected ErrKeyWrongPermissions for %s mode %o, got %v", tc.target, tc.badM, err)
		}
		if err := os.Chmod(tc.target, tc.restore); err != nil {
			t.Fatalf("restore chmod %s %o: %v", tc.target, tc.restore, err)
		}
	}

	bak := filepath.Join(base, "bak.key")
	if err := os.Rename(activePath, bak); err != nil {
		t.Fatalf("rename key: %v", err)
	}
	if err := os.Symlink(bak, activePath); err != nil {
		t.Fatalf("symlink key: %v", err)
	}
	if _, err := store.Load(); !errors.Is(err, ErrKeyInvalidType) {
		t.Fatalf("expected ErrKeyInvalidType for symlink key, got %v", err)
	}
}

func TestProtectRedactedIdempotenceAndAntiBypass(t *testing.T) {
	key, _ := testKey(t, 1)

	for _, in := range []string{
		`api_key=SK_CANARY_LIVE_9876543210`, `api_key = "SK_CANARY_LIVE_9876543210"`,
		`APIKEY: "GH_CANARY_PAT_1122334455"`, `access_token='JWT_CANARY_EYJHBGC_998877'`,
		`token=12345678`, `password=DB_CANARY_PASS_XYZ12345; next=ok`,
		`credential: GCP_CANARY_CRED_AABBCCDD, ok=1`, `secret_key="abc\"defg1234" tail`,
		`Authorization: Bearer BEARER_CANARY_EYJ0EXA_12345`, `authorization: "bearer BEARER_CANARY_EYJ0EXA_12345"`,
		"-----BEGIN RSA PRIVATE KEY-----\nMIIE_CANARY_PEM_BODY_12345678\n-----END RSA PRIVATE KEY-----",
		`{"api_key":"SK_CANARY_LIVE_9876543210","ok":"hello"}`,
		`{"Authorization":"Bearer BEARER_CANARY_EYJ0EXA_12345"}`, `{"token":1234567890}`,
		`{"\u0061pi_key":"SK_CANARY_LIVE_9876543210","msg":"token=AWS_CANARY_AKIAIOSFODNN7"}`,
		`{"secret_key":{"inner":"SEC_CANARY_KEY_55667788"}}`,
		"prefix\xff api_key=SK_CANARY_LIVE_9876543210 suffix",
	} {
		r1 := Protect([]byte(in), key)
		if r1.ArchiveMode != ArchiveRedacted || len(r1.Spans) == 0 || len(r1.SecretDigest) != 32 {
			t.Fatalf("pass 1 expected redaction for %q, got %+v", in, r1)
		}
		if r2 := Protect(r1.Protected, key); !bytes.Equal(r2.Protected, r1.Protected) || len(r2.Spans) != 0 || r2.ArchiveMode != ArchiveExact || r2.SecretDigest != nil {
			t.Fatalf("pass 2 not idempotent for %q: r1=%q r2=%+v (%q)", in, r1.Protected, r2, r2.Protected)
		}
	}

	for _, in := range []string{
		`api_key=[REDACTED]`, `api_key="[REDACTED]"`, `prefix api_key=[REDACTED]…`,
		`prefix api_key="[REDACTED]…`, `prefix api_key=[REDACTED]...`,
		`Authorization: Bearer [REDACTED]`, `Authorization: Bearer [REDACTED]…`,
		`Authorization: "Bearer [REDACTED]…`, `{"api_key":"[REDACTED]"}`, `{"api_key":"[REDACTED]…"}`,
		`{"Authorization":"Bearer [REDACTED]"}`, `{"Authorization":"Bearer [REDACTED]…"}`,
		`{"content":"prefix api_key=[REDACTED]..."}`,
	} {
		if res := Protect([]byte(in), key); len(res.Spans) != 0 || res.ArchiveMode != ArchiveExact || res.SecretDigest != nil || string(res.Protected) != in {
			t.Fatalf("expected 0 spans for already-redacted %q, got %+v (%q)", in, res, res.Protected)
		}
	}

	for _, tc := range []struct{ in, canary string }{
		{`api_key=[REDACTED]real_secret_value_12345`, `real_secret_value_12345`},
		{`api_key=real_secret_value_12345[REDACTED]`, `real_secret_value_12345`},
		{`api_key="[REDACTED]real_secret_value_12345"`, `real_secret_value_12345`},
		{`api_key=[REDACTED]x`, `[REDACTED]x`},
		{`api_key=x[REDACTED]`, `x[REDACTED]`},
		{`api_key=[redacted]`, `[redacted]`},
		{`api_key=[REDACTED]…real_secret_12345`, `real_secret_12345`},
		{`Authorization: Bearer [REDACTED]real_secret_value_12345`, `real_secret_value_12345`},
		{`Authorization: Bearer real_secret_value_12345[REDACTED]`, `real_secret_value_12345`},
		{`{"api_key":"[REDACTED]real_secret_value_12345"}`, `real_secret_value_12345`},
		{`{"api_key":"real_secret_value_12345[REDACTED]"}`, `real_secret_value_12345`},
		{`{"Authorization":"Bearer [REDACTED]real_secret_value_12345"}`, `real_secret_value_12345`},
		{`{"msg":"api_key=[REDACTED]real_secret_value_12345"}`, `real_secret_value_12345`},
	} {
		r1 := Protect([]byte(tc.in), key)
		if r1.ArchiveMode != ArchiveRedacted || len(r1.Spans) == 0 || bytes.Contains(r1.Protected, []byte(tc.canary)) {
			t.Fatalf("adversarial bypass for %q: %+v (%q)", tc.in, r1, r1.Protected)
		}
		if r2 := Protect(r1.Protected, key); !bytes.Equal(r2.Protected, r1.Protected) || len(r2.Spans) != 0 || r2.ArchiveMode != ArchiveExact {
			t.Fatalf("pass 2 after adversarial redaction not idempotent for %q: r2=%+v", tc.in, r2)
		}
	}
}

func TestSanitizeMetadataTitleIdempotenceAndRedactedBoundary(t *testing.T) {
	key, _ := testKey(t, 0)

	assertTitleInvariants := func(label, raw, canary string) string {
		t.Helper()
		t1 := SanitizeMetadataTitle(raw)
		if !utf8.ValidString(t1) || len(t1) > MaxMetadataTitleBytes || utf8.RuneCountInString(t1) > MaxMetadataTitleChars {
			t.Fatalf("%s: invalid title len=%d runes=%d val=%q", label, len(t1), utf8.RuneCountInString(t1), t1)
		}
		if canary != "" && strings.Contains(t1, canary) {
			t.Fatalf("%s: canary %q leaked in %q", label, canary, t1)
		}
		for i := range len(t1) {
			if t1[i] == '[' && strings.HasPrefix(RedactionToken, strings.TrimSuffix(t1[i:], "…")) && !strings.HasPrefix(t1[i:], RedactionToken) &&
				strings.HasSuffix(t1[i:], "…") && len(t1[i:]) > len("[")+len("…") {
				t.Fatalf("%s: bisected [REDACTED] at tail: %q", label, t1)
			}
		}
		if t2 := SanitizeMetadataTitle(t1); t2 != t1 {
			t.Fatalf("%s: non-idempotent: pass1=%q pass2=%q", label, t1, t2)
		}
		if prot := Protect([]byte(t1), key); string(prot.Protected) != t1 || len(prot.Spans) != 0 {
			t.Fatalf("%s: Protect re-matched sanitized title %q: spans=%+v", label, t1, prot.Spans)
		}
		return t1
	}

	for _, preserved := range []string{
		strings.Repeat("a", 90) + " api_key=[REDACTED]…",
		strings.Repeat("a", 90) + ` api_key="[REDACTED]…`,
		strings.Repeat("a", 80) + " Authorization: Bearer [REDACTED]…",
	} {
		if got := assertTitleInvariants("preserve_ellipsis", preserved, ""); got != preserved {
			t.Fatalf("expected %q unchanged, got %q", preserved, got)
		}
	}

	sawEllipsisAfterRedacted := false
	for _, p := range []struct{ name, raw, canary string }{
		{"api_key_eq", `api_key=SK_CANARY_LIVE_9876543210`, `SK_CANARY_LIVE_9876543210`},
		{"apikey_quoted", `APIKEY: "GH_CANARY_PAT_1122334455"`, `GH_CANARY_PAT_1122334455`},
		{"access_token_sq", `access_token='JWT_CANARY_EYJHBGC_998877'`, `JWT_CANARY_EYJHBGC_998877`},
		{"bearer", `Authorization: Bearer BEARER_CANARY_EYJ0EXA_12345`, `BEARER_CANARY_EYJ0EXA_12345`},
		{"json_secret", `{"api_key":"SK_CANARY_LIVE_9876543210","k":"v"}`, `SK_CANARY_LIVE_9876543210`},
	} {
		for pad := 70; pad <= 125; pad++ {
			if strings.HasSuffix(assertTitleInvariants(fmt.Sprintf("ascii/%s/%d", p.name, pad), strings.Repeat("x", pad)+" "+p.raw+" tail_suffix_for_truncation", p.canary), "[REDACTED]…") {
				sawEllipsisAfterRedacted = true
			}
		}
		cjkBase := strings.Repeat("中文🔥", 10)
		for pad := 0; pad <= 120; pad++ {
			if strings.HasSuffix(assertTitleInvariants(fmt.Sprintf("cjk/%s/%d", p.name, pad), cjkBase+" "+strings.Repeat("a", pad)+" "+p.raw+" "+strings.Repeat("e\u0301", 20), p.canary), "[REDACTED]…") {
				sawEllipsisAfterRedacted = true
			}
		}
	}
	if !sawEllipsisAfterRedacted {
		t.Fatalf("sweep never exercised exact [REDACTED]… truncation boundary")
	}

	for _, tc := range []struct{ name, raw, canary string }{
		{"newline_after_equals", "api_key=\nCANARY_SPLIT_SECRET_1234", "CANARY_SPLIT_SECRET_1234"},
		{"newline_before_bearer_token", "Authorization:\nBearer CANARY_SPLIT_SECRET_1234", "CANARY_SPLIT_SECRET_1234"},
		{"short_non_secret_at_ellipsis", strings.Repeat("a", 105) + " api_key=12345 xyz", ""},
		{"truncated_json_escaped_short_val", `{"api_key":"abc\"def","msg":"` + strings.Repeat("a", 120) + `"}`, ""},
		{"adversarial_redacted_prefix_in_title", "title api_key=[REDACTED]real_secret_value_12345 end", "real_secret_value_12345"},
	} {
		assertTitleInvariants("edge/"+tc.name, tc.raw, tc.canary)
	}
}
