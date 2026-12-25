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

type s04DetectorCase struct {
	Name     string `json:"name"`
	Input    string `json:"input"`
	Redacted bool   `json:"redacted"`
}

func TestS04DetectorCasesFixture(t *testing.T) {
	fixturePath := filepath.Join("..", "..", "fixtures", "capture", "s04", "detector_cases.json")
	raw, err := os.ReadFile(fixturePath)
	if err != nil {
		t.Fatalf("read s04 fixture %s: %v", fixturePath, err)
	}
	var cases []s04DetectorCase
	if err := json.Unmarshal(raw, &cases); err != nil {
		t.Fatalf("unmarshal s04 fixture: %v", err)
	}
	if len(cases) == 0 {
		t.Fatalf("s04 fixture has no cases")
	}

	var keyBytes [DeviceKeyLength]byte
	for i := range keyBytes {
		keyBytes[i] = byte(i)
	}
	key, err := DeviceKeyFromBytes(1, keyBytes)
	if err != nil {
		t.Fatalf("DeviceKeyFromBytes: %v", err)
	}

	for _, tc := range cases {
		t.Run(tc.Name, func(t *testing.T) {
			res := Protect([]byte(tc.Input), key)
			gotRedacted := len(res.Spans) > 0
			if gotRedacted != tc.Redacted {
				t.Fatalf("case %q: got redacted=%v (spans=%+v), want %v", tc.Name, gotRedacted, res.Spans, tc.Redacted)
			}
			if tc.Redacted {
				if res.ArchiveMode != ArchiveRedacted {
					t.Fatalf("expected ArchiveRedacted, got %q", res.ArchiveMode)
				}
				if strings.Contains(string(res.Protected), "S04_CANARY_SECRET") {
					t.Fatalf("canary secret leaked in protected output: %q", res.Protected)
				}
				if len(res.SecretDigest) != 32 {
					t.Fatalf("expected 32-byte secret digest, got len=%d", len(res.SecretDigest))
				}
				if err := VerifyRedactionIntegrity(res.Protected, res.Spans); err != nil {
					t.Fatalf("VerifyRedactionIntegrity failed: %v", err)
				}
			} else {
				if res.ArchiveMode != ArchiveExact {
					t.Fatalf("expected ArchiveExact, got %q", res.ArchiveMode)
				}
				if string(res.Protected) != tc.Input {
					t.Fatalf("unexpected mutation on non-redacted input: %q", res.Protected)
				}
				if res.SecretDigest != nil {
					t.Fatalf("expected nil digest when no spans redacted")
				}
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

type goldenTitleCase struct {
	Name          string  `json:"name"`
	Input         string  `json:"input"`
	Output        *string `json:"output"`
	OutputByteLen *int    `json:"output_byte_len"`
	OutputCharLen *int    `json:"output_char_len"`
}

type goldenProtectFixture struct {
	Protect struct {
		TestDeviceKey struct {
			Generation uint64 `json:"generation"`
			KeyHex     string `json:"key_hex"`
		} `json:"test_device_key"`
		DeviceKeyTokens struct {
			RecoveryPathToken struct {
				InputUTF8 string `json:"input_utf8"`
				TokenHex  string `json:"token_hex"`
			} `json:"recovery_path_token"`
			RecoveryContentToken struct {
				InputUTF8 string `json:"input_utf8"`
				TokenHex  string `json:"token_hex"`
			} `json:"recovery_content_token"`
			MCPCallAuthTag struct {
				InputUTF8 string `json:"input_utf8"`
				TagHex    string `json:"tag_hex"`
			} `json:"mcp_call_auth_tag"`
		} `json:"device_key_tokens"`
		S04Cases         []goldenProtectCase `json:"detector_cases_from_s04_fixture"`
		ExtendedCases    []goldenProtectCase `json:"extended_protect_cases"`
		NonUTF8Cases     []goldenProtectCase `json:"non_utf8_protect_cases"`
		TitleCases       []goldenTitleCase   `json:"sanitize_metadata_title_cases"`
		DetectorRevision uint32              `json:"detector_revision"`
		RedactionRev     uint32              `json:"redaction_revision"`
	} `json:"protect"`
}

func TestRustGoldenProtectVectorsIfPresent(t *testing.T) {
	foundPath := filepath.Join("..", "..", "fixtures", "parity", "fts5_cjk_and_protect_golden.json")
	raw, err := os.ReadFile(foundPath)
	if err != nil {
		t.Skip("rust golden parity fixture not present in worktree")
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

	// Verify exact byte-for-byte ETC1 HMAC tokens.
	pathTok := RecoveryPathToken([]byte(fx.Protect.DeviceKeyTokens.RecoveryPathToken.InputUTF8), key)
	if got := hex.EncodeToString(pathTok[:]); got != fx.Protect.DeviceKeyTokens.RecoveryPathToken.TokenHex {
		t.Fatalf("recovery_path_token mismatch: got %s want %s", got, fx.Protect.DeviceKeyTokens.RecoveryPathToken.TokenHex)
	}
	contentTok := RecoveryContentToken([]byte(fx.Protect.DeviceKeyTokens.RecoveryContentToken.InputUTF8), key)
	if got := hex.EncodeToString(contentTok[:]); got != fx.Protect.DeviceKeyTokens.RecoveryContentToken.TokenHex {
		t.Fatalf("recovery_content_token mismatch: got %s want %s", got, fx.Protect.DeviceKeyTokens.RecoveryContentToken.TokenHex)
	}
	mcpTag := MCPCallAuthTag([]byte(fx.Protect.DeviceKeyTokens.MCPCallAuthTag.InputUTF8), key)
	if got := hex.EncodeToString(mcpTag[:]); got != fx.Protect.DeviceKeyTokens.MCPCallAuthTag.TagHex {
		t.Fatalf("mcp_call_auth_tag mismatch: got %s want %s", got, fx.Protect.DeviceKeyTokens.MCPCallAuthTag.TagHex)
	}
	if !VerifyMCPCallAuthTag([]byte(fx.Protect.DeviceKeyTokens.MCPCallAuthTag.InputUTF8), key, mcpTag) {
		t.Fatalf("VerifyMCPCallAuthTag returned false for valid tag")
	}

	allProtect := append(append([]goldenProtectCase{}, fx.Protect.S04Cases...), fx.Protect.ExtendedCases...)
	allProtect = append(allProtect, fx.Protect.NonUTF8Cases...)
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
			if !bytes.Equal(res.Protected, wantProtected) {
				t.Fatalf("protected mismatch:\ngot  %q (%x)\nwant %q (%x)", res.Protected, res.Protected, wantProtected, wantProtected)
			}
			if res.ArchiveMode != tc.ArchiveMode {
				t.Fatalf("archive_mode: got %q want %q", res.ArchiveMode, tc.ArchiveMode)
			}
			if res.RawLength != tc.RawLength {
				t.Fatalf("raw_length: got %d want %d", res.RawLength, tc.RawLength)
			}
			if res.DetectorRevision != tc.DetectorRevision || res.RedactionRevision != tc.RedactionRevision {
				t.Fatalf("revisions: got (%d,%d) want (%d,%d)", res.DetectorRevision, res.RedactionRevision, tc.DetectorRevision, tc.RedactionRevision)
			}
			if res.KeyGeneration != tc.KeyGeneration {
				t.Fatalf("key_generation: got %d want %d", res.KeyGeneration, tc.KeyGeneration)
			}
			if len(res.Spans) != len(tc.Spans) {
				t.Fatalf("spans len: got %+v want %+v", res.Spans, tc.Spans)
			}
			for i, wantSp := range tc.Spans {
				gotSp := res.Spans[i]
				if gotSp.Start != wantSp.Start || gotSp.End != wantSp.End || gotSp.Kind != wantSp.Kind {
					t.Fatalf("span[%d]: got %+v want %+v", i, gotSp, wantSp)
				}
			}
			if tc.ProtectedSecretDigestHex == nil {
				if res.SecretDigest != nil {
					t.Fatalf("expected nil digest, got %x", res.SecretDigest)
				}
			} else {
				if got := hex.EncodeToString(res.SecretDigest); got != *tc.ProtectedSecretDigestHex {
					t.Fatalf("digest mismatch:\ngot  %s\nwant %s", got, *tc.ProtectedSecretDigestHex)
				}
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
			if got != *tc.Output {
				t.Fatalf("title mismatch:\ngot  %q\nwant %q", got, *tc.Output)
			}
			if tc.OutputByteLen != nil && len(got) != *tc.OutputByteLen {
				t.Fatalf("byte len: got %d want %d", len(got), *tc.OutputByteLen)
			}
			if tc.OutputCharLen != nil && utf8.RuneCountInString(got) != *tc.OutputCharLen {
				t.Fatalf("rune len: got %d want %d", utf8.RuneCountInString(got), *tc.OutputCharLen)
			}
		})
	}
}

// TestRedactNonUTF8JSONPreviewDeviceKeyAndZeroCanary covers T-08 security invariants standalone.
func TestRedactNonUTF8JSONPreviewDeviceKeyAndZeroCanary(t *testing.T) {
	var rawKey [DeviceKeyLength]byte
	for i := range rawKey {
		rawKey[i] = byte(i)
	}
	key, err := DeviceKeyFromBytes(1, rawKey)
	if err != nil {
		t.Fatalf("DeviceKeyFromBytes: %v", err)
	}

	// 1. All 7 assignment keys, case-insensitive, exact 8-byte boundary, word boundary, escaped quotes.
	cases := []struct {
		name     string
		input    []byte
		want     []byte
		wantKind SecretKind
		wantDig  string
	}{
		{
			name:     "api_key_quoted",
			input:    []byte(`api_key = "S04_CANARY_SECRET_123456"`),
			want:     []byte(`api_key = "[REDACTED]"`),
			wantKind: SecretApiKey,
			wantDig:  "80e9c6449ac183797faebfa576d06897d06e6816491d68534c3c2f78ec3f441e",
		},
		{
			name:     "apikey_colon",
			input:    []byte(`apikey:abcdefgh1234`),
			want:     []byte(`apikey:[REDACTED]`),
			wantKind: SecretApiKey,
		},
		{
			name:     "access_token_single_quote",
			input:    []byte(`access_token='tok_12345678'`),
			want:     []byte(`access_token='[REDACTED]'`),
			wantKind: SecretToken,
		},
		{
			name:     "token_exact_8",
			input:    []byte(`token=12345678`),
			want:     []byte(`token=[REDACTED]`),
			wantKind: SecretToken,
		},
		{
			name:     "password_unquoted_semicolon",
			input:    []byte(`password=my_secret_pw; next=ok`),
			want:     []byte(`password=[REDACTED]; next=ok`),
			wantKind: SecretCredential,
		},
		{
			name:     "credential_upper",
			input:    []byte(`CREDENTIAL = "cred_value_9999"`),
			want:     []byte(`CREDENTIAL = "[REDACTED]"`),
			wantKind: SecretCredential,
		},
		{
			name:     "secret_key_escaped_quote",
			input:    []byte(`secret_key="abc\"defg1234" tail`),
			want:     []byte(`secret_key="[REDACTED]" tail`),
			wantKind: SecretCredential,
		},
		{
			name:     "bearer_case_insensitive",
			input:    []byte(`authorization: "bearer secret_bearer_99"`),
			want:     []byte(`authorization: "bearer [REDACTED]"`),
			wantKind: SecretAuthorizationBearer,
		},
		{
			name:     "pem_overrides_inner_assignment",
			input:    []byte("-----BEGIN RSA PRIVATE KEY-----\napi_key=abcdefgh\n-----END RSA PRIVATE KEY-----"),
			want:     []byte("[REDACTED]"),
			wantKind: SecretPemPrivateKey,
		},
		{
			name:     "json_numeric_token_quoted",
			input:    []byte(`{"token":1234567890}`),
			want:     []byte(`{"token":"[REDACTED]"}`),
			wantKind: SecretToken,
		},
		{
			name:     "json_surrogate_pair_offset_mapping",
			input:    []byte(`{"msg":"emoji \ud83d\ude00 api_key=secret123456 end"}`),
			want:     []byte(`{"msg":"emoji \ud83d\ude00 api_key=[REDACTED] end"}`),
			wantKind: SecretApiKey,
			wantDig:  "84eade50c3a8330b5bd222c87c985c3cc4634e6b7ac1d88cc6c314849e246c1a",
		},
		{
			name:     "json_cjk_escape_offset_mapping",
			input:    []byte(`{"msg":"prefix \u4e2d\u6587 api_key=secret123456 suffix"}`),
			want:     []byte(`{"msg":"prefix \u4e2d\u6587 api_key=[REDACTED] suffix"}`),
			wantKind: SecretApiKey,
		},
		{
			name:     "json_escaped_key",
			input:    []byte(`{"\u0061pi_key":"escaped_key_secret_1"}`),
			want:     []byte(`{"\u0061pi_key":"[REDACTED]"}`),
			wantKind: SecretApiKey,
		},
		{
			name:     "non_utf8_ff_prefix",
			input:    []byte("prefix\xff token=abcdefgh suffix"),
			want:     []byte("prefix\xff token=[REDACTED] suffix"),
			wantKind: SecretToken,
			wantDig:  "4879922800cedd7d2a2d51bbc2c3263c52902126e77bf271fc7fd865efab1733",
		},
		{
			name:     "non_utf8_invalid_json_prefix",
			input:    []byte("{\"k\":\"\xff\" api_key=secret999999}"),
			want:     []byte("{\"k\":\"\xff\" api_key=[REDACTED]"),
			wantKind: SecretApiKey,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			res := Protect(tc.input, key)
			if !bytes.Equal(res.Protected, tc.want) {
				t.Fatalf("got %q, want %q", res.Protected, tc.want)
			}
			if len(res.Spans) != 1 || res.Spans[0].Kind != tc.wantKind {
				t.Fatalf("unexpected spans: %+v (want kind %q)", res.Spans, tc.wantKind)
			}
			if tc.wantDig != "" && hex.EncodeToString(res.SecretDigest) != tc.wantDig {
				t.Fatalf("digest mismatch: got %x want %s", res.SecretDigest, tc.wantDig)
			}
			if strings.HasPrefix(tc.name, "json_") && !json.Valid(res.Protected) {
				t.Fatalf("redacted JSON is no longer valid JSON: %s", res.Protected)
			}
		})
	}

	// 2. Non-redacted boundaries: <8 bytes, word boundaries, Basic auth, non-UTF-8 without secret.
	nonSecretInputs := [][]byte{
		[]byte("token=1234567"),
		[]byte("my_api_key=abcdefgh1234 api_key_id=abcdefgh1234"),
		[]byte("Authorization: Bearer 1234567"),
		[]byte(`{"Authorization":"Basic dXNlcjpwYXNz"}`),
		[]byte(`{"api_key":"short77"}`),
		{0x80, 0x81, 'o', 'k', 0xff},
	}
	for _, in := range nonSecretInputs {
		res := Protect(in, key)
		if len(res.Spans) != 0 || !bytes.Equal(res.Protected, in) || res.SecretDigest != nil {
			t.Fatalf("expected exact passthrough for %q, got %+v", in, res)
		}
	}

	// 3. Keyed digest MUST distinguish two different secrets that redact to identical output.
	r1 := Protect([]byte("api_key=CANARY_SECRET_AAAA1111"), key)
	r2 := Protect([]byte("api_key=CANARY_SECRET_BBBB2222"), key)
	if !bytes.Equal(r1.Protected, r2.Protected) {
		t.Fatalf("expected identical redacted output")
	}
	if bytes.Equal(r1.SecretDigest, r2.SecretDigest) {
		t.Fatalf("expected distinct digests for distinct secrets")
	}

	// 3b. Exact ETC1 HMAC-SHA256 device-key token vectors (Rust parity).
	if got := hex.EncodeToString(func() []byte { m := RecoveryPathToken([]byte("/workspace/repo/src/main.rs"), key); return m[:] }()); got != "0186bd18176534a6f85575d81eb630a660ac882b6f4cc7f44b35a881955ea5df" {
		t.Fatalf("RecoveryPathToken mismatch: %s", got)
	}
	if got := hex.EncodeToString(func() []byte {
		m := RecoveryContentToken([]byte("fn main() { println!(\"hi\"); }\n"), key)
		return m[:]
	}()); got != "23559060b6c67451a65a2d75a5d2805d55d791d328145d181e1982a89dbbb7f9" {
		t.Fatalf("RecoveryContentToken mismatch: %s", got)
	}
	mcpInput := []byte(`{"action":"search","input":"needle","workspace":"@active"}`)
	mcpTag := MCPCallAuthTag(mcpInput, key)
	if got := hex.EncodeToString(mcpTag[:]); got != "fa421e956dae764d4d6bd14c2adc0089f4e4f319ebe939a2fd0964ea20cae4c2" {
		t.Fatalf("MCPCallAuthTag mismatch: %s", got)
	}
	if !VerifyMCPCallAuthTag(mcpInput, key, mcpTag) {
		t.Fatalf("VerifyMCPCallAuthTag returned false on valid tag")
	}
	badTag := mcpTag
	badTag[0] ^= 0xff
	if VerifyMCPCallAuthTag(mcpInput, key, badTag) {
		t.Fatalf("VerifyMCPCallAuthTag returned true on tampered tag")
	}

	// 4. VerifyRedactionIntegrity catches missing [REDACTED].
	if err := VerifyRedactionIntegrity([]byte("tampered"), r1.Spans); !errors.Is(err, ErrRedactionIntegrity) {
		t.Fatalf("expected ErrRedactionIntegrity, got %v", err)
	}

	// 5. ProtectedPresentation never splits UTF-8 rune or [REDACTED] and rejects control bytes.
	if p := BuildProtectedPresentation([]byte("small"), 1024, 256); p.Kind != PresentationInline || p.Text != "small" {
		t.Fatalf("unexpected inline presentation: %+v", p)
	}
	cjkEdge := strings.Repeat("a", 255) + "界" + strings.Repeat("z", 1024)
	if p := BuildProtectedPresentation([]byte(cjkEdge), 1024, 256); p.Kind != PresentationPreview || p.Text != strings.Repeat("a", 255) {
		t.Fatalf("unexpected CJK preview presentation: %+v", p)
	}
	redactEdge := strings.Repeat("a", 252) + "[REDACTED]" + strings.Repeat("z", 1024)
	if p := BuildProtectedPresentation([]byte(redactEdge), 1024, 256); p.Kind != PresentationPreview || p.Text != strings.Repeat("a", 252) {
		t.Fatalf("preview bisected [REDACTED]: %+v", p)
	}
	if p := BuildProtectedPresentation([]byte{0xff, 0}, 1024, 256); p.Kind != PresentationUnavailable || p.UnavailableReason != PresentationReasonNonText {
		t.Fatalf("expected NonText for invalid UTF-8: %+v", p)
	}
	if p := BuildProtectedPresentation([]byte("bad\x07ctrl"), 1024, 256); p.Kind != PresentationUnavailable {
		t.Fatalf("expected NonText for BEL control char: %+v", p)
	}

	// 6. SanitizeMetadataTitle redacts secrets, collapses whitespace/control, enforces 120c / 256B / '…'.
	if got := SanitizeMetadataTitle("   \n\t\r\x00  "); got != "" {
		t.Fatalf("expected empty title, got %q", got)
	}
	if got := SanitizeMetadataTitle("Fix\tlogin\napi_key=CANARY_TITLE_SECRET_99\nok"); got != "Fix login api_key=[REDACTED] ok" {
		t.Fatalf("unexpected title redaction: %q", got)
	}
	longCJK := strings.Repeat("中文会话标题测试", 20)
	trunc := SanitizeMetadataTitle(longCJK)
	if !strings.HasSuffix(trunc, "…") || len(trunc) > MaxMetadataTitleBytes || utf8.RuneCountInString(trunc) > MaxMetadataTitleChars {
		t.Fatalf("bad CJK title truncation: len=%d runes=%d val=%q", len(trunc), utf8.RuneCountInString(trunc), trunc)
	}

	// 7. Zero canary/key leak in String/GoString/LogValue.
	hexKey := hex.EncodeToString(rawKey[:])
	for _, s := range []string{key.String(), key.GoString(), fmt.Sprintf("%#v", key), fmt.Sprintf("%v", key.LogValue()), r1.String(), r1.GoString()} {
		if strings.Contains(s, hexKey) || strings.Contains(s, "CANARY_SECRET") {
			t.Fatalf("sensitive material leaked in formatted representation: %s", s)
		}
	}
	var logBuf bytes.Buffer
	slog.New(slog.NewTextHandler(&logBuf, nil)).Info("key", "k", key)
	if strings.Contains(logBuf.String(), hexKey) {
		t.Fatalf("raw key leaked into slog output: %s", logBuf.String())
	}
}

func TestPiAndAGYSurfaceSanitizers(t *testing.T) {
	// Pi: clean record passes through unchanged.
	cleanPi := []byte(`{"type":"message","id":"m0","message":{"role":"user","content":[{"type":"text","text":"plain"}]}}`)
	surf, changed := SanitizePiSurface(cleanPi, MaxEvidenceSurfaceBytes)
	if changed || !bytes.Equal(surf, cleanPi) {
		t.Fatalf("expected clean Pi passthrough, got changed=%v surf=%q", changed, surf)
	}

	// Pi: strips thinking/redacted_thinking, thinkingSignature/signature, image.data (even when data precedes type).
	dirtyPi := []byte(
		`{"type":"message","id":"m1","content":[{"type":"redacted_thinking","data":"X"},"keep"],` +
			`"message":{"role":"assistant","thinking":"SECRET_TOP","thinkingSignature":"SIG1","signature":"SIG2",` +
			`"content":[{"type":"thinking","thinking":"SECRET_BLK","signature":"SIG3"},` +
			`{"data":"BASE64_IMG_BLOB","mimeType":"image/png","type":"image"},` +
			`{"type":"text","text":"Visible answer.","signature":"SIG4"}]}}`,
	)
	sanPi, changed := SanitizePiSurface(dirtyPi, MaxEvidenceSurfaceBytes)
	if !changed || sanPi == nil {
		t.Fatalf("expected Pi sanitization, got changed=%v sanPi=%q", changed, sanPi)
	}
	for _, forbidden := range []string{"SECRET_TOP", "SECRET_BLK", "SIG1", "SIG2", "SIG3", "SIG4", "BASE64_IMG_BLOB", "redacted_thinking"} {
		if bytes.Contains(sanPi, []byte(forbidden)) {
			t.Fatalf("Pi sanitizer leaked %q in %s", forbidden, sanPi)
		}
	}
	if !bytes.Contains(sanPi, []byte("Visible answer.")) || !bytes.Contains(sanPi, []byte(`"keep"`)) {
		t.Fatalf("Pi sanitizer dropped visible content: %s", sanPi)
	}

	// Pi: > 16 KiB after stripping MUST return (nil, true) without compacting!
	bigPi := []byte(fmt.Sprintf(
		`{"type":"message","id":"m2","message":{"role":"assistant","content":[{"type":"thinking","thinking":"SECRET_LARGE"},{"type":"text","text":"%s"}]}}`,
		strings.Repeat("x", MaxEvidenceSurfaceBytes+256),
	))
	bigSurf, bigChanged := SanitizePiSurface(bigPi, MaxEvidenceSurfaceBytes)
	if !bigChanged || bigSurf != nil {
		t.Fatalf("oversized Pi record must return (nil, true), got (len=%d, %v)", len(bigSurf), bigChanged)
	}

	// AGY: NormalizeAGYUserInput preserves literal tags inside outer <USER_REQUEST>.
	wrapped := `<ADDITIONAL_METADATA>meta</ADDITIONAL_METADATA><USER_SETTINGS_CHANGE>cfg</USER_SETTINGS_CHANGE><USER_REQUEST>User wrote <ADDITIONAL_METADATA>literal</ADDITIONAL_METADATA> here</USER_REQUEST><ADDITIONAL_METADATA>tail`
	if got := NormalizeAGYUserInput(wrapped); got != "User wrote <ADDITIONAL_METADATA>literal</ADDITIONAL_METADATA> here" {
		t.Fatalf("NormalizeAGYUserInput failed: %q", got)
	}

	// AGY: escaped keys, thinking/media strip, duplicate key last-wins.
	escapedAGY := []byte(`{"\u0074ype":"PLANNER_RESPONSE","\u0063reated_at":"2026-12-08T01:00:06Z","\u0074hinking":"secret","\u006dedia":[1],"\u0063ontent":"ok [REDACTED]"}`)
	sanAGY, agyChanged := SanitizeAGYSurfaceBounded(escapedAGY, MaxEvidenceSurfaceBytes)
	if !agyChanged || sanAGY == nil {
		t.Fatalf("expected AGY sanitization")
	}
	var agyObj map[string]any
	if err := json.Unmarshal(sanAGY, &agyObj); err != nil {
		t.Fatalf("invalid AGY JSON: %v", err)
	}
	if _, ok := agyObj["thinking"]; ok {
		t.Fatalf("thinking not stripped")
	}
	if _, ok := agyObj["media"]; ok {
		t.Fatalf("media not stripped")
	}
	if agyObj["content"] != "ok [REDACTED]" {
		t.Fatalf("unexpected AGY content: %v", agyObj["content"])
	}

	// AGY: duplicate key last-wins (PLANNER_RESPONSE overrides USER_INPUT so metadata not stripped).
	dupAGY := []byte(`{"type":"USER_INPUT","content":"<ADDITIONAL_METADATA>x</ADDITIONAL_METADATA>hi","type":"PLANNER_RESPONSE"}`)
	dupSurf, dupChanged := SanitizeAGYSurfaceBounded(dupAGY, MaxEvidenceSurfaceBytes)
	if dupChanged || !bytes.Equal(dupSurf, dupAGY) {
		t.Fatalf("duplicate key last-wins failed: changed=%v surf=%q", dupChanged, dupSurf)
	}

	// AGY: bounded compaction enforces <= maxBytes and never splits [REDACTED].
	hugeContent := `prefix "quoted"` + "\n" + strings.Repeat("x", 60) + "[REDACTED]" + strings.Repeat("y", 20000)
	hugeAGY, err := marshalJSONNoEscape(map[string]any{
		"type":       "PLANNER_RESPONSE",
		"step_index": 7,
		"source":     "agent",
		"thinking":   "hidden",
		"error":      strings.Repeat("E", 2000),
		"tool_calls": []map[string]any{{"name": "read_file", "args": map[string]any{"p": "/tmp/a"}}},
		"content":    hugeContent,
	})
	if err != nil {
		t.Fatalf("marshal hugeAGY: %v", err)
	}
	compacted, compChanged := SanitizeAGYSurfaceBounded(hugeAGY, 512)
	if !compChanged || compacted == nil || len(compacted) > 512 {
		t.Fatalf("compacted AGY failed budget: changed=%v len=%d", compChanged, len(compacted))
	}
	if !json.Valid(compacted) {
		t.Fatalf("compacted AGY is invalid JSON: %s", compacted)
	}
	if bytes.Contains(compacted, []byte("hidden")) {
		t.Fatalf("thinking leaked in compacted AGY: %s", compacted)
	}

	// Test exact [REDACTED] non-splitting in fitJSONString.
	redactedStr := strings.Repeat("a", 20) + "[REDACTED]" + strings.Repeat("b", 20)
	fitted, _, ok := fitJSONString(redactedStr, 30)
	if !ok || strings.Contains(fitted, "[REDACT") {
		t.Fatalf("fitJSONString bisected [REDACTED]: %q", fitted)
	}
}

func TestTruncatePreviewSafeBoundaryRegression(t *testing.T) {
	// Exact fuzz reproducers from #533.
	if got := TruncatePreviewSafe("a", 1); got != "a" {
		t.Fatalf("TruncatePreviewSafe(\"a\", 1) = %q, want %q", got, "a")
	}
	if got := BuildProtectedPresentation([]byte("abc"), 0, 10); got.Kind != PresentationPreview || got.Text != "abc" {
		t.Fatalf("BuildProtectedPresentation(\"abc\", 0, 10) = %+v, want Preview(\"abc\")", got)
	}

	cases := []struct {
		name     string
		text     string
		maxBytes int
		want     string
	}{
		{name: "empty_neg", text: "", maxBytes: -1, want: ""},
		{name: "empty_zero", text: "", maxBytes: 0, want: ""},
		{name: "empty_one", text: "", maxBytes: 1, want: ""},
		{name: "single_ascii_zero", text: "a", maxBytes: 0, want: ""},
		{name: "single_ascii_len", text: "a", maxBytes: 1, want: "a"},
		{name: "single_ascii_len_plus_1", text: "a", maxBytes: 2, want: "a"},
		{name: "ascii_zero", text: "abc", maxBytes: 0, want: ""},
		{name: "ascii_one", text: "abc", maxBytes: 1, want: "a"},
		{name: "ascii_len_minus_1", text: "abc", maxBytes: 2, want: "ab"},
		{name: "ascii_len", text: "abc", maxBytes: 3, want: "abc"},
		{name: "ascii_len_plus_1", text: "abc", maxBytes: 4, want: "abc"},
		{name: "utf8_2byte_zero", text: "é", maxBytes: 0, want: ""},
		{name: "utf8_2byte_one", text: "é", maxBytes: 1, want: ""},
		{name: "utf8_2byte_len", text: "é", maxBytes: 2, want: "é"},
		{name: "utf8_2byte_len_plus_1", text: "é", maxBytes: 3, want: "é"},
		{name: "utf8_3byte_one", text: "界", maxBytes: 1, want: ""},
		{name: "utf8_3byte_len_minus_1", text: "界", maxBytes: 2, want: ""},
		{name: "utf8_3byte_len", text: "界", maxBytes: 3, want: "界"},
		{name: "utf8_3byte_len_plus_1", text: "界", maxBytes: 4, want: "界"},
		{name: "utf8_4byte_len_minus_1", text: "😀", maxBytes: 3, want: ""},
		{name: "utf8_4byte_len", text: "😀", maxBytes: 4, want: "😀"},
		{name: "utf8_4byte_len_plus_1", text: "😀", maxBytes: 5, want: "😀"},
		{name: "utf8_mixed_mid_rune", text: "a界b", maxBytes: 3, want: "a"},
		{name: "utf8_mixed_len_minus_1", text: "a界b", maxBytes: 4, want: "a界"},
		{name: "utf8_mixed_len", text: "a界b", maxBytes: 5, want: "a界b"},
		{name: "utf8_mixed_len_plus_1", text: "a界b", maxBytes: 6, want: "a界b"},
		{name: "redacted_bisect_mid", text: "界[REDACTED]😀", maxBytes: 8, want: "界"},
		{name: "redacted_exact_end", text: "界[REDACTED]😀", maxBytes: 13, want: "界[REDACTED]"},
		{name: "redacted_trailing_emoji_split", text: "界[REDACTED]😀", maxBytes: 16, want: "界[REDACTED]"},
		{name: "redacted_full_len", text: "界[REDACTED]😀", maxBytes: 17, want: "界[REDACTED]😀"},
		{name: "redacted_len_plus_1", text: "界[REDACTED]😀", maxBytes: 18, want: "界[REDACTED]😀"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := TruncatePreviewSafe(tc.text, tc.maxBytes)
			if got != tc.want {
				t.Fatalf("TruncatePreviewSafe(%q, %d) = %q, want %q", tc.text, tc.maxBytes, got, tc.want)
			}
			if !utf8.ValidString(got) {
				t.Fatalf("TruncatePreviewSafe(%q, %d) returned invalid UTF-8: %q", tc.text, tc.maxBytes, got)
			}
			if tc.maxBytes >= 0 && len(got) > tc.maxBytes {
				t.Fatalf("TruncatePreviewSafe(%q, %d) exceeded budget: len=%d", tc.text, tc.maxBytes, len(got))
			}
		})
	}

	// Exhaustive sweep across every byte boundary for mixed multibyte + [REDACTED] text.
	sweep := "a界[REDACTED]😀z"
	for maxBytes := -1; maxBytes <= len(sweep)+2; maxBytes++ {
		got := TruncatePreviewSafe(sweep, maxBytes)
		if !utf8.ValidString(got) || !strings.HasPrefix(sweep, got) {
			t.Fatalf("sweep maxBytes=%d produced invalid prefix %q", maxBytes, got)
		}
		if maxBytes <= 0 && got != "" {
			t.Fatalf("sweep maxBytes=%d = %q, want empty", maxBytes, got)
		}
		if maxBytes > 0 && len(got) > maxBytes {
			t.Fatalf("sweep maxBytes=%d exceeded limit: len=%d", maxBytes, len(got))
		}
		if maxBytes >= len(sweep) && got != sweep {
			t.Fatalf("sweep maxBytes=%d = %q, want full %q", maxBytes, got, sweep)
		}
		// Never bisect [REDACTED] (starts at byte 4, ends at byte 14).
		if len(got) > 4 && len(got) < 14 {
			t.Fatalf("sweep maxBytes=%d bisected [REDACTED]: %q", maxBytes, got)
		}
		pres := BuildProtectedPresentation([]byte(sweep), 0, maxBytes)
		if pres.Kind != PresentationPreview || pres.Text != got {
			t.Fatalf("BuildProtectedPresentation sweep maxBytes=%d = %+v, want Preview(%q)", maxBytes, pres, got)
		}
	}
}

func TestSafePrefixEndAndAGYBoundedToolCallsRegression(t *testing.T) {
	// Exact fuzz reproducer from #533.
	repro := []byte(`{"type":"PLANNER_RESPONSE","tool_calls":[{"name":"read_file"}],"content":"` + strings.Repeat("x", 200) + `"}`)
	got, changed := SanitizeAGYSurfaceBounded(repro, 128)
	if !changed || got == nil {
		t.Fatalf("SanitizeAGYSurfaceBounded reproducer failed: changed=%v got=%q", changed, got)
	}
	if len(got) > 128 {
		t.Fatalf("SanitizeAGYSurfaceBounded reproducer exceeded maxBytes=128: len=%d (%s)", len(got), got)
	}
	if !json.Valid(got) || !utf8.Valid(got) {
		t.Fatalf("SanitizeAGYSurfaceBounded reproducer produced invalid JSON/UTF-8: %q", got)
	}
	var parsed struct {
		Type      string `json:"type"`
		ToolCalls []struct {
			Name string `json:"name"`
		} `json:"tool_calls"`
	}
	if err := json.Unmarshal(got, &parsed); err != nil {
		t.Fatalf("unmarshal compacted reproducer: %v", err)
	}
	if parsed.Type != "PLANNER_RESPONSE" || len(parsed.ToolCalls) != 1 || parsed.ToolCalls[0].Name != "read_file" {
		t.Fatalf("unexpected compacted reproducer payload: %+v (%s)", parsed, got)
	}

	// Boundary checks on safePrefixEnd for 0, 1, len-1, len, len+1, negative, multibyte UTF-8, and [REDACTED].
	inputs := []string{
		"",
		"a",
		"read_file",
		"é",
		"界",
		"😀",
		"a界b",
		"界[REDACTED]😀",
	}
	for _, text := range inputs {
		bounds := []int{-1, 0, 1, len(text) - 1, len(text), len(text) + 1}
		for _, maxRaw := range bounds {
			end := safePrefixEnd(text, maxRaw)
			if end < 0 || end > len(text) {
				t.Fatalf("safePrefixEnd(%q, %d) out of range: %d", text, maxRaw, end)
			}
			if maxRaw <= 0 && end != 0 {
				t.Fatalf("safePrefixEnd(%q, %d) = %d, want 0", text, maxRaw, end)
			}
			if maxRaw > 0 && end > maxRaw {
				t.Fatalf("safePrefixEnd(%q, %d) = %d > maxRaw", text, maxRaw, end)
			}
			if maxRaw >= len(text) && end != len(text) {
				t.Fatalf("safePrefixEnd(%q, %d) = %d, want len=%d", text, maxRaw, end, len(text))
			}
			prefix := text[:end]
			if !utf8.ValidString(prefix) {
				t.Fatalf("safePrefixEnd(%q, %d) split UTF-8 rune: %q", text, maxRaw, prefix)
			}
			if strings.Contains(text, RedactionToken) {
				idx := strings.Index(text, RedactionToken)
				if end > idx && end < idx+len(RedactionToken) {
					t.Fatalf("safePrefixEnd(%q, %d) bisected [REDACTED]: %q", text, maxRaw, prefix)
				}
			}
		}
	}

	// Compacted AGY tool_calls with boundary name lengths: 1, 127, 128, 129, multibyte UTF-8 at 128, and [REDACTED] at 128.
	toolNameCases := []struct {
		name     string
		toolName string
		wantName string
	}{
		{name: "len_1", toolName: "x", wantName: "x"},
		{name: "len_127", toolName: strings.Repeat("a", 127), wantName: strings.Repeat("a", 127)},
		{name: "len_128", toolName: strings.Repeat("a", 128), wantName: strings.Repeat("a", 128)},
		{name: "len_129", toolName: strings.Repeat("a", 129), wantName: strings.Repeat("a", 128)},
		{name: "utf8_cjk_straddle_128", toolName: strings.Repeat("a", 127) + "界z", wantName: strings.Repeat("a", 127)},
		{name: "utf8_emoji_straddle_128", toolName: strings.Repeat("a", 126) + "😀z", wantName: strings.Repeat("a", 126)},
		{name: "redacted_straddle_128", toolName: strings.Repeat("a", 124) + "[REDACTED]z", wantName: strings.Repeat("a", 124)},
	}
	for _, tc := range toolNameCases {
		t.Run("agy_tool_name/"+tc.name, func(t *testing.T) {
			raw, err := marshalJSONNoEscape(map[string]any{
				"type":       "PLANNER_RESPONSE",
				"tool_calls": []map[string]any{{"name": tc.toolName}},
				"content":    strings.Repeat("c", 600),
			})
			if err != nil {
				t.Fatalf("marshal test input: %v", err)
			}
			compacted, compChanged := SanitizeAGYSurfaceBounded(raw, 384)
			if !compChanged || compacted == nil || len(compacted) > 384 {
				t.Fatalf("compaction failed: changed=%v len=%d", compChanged, len(compacted))
			}
			if !json.Valid(compacted) || !utf8.Valid(compacted) {
				t.Fatalf("invalid compacted output: %q", compacted)
			}
			var out struct {
				ToolCalls []struct {
					Name string `json:"name"`
				} `json:"tool_calls"`
			}
			if err := json.Unmarshal(compacted, &out); err != nil {
				t.Fatalf("unmarshal compacted output: %v", err)
			}
			if len(out.ToolCalls) != 1 {
				t.Fatalf("got %d tool_calls (%s), want 1", len(out.ToolCalls), compacted)
			}
			if out.ToolCalls[0].Name != tc.wantName {
				t.Fatalf("got tool name %q (len %d), want %q (len %d)", out.ToolCalls[0].Name, len(out.ToolCalls[0].Name), tc.wantName, len(tc.wantName))
			}
		})
	}

	// Regression check: fitJSONString must never panic on invalid UTF-8 bytes near truncation boundary.
	if fitted, _, ok := fitJSONString("x\xff\x00", 9); ok && !strings.HasSuffix(fitted, "...") {
		t.Fatalf("unexpected fitJSONString result for invalid UTF-8 input: %q", fitted)
	}
}

func TestDeviceKeyStoreLifecycleAndPermissions(t *testing.T) {
	base := t.TempDir()
	keysDir := filepath.Join(base, "keys")

	store := NewDeviceKeyStore(keysDir)
	if store.OrdinaryBackupIncludes(filepath.Join(keysDir, ActiveKeyFilename)) {
		t.Fatalf("ordinary backup must exclude active.key")
	}
	if !store.OrdinaryBackupIncludes(filepath.Join(base, "other", "file")) {
		t.Fatalf("ordinary backup should include sibling files")
	}

	// Concurrent LoadOrCreate must converge on the exact same generation-1 key.
	const workers = 8
	results := make([]*DeviceKey, workers)
	errs := make([]error, workers)
	var wg sync.WaitGroup
	for i := range workers {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			results[idx], errs[idx] = LoadOrCreateDeviceKey(keysDir)
		}(i)
	}
	wg.Wait()
	for i := range workers {
		if errs[i] != nil {
			t.Fatalf("worker %d LoadOrCreate failed: %v", i, errs[i])
		}
		if results[i].Generation() != 1 || !results[i].Equal(results[0]) {
			t.Fatalf("worker %d key mismatch: got gen=%d", i, results[i].Generation())
		}
	}

	// Check exact 0700 dir and 0600 key permissions.
	var dirSt, fileSt unix.Stat_t
	if err := unix.Lstat(keysDir, &dirSt); err != nil || dirSt.Mode&0o7777 != 0o700 {
		t.Fatalf("keysDir mode=%o err=%v, want 0700", dirSt.Mode&0o7777, err)
	}
	if err := unix.Lstat(store.ActivePath(), &fileSt); err != nil || fileSt.Mode&0o7777 != 0o600 || fileSt.Size != int64(DeviceKeyFileLength) {
		t.Fatalf("active.key mode=%o size=%d err=%v", fileSt.Mode&0o7777, fileSt.Size, err)
	}

	// TryLoad and Load match.
	k1 := results[0]
	if loaded, err := store.TryLoad(); err != nil || !loaded.Equal(k1) {
		t.Fatalf("TryLoad mismatch: err=%v", err)
	}
	if loaded, err := store.Load(); err != nil || !loaded.Equal(k1) {
		t.Fatalf("Load mismatch: err=%v", err)
	}

	// Rotate bumps generation to 2 with distinct key bytes.
	k2, err := store.Rotate()
	if err != nil {
		t.Fatalf("Rotate failed: %v", err)
	}
	if k2.Generation() != 2 || k2.Equal(k1) {
		t.Fatalf("Rotate did not produce new generation 2 key")
	}

	// Unsafe file permissions must fail closed.
	if err := os.Chmod(store.ActivePath(), 0o644); err != nil {
		t.Fatalf("chmod 0644: %v", err)
	}
	if _, err := store.Load(); !errors.Is(err, ErrKeyWrongPermissions) {
		t.Fatalf("expected ErrKeyWrongPermissions for 0644 key, got %v", err)
	}
	if err := os.Chmod(store.ActivePath(), 0o600); err != nil {
		t.Fatalf("restore chmod 0600: %v", err)
	}

	// Unsafe directory permissions must fail closed.
	if err := os.Chmod(keysDir, 0o755); err != nil {
		t.Fatalf("chmod 0755: %v", err)
	}
	if _, err := store.Load(); !errors.Is(err, ErrKeyWrongPermissions) {
		t.Fatalf("expected ErrKeyWrongPermissions for 0755 dir, got %v", err)
	}
	if err := os.Chmod(keysDir, 0o700); err != nil {
		t.Fatalf("restore chmod 0700: %v", err)
	}

	// Symlink active.key must fail closed.
	bak := filepath.Join(base, "bak.key")
	if err := os.Rename(store.ActivePath(), bak); err != nil {
		t.Fatalf("rename key: %v", err)
	}
	if err := os.Symlink(bak, store.ActivePath()); err != nil {
		t.Fatalf("symlink key: %v", err)
	}
	if _, err := store.Load(); !errors.Is(err, ErrKeyInvalidType) {
		t.Fatalf("expected ErrKeyInvalidType for symlink key, got %v", err)
	}
}

func TestProtectRedactedIdempotenceAndAntiBypass(t *testing.T) {
	var rawKey [DeviceKeyLength]byte
	for i := range rawKey {
		rawKey[i] = byte(i + 1)
	}
	key, err := DeviceKeyFromBytes(1, rawKey)
	if err != nil {
		t.Fatalf("DeviceKeyFromBytes: %v", err)
	}

	// 1. Protect(Protect(x, key).Protected, key) MUST be byte-identical with 0 spans,
	// ArchiveExact, and nil SecretDigest across all secret detector categories.
	idempotentInputs := []struct {
		name  string
		input []byte
	}{
		{name: "api_key_unquoted", input: []byte(`api_key=SK_CANARY_LIVE_9876543210`)},
		{name: "api_key_quoted", input: []byte(`api_key = "SK_CANARY_LIVE_9876543210"`)},
		{name: "apikey_colon", input: []byte(`APIKEY: "GH_CANARY_PAT_1122334455"`)},
		{name: "access_token_single_quote", input: []byte(`access_token='JWT_CANARY_EYJHBGC_998877'`)},
		{name: "token_exact_8", input: []byte(`token=12345678`)},
		{name: "password_semicolon", input: []byte(`password=DB_CANARY_PASS_XYZ12345; next=ok`)},
		{name: "credential_comma", input: []byte(`credential: GCP_CANARY_CRED_AABBCCDD, ok=1`)},
		{name: "secret_key_escaped", input: []byte(`secret_key="abc\"defg1234" tail`)},
		{name: "bearer_unquoted", input: []byte(`Authorization: Bearer BEARER_CANARY_EYJ0EXA_12345`)},
		{name: "bearer_quoted", input: []byte(`authorization: "bearer BEARER_CANARY_EYJ0EXA_12345"`)},
		{name: "pem_rsa", input: []byte("-----BEGIN RSA PRIVATE KEY-----\nMIIE_CANARY_PEM_BODY_12345678\n-----END RSA PRIVATE KEY-----")},
		{name: "json_api_key", input: []byte(`{"api_key":"SK_CANARY_LIVE_9876543210","ok":"hello"}`)},
		{name: "json_bearer", input: []byte(`{"Authorization":"Bearer BEARER_CANARY_EYJ0EXA_12345"}`)},
		{name: "json_numeric_token", input: []byte(`{"token":1234567890}`)},
		{name: "json_escaped_key", input: []byte(`{"\u0061pi_key":"SK_CANARY_LIVE_9876543210","msg":"token=AWS_CANARY_AKIAIOSFODNN7"}`)},
		{name: "json_nested_object", input: []byte(`{"secret_key":{"inner":"SEC_CANARY_KEY_55667788"}}`)},
		{name: "non_utf8_secret", input: []byte("prefix\xff api_key=SK_CANARY_LIVE_9876543210 suffix")},
	}

	for _, tc := range idempotentInputs {
		t.Run("idempotent/"+tc.name, func(t *testing.T) {
			r1 := Protect(tc.input, key)
			if r1.ArchiveMode != ArchiveRedacted || len(r1.Spans) == 0 || len(r1.SecretDigest) != 32 {
				t.Fatalf("pass 1 expected redaction, got %+v", r1)
			}
			r2 := Protect(r1.Protected, key)
			if !bytes.Equal(r2.Protected, r1.Protected) {
				t.Fatalf("pass 2 mutated protected output:\npass1=%q\npass2=%q", r1.Protected, r2.Protected)
			}
			if len(r2.Spans) != 0 || r2.ArchiveMode != ArchiveExact || r2.SecretDigest != nil {
				t.Fatalf("pass 2 re-matched [REDACTED] as a fresh secret: mode=%q spans=%+v digest=%x", r2.ArchiveMode, r2.Spans, r2.SecretDigest)
			}
		})
	}

	// 2. Pre-existing exact placeholders (and ellipsis-truncated placeholders) MUST NOT match.
	alreadyRedacted := []struct {
		name  string
		input string
	}{
		{name: "assign_exact", input: `api_key=[REDACTED]`},
		{name: "assign_quoted", input: `api_key="[REDACTED]"`},
		{name: "assign_ellipsis_utf8", input: `prefix api_key=[REDACTED]…`},
		{name: "assign_unclosed_quote_ellipsis", input: `prefix api_key="[REDACTED]…`},
		{name: "assign_ellipsis_ascii", input: `prefix api_key=[REDACTED]...`},
		{name: "bearer_exact", input: `Authorization: Bearer [REDACTED]`},
		{name: "bearer_ellipsis", input: `Authorization: Bearer [REDACTED]…`},
		{name: "bearer_unclosed_quote_ellipsis", input: `Authorization: "Bearer [REDACTED]…`},
		{name: "json_api_key_exact", input: `{"api_key":"[REDACTED]"}`},
		{name: "json_api_key_ellipsis", input: `{"api_key":"[REDACTED]…"}`},
		{name: "json_bearer_exact", input: `{"Authorization":"Bearer [REDACTED]"}`},
		{name: "json_bearer_ellipsis", input: `{"Authorization":"Bearer [REDACTED]…"}`},
		{name: "json_embedded_ellipsis", input: `{"content":"prefix api_key=[REDACTED]..."}`},
	}

	for _, tc := range alreadyRedacted {
		t.Run("already_redacted/"+tc.name, func(t *testing.T) {
			res := Protect([]byte(tc.input), key)
			if len(res.Spans) != 0 || res.ArchiveMode != ArchiveExact || res.SecretDigest != nil {
				t.Fatalf("expected 0 spans for already-redacted %q, got mode=%q spans=%+v", tc.input, res.ArchiveMode, res.Spans)
			}
			if string(res.Protected) != tc.input {
				t.Fatalf("unexpected mutation: got %q want %q", res.Protected, tc.input)
			}
		})
	}

	// 3. Adversarial bypass check: real secrets prefixed/suffixed/case-varied with [REDACTED]
	// MUST STILL be redacted, and pass 2 on the redacted output MUST be idempotent.
	adversarial := []struct {
		name   string
		input  string
		canary string
	}{
		{name: "assign_prefix_redacted", input: `api_key=[REDACTED]real_secret_value_12345`, canary: `real_secret_value_12345`},
		{name: "assign_suffix_redacted", input: `api_key=real_secret_value_12345[REDACTED]`, canary: `real_secret_value_12345`},
		{name: "assign_quoted_prefix_redacted", input: `api_key="[REDACTED]real_secret_value_12345"`, canary: `real_secret_value_12345`},
		{name: "assign_single_char_after_redacted", input: `api_key=[REDACTED]x`, canary: `[REDACTED]x`},
		{name: "assign_single_char_before_redacted", input: `api_key=x[REDACTED]`, canary: `x[REDACTED]`},
		{name: "assign_lowercase_redacted", input: `api_key=[redacted]`, canary: `[redacted]`},
		{name: "assign_ellipsis_then_secret", input: `api_key=[REDACTED]…real_secret_12345`, canary: `real_secret_12345`},
		{name: "bearer_prefix_redacted", input: `Authorization: Bearer [REDACTED]real_secret_value_12345`, canary: `real_secret_value_12345`},
		{name: "bearer_suffix_redacted", input: `Authorization: Bearer real_secret_value_12345[REDACTED]`, canary: `real_secret_value_12345`},
		{name: "json_api_key_prefix_redacted", input: `{"api_key":"[REDACTED]real_secret_value_12345"}`, canary: `real_secret_value_12345`},
		{name: "json_api_key_suffix_redacted", input: `{"api_key":"real_secret_value_12345[REDACTED]"}`, canary: `real_secret_value_12345`},
		{name: "json_bearer_prefix_redacted", input: `{"Authorization":"Bearer [REDACTED]real_secret_value_12345"}`, canary: `real_secret_value_12345`},
		{name: "json_embedded_prefix_redacted", input: `{"msg":"api_key=[REDACTED]real_secret_value_12345"}`, canary: `real_secret_value_12345`},
	}

	for _, tc := range adversarial {
		t.Run("adversarial/"+tc.name, func(t *testing.T) {
			r1 := Protect([]byte(tc.input), key)
			if r1.ArchiveMode != ArchiveRedacted || len(r1.Spans) == 0 {
				t.Fatalf("adversarial secret slipped past Protect: input=%q res=%+v", tc.input, r1)
			}
			if bytes.Contains(r1.Protected, []byte(tc.canary)) {
				t.Fatalf("adversarial canary %q leaked in %q", tc.canary, r1.Protected)
			}
			r2 := Protect(r1.Protected, key)
			if !bytes.Equal(r2.Protected, r1.Protected) || len(r2.Spans) != 0 || r2.ArchiveMode != ArchiveExact {
				t.Fatalf("pass 2 after adversarial redaction not idempotent: r1=%q r2=%+v (%q)", r1.Protected, r2, r2.Protected)
			}
		})
	}
}

func TestSanitizeMetadataTitleIdempotenceAndRedactedBoundary(t *testing.T) {
	var rawKey [DeviceKeyLength]byte
	key, err := DeviceKeyFromBytes(1, rawKey)
	if err != nil {
		t.Fatalf("DeviceKeyFromBytes: %v", err)
	}

	assertTitleInvariants := func(t *testing.T, label, raw, canary string) string {
		t.Helper()
		t1 := SanitizeMetadataTitle(raw)
		if !utf8.ValidString(t1) {
			t.Fatalf("%s: invalid UTF-8: %q", label, t1)
		}
		if len(t1) > MaxMetadataTitleBytes {
			t.Fatalf("%s: byte len %d > %d: %q", label, len(t1), MaxMetadataTitleBytes, t1)
		}
		if utf8.RuneCountInString(t1) > MaxMetadataTitleChars {
			t.Fatalf("%s: rune len %d > %d: %q", label, utf8.RuneCountInString(t1), MaxMetadataTitleChars, t1)
		}
		if canary != "" && strings.Contains(t1, canary) {
			t.Fatalf("%s: canary %q leaked in %q", label, canary, t1)
		}
		// Never bisect [REDACTED] into "[RED…", "[REDA…", "[REDACTED…" without ']'.
		for i := 0; i < len(t1); i++ {
			if t1[i] == '[' && strings.HasPrefix(RedactionToken, strings.TrimSuffix(t1[i:], "…")) && !strings.HasPrefix(t1[i:], RedactionToken) {
				if strings.HasSuffix(t1[i:], "…") && len(t1[i:]) > len("[")+len("…") {
					t.Fatalf("%s: bisected [REDACTED] at tail: %q", label, t1)
				}
			}
		}
		t2 := SanitizeMetadataTitle(t1)
		if t2 != t1 {
			t.Fatalf("%s: non-idempotent:\npass1=%q\npass2=%q", label, t1, t2)
		}
		prot := Protect([]byte(t1), key)
		if string(prot.Protected) != t1 || len(prot.Spans) != 0 {
			t.Fatalf("%s: Protect re-matched sanitized title %q: spans=%+v out=%q", label, t1, prot.Spans, prot.Protected)
		}
		return t1
	}

	// 1. Direct BUG-026 repro: truncated right after [REDACTED] with U+2026 ellipsis must preserve '…'.
	for _, preserved := range []string{
		strings.Repeat("a", 90) + " api_key=[REDACTED]…",
		strings.Repeat("a", 90) + ` api_key="[REDACTED]…`,
		strings.Repeat("a", 80) + " Authorization: Bearer [REDACTED]…",
	} {
		got := assertTitleInvariants(t, "preserve_ellipsis", preserved, "")
		if got != preserved {
			t.Fatalf("expected %q unchanged, got %q", preserved, got)
		}
	}

	// 2. Sweep secret positions across both 120-rune ASCII and 256-byte CJK/emoji truncation boundaries
	// (reproducing #674 where truncation lands before, inside, right after [REDACTED], and on quotes).
	payloads := []struct {
		name   string
		raw    string
		canary string
	}{
		{name: "api_key_eq", raw: `api_key=SK_CANARY_LIVE_9876543210`, canary: `SK_CANARY_LIVE_9876543210`},
		{name: "apikey_quoted", raw: `APIKEY: "GH_CANARY_PAT_1122334455"`, canary: `GH_CANARY_PAT_1122334455`},
		{name: "access_token_sq", raw: `access_token='JWT_CANARY_EYJHBGC_998877'`, canary: `JWT_CANARY_EYJHBGC_998877`},
		{name: "bearer", raw: `Authorization: Bearer BEARER_CANARY_EYJ0EXA_12345`, canary: `BEARER_CANARY_EYJ0EXA_12345`},
		{name: "json_secret", raw: `{"api_key":"SK_CANARY_LIVE_9876543210","k":"v"}`, canary: `SK_CANARY_LIVE_9876543210`},
	}

	sawEllipsisAfterRedacted := false
	for _, p := range payloads {
		// ASCII rune-limit sweep (120 chars).
		for pad := 70; pad <= 125; pad++ {
			raw := strings.Repeat("x", pad) + " " + p.raw + " tail_suffix_for_truncation"
			out := assertTitleInvariants(t, fmt.Sprintf("ascii/%s/pad=%d", p.name, pad), raw, p.canary)
			if strings.HasSuffix(out, "[REDACTED]…") {
				sawEllipsisAfterRedacted = true
			}
		}
		// CJK+emoji byte-limit sweep (256 bytes, matching #674 fuzz shape).
		cjkBase := strings.Repeat("中文🔥", 10)
		for pad := 0; pad <= 120; pad++ {
			raw := cjkBase + " " + strings.Repeat("a", pad) + " " + p.raw + " " + strings.Repeat("e\u0301", 20)
			out := assertTitleInvariants(t, fmt.Sprintf("cjk/%s/pad=%d", p.name, pad), raw, p.canary)
			if strings.HasSuffix(out, "[REDACTED]…") {
				sawEllipsisAfterRedacted = true
			}
		}
	}
	if !sawEllipsisAfterRedacted {
		t.Fatalf("sweep never exercised exact [REDACTED]… truncation boundary")
	}

	// 3. Whitespace/control-split secrets, short non-secrets at truncation boundary, and truncated JSON.
	edgeCases := []struct {
		name   string
		raw    string
		canary string
	}{
		{name: "newline_after_equals", raw: "api_key=\nCANARY_SPLIT_SECRET_1234", canary: "CANARY_SPLIT_SECRET_1234"},
		{name: "newline_before_bearer_token", raw: "Authorization:\nBearer CANARY_SPLIT_SECRET_1234", canary: "CANARY_SPLIT_SECRET_1234"},
		{name: "short_non_secret_at_ellipsis", raw: strings.Repeat("a", 105) + " api_key=12345 xyz", canary: ""},
		{name: "truncated_json_escaped_short_val", raw: `{"api_key":"abc\"def","msg":"` + strings.Repeat("a", 120) + `"}`, canary: ""},
		{name: "adversarial_redacted_prefix_in_title", raw: "title api_key=[REDACTED]real_secret_value_12345 end", canary: "real_secret_value_12345"},
	}
	for _, tc := range edgeCases {
		assertTitleInvariants(t, "edge/"+tc.name, tc.raw, tc.canary)
	}
}
