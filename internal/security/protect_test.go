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
