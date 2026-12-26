package pi

import (
	"bytes"
	"crypto/sha256"
	_ "embed"
	"encoding/hex"
	"encoding/json"
	"errors"
	"strings"
	"unicode/utf8"

	"evertrace/edge/jsonscan"
	"evertrace/edge/wire"
)

const (
	LocalManifestID       = "pi_local_v1"
	EligibleEventManifest = "pi_host_events_v1"
	SessionLayoutRevision = "pi_session_jsonl_v1"
	SourceFormat          = "pi_session_jsonl_v1"
	IdentityDomain        = "pi-session-jsonl-v1"
	HookIdentityDomain    = "pi-hook-delivery-v1"
	DefaultMCPExposure    = "deferred"
	MCPServerDescription  = "Local cross-session coding memory & @due reminders: search past decisions, bug fixes, work episodes, read details, and save durable notes."

	ManagedExtensionMarker = "// EVERTRACE-MANAGED-PI-EXTENSION v1"

	hookLinePrefix      = "const EVERTRACE_HOOK_EXECUTABLE: string = "
	snapshotLinePrefix  = "const EVERTRACE_RUNTIME_SNAPSHOT: string = "
	hookPlaceholder     = `"__EVERTRACE_HOOK_EXECUTABLE__"`
	snapshotPlaceholder = `"__EVERTRACE_RUNTIME_SNAPSHOT__"`
)

//go:embed assets/evertrace_pi_extension.ts
var extensionTemplate string

var ErrInvalidExtension = errors.New("pi: invalid managed extension asset")

type ManagedExtensionMetadata struct {
	HookExecutable  string
	RuntimeSnapshot string
	SHA256          string
}

func TemplateBytes() []byte {
	return []byte(extensionTemplate)
}

func RenderManagedExtension(hookExecutable, runtimeSnapshot string) ([]byte, error) {
	if !wire.ValidLexicalAbsolutePath(hookExecutable) || !wire.ValidLexicalAbsolutePath(runtimeSnapshot) {
		return nil, ErrInvalidExtension
	}
	if strings.Count(extensionTemplate, hookPlaceholder) != 1 ||
		strings.Count(extensionTemplate, snapshotPlaceholder) != 1 {
		return nil, ErrInvalidExtension
	}
	hookLiteral, err := jsonscan.MarshalCompactNoEscape(hookExecutable)
	if err != nil {
		return nil, ErrInvalidExtension
	}
	snapshotLiteral, err := jsonscan.MarshalCompactNoEscape(runtimeSnapshot)
	if err != nil {
		return nil, ErrInvalidExtension
	}
	rendered := strings.Replace(extensionTemplate, hookPlaceholder, string(hookLiteral), 1)
	rendered = strings.Replace(rendered, snapshotPlaceholder, string(snapshotLiteral), 1)
	return []byte(rendered), nil
}

func HasManagedExtensionMarker(data []byte) bool {
	if !utf8.Valid(data) {
		return false
	}
	firstLine := firstLineOf(string(data))
	return firstLine == ManagedExtensionMarker
}

func ExtensionSHA256(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

func ParseManagedExtension(data []byte) (ManagedExtensionMetadata, error) {
	if !utf8.Valid(data) {
		return ManagedExtensionMetadata{}, ErrInvalidExtension
	}
	text := string(data)
	if firstLineOf(text) != ManagedExtensionMarker {
		return ManagedExtensionMetadata{}, ErrInvalidExtension
	}
	hookExe, err := extractStringConst(text, hookLinePrefix)
	if err != nil {
		return ManagedExtensionMetadata{}, ErrInvalidExtension
	}
	snapshotPath, err := extractStringConst(text, snapshotLinePrefix)
	if err != nil {
		return ManagedExtensionMetadata{}, ErrInvalidExtension
	}
	expected, err := RenderManagedExtension(hookExe, snapshotPath)
	if err != nil {
		return ManagedExtensionMetadata{}, ErrInvalidExtension
	}
	actualHash := ExtensionSHA256(data)
	if actualHash != ExtensionSHA256(expected) || !bytes.Equal(data, expected) {
		return ManagedExtensionMetadata{}, ErrInvalidExtension
	}
	return ManagedExtensionMetadata{
		HookExecutable:  hookExe,
		RuntimeSnapshot: snapshotPath,
		SHA256:          actualHash,
	}, nil
}

func VerifyManagedExtension(data []byte, expectedHookExecutable, expectedRuntimeSnapshot string) (string, error) {
	meta, err := ParseManagedExtension(data)
	if err != nil {
		return "", err
	}
	if meta.HookExecutable != expectedHookExecutable || meta.RuntimeSnapshot != expectedRuntimeSnapshot {
		return "", ErrInvalidExtension
	}
	return meta.SHA256, nil
}

func extractStringConst(text, prefix string) (string, error) {
	var (
		found   bool
		literal string
	)
	for _, line := range splitLines(text) {
		rest, ok := strings.CutPrefix(line, prefix)
		if !ok {
			continue
		}
		trimmed, ok := strings.CutSuffix(rest, ";")
		if !ok {
			continue
		}
		if found {
			return "", ErrInvalidExtension
		}
		found = true
		literal = trimmed
	}
	if !found {
		return "", ErrInvalidExtension
	}
	raw := bytes.TrimSpace([]byte(literal))
	if len(raw) == 0 || raw[0] != '"' {
		return "", ErrInvalidExtension
	}
	var value string
	if err := json.Unmarshal(raw, &value); err != nil {
		return "", ErrInvalidExtension
	}
	if !wire.ValidLexicalAbsolutePath(value) {
		return "", ErrInvalidExtension
	}
	return value, nil
}

func firstLineOf(s string) string {
	idx := strings.IndexByte(s, '\n')
	var line string
	if idx < 0 {
		line = s
	} else {
		line = s[:idx]
	}
	return strings.TrimSuffix(line, "\r")
}

func splitLines(s string) []string {
	lines := strings.Split(s, "\n")
	for i := range lines {
		lines[i] = strings.TrimSuffix(lines[i], "\r")
	}
	return lines
}
