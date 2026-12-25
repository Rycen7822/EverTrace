// Package agy provides zero-SQLite Antigravity (AGY) camelCase hook protocol
// parsing/rendering, Lazy/Eager MCP call extraction and shallow-merge
// rewriting, transcript_full.jsonl -> transcript.jsonl canonicalization
// (preserving exact witness paths), and AGY recovery classification rules.
package agy

import (
	"errors"
	"path/filepath"
	"strings"

	"evertrace/internal/hostwire/codex"
)

const (
	LocalManifestID       = "agy_local_v1"
	EligibleEventManifest = "agy_host_events_v1"
	SessionLayoutRevision = "agy_transcript_jsonl_v1"
	SourceFormat          = "agy_transcript_jsonl_v1"
	IdentityDomain        = "agy-transcript-jsonl-v1"
	HookIdentityDomain    = "agy-hook-delivery-v1"
	PluginName            = "evertrace"
	MCPServerKey          = "memory"
	MCPServerName         = "evertrace_memory"
	MCPServerNameAlt      = "evertrace_evertrace"
	ManagedHookKey        = "evertrace-managed"

	transcriptFilename     = "transcript.jsonl"
	transcriptFullFilename = "transcript_full.jsonl"
)

// ErrInvalidTranscriptPath indicates a path does not match the AGY brain transcript layout.
var ErrInvalidTranscriptPath = errors.New("agy: invalid brain transcript path")

// ValidConversationUUID validates a strictly lowercase 36-character UUID
// (`8-4-4-4-12`, digits `0-9` and lowercase `a-f` only).
func ValidConversationUUID(value string) bool {
	if len(value) != 36 {
		return false
	}
	for i := 0; i < 36; i++ {
		b := value[i]
		switch i {
		case 8, 13, 18, 23:
			if b != '-' {
				return false
			}
		default:
			if !((b >= '0' && b <= '9') || (b >= 'a' && b <= 'f')) {
				return false
			}
		}
	}
	return true
}

func parseTranscriptLayout(transcript string) (brainRoot, convID, fileName string, err error) {
	normalized, ok := codex.NormalizeLexicalAbsolute(transcript)
	if !ok {
		return "", "", "", ErrInvalidTranscriptPath
	}
	base := filepath.Base(normalized)
	switch base {
	case transcriptFilename, transcriptFullFilename:
		fileName = base
	default:
		return "", "", "", ErrInvalidTranscriptPath
	}
	logsDir := filepath.Dir(normalized)
	if filepath.Base(logsDir) != "logs" {
		return "", "", "", ErrInvalidTranscriptPath
	}
	sysDir := filepath.Dir(logsDir)
	if filepath.Base(sysDir) != ".system_generated" {
		return "", "", "", ErrInvalidTranscriptPath
	}
	convDir := filepath.Dir(sysDir)
	convID = filepath.Base(convDir)
	if !ValidConversationUUID(convID) {
		return "", "", "", ErrInvalidTranscriptPath
	}
	brainRoot = filepath.Dir(convDir)
	if filepath.Base(brainRoot) != "brain" {
		return "", "", "", ErrInvalidTranscriptPath
	}
	appDir := filepath.Dir(brainRoot)
	if appDir == "" || appDir == "/" || appDir == brainRoot {
		return "", "", "", ErrInvalidTranscriptPath
	}
	return brainRoot, convID, fileName, nil
}

// SessionPath validates `<app_data_dir>/brain/<uuid>/.system_generated/logs/transcript{,_full}.jsonl`
// and ALWAYS canonicalizes the relative path to `<uuid>/.system_generated/logs/transcript.jsonl`
// (for ObserveSessionSource, IssueMcpBinding, and catalog identity).
func SessionPath(transcript string) (brainRoot, relPath string, err error) {
	brainRoot, convID, _, err := parseTranscriptLayout(transcript)
	if err != nil {
		return "", "", err
	}
	rel := filepath.Join(convID, ".system_generated", "logs", transcriptFilename)
	return brainRoot, rel, nil
}

// TranscriptWitnessPath validates `<app_data_dir>/brain/<uuid>/.system_generated/logs/transcript{,_full}.jsonl`
// and PRESERVES the exact filename (`transcript_full.jsonl` or `transcript.jsonl`) so witness
// probes stat the real file on disk.
func TranscriptWitnessPath(transcript string) (brainRoot, relPath string, err error) {
	brainRoot, convID, fileName, err := parseTranscriptLayout(transcript)
	if err != nil {
		return "", "", err
	}
	rel := filepath.Join(convID, ".system_generated", "logs", fileName)
	return brainRoot, rel, nil
}

// CanonicalTranscriptPath validates and canonicalizes `transcript_full.jsonl`
// (or `transcript.jsonl`) to `<app_data_dir>/brain/<uuid>/.system_generated/logs/transcript.jsonl`.
func CanonicalTranscriptPath(transcript string) (string, error) {
	brainRoot, rel, err := SessionPath(transcript)
	if err != nil {
		return "", err
	}
	return filepath.Join(brainRoot, rel), nil
}

// ConversationIDFromRelative extracts and validates the conversation UUID from a
// canonical AGY relative path `<uuid>/.system_generated/logs/transcript.jsonl`.
func ConversationIDFromRelative(relPath string) (string, error) {
	if relPath == "" || strings.HasPrefix(relPath, "/") || strings.Contains(relPath, `\`) {
		return "", ErrInvalidTranscriptPath
	}
	parts := strings.Split(relPath, "/")
	if len(parts) != 4 ||
		!ValidConversationUUID(parts[0]) ||
		parts[1] != ".system_generated" ||
		parts[2] != "logs" ||
		parts[3] != transcriptFilename {
		return "", ErrInvalidTranscriptPath
	}
	return parts[0], nil
}
