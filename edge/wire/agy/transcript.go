package agy

import (
	"errors"
	"path/filepath"
	"strings"

	"evertrace/edge/wire"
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

var ErrInvalidTranscriptPath = errors.New("agy: invalid brain transcript path")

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
	normalized, ok := wire.NormalizeLexicalAbsolute(transcript)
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

// SessionPath validates an AGY brain transcript path and canonicalizes transcript_full.jsonl
// to <uuid>/.system_generated/logs/transcript.jsonl.
func SessionPath(transcript string) (brainRoot, relPath string, err error) {
	brainRoot, convID, _, err := parseTranscriptLayout(transcript)
	if err != nil {
		return "", "", err
	}
	rel := filepath.Join(convID, ".system_generated", "logs", transcriptFilename)
	return brainRoot, rel, nil
}

// TranscriptWitnessPath validates an AGY brain transcript path and preserves the exact filename
// (transcript_full.jsonl or transcript.jsonl) for on-disk stat probes.
func TranscriptWitnessPath(transcript string) (brainRoot, relPath string, err error) {
	brainRoot, convID, fileName, err := parseTranscriptLayout(transcript)
	if err != nil {
		return "", "", err
	}
	rel := filepath.Join(convID, ".system_generated", "logs", fileName)
	return brainRoot, rel, nil
}

func CanonicalTranscriptPath(transcript string) (string, error) {
	brainRoot, rel, err := SessionPath(transcript)
	if err != nil {
		return "", err
	}
	return filepath.Join(brainRoot, rel), nil
}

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
