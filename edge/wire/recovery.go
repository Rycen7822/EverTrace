package wire

import "strings"

const RecoveryClassifierRevision uint32 = 1

type DestructiveClass string

const (
	ClassGitWorktreeRemove        DestructiveClass = "git_worktree_remove"
	ClassGitResetHard             DestructiveClass = "git_reset_hard"
	ClassGitClean                 DestructiveClass = "git_clean"
	ClassGitCheckoutForce         DestructiveClass = "git_checkout_force"
	ClassGitSwitchDiscardChanges  DestructiveClass = "git_switch_discard_changes"
	ClassGitRestoreDiscard        DestructiveClass = "git_restore_discard"
	ClassTrackedFileRemove        DestructiveClass = "tracked_file_remove"
	ClassAttemptAnchorRemove      DestructiveClass = "attempt_anchor_remove"
	ClassRegisteredArtifactRemove DestructiveClass = "registered_artifact_remove"
	ClassUnclassifiedToolMutation DestructiveClass = "unclassified_tool_mutation"
)

type DestructiveDetectionStatus string

const (
	DetectionMatched     DestructiveDetectionStatus = "matched"
	DetectionUnknown     DestructiveDetectionStatus = "unknown"
	DetectionUnsupported DestructiveDetectionStatus = "unsupported"
)

type UntrackedCaptureScope string

const (
	ScopeStandard           UntrackedCaptureScope = "standard"
	ScopeStandardAndIgnored UntrackedCaptureScope = "standard_and_ignored"
	ScopeIgnoredOnly        UntrackedCaptureScope = "ignored_only"
)

type ProtectedPathKind uint8

const (
	ProtectedTracked ProtectedPathKind = iota + 1
	ProtectedAttemptAnchor
	ProtectedRegisteredArtifact
)

type ProtectedPath struct {
	Path string
	Kind ProtectedPathKind
}

type DestructiveClassification struct {
	DetectionStatus       DestructiveDetectionStatus
	DestructiveClass      DestructiveClass
	UntrackedCaptureScope UntrackedCaptureScope
	TargetWorktree        string
	TargetPaths           []string
	CommandFingerprint    string
	ReasonCode            string
}

func UnknownClassification(fingerprint, reasonCode string) DestructiveClassification {
	return DestructiveClassification{
		DetectionStatus:    DetectionUnknown,
		CommandFingerprint: fingerprint,
		ReasonCode:         reasonCode,
	}
}

func UnsupportedClassification(fingerprint, reasonCode string) DestructiveClassification {
	return DestructiveClassification{
		DetectionStatus:    DetectionUnsupported,
		CommandFingerprint: fingerprint,
		ReasonCode:         reasonCode,
	}
}

func MatchedClassification(
	fingerprint string,
	class DestructiveClass,
	worktree string,
	paths []string,
	scope UntrackedCaptureScope,
) DestructiveClassification {
	return DestructiveClassification{
		DetectionStatus:       DetectionMatched,
		DestructiveClass:      class,
		UntrackedCaptureScope: scope,
		TargetWorktree:        worktree,
		TargetPaths:           paths,
		CommandFingerprint:    fingerprint,
		ReasonCode:            "supported_local_mutator",
	}
}

func ExtractPositionalArgs(args []string) []string {
	endOfOpts := false
	var targets []string
	for _, arg := range args {
		if !endOfOpts && arg == "--" {
			endOfOpts = true
			continue
		}
		if !endOfOpts && strings.HasPrefix(arg, "-") {
			continue
		}
		targets = append(targets, arg)
	}
	return targets
}

func ProtectedKindToClass(kind ProtectedPathKind) DestructiveClass {
	switch kind {
	case ProtectedTracked:
		return ClassTrackedFileRemove
	case ProtectedAttemptAnchor:
		return ClassAttemptAnchorRemove
	case ProtectedRegisteredArtifact:
		return ClassRegisteredArtifactRemove
	default:
		return ClassTrackedFileRemove
	}
}

func ResolvePath(cwd, raw string) (string, bool) {
	if raw == "" {
		return "", false
	}
	if raw[0] == '/' {
		return NormalizeAbsolutePath(raw)
	}
	return NormalizeAbsolutePath(cwd + "/" + raw)
}

func HasDotOrParentSegment(raw string) bool {
	for _, seg := range strings.Split(raw, "/") {
		if seg == "." || seg == ".." {
			return true
		}
	}
	return false
}

func HasDynamicGlobOrVar(raw string) bool {
	return strings.IndexAny(raw, "*?[]{}$") >= 0
}
