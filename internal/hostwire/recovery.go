package hostwire

import "strings"

// RecoveryClassifierRevision matches Rust RECOVERY_CLASSIFIER_REVISION = 1.
const RecoveryClassifierRevision uint32 = 1

// DestructiveClass identifies the deterministic destructive mutation category.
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

// DestructiveDetectionStatus reports whether a command matched a destructive
// mutation class, was conservatively unknown, or fell outside the domain.
type DestructiveDetectionStatus string

const (
	DetectionMatched     DestructiveDetectionStatus = "matched"
	DetectionUnknown     DestructiveDetectionStatus = "unknown"
	DetectionUnsupported DestructiveDetectionStatus = "unsupported"
)

// UntrackedCaptureScope describes which untracked files a recovery snapshot must capture.
type UntrackedCaptureScope string

const (
	ScopeStandard           UntrackedCaptureScope = "standard"
	ScopeStandardAndIgnored UntrackedCaptureScope = "standard_and_ignored"
	ScopeIgnoredOnly        UntrackedCaptureScope = "ignored_only"
)

// ProtectedPathKind classifies a recovery-protected file path.
type ProtectedPathKind uint8

const (
	ProtectedTracked ProtectedPathKind = iota + 1
	ProtectedAttemptAnchor
	ProtectedRegisteredArtifact
)

// ProtectedPath pairs an absolute path with its protection class.
type ProtectedPath struct {
	Path string
	Kind ProtectedPathKind
}

// DestructiveClassification is the deterministic output of command classification.
type DestructiveClassification struct {
	DetectionStatus       DestructiveDetectionStatus
	DestructiveClass      DestructiveClass      // empty unless Matched
	UntrackedCaptureScope UntrackedCaptureScope // empty unless Matched
	TargetWorktree        string                // empty unless Matched
	TargetPaths           []string
	CommandFingerprint    string
	ReasonCode            string
}

// UnknownClassification constructs a DetectionUnknown classification.
func UnknownClassification(fingerprint, reasonCode string) DestructiveClassification {
	return DestructiveClassification{
		DetectionStatus:    DetectionUnknown,
		CommandFingerprint: fingerprint,
		ReasonCode:         reasonCode,
	}
}

// UnsupportedClassification constructs a DetectionUnsupported classification.
func UnsupportedClassification(fingerprint, reasonCode string) DestructiveClassification {
	return DestructiveClassification{
		DetectionStatus:    DetectionUnsupported,
		CommandFingerprint: fingerprint,
		ReasonCode:         reasonCode,
	}
}

// MatchedClassification constructs a DetectionMatched classification.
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

// ExtractPositionalArgs returns non-option operands from args, honoring `--`.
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

// ProtectedKindToClass maps a ProtectedPathKind to its destructive removal class.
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

// ResolvePath resolves raw against cwd (or normalizes raw directly if absolute).
func ResolvePath(cwd, raw string) (string, bool) {
	if raw == "" {
		return "", false
	}
	if raw[0] == '/' {
		return NormalizeAbsolutePath(raw)
	}
	return NormalizeAbsolutePath(cwd + "/" + raw)
}

// HasDotOrParentSegment reports whether raw contains a `.` or `..` path segment.
func HasDotOrParentSegment(raw string) bool {
	for _, seg := range strings.Split(raw, "/") {
		if seg == "." || seg == ".." {
			return true
		}
	}
	return false
}

// HasDynamicGlobOrVar reports whether raw contains `*`, `?`, `[`, `]`, `{`, `}`, or `$`.
func HasDynamicGlobOrVar(raw string) bool {
	return strings.IndexAny(raw, "*?[]{}$") >= 0
}
