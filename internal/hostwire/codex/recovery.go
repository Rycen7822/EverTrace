package codex

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"path/filepath"
	"strings"

	"evertrace/internal/hostwire/jsonscan"
)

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

// DestructiveCommandInput provides command argv and authoritative worktree/path evidence.
type DestructiveCommandInput struct {
	Program            string
	Args               []string
	Cwd                string
	WorktreeRoot       string
	KnownWorktreeRoots []string
	ProtectedPaths     []ProtectedPath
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

// ClassifyDestructiveCommand classifies a single argv-structured command across
// the closed 7-class Codex local mutator domain (matching codex/recovery.rs).
func ClassifyDestructiveCommand(input DestructiveCommandInput) DestructiveClassification {
	fp := commandFingerprint(input)
	normCwd, okCwd := NormalizeAbsolutePath(input.Cwd)
	normWT, okWT := NormalizeAbsolutePath(input.WorktreeRoot)
	if !okCwd || normCwd != input.Cwd || !okWT || normWT != input.WorktreeRoot {
		return UnknownClassification(fp, "ambiguous_worktree")
	}
	program, ok := programBasename(input.Program)
	if !ok {
		return UnknownClassification(fp, "dynamic_wrapper")
	}
	switch program {
	case "sh", "bash", "zsh", "fish", "cmd", "powershell",
		"env", "sudo", "xargs", "nohup", "timeout", "nice", "ionice", "stdbuf", "time":
		return UnknownClassification(fp, "complex_shell")
	case "git":
		return classifyGit(input, fp)
	case "rm", "unlink", "rmdir":
		return classifyRemove(input, fp)
	default:
		return UnsupportedClassification(fp, "unsupported_tool")
	}
}

// CodexLocalCommandPayload is the strict Codex PreToolUse local command JSON schema.
type CodexLocalCommandPayload struct {
	Program string   `json:"program"`
	Args    []string `json:"args"`
	Cwd     string   `json:"cwd"`
}

// ParseCodexPretoolPayload strictly parses `{program, args, cwd}` rejecting unknown fields.
func ParseCodexPretoolPayload(payload string) (CodexLocalCommandPayload, bool) {
	fields, err := jsonscan.DecodeUniqueJSONObject([]byte(payload))
	if err != nil || len(fields) != 3 {
		return CodexLocalCommandPayload{}, false
	}
	prog, ok := jsonscan.DecodeJSONStringExact(fields["program"])
	if !ok {
		return CodexLocalCommandPayload{}, false
	}
	args, ok := jsonscan.DecodeJSONStringSliceExact(fields["args"])
	if !ok {
		return CodexLocalCommandPayload{}, false
	}
	cwd, ok := jsonscan.DecodeJSONStringExact(fields["cwd"])
	if !ok {
		return CodexLocalCommandPayload{}, false
	}
	return CodexLocalCommandPayload{Program: prog, Args: args, Cwd: cwd}, true
}

// ClassifyCodexPretoolCandidate produces a lexical hook-side candidate classification
// matching codex/recovery.rs:85-146.
func ClassifyCodexPretoolCandidate(payload, observedCwd string) DestructiveClassification {
	cmd, ok := ParseCodexPretoolPayload(payload)
	if !ok {
		return UnknownClassification(codexPayloadFingerprint(payload), "untyped_or_complex_host_payload")
	}
	if cmd.Cwd != observedCwd {
		return UnknownClassification(codexPayloadFingerprint(payload), "host_cwd_mismatch")
	}
	prog, _ := programBasename(cmd.Program)
	var protectedPaths []ProtectedPath
	if prog == "rm" || prog == "unlink" || prog == "rmdir" {
		for _, arg := range ExtractPositionalArgs(cmd.Args) {
			if resolved, ok := ResolvePath(cmd.Cwd, arg); ok {
				protectedPaths = append(protectedPaths, ProtectedPath{
					Path: resolved,
					Kind: ProtectedTracked,
				})
			}
		}
	}
	knownRoots := []string{cmd.Cwd}
	if prog == "git" && len(cmd.Args) >= 2 && cmd.Args[0] == "worktree" && cmd.Args[1] == "remove" {
		targets := ExtractPositionalArgs(cmd.Args[2:])
		if len(targets) == 1 {
			if resolved, ok := ResolvePath(cmd.Cwd, targets[0]); ok && !containsStr(knownRoots, resolved) {
				knownRoots = append(knownRoots, resolved)
			}
		}
	}
	return ClassifyDestructiveCommand(DestructiveCommandInput{
		Program:            cmd.Program,
		Args:               cmd.Args,
		Cwd:                cmd.Cwd,
		WorktreeRoot:       cmd.Cwd,
		KnownWorktreeRoots: knownRoots,
		ProtectedPaths:     protectedPaths,
	})
}

func classifyGit(input DestructiveCommandInput, fp string) DestructiveClassification {
	if len(input.Args) == 0 {
		return UnsupportedClassification(fp, "missing_git_subcommand")
	}
	sub := input.Args[0]
	if strings.HasPrefix(sub, "-") {
		return UnsupportedClassification(fp, "git_global_options_unsupported")
	}
	tail := input.Args[1:]
	var class DestructiveClass
	switch sub {
	case "reset":
		if !containsStr(tail, "--hard") {
			return UnsupportedClassification(fp, "outside_supported_mutation_domain")
		}
		class = ClassGitResetHard
	case "clean":
		scope, ok := classifyCleanScope(tail)
		if !ok {
			return UnsupportedClassification(fp, "unsupported_git_clean_options")
		}
		if !PathHasPrefix(input.Cwd, input.WorktreeRoot) {
			return UnknownClassification(fp, "command_cwd_outside_target_worktree")
		}
		return MatchedClassification(fp, ClassGitClean, input.WorktreeRoot, nil, scope)
	case "checkout":
		if !hasGitForceFlag(tail, "bB", false) {
			return UnsupportedClassification(fp, "outside_supported_mutation_domain")
		}
		class = ClassGitCheckoutForce
	case "switch":
		if !hasGitForceFlag(tail, "cC", true) {
			return UnsupportedClassification(fp, "outside_supported_mutation_domain")
		}
		class = ClassGitSwitchDiscardChanges
	case "restore":
		if len(tail) == 0 {
			return UnsupportedClassification(fp, "outside_supported_mutation_domain")
		}
		class = ClassGitRestoreDiscard
	case "worktree":
		if len(tail) == 0 || tail[0] != "remove" {
			return UnsupportedClassification(fp, "outside_supported_mutation_domain")
		}
		rest := tail[1:]
		endOfOpts := false
		var targets []string
		for _, arg := range rest {
			if !endOfOpts && arg == "--" {
				endOfOpts = true
				continue
			}
			if !endOfOpts && strings.HasPrefix(arg, "-") {
				if !isSupportedWorktreeRemoveOption(arg) {
					return UnsupportedClassification(fp, "unsupported_worktree_remove_options")
				}
				continue
			}
			targets = append(targets, arg)
		}
		if len(targets) != 1 {
			return UnknownClassification(fp, "ambiguous_worktree_target")
		}
		target, ok := ResolvePath(input.Cwd, targets[0])
		if !ok {
			return UnknownClassification(fp, "ambiguous_worktree_target")
		}
		var matches []string
		for _, root := range input.KnownWorktreeRoots {
			if normRoot, ok := NormalizeAbsolutePath(root); ok && normRoot == target {
				matches = append(matches, normRoot)
			}
		}
		if len(matches) != 1 {
			return UnknownClassification(fp, "unknown_worktree_target")
		}
		return MatchedClassification(fp, ClassGitWorktreeRemove, matches[0], nil, ScopeStandard)
	default:
		return UnsupportedClassification(fp, "outside_supported_mutation_domain")
	}
	if !PathHasPrefix(input.Cwd, input.WorktreeRoot) {
		return UnknownClassification(fp, "command_cwd_outside_target_worktree")
	}
	return MatchedClassification(fp, class, input.WorktreeRoot, nil, ScopeStandard)
}

func classifyRemove(input DestructiveCommandInput, fp string) DestructiveClassification {
	endOfOpts := false
	var rawTargets []string
	for _, arg := range input.Args {
		if !endOfOpts && arg == "--" {
			endOfOpts = true
			continue
		}
		if !endOfOpts && strings.HasPrefix(arg, "-") {
			if !isSupportedNonRecursiveRemoveOption(arg) {
				return UnsupportedClassification(fp, "unsupported_remove_options")
			}
			continue
		}
		rawTargets = append(rawTargets, arg)
	}
	if len(rawTargets) == 0 {
		return UnsupportedClassification(fp, "missing_file_target")
	}
	var (
		class   DestructiveClass
		targets []string
	)
	for _, value := range rawTargets {
		if HasDotOrParentSegment(value) {
			return UnknownClassification(fp, "non_strict_file_target")
		}
		if HasDynamicGlobOrVar(value) {
			return UnknownClassification(fp, "dynamic_file_target")
		}
		target, ok := ResolvePath(input.Cwd, value)
		if !ok {
			return UnknownClassification(fp, "dynamic_file_target")
		}
		if !PathHasPrefix(target, input.WorktreeRoot) {
			return UnknownClassification(fp, "target_outside_worktree")
		}
		var matchedProtected *ProtectedPath
		for i := range input.ProtectedPaths {
			if norm, ok := NormalizeAbsolutePath(input.ProtectedPaths[i].Path); ok && norm == target {
				matchedProtected = &input.ProtectedPaths[i]
				break
			}
		}
		if matchedProtected == nil {
			continue
		}
		candidate := ProtectedKindToClass(matchedProtected.Kind)
		if class != "" && class != candidate {
			return UnknownClassification(fp, "mixed_destructive_classes")
		}
		class = candidate
		targets = append(targets, target)
	}
	if class == "" || len(targets) == 0 {
		return UnsupportedClassification(fp, "file_not_in_supported_recovery_set")
	}
	return MatchedClassification(fp, class, input.WorktreeRoot, targets, ScopeStandard)
}

func isSupportedNonRecursiveRemoveOption(arg string) bool {
	switch arg {
	case "--force", "--dir", "--verbose":
		return true
	}
	if strings.HasPrefix(arg, "--") || len(arg) < 2 || arg[0] != '-' {
		return false
	}
	for i := 1; i < len(arg); i++ {
		switch arg[i] {
		case 'f', 'd', 'v':
		default:
			return false
		}
	}
	return true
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

func hasGitForceFlag(args []string, valueShortFlags string, allowDiscardChanges bool) bool {
	for i := 0; i < len(args); i++ {
		arg := args[i]
		if arg == "--" {
			break
		}
		if arg == "--force" || (allowDiscardChanges && arg == "--discard-changes") {
			return true
		}
		if strings.HasPrefix(arg, "--") || len(arg) < 2 || arg[0] != '-' {
			continue
		}
		for j := 1; j < len(arg); j++ {
			ch := arg[j]
			if ch == 'f' {
				return true
			}
			if strings.IndexByte(valueShortFlags, ch) >= 0 {
				if j == len(arg)-1 {
					i++
				}
				break
			}
		}
	}
	return false
}

func isSupportedWorktreeRemoveOption(arg string) bool {
	if arg == "--force" {
		return true
	}
	if len(arg) < 2 || arg[0] != '-' || arg[1] == '-' {
		return false
	}
	for i := 1; i < len(arg); i++ {
		if arg[i] != 'f' {
			return false
		}
	}
	return true
}

func classifyCleanScope(args []string) (UntrackedCaptureScope, bool) {
	force := false
	includeIgnored := false
	ignoredOnly := false
	for _, arg := range args {
		if arg == "--" {
			break
		}
		if !strings.HasPrefix(arg, "-") || arg == "-" {
			continue
		}
		if arg == "--force" {
			force = true
			continue
		}
		if arg == "--quiet" {
			continue
		}
		if strings.HasPrefix(arg, "--") {
			return "", false
		}
		for _, ch := range arg[1:] {
			switch ch {
			case 'f':
				force = true
			case 'd', 'q':
			case 'x':
				if ignoredOnly {
					return "", false
				}
				includeIgnored = true
			case 'X':
				if includeIgnored {
					return "", false
				}
				ignoredOnly = true
			default:
				return "", false
			}
		}
	}
	if !force {
		return "", false
	}
	if includeIgnored {
		return ScopeStandardAndIgnored, true
	}
	if ignoredOnly {
		return ScopeIgnoredOnly, true
	}
	return ScopeStandard, true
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

func programBasename(program string) (string, bool) {
	if program == "" || strings.HasSuffix(program, "/") {
		return "", false
	}
	base := filepath.Base(program)
	if base == "" || base == "/" || base == "." || base == ".." {
		return "", false
	}
	return base, true
}

func containsStr(items []string, needle string) bool {
	for _, item := range items {
		if item == needle {
			return true
		}
	}
	return false
}

func commandFingerprint(input DestructiveCommandInput) string {
	h := sha256.New()
	h.Write([]byte("evertrace.recovery_classifier.v1\x00"))
	var lenBuf [8]byte
	write := func(s string) {
		binary.LittleEndian.PutUint64(lenBuf[:], uint64(len(s)))
		h.Write(lenBuf[:])
		h.Write([]byte(s))
	}
	write(input.Program)
	for _, arg := range input.Args {
		write(arg)
	}
	write(input.Cwd)
	return hex.EncodeToString(h.Sum(nil))
}

func codexPayloadFingerprint(payload string) string {
	h := sha256.New()
	h.Write([]byte("evertrace.recovery_untyped_payload.v1\x00"))
	h.Write([]byte(payload))
	return hex.EncodeToString(h.Sum(nil))
}
