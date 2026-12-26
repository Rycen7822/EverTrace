// Package codex implements Codex-specific PreToolUse local command wire
// parsing and deterministic 7-class argv destructive command classification.
package codex

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"path/filepath"
	"strings"

	"evertrace/internal/hostwire"
	"evertrace/internal/hostwire/jsonscan"
)

// DestructiveCommandInput provides command argv and authoritative worktree/path evidence.
type DestructiveCommandInput struct {
	Program            string
	Args               []string
	Cwd                string
	WorktreeRoot       string
	KnownWorktreeRoots []string
	ProtectedPaths     []hostwire.ProtectedPath
}

// ClassifyDestructiveCommand classifies a single argv-structured command across
// the closed 7-class Codex local mutator domain (matching codex/recovery.rs).
func ClassifyDestructiveCommand(input DestructiveCommandInput) hostwire.DestructiveClassification {
	fp := commandFingerprint(input)
	normCwd, okCwd := hostwire.NormalizeAbsolutePath(input.Cwd)
	normWT, okWT := hostwire.NormalizeAbsolutePath(input.WorktreeRoot)
	if !okCwd || normCwd != input.Cwd || !okWT || normWT != input.WorktreeRoot {
		return hostwire.UnknownClassification(fp, "ambiguous_worktree")
	}
	program, ok := programBasename(input.Program)
	if !ok {
		return hostwire.UnknownClassification(fp, "dynamic_wrapper")
	}
	switch program {
	case "sh", "bash", "zsh", "fish", "cmd", "powershell",
		"env", "sudo", "xargs", "nohup", "timeout", "nice", "ionice", "stdbuf", "time":
		return hostwire.UnknownClassification(fp, "complex_shell")
	case "git":
		return classifyGit(input, fp)
	case "rm", "unlink", "rmdir":
		return classifyRemove(input, fp)
	default:
		return hostwire.UnsupportedClassification(fp, "unsupported_tool")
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
func ClassifyCodexPretoolCandidate(payload, observedCwd string) hostwire.DestructiveClassification {
	cmd, ok := ParseCodexPretoolPayload(payload)
	if !ok {
		return hostwire.UnknownClassification(codexPayloadFingerprint(payload), "untyped_or_complex_host_payload")
	}
	if cmd.Cwd != observedCwd {
		return hostwire.UnknownClassification(codexPayloadFingerprint(payload), "host_cwd_mismatch")
	}
	prog, _ := programBasename(cmd.Program)
	var protectedPaths []hostwire.ProtectedPath
	if prog == "rm" || prog == "unlink" || prog == "rmdir" {
		for _, arg := range hostwire.ExtractPositionalArgs(cmd.Args) {
			if resolved, ok := hostwire.ResolvePath(cmd.Cwd, arg); ok {
				protectedPaths = append(protectedPaths, hostwire.ProtectedPath{
					Path: resolved,
					Kind: hostwire.ProtectedTracked,
				})
			}
		}
	}
	knownRoots := []string{cmd.Cwd}
	if prog == "git" && len(cmd.Args) >= 2 && cmd.Args[0] == "worktree" && cmd.Args[1] == "remove" {
		targets := hostwire.ExtractPositionalArgs(cmd.Args[2:])
		if len(targets) == 1 {
			if resolved, ok := hostwire.ResolvePath(cmd.Cwd, targets[0]); ok && !containsStr(knownRoots, resolved) {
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

func classifyGit(input DestructiveCommandInput, fp string) hostwire.DestructiveClassification {
	if len(input.Args) == 0 {
		return hostwire.UnsupportedClassification(fp, "missing_git_subcommand")
	}
	sub := input.Args[0]
	if strings.HasPrefix(sub, "-") {
		return hostwire.UnsupportedClassification(fp, "git_global_options_unsupported")
	}
	tail := input.Args[1:]
	var class hostwire.DestructiveClass
	switch sub {
	case "reset":
		if !containsStr(tail, "--hard") {
			return hostwire.UnsupportedClassification(fp, "outside_supported_mutation_domain")
		}
		class = hostwire.ClassGitResetHard
	case "clean":
		scope, ok := classifyCleanScope(tail)
		if !ok {
			return hostwire.UnsupportedClassification(fp, "unsupported_git_clean_options")
		}
		if !hostwire.PathHasPrefix(input.Cwd, input.WorktreeRoot) {
			return hostwire.UnknownClassification(fp, "command_cwd_outside_target_worktree")
		}
		return hostwire.MatchedClassification(fp, hostwire.ClassGitClean, input.WorktreeRoot, nil, scope)
	case "checkout":
		if !hasGitForceFlag(tail, "bB", false) {
			return hostwire.UnsupportedClassification(fp, "outside_supported_mutation_domain")
		}
		class = hostwire.ClassGitCheckoutForce
	case "switch":
		if !hasGitForceFlag(tail, "cC", true) {
			return hostwire.UnsupportedClassification(fp, "outside_supported_mutation_domain")
		}
		class = hostwire.ClassGitSwitchDiscardChanges
	case "restore":
		if len(tail) == 0 {
			return hostwire.UnsupportedClassification(fp, "outside_supported_mutation_domain")
		}
		class = hostwire.ClassGitRestoreDiscard
	case "worktree":
		if len(tail) == 0 || tail[0] != "remove" {
			return hostwire.UnsupportedClassification(fp, "outside_supported_mutation_domain")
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
					return hostwire.UnsupportedClassification(fp, "unsupported_worktree_remove_options")
				}
				continue
			}
			targets = append(targets, arg)
		}
		if len(targets) != 1 {
			return hostwire.UnknownClassification(fp, "ambiguous_worktree_target")
		}
		target, ok := hostwire.ResolvePath(input.Cwd, targets[0])
		if !ok {
			return hostwire.UnknownClassification(fp, "ambiguous_worktree_target")
		}
		var matches []string
		for _, root := range input.KnownWorktreeRoots {
			if normRoot, ok := hostwire.NormalizeAbsolutePath(root); ok && normRoot == target {
				matches = append(matches, normRoot)
			}
		}
		if len(matches) != 1 {
			return hostwire.UnknownClassification(fp, "unknown_worktree_target")
		}
		return hostwire.MatchedClassification(fp, hostwire.ClassGitWorktreeRemove, matches[0], nil, hostwire.ScopeStandard)
	default:
		return hostwire.UnsupportedClassification(fp, "outside_supported_mutation_domain")
	}
	if !hostwire.PathHasPrefix(input.Cwd, input.WorktreeRoot) {
		return hostwire.UnknownClassification(fp, "command_cwd_outside_target_worktree")
	}
	return hostwire.MatchedClassification(fp, class, input.WorktreeRoot, nil, hostwire.ScopeStandard)
}

func classifyRemove(input DestructiveCommandInput, fp string) hostwire.DestructiveClassification {
	endOfOpts := false
	var rawTargets []string
	for _, arg := range input.Args {
		if !endOfOpts && arg == "--" {
			endOfOpts = true
			continue
		}
		if !endOfOpts && strings.HasPrefix(arg, "-") {
			if !isSupportedNonRecursiveRemoveOption(arg) {
				return hostwire.UnsupportedClassification(fp, "unsupported_remove_options")
			}
			continue
		}
		rawTargets = append(rawTargets, arg)
	}
	if len(rawTargets) == 0 {
		return hostwire.UnsupportedClassification(fp, "missing_file_target")
	}
	var (
		class   hostwire.DestructiveClass
		targets []string
	)
	for _, value := range rawTargets {
		if hostwire.HasDotOrParentSegment(value) {
			return hostwire.UnknownClassification(fp, "non_strict_file_target")
		}
		if hostwire.HasDynamicGlobOrVar(value) {
			return hostwire.UnknownClassification(fp, "dynamic_file_target")
		}
		target, ok := hostwire.ResolvePath(input.Cwd, value)
		if !ok {
			return hostwire.UnknownClassification(fp, "dynamic_file_target")
		}
		if !hostwire.PathHasPrefix(target, input.WorktreeRoot) {
			return hostwire.UnknownClassification(fp, "target_outside_worktree")
		}
		var matchedProtected *hostwire.ProtectedPath
		for i := range input.ProtectedPaths {
			if norm, ok := hostwire.NormalizeAbsolutePath(input.ProtectedPaths[i].Path); ok && norm == target {
				matchedProtected = &input.ProtectedPaths[i]
				break
			}
		}
		if matchedProtected == nil {
			continue
		}
		candidate := hostwire.ProtectedKindToClass(matchedProtected.Kind)
		if class != "" && class != candidate {
			return hostwire.UnknownClassification(fp, "mixed_destructive_classes")
		}
		class = candidate
		targets = append(targets, target)
	}
	if class == "" || len(targets) == 0 {
		return hostwire.UnsupportedClassification(fp, "file_not_in_supported_recovery_set")
	}
	return hostwire.MatchedClassification(fp, class, input.WorktreeRoot, targets, hostwire.ScopeStandard)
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

func classifyCleanScope(args []string) (hostwire.UntrackedCaptureScope, bool) {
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
		return hostwire.ScopeStandardAndIgnored, true
	}
	if ignoredOnly {
		return hostwire.ScopeIgnoredOnly, true
	}
	return hostwire.ScopeStandard, true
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
