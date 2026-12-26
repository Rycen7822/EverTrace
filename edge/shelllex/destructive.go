package shelllex

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"path/filepath"
	"strings"

	"evertrace/edge/wire"
)

type DestructiveCommandInput struct {
	Program            string
	Args               []string
	Cwd                string
	WorktreeRoot       string
	KnownWorktreeRoots []string
	ProtectedPaths     []wire.ProtectedPath
}

func ClassifyDestructiveCommand(input DestructiveCommandInput) wire.DestructiveClassification {
	fp := commandFingerprint(input)
	normCwd, okCwd := wire.NormalizeAbsolutePath(input.Cwd)
	normWT, okWT := wire.NormalizeAbsolutePath(input.WorktreeRoot)
	if !okCwd || normCwd != input.Cwd || !okWT || normWT != input.WorktreeRoot {
		return wire.UnknownClassification(fp, "ambiguous_worktree")
	}
	program, ok := ProgramBasename(input.Program)
	if !ok {
		return wire.UnknownClassification(fp, "dynamic_wrapper")
	}
	switch program {
	case "sh", "bash", "zsh", "fish", "cmd", "powershell",
		"env", "sudo", "xargs", "nohup", "timeout", "nice", "ionice", "stdbuf", "time":
		return wire.UnknownClassification(fp, "complex_shell")
	case "git":
		return classifyGit(input, fp)
	case "rm", "unlink", "rmdir":
		return classifyRemove(input, fp)
	default:
		return wire.UnsupportedClassification(fp, "unsupported_tool")
	}
}

func classifyGit(input DestructiveCommandInput, fp string) wire.DestructiveClassification {
	if len(input.Args) == 0 {
		return wire.UnsupportedClassification(fp, "missing_git_subcommand")
	}
	sub := input.Args[0]
	if strings.HasPrefix(sub, "-") {
		return wire.UnsupportedClassification(fp, "git_global_options_unsupported")
	}
	tail := input.Args[1:]
	var class wire.DestructiveClass
	switch sub {
	case "reset":
		if !containsStr(tail, "--hard") {
			return wire.UnsupportedClassification(fp, "outside_supported_mutation_domain")
		}
		class = wire.ClassGitResetHard
	case "clean":
		scope, ok := classifyCleanScope(tail)
		if !ok {
			return wire.UnsupportedClassification(fp, "unsupported_git_clean_options")
		}
		if !wire.PathHasPrefix(input.Cwd, input.WorktreeRoot) {
			return wire.UnknownClassification(fp, "command_cwd_outside_target_worktree")
		}
		return wire.MatchedClassification(fp, wire.ClassGitClean, input.WorktreeRoot, nil, scope)
	case "checkout":
		if !hasGitForceFlag(tail, "bB", false) {
			return wire.UnsupportedClassification(fp, "outside_supported_mutation_domain")
		}
		class = wire.ClassGitCheckoutForce
	case "switch":
		if !hasGitForceFlag(tail, "cC", true) {
			return wire.UnsupportedClassification(fp, "outside_supported_mutation_domain")
		}
		class = wire.ClassGitSwitchDiscardChanges
	case "restore":
		if len(tail) == 0 {
			return wire.UnsupportedClassification(fp, "outside_supported_mutation_domain")
		}
		class = wire.ClassGitRestoreDiscard
	case "worktree":
		if len(tail) == 0 || tail[0] != "remove" {
			return wire.UnsupportedClassification(fp, "outside_supported_mutation_domain")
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
					return wire.UnsupportedClassification(fp, "unsupported_worktree_remove_options")
				}
				continue
			}
			targets = append(targets, arg)
		}
		if len(targets) != 1 {
			return wire.UnknownClassification(fp, "ambiguous_worktree_target")
		}
		target, ok := wire.ResolvePath(input.Cwd, targets[0])
		if !ok {
			return wire.UnknownClassification(fp, "ambiguous_worktree_target")
		}
		var matches []string
		for _, root := range input.KnownWorktreeRoots {
			if normRoot, ok := wire.NormalizeAbsolutePath(root); ok && normRoot == target {
				matches = append(matches, normRoot)
			}
		}
		if len(matches) != 1 {
			return wire.UnknownClassification(fp, "unknown_worktree_target")
		}
		return wire.MatchedClassification(fp, wire.ClassGitWorktreeRemove, matches[0], nil, wire.ScopeStandard)
	default:
		return wire.UnsupportedClassification(fp, "outside_supported_mutation_domain")
	}
	if !wire.PathHasPrefix(input.Cwd, input.WorktreeRoot) {
		return wire.UnknownClassification(fp, "command_cwd_outside_target_worktree")
	}
	return wire.MatchedClassification(fp, class, input.WorktreeRoot, nil, wire.ScopeStandard)
}

func classifyRemove(input DestructiveCommandInput, fp string) wire.DestructiveClassification {
	endOfOpts := false
	var rawTargets []string
	for _, arg := range input.Args {
		if !endOfOpts && arg == "--" {
			endOfOpts = true
			continue
		}
		if !endOfOpts && strings.HasPrefix(arg, "-") {
			if !isSupportedNonRecursiveRemoveOption(arg) {
				return wire.UnsupportedClassification(fp, "unsupported_remove_options")
			}
			continue
		}
		rawTargets = append(rawTargets, arg)
	}
	if len(rawTargets) == 0 {
		return wire.UnsupportedClassification(fp, "missing_file_target")
	}
	var (
		class   wire.DestructiveClass
		targets []string
	)
	for _, value := range rawTargets {
		if wire.HasDotOrParentSegment(value) {
			return wire.UnknownClassification(fp, "non_strict_file_target")
		}
		if wire.HasDynamicGlobOrVar(value) {
			return wire.UnknownClassification(fp, "dynamic_file_target")
		}
		target, ok := wire.ResolvePath(input.Cwd, value)
		if !ok {
			return wire.UnknownClassification(fp, "dynamic_file_target")
		}
		if !wire.PathHasPrefix(target, input.WorktreeRoot) {
			return wire.UnknownClassification(fp, "target_outside_worktree")
		}
		var matchedProtected *wire.ProtectedPath
		for i := range input.ProtectedPaths {
			if norm, ok := wire.NormalizeAbsolutePath(input.ProtectedPaths[i].Path); ok && norm == target {
				matchedProtected = &input.ProtectedPaths[i]
				break
			}
		}
		if matchedProtected == nil {
			continue
		}
		candidate := wire.ProtectedKindToClass(matchedProtected.Kind)
		if class != "" && class != candidate {
			return wire.UnknownClassification(fp, "mixed_destructive_classes")
		}
		class = candidate
		targets = append(targets, target)
	}
	if class == "" || len(targets) == 0 {
		return wire.UnsupportedClassification(fp, "file_not_in_supported_recovery_set")
	}
	return wire.MatchedClassification(fp, class, input.WorktreeRoot, targets, wire.ScopeStandard)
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

func classifyCleanScope(args []string) (wire.UntrackedCaptureScope, bool) {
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
		return wire.ScopeStandardAndIgnored, true
	}
	if ignoredOnly {
		return wire.ScopeIgnoredOnly, true
	}
	return wire.ScopeStandard, true
}

func ProgramBasename(program string) (string, bool) {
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
