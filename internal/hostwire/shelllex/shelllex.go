// Package shelllex implements the deterministic single-line bash chain lexer,
// static `cd` tracker, recursive `rm` classifier, trailing-pipe/complex-shell
// preservation, multi-segment hit merging, and Probe vs NotAdmitted worktree
// decision logic shared by Pi and AGY recovery barriers.
package shelllex

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"path/filepath"
	"slices"
	"strings"
	"unicode/utf8"

	"evertrace/internal/hostwire/codex"
)

// MaxCommandBytes is the 64 KiB classifier cap enforced on bash / run_command
// inputs (distinct from the 256 KiB active transport budget in hostwire/pi).
const MaxCommandBytes = 64 * 1024

// BashInputCheck reports whether a bash command fits within the 64 KiB
// classifier budget.
type BashInputCheck uint8

const (
	BashInputClassifiable BashInputCheck = iota + 1
	BashInputMissingOrTruncated
	BashInputExceedsClassifierBudget
)

// CheckCommandBudget validates raw bash command byte length against MaxCommandBytes.
func CheckCommandBudget(command string) BashInputCheck {
	if len(command) > MaxCommandBytes {
		return BashInputExceedsClassifierBudget
	}
	return BashInputClassifiable
}

// SegmentKind identifies whether a lexed bash segment is a plain command or a
// conservatively rejected complex shell construct.
type SegmentKind uint8

const (
	SegmentCommand SegmentKind = iota + 1
	SegmentComplexShell
)

// Segment is one unit produced by SplitBashChain.
type Segment struct {
	Kind         SegmentKind
	Program      string
	Args         []string
	EffectiveCwd string
	CwdKnown     bool
	Reason       string
	RawText      string

	preCwd      string
	preCwdKnown bool
}

// BashCommandInput provides authoritative daemon-side worktree and protected
// path evidence for classifying a bash command chain.
type BashCommandInput struct {
	Command            string
	Cwd                string
	WorktreeRoot       string
	KnownWorktreeRoots []string
	ProtectedPaths     []codex.ProtectedPath
}

// SplitBashChain deterministically tokenizes and splits a bash command string
// across unquoted `&&` and `;`, tracking clean static `cd <single-arg>` segments.
func SplitBashChain(command, observedCwd string) []Segment {
	if len(command) > MaxCommandBytes {
		return []Segment{{Kind: SegmentComplexShell, Reason: "command_too_large"}}
	}
	effectiveCwd, ok := codex.NormalizeAbsolutePath(observedCwd)
	if !ok {
		return []Segment{{Kind: SegmentComplexShell, Reason: "ambiguous_worktree"}}
	}
	rawSegments := lexRawSegments(command)
	cwdKnown := true
	out := make([]Segment, 0, len(rawSegments))

	makeComplex := func(reason string, rawText string, preserveCwd bool) Segment {
		seg := Segment{
			Kind:        SegmentComplexShell,
			Reason:      reason,
			RawText:     rawText,
			preCwd:      effectiveCwd,
			preCwdKnown: cwdKnown,
		}
		if preserveCwd && cwdKnown {
			seg.EffectiveCwd = effectiveCwd
			seg.CwdKnown = true
		}
		cwdKnown = false
		return seg
	}

	for _, raw := range rawSegments {
		if raw.complexReason != "" {
			preserve := !raw.truncated && !hasComplexCwdMutatingSubcmd(raw.rawText)
			out = append(out, makeComplex(raw.complexReason, raw.rawText, preserve))
			continue
		}
		if len(raw.tokens) == 0 {
			continue
		}
		first := raw.tokens[0]
		if first.hasUnquotedTilde ||
			isEnvAssignment(first.text, first.unquotedEq) ||
			isShellKeywordOrWrapper(first.text) ||
			isExecWrapperBasename(baseName(first.text)) {
			preserve := !isCwdMutatingCommand(raw.tokens)
			out = append(out, makeComplex("complex_shell", raw.rawText, preserve))
			continue
		}
		if first.text == "cd" {
			args := make([]string, len(raw.tokens)-1)
			for i := 1; i < len(raw.tokens); i++ {
				args[i-1] = raw.tokens[i].text
			}
			applyStaticCD(args, &effectiveCwd, &cwdKnown)
			continue
		}
		hasArgTilde := false
		for i := 1; i < len(raw.tokens); i++ {
			if raw.tokens[i].hasUnquotedTilde {
				hasArgTilde = true
				break
			}
		}
		if hasArgTilde {
			out = append(out, makeComplex("complex_shell", raw.rawText, true))
			continue
		}
		args := make([]string, len(raw.tokens)-1)
		for i := 1; i < len(raw.tokens); i++ {
			args[i-1] = raw.tokens[i].text
		}
		out = append(out, Segment{
			Kind:         SegmentCommand,
			Program:      first.text,
			Args:         args,
			EffectiveCwd: effectiveCwd,
			CwdKnown:     cwdKnown,
		})
	}
	return out
}

// ClassifyBashCommand authoritatively classifies a bash command chain using
// store-owned worktree roots and protected path evidence.
func ClassifyBashCommand(input BashCommandInput) codex.DestructiveClassification {
	fp := ChainFingerprint(input.Command, input.Cwd)
	normCwd, okCwd := codex.NormalizeAbsolutePath(input.Cwd)
	normWT, okWT := codex.NormalizeAbsolutePath(input.WorktreeRoot)
	if !okCwd || normCwd != input.Cwd || !okWT || normWT != input.WorktreeRoot {
		return codex.UnknownClassification(fp, "ambiguous_worktree")
	}
	segments := SplitBashChain(input.Command, input.Cwd)
	return ClassifySegments(fp, segments, input)
}

// ClassifySegments evaluates pre-lexed segments, preserving earlier matched
// destructive segments when a trailing pipe or complex shell follows
// (e.g. `git reset --hard && cargo test 2>&1 | tail -n 20`).
func ClassifySegments(fp string, segments []Segment, input BashCommandInput) codex.DestructiveClassification {
	if len(segments) == 0 {
		return codex.UnsupportedClassification(fp, "empty_command")
	}
	var matchedHits []codex.DestructiveClassification
	lastUnsupportedReason := "unsupported_tool"

	for _, seg := range segments {
		if seg.Kind == SegmentComplexShell {
			if len(matchedHits) == 0 {
				return codex.UnknownClassification(fp, seg.Reason)
			}
			return MergeMatchedHits(fp, matchedHits)
		}
		res := classifySegment(seg, input)
		switch res.DetectionStatus {
		case codex.DetectionUnknown:
			if len(matchedHits) == 0 {
				return codex.UnknownClassification(fp, res.ReasonCode)
			}
			return MergeMatchedHits(fp, matchedHits)
		case codex.DetectionMatched:
			matchedHits = append(matchedHits, res)
		case codex.DetectionUnsupported:
			lastUnsupportedReason = res.ReasonCode
		}
	}
	if len(matchedHits) == 0 {
		return codex.UnsupportedClassification(fp, lastUnsupportedReason)
	}
	return MergeMatchedHits(fp, matchedHits)
}

// ClassifyBashPretoolCommand performs hook-side lexical pre-screening with
// WorktreeRoot = "/" so commands such as `cd .. && git reset --hard` from a
// subdirectory still match preflight and reach the daemon for authoritative
// worktree enforcement.
func ClassifyBashPretoolCommand(
	fp string,
	command string,
	envelopeCwd string,
	hasEnvelopeCwd bool,
	observedCwd string,
) codex.DestructiveClassification {
	if hasEnvelopeCwd && envelopeCwd != observedCwd {
		return codex.UnknownClassification(fp, "host_cwd_mismatch")
	}
	normCwd, ok := codex.NormalizeAbsolutePath(observedCwd)
	if !ok {
		return codex.UnknownClassification(fp, "ambiguous_worktree")
	}
	segments := SplitBashChain(command, normCwd)
	var protectedPaths []codex.ProtectedPath
	knownWorktreeRoots := []string{normCwd}

	for _, seg := range segments {
		collectSegmentPretoolTargets(seg, true, &protectedPaths, &knownWorktreeRoots)
	}

	input := BashCommandInput{
		Command:            command,
		Cwd:                normCwd,
		WorktreeRoot:       "/",
		KnownWorktreeRoots: knownWorktreeRoots,
		ProtectedPaths:     protectedPaths,
	}
	chainFP := ChainFingerprint(input.Command, input.Cwd)
	return ClassifySegments(chainFP, segments, input)
}

// ShellChainTargets holds candidate target worktree directories or file paths
// extracted from a bash command chain, plus whether any segment could execute
// with an unknown working directory (requiring fail-closed Probe resolution).
type ShellChainTargets struct {
	Targets         []string
	HasUnknownCwd   bool
	ancestorTargets []string
}

// ExtractShellChainTargets extracts candidate target paths and unknown-CWD
// signals across matched destructive segments, complex shell segments, and
// unknown/global-option destructive commands, independent of any single root.
func ExtractShellChainTargets(command, startCwd string, knownWorktreeRoots []string) ShellChainTargets {
	return extractShellChainTargetsDepth(command, startCwd, knownWorktreeRoots, 0)
}

func extractShellChainTargetsDepth(
	command string,
	startCwd string,
	knownWorktreeRoots []string,
	depth int,
) ShellChainTargets {
	normCwd, ok := codex.NormalizeAbsolutePath(startCwd)
	if !ok {
		return ShellChainTargets{HasUnknownCwd: true}
	}
	segments := SplitBashChain(command, normCwd)
	var out ShellChainTargets
	for _, seg := range segments {
		if seg.Kind == SegmentComplexShell {
			appendComplexSegmentTargets(seg, normCwd, knownWorktreeRoots, depth, &out)
			continue
		}
		if seg.Kind != SegmentCommand {
			continue
		}
		var protectedPaths []codex.ProtectedPath
		known := slices.Clone(knownWorktreeRoots)
		collectSegmentPretoolTargets(seg, false, &protectedPaths, &known)

		input := BashCommandInput{
			Cwd:                normCwd,
			WorktreeRoot:       "/",
			KnownWorktreeRoots: known,
			ProtectedPaths:     protectedPaths,
		}
		res := classifySegment(seg, input)
		switch res.DetectionStatus {
		case codex.DetectionMatched:
			appendMatchedTargets(seg, res, knownWorktreeRoots, &out)
		case codex.DetectionUnknown:
			appendUnknownCommandTargetsDepth(seg, knownWorktreeRoots, depth, &out)
		case codex.DetectionUnsupported:
			appendUnsupportedCandidateTargets(seg, res, normCwd, knownWorktreeRoots, &out)
		}
	}
	return out
}

// ExtractMatchedSegmentTargets extracts target worktree directories or file
// paths for every shell-chain segment that matches or conservatively triggers
// a destructive/complex command class, independent of any single worktree root.
func ExtractMatchedSegmentTargets(command, startCwd string, knownWorktreeRoots []string) []string {
	return ExtractShellChainTargets(command, startCwd, knownWorktreeRoots).Targets
}

func appendMatchedTargets(
	seg Segment,
	res codex.DestructiveClassification,
	knownWorktreeRoots []string,
	out *ShellChainTargets,
) {
	switch {
	case res.DestructiveClass == codex.ClassGitWorktreeRemove:
		if res.TargetWorktree != "" {
			out.Targets = append(out.Targets, res.TargetWorktree)
		} else if seg.CwdKnown && seg.EffectiveCwd != "" {
			out.Targets = append(out.Targets, seg.EffectiveCwd)
		} else {
			out.HasUnknownCwd = true
		}
	case len(res.TargetPaths) > 0:
		allowAncestor := baseName(seg.Program) == "rm" && isRecursiveRemoveArgs(seg.Args)
		for _, p := range res.TargetPaths {
			if p == "/" {
				out.HasUnknownCwd = true
			}
			out.Targets = append(out.Targets, p)
			if allowAncestor {
				appendAncestorWorktrees(p, knownWorktreeRoots, out)
			}
		}
	default:
		if seg.CwdKnown && seg.EffectiveCwd != "" {
			out.Targets = append(out.Targets, seg.EffectiveCwd)
		} else {
			out.HasUnknownCwd = true
		}
	}
}

func appendUnknownCommandTargets(seg Segment, out *ShellChainTargets) {
	appendUnknownCommandTargetsDepth(seg, nil, 0, out)
}

func appendUnknownCommandTargetsDepth(
	seg Segment,
	knownWorktreeRoots []string,
	depth int,
	out *ShellChainTargets,
) {
	progName := baseName(seg.Program)
	switch progName {
	case "rm", "unlink", "rmdir":
		rawTargets := extractRemoveTargets(seg.Args)
		if len(rawTargets) == 0 {
			if seg.CwdKnown && seg.EffectiveCwd != "" {
				out.Targets = append(out.Targets, seg.EffectiveCwd)
			} else {
				out.HasUnknownCwd = true
			}
			return
		}
		allowAncestor := progName == "rm" && isRecursiveRemoveArgs(seg.Args)
		extractedAny := appendResolvedPathTargets(
			seg.EffectiveCwd, seg.CwdKnown, rawTargets, knownWorktreeRoots, allowAncestor, out,
		)
		if !extractedAny && seg.CwdKnown && seg.EffectiveCwd != "" {
			out.Targets = append(out.Targets, seg.EffectiveCwd)
		}
	case "git":
		if !seg.CwdKnown {
			out.HasUnknownCwd = true
			if len(seg.Args) >= 2 && seg.Args[0] == "worktree" && seg.Args[1] == "remove" {
				for _, raw := range extractRemoveTargets(seg.Args[2:]) {
					if strings.HasPrefix(raw, "/") {
						appendResolvedPathTargets("", false, []string{raw}, knownWorktreeRoots, false, out)
					}
				}
			}
			return
		}
		if len(seg.Args) >= 2 && seg.Args[0] == "worktree" && seg.Args[1] == "remove" {
			rawTargets := extractRemoveTargets(seg.Args[2:])
			if appendResolvedPathTargets(seg.EffectiveCwd, seg.CwdKnown, rawTargets, knownWorktreeRoots, false, out) {
				return
			}
		}
		if seg.EffectiveCwd != "" {
			out.Targets = append(out.Targets, seg.EffectiveCwd)
		} else {
			out.HasUnknownCwd = true
		}
	case "sh", "bash", "zsh", "dash", "ksh", "fish", "cmd", "powershell":
		out.HasUnknownCwd = true
		cArgs := make([]complexToken, len(seg.Args))
		for i, a := range seg.Args {
			cArgs[i] = complexToken{text: a}
		}
		appendShellInterpreterScriptTargets(cArgs, seg.EffectiveCwd, seg.CwdKnown, knownWorktreeRoots, depth, out)
	default:
		if seg.CwdKnown && seg.EffectiveCwd != "" {
			out.Targets = append(out.Targets, seg.EffectiveCwd)
		} else {
			out.HasUnknownCwd = true
		}
	}
}

func appendUnsupportedCandidateTargets(
	seg Segment,
	res codex.DestructiveClassification,
	normCwd string,
	knownWorktreeRoots []string,
	out *ShellChainTargets,
) {
	progName := baseName(seg.Program)
	switch progName {
	case "rm", "unlink", "rmdir":
		if res.ReasonCode == "unsupported_remove_options" {
			rawTargets := extractRemoveTargets(seg.Args)
			if len(rawTargets) > 0 {
				allowAncestor := progName == "rm" && isRecursiveRemoveArgs(seg.Args)
				appendResolvedPathTargets(
					seg.EffectiveCwd, seg.CwdKnown, rawTargets, knownWorktreeRoots, allowAncestor, out,
				)
			}
		}
	case "mv":
		rawTargets := extractMoveTargets(seg.Args)
		if len(rawTargets) > 0 {
			appendResolvedPathTargets(seg.EffectiveCwd, seg.CwdKnown, rawTargets, knownWorktreeRoots, true, out)
		}
	case "git":
		if res.ReasonCode == "git_global_options_unsupported" {
			appendGitGlobalOptTargets(seg, normCwd, knownWorktreeRoots, out)
		}
	}
}

func appendGitGlobalOptTargets(
	seg Segment,
	normCwd string,
	knownWorktreeRoots []string,
	out *ShellChainTargets,
) {
	gitCwd := seg.EffectiveCwd
	gitCwdKnown := seg.CwdKnown
	var extraTargets []string
	var dotDotParents []string

	subIdx := -1
	for i := 0; i < len(seg.Args); i++ {
		arg := seg.Args[i]
		if arg == "--" {
			return
		}
		if !strings.HasPrefix(arg, "-") || arg == "-" {
			subIdx = i
			break
		}
		var dirArg string
		switch {
		case arg == "-C":
			if i+1 >= len(seg.Args) {
				return
			}
			i++
			dirArg = seg.Args[i]
		case strings.HasPrefix(arg, "-C") && len(arg) > 2:
			dirArg = arg[2:]
		case arg == "--work-tree":
			if i+1 >= len(seg.Args) {
				return
			}
			i++
			extraTargets = append(extraTargets, seg.Args[i])
		case strings.HasPrefix(arg, "--work-tree="):
			extraTargets = append(extraTargets, strings.TrimPrefix(arg, "--work-tree="))
		case arg == "--git-dir":
			if i+1 >= len(seg.Args) {
				return
			}
			i++
			gd := strings.TrimRight(seg.Args[i], "/")
			if dir := filepath.Dir(gd); dir != "" && dir != "." {
				extraTargets = append(extraTargets, dir)
			}
		case strings.HasPrefix(arg, "--git-dir="):
			gd := strings.TrimRight(strings.TrimPrefix(arg, "--git-dir="), "/")
			if dir := filepath.Dir(gd); dir != "" && dir != "." {
				extraTargets = append(extraTargets, dir)
			}
		case arg == "-c", arg == "--config-env", arg == "--namespace",
			arg == "--super-prefix", arg == "--exec-path":
			if i+1 >= len(seg.Args) {
				return
			}
			i++
		}
		if dirArg != "" {
			if !gitCwdKnown && !strings.HasPrefix(dirArg, "/") {
				gitCwdKnown = false
				continue
			}
			if parent, ok := parentBeforeDotDot(gitCwd, dirArg); ok {
				dotDotParents = append(dotDotParents, parent)
			}
			if next, ok := codex.ResolvePath(gitCwd, dirArg); ok && next != "/" {
				gitCwd = next
				gitCwdKnown = true
			} else {
				gitCwdKnown = false
			}
		}
	}
	if subIdx < 0 || subIdx >= len(seg.Args) {
		return
	}

	subSeg := Segment{
		Kind:         SegmentCommand,
		Program:      seg.Program,
		Args:         seg.Args[subIdx:],
		EffectiveCwd: gitCwd,
		CwdKnown:     gitCwdKnown,
	}
	var protectedPaths []codex.ProtectedPath
	known := slices.Clone(knownWorktreeRoots)
	collectSegmentPretoolTargets(subSeg, false, &protectedPaths, &known)
	subInput := BashCommandInput{
		Cwd:                normCwd,
		WorktreeRoot:       "/",
		KnownWorktreeRoots: known,
		ProtectedPaths:     protectedPaths,
	}
	subRes := classifySegment(subSeg, subInput)
	switch subRes.DetectionStatus {
	case codex.DetectionMatched:
		appendMatchedTargets(subSeg, subRes, knownWorktreeRoots, out)
		if len(extraTargets) > 0 {
			appendResolvedPathTargets(gitCwd, gitCwdKnown, extraTargets, knownWorktreeRoots, false, out)
		}
		out.Targets = append(out.Targets, dotDotParents...)
	case codex.DetectionUnknown:
		appendUnknownCommandTargetsDepth(subSeg, knownWorktreeRoots, 0, out)
		if len(extraTargets) > 0 {
			appendResolvedPathTargets(gitCwd, gitCwdKnown, extraTargets, knownWorktreeRoots, false, out)
		}
		out.Targets = append(out.Targets, dotDotParents...)
	}
}

func appendResolvedPathTargets(
	cwd string,
	cwdKnown bool,
	rawTargets []string,
	knownWorktreeRoots []string,
	allowAncestor bool,
	out *ShellChainTargets,
) bool {
	extractedAny := false
	for _, raw := range rawTargets {
		if raw == "" {
			continue
		}
		if !cwdKnown && !strings.HasPrefix(raw, "/") {
			out.HasUnknownCwd = true
			continue
		}
		resolved, ok := codex.ResolvePath(cwd, raw)
		if !ok || resolved == "/" {
			out.HasUnknownCwd = true
			continue
		}
		out.Targets = append(out.Targets, resolved)
		extractedAny = true
		if allowAncestor {
			appendAncestorWorktrees(resolved, knownWorktreeRoots, out)
		}
		if parent, ok := parentBeforeDotDot(cwd, raw); ok && parent != resolved {
			out.Targets = append(out.Targets, parent)
			if allowAncestor {
				appendAncestorWorktrees(parent, knownWorktreeRoots, out)
			}
		}
	}
	return extractedAny
}

func appendAncestorWorktrees(resolved string, knownWorktreeRoots []string, out *ShellChainTargets) {
	if resolved == "" {
		return
	}
	out.ancestorTargets = append(out.ancestorTargets, resolved)
	for _, root := range knownWorktreeRoots {
		if normRoot, ok := codex.NormalizeAbsolutePath(root); ok &&
			normRoot != resolved && codex.PathHasPrefix(normRoot, resolved) {
			out.Targets = append(out.Targets, normRoot)
		}
	}
}

func isRecursiveRemoveArgs(args []string) bool {
	for _, arg := range args {
		if arg == "--" {
			return false
		}
		if !strings.HasPrefix(arg, "-") || arg == "-" {
			continue
		}
		if arg == "--recursive" ||
			(!strings.HasPrefix(arg, "--") && strings.ContainsAny(arg[1:], "rR")) {
			return true
		}
	}
	return false
}

func isStrictAncestorOfAnyRoot(path string, roots []string) bool {
	normPath, ok := codex.NormalizeAbsolutePath(path)
	if !ok {
		return false
	}
	for _, root := range roots {
		if normRoot, ok := codex.NormalizeAbsolutePath(root); ok &&
			normRoot != normPath && codex.PathHasPrefix(normRoot, normPath) {
			return true
		}
	}
	return false
}

func parentBeforeDotDot(cwd, raw string) (string, bool) {
	if raw == "" {
		return "", false
	}
	var full string
	if raw[0] == '/' {
		full = raw
	} else {
		if cwd == "" || cwd[0] != '/' {
			return "", false
		}
		full = cwd + "/" + raw
	}
	parts := strings.Split(full, "/")
	dotDotIdx := -1
	for i, part := range parts {
		if part == ".." {
			dotDotIdx = i
			break
		}
	}
	if dotDotIdx < 0 {
		return "", false
	}
	prefix := "/" + strings.Join(parts[:dotDotIdx], "/")
	norm, ok := codex.NormalizeAbsolutePath(prefix)
	if !ok || norm == "/" {
		return "", false
	}
	return norm, true
}

func extractMoveTargets(args []string) []string {
	endOfOpts := false
	var targets []string
	for i := 0; i < len(args); i++ {
		arg := args[i]
		if !endOfOpts && arg == "--" {
			endOfOpts = true
			continue
		}
		if !endOfOpts && strings.HasPrefix(arg, "-") && arg != "-" {
			switch {
			case arg == "-t" || arg == "--target-directory":
				if i+1 < len(args) {
					i++
					targets = append(targets, args[i])
				}
			case strings.HasPrefix(arg, "--target-directory="):
				if dir := strings.TrimPrefix(arg, "--target-directory="); dir != "" {
					targets = append(targets, dir)
				}
			case strings.HasPrefix(arg, "-t") && len(arg) > 2:
				targets = append(targets, arg[2:])
			case arg == "-S" || arg == "--suffix":
				i++
			}
			continue
		}
		targets = append(targets, arg)
	}
	return targets
}

// WorktreeOutcome models daemon recovery barrier scope resolution:
//   - OutcomeMatched: single active worktree covers all targets (proceed to snapshot)
//   - OutcomeNotAdmitted: untracked/benign target outside tracked worktrees (allow without snapshot)
//   - OutcomeProbe: cross-worktree ambiguity or mixed tracked/untracked scope (fail-closed deny)
type WorktreeOutcome uint8

const (
	OutcomeMatched WorktreeOutcome = iota + 1
	OutcomeNotAdmitted
	OutcomeProbe
)

// WorktreeDecision is the pure result of worktree scope resolution.
type WorktreeDecision struct {
	Outcome        WorktreeOutcome
	WorktreeRoot   string
	MatchedTargets bool
}

// ResolveActiveWorktreeForPath selects the deepest active worktree root
// covering path. Returns ("", false) when no root matches or when two distinct
// roots tie at the same component depth.
func ResolveActiveWorktreeForPath(path string, activeWorktreeRoots []string) (string, bool) {
	normPath, ok := codex.NormalizeAbsolutePath(path)
	if !ok {
		return "", false
	}
	var (
		bestRoot  string
		bestDepth int
		tied      bool
	)
	for _, root := range activeWorktreeRoots {
		normRoot, ok := codex.NormalizeAbsolutePath(root)
		if !ok || !codex.PathHasPrefix(normPath, normRoot) {
			continue
		}
		depth := pathComponentDepth(normRoot)
		switch {
		case bestRoot == "" || depth > bestDepth:
			bestRoot = normRoot
			bestDepth = depth
			tied = false
		case depth == bestDepth && normRoot != bestRoot:
			tied = true
		}
	}
	if bestRoot == "" || tied {
		return "", false
	}
	return bestRoot, true
}

// ResolveShellChainWorktree resolves Probe vs NotAdmitted vs Matched for a
// shell chain across activeWorktreeRoots, matching barrier.rs:344-403.
// canonicalize may be nil (identity fallback).
func ResolveShellChainWorktree(
	command string,
	envelopeCwd string,
	effectiveCwd string,
	activeWorktreeRoots []string,
	canonicalize func(string) (string, bool),
) WorktreeDecision {
	canon := func(p string) string {
		if canonicalize != nil {
			if resolved, ok := canonicalize(p); ok {
				return resolved
			}
		}
		return p
	}
	extracted := ExtractShellChainTargets(command, effectiveCwd, activeWorktreeRoots)
	if extracted.HasUnknownCwd {
		return WorktreeDecision{Outcome: OutcomeProbe}
	}
	for _, target := range extracted.ancestorTargets {
		if isStrictAncestorOfAnyRoot(canon(target), activeWorktreeRoots) {
			return WorktreeDecision{Outcome: OutcomeProbe}
		}
	}
	matchedTargets := extracted.Targets
	if len(matchedTargets) == 0 {
		startPath := canon(effectiveCwd)
		wt, ok := ResolveActiveWorktreeForPath(startPath, activeWorktreeRoots)
		if !ok {
			return WorktreeDecision{Outcome: OutcomeNotAdmitted}
		}
		return WorktreeDecision{
			Outcome:        OutcomeMatched,
			WorktreeRoot:   wt,
			MatchedTargets: false,
		}
	}
	var (
		resolvedWT string
		uncovered  bool
	)
	for _, target := range matchedTargets {
		cTarget := canon(target)
		wt, ok := ResolveActiveWorktreeForPath(cTarget, activeWorktreeRoots)
		if !ok {
			uncovered = true
			continue
		}
		if resolvedWT == "" {
			resolvedWT = wt
		} else if resolvedWT != wt {
			return WorktreeDecision{Outcome: OutcomeProbe}
		}
	}
	if uncovered {
		resolvedEnvelope := canon(envelopeCwd)
		_, envelopeTracked := ResolveActiveWorktreeForPath(resolvedEnvelope, activeWorktreeRoots)
		cwdOverridden := effectiveCwd != resolvedEnvelope
		if resolvedWT != "" || envelopeTracked || cwdOverridden {
			return WorktreeDecision{Outcome: OutcomeProbe}
		}
		return WorktreeDecision{Outcome: OutcomeNotAdmitted}
	}
	if resolvedWT == "" {
		return WorktreeDecision{Outcome: OutcomeProbe}
	}
	return WorktreeDecision{
		Outcome:        OutcomeMatched,
		WorktreeRoot:   resolvedWT,
		MatchedTargets: true,
	}
}

func pathComponentDepth(normAbsPath string) int {
	if normAbsPath == "/" {
		return 1
	}
	return 1 + strings.Count(normAbsPath, "/")
}

func collectSegmentPretoolTargets(
	seg Segment,
	requireCwdKnown bool,
	protectedPaths *[]codex.ProtectedPath,
	knownWorktreeRoots *[]string,
) {
	if seg.Kind != SegmentCommand {
		return
	}
	if requireCwdKnown && !seg.CwdKnown {
		return
	}
	name := baseName(seg.Program)
	switch name {
	case "rm", "unlink", "rmdir":
		for _, target := range extractRemoveTargets(seg.Args) {
			if resolved, ok := codex.ResolvePath(seg.EffectiveCwd, target); ok {
				*protectedPaths = append(*protectedPaths, codex.ProtectedPath{
					Path: resolved,
					Kind: codex.ProtectedTracked,
				})
			}
		}
	case "git":
		if len(seg.Args) >= 2 && seg.Args[0] == "worktree" && seg.Args[1] == "remove" {
			var targets []string
			endOfOpts := false
			for _, v := range seg.Args[2:] {
				if !endOfOpts && v == "--" {
					endOfOpts = true
					continue
				}
				if !endOfOpts && strings.HasPrefix(v, "-") {
					continue
				}
				targets = append(targets, v)
			}
			if len(targets) == 1 {
				if resolved, ok := codex.ResolvePath(seg.EffectiveCwd, targets[0]); ok {
					if !slices.Contains(*knownWorktreeRoots, resolved) {
						*knownWorktreeRoots = append(*knownWorktreeRoots, resolved)
					}
				}
			}
		}
	}
}

func classifySegment(seg Segment, parent BashCommandInput) codex.DestructiveClassification {
	progName := baseName(seg.Program)
	fp := ChainFingerprint(seg.Program, seg.EffectiveCwd)
	if !seg.CwdKnown {
		if progName == "git" {
			return codex.UnknownClassification(fp, "unknown_cwd")
		}
		if progName == "rm" || progName == "unlink" || progName == "rmdir" {
			for _, target := range extractRemoveTargets(seg.Args) {
				if !filepath.IsAbs(target) {
					return codex.UnknownClassification(fp, "unknown_cwd")
				}
			}
		}
	}
	res := codex.ClassifyDestructiveCommand(codex.DestructiveCommandInput{
		Program:            seg.Program,
		Args:               seg.Args,
		Cwd:                seg.EffectiveCwd,
		WorktreeRoot:       parent.WorktreeRoot,
		KnownWorktreeRoots: parent.KnownWorktreeRoots,
		ProtectedPaths:     parent.ProtectedPaths,
	})
	if res.DetectionStatus == codex.DetectionUnsupported &&
		res.ReasonCode == "unsupported_remove_options" &&
		progName == "rm" {
		return classifyRecursiveRM(seg.Args, seg.EffectiveCwd, parent.WorktreeRoot, parent.ProtectedPaths, fp)
	}
	return res
}

func classifyRecursiveRM(
	args []string,
	cwd string,
	worktreeRoot string,
	protectedPaths []codex.ProtectedPath,
	fp string,
) codex.DestructiveClassification {
	recursive := false
	endOfOpts := false
	var rawTargets []string
	for _, arg := range args {
		if !endOfOpts && arg == "--" {
			endOfOpts = true
			continue
		}
		if !endOfOpts && strings.HasPrefix(arg, "-") {
			switch {
			case arg == "--recursive":
				recursive = true
			case arg == "--force" || arg == "--dir" || arg == "--verbose":
			case !strings.HasPrefix(arg, "--") && len(arg) > 1:
				for i := 1; i < len(arg); i++ {
					switch arg[i] {
					case 'r', 'R':
						recursive = true
					case 'f', 'd', 'v':
					default:
						return codex.UnsupportedClassification(fp, "unsupported_remove_options")
					}
				}
			default:
				return codex.UnsupportedClassification(fp, "unsupported_remove_options")
			}
		} else {
			rawTargets = append(rawTargets, arg)
		}
	}
	if !recursive {
		return codex.UnsupportedClassification(fp, "unsupported_remove_options")
	}
	if len(rawTargets) == 0 {
		return codex.UnsupportedClassification(fp, "missing_file_target")
	}

	var class codex.DestructiveClass
	matchedSet := make(map[string]struct{})
	for _, value := range rawTargets {
		if codex.HasDotOrParentSegment(value) {
			return codex.UnknownClassification(fp, "non_strict_file_target")
		}
		if codex.HasDynamicGlobOrVar(value) {
			return codex.UnknownClassification(fp, "dynamic_file_target")
		}
		target, ok := codex.ResolvePath(cwd, value)
		if !ok {
			return codex.UnknownClassification(fp, "dynamic_file_target")
		}
		if !codex.PathHasPrefix(target, worktreeRoot) {
			return codex.UnknownClassification(fp, "target_outside_worktree")
		}
		for _, known := range protectedPaths {
			knownNorm, ok := codex.NormalizeAbsolutePath(known.Path)
			if !ok {
				continue
			}
			if knownNorm == target || codex.PathHasPrefix(knownNorm, target) {
				candidate := protectedKindToClass(known.Kind)
				if class != "" && class != candidate {
					return codex.UnknownClassification(fp, "mixed_destructive_classes")
				}
				class = candidate
				matchedSet[knownNorm] = struct{}{}
			}
		}
	}
	if class == "" {
		return codex.UnsupportedClassification(fp, "file_not_in_supported_recovery_set")
	}
	matchedPaths := make([]string, 0, len(matchedSet))
	for p := range matchedSet {
		matchedPaths = append(matchedPaths, p)
	}
	slices.Sort(matchedPaths)
	return codex.MatchedClassification(fp, class, worktreeRoot, matchedPaths, codex.ScopeStandard)
}

// MergeMatchedHits merges multiple matched destructive segment classifications
// into a single unified classification, rejecting cross-worktree ambiguity and
// mixed file-removal classes.
func MergeMatchedHits(fp string, hits []codex.DestructiveClassification) codex.DestructiveClassification {
	if len(hits) == 0 || hits[0].TargetWorktree == "" {
		return codex.UnknownClassification(fp, "ambiguous_worktree")
	}
	firstWT := hits[0].TargetWorktree
	for _, hit := range hits[1:] {
		if hit.TargetWorktree != firstWT {
			return codex.UnknownClassification(fp, "cross_worktree_ambiguity")
		}
	}

	var (
		scope       codex.UntrackedCaptureScope
		chosenClass codex.DestructiveClass
		pathSet     = make(map[string]struct{})
		fileClasses = make(map[uint8]struct{})
	)
	for _, hit := range hits {
		class := hit.DestructiveClass
		if class == "" {
			return codex.UnknownClassification(fp, "ambiguous_destructive_class")
		}
		var hitScope codex.UntrackedCaptureScope
		if class == codex.ClassGitWorktreeRemove {
			hitScope = codex.ScopeStandardAndIgnored
		} else if hit.UntrackedCaptureScope != "" {
			hitScope = hit.UntrackedCaptureScope
		} else {
			hitScope = codex.ScopeStandard
		}
		if scope == "" {
			scope = hitScope
		} else {
			scope = mergeUntrackedScope(scope, hitScope)
		}
		for _, p := range hit.TargetPaths {
			pathSet[p] = struct{}{}
		}
		if isFileRemoveClass(class) {
			fileClasses[classRank(class)] = struct{}{}
		}
		if chosenClass == "" || classRank(class) > classRank(chosenClass) {
			chosenClass = class
		}
	}
	if isFileRemoveClass(chosenClass) && len(fileClasses) > 1 {
		return codex.UnknownClassification(fp, "mixed_destructive_classes")
	}
	var paths []string
	if len(pathSet) > 0 {
		paths = make([]string, 0, len(pathSet))
		for p := range pathSet {
			paths = append(paths, p)
		}
		slices.Sort(paths)
	}
	if scope == "" {
		scope = codex.ScopeStandard
	}
	return codex.MatchedClassification(fp, chosenClass, firstWT, paths, scope)
}

func mergeUntrackedScope(a, b codex.UntrackedCaptureScope) codex.UntrackedCaptureScope {
	if a == codex.ScopeStandardAndIgnored || b == codex.ScopeStandardAndIgnored {
		return codex.ScopeStandardAndIgnored
	}
	if a != b {
		return codex.ScopeStandardAndIgnored
	}
	return a
}

func isFileRemoveClass(c codex.DestructiveClass) bool {
	switch c {
	case codex.ClassTrackedFileRemove, codex.ClassAttemptAnchorRemove, codex.ClassRegisteredArtifactRemove:
		return true
	default:
		return false
	}
}

func classRank(c codex.DestructiveClass) uint8 {
	switch c {
	case codex.ClassUnclassifiedToolMutation:
		return 0
	case codex.ClassTrackedFileRemove:
		return 1
	case codex.ClassRegisteredArtifactRemove:
		return 2
	case codex.ClassAttemptAnchorRemove:
		return 3
	case codex.ClassGitRestoreDiscard:
		return 4
	case codex.ClassGitSwitchDiscardChanges:
		return 5
	case codex.ClassGitCheckoutForce:
		return 6
	case codex.ClassGitClean:
		return 7
	case codex.ClassGitResetHard:
		return 8
	case codex.ClassGitWorktreeRemove:
		return 9
	default:
		return 0
	}
}

func protectedKindToClass(kind codex.ProtectedPathKind) codex.DestructiveClass {
	switch kind {
	case codex.ProtectedTracked:
		return codex.ClassTrackedFileRemove
	case codex.ProtectedAttemptAnchor:
		return codex.ClassAttemptAnchorRemove
	case codex.ProtectedRegisteredArtifact:
		return codex.ClassRegisteredArtifactRemove
	default:
		return codex.ClassTrackedFileRemove
	}
}

func applyStaticCD(args []string, effectiveCwd *string, cwdKnown *bool) {
	if len(args) != 1 {
		*cwdKnown = false
		return
	}
	target := args[0]
	if target == "" || strings.HasPrefix(target, "-") || strings.HasPrefix(target, "~") {
		*cwdKnown = false
		return
	}
	if target[0] == '/' {
		if next, ok := codex.NormalizeAbsolutePath(target); ok {
			*effectiveCwd = next
			*cwdKnown = true
		} else {
			*cwdKnown = false
		}
		return
	}
	if *cwdKnown {
		if next, ok := codex.NormalizeAbsolutePath(*effectiveCwd + "/" + target); ok {
			*effectiveCwd = next
			return
		}
	}
	*cwdKnown = false
}

type lexToken struct {
	text             string
	unquotedEq       bool
	hasUnquotedTilde bool
}

type rawSegment struct {
	tokens        []lexToken
	rawText       string
	complexReason string
	truncated     bool
}

type chainLexer struct {
	segments         []rawSegment
	tokens           []lexToken
	current          strings.Builder
	inToken          bool
	unquotedEq       bool
	hasUnquotedTilde bool
	segmentComplex   string
	expectSegment    bool
	segStart         int
}

func (lx *chainLexer) flushToken() {
	if lx.inToken {
		lx.tokens = append(lx.tokens, lexToken{
			text:             lx.current.String(),
			unquotedEq:       lx.unquotedEq,
			hasUnquotedTilde: lx.hasUnquotedTilde,
		})
		lx.current.Reset()
		lx.inToken = false
		lx.unquotedEq = false
		lx.hasUnquotedTilde = false
	}
}

func (lx *chainLexer) finishSegment(requireNonEmpty bool, command string, segEnd int) {
	lx.flushToken()
	rawText := ""
	if lx.segStart <= segEnd && segEnd <= len(command) {
		rawText = strings.TrimSpace(command[lx.segStart:segEnd])
	}
	if lx.segmentComplex != "" {
		lx.segments = append(lx.segments, rawSegment{
			rawText:       rawText,
			complexReason: lx.segmentComplex,
		})
		lx.segmentComplex = ""
		lx.tokens = nil
	} else if len(lx.tokens) > 0 {
		lx.segments = append(lx.segments, rawSegment{
			tokens:  lx.tokens,
			rawText: rawText,
		})
		lx.tokens = nil
	} else if requireNonEmpty || lx.expectSegment || len(lx.segments) == 0 {
		lx.segments = append(lx.segments, rawSegment{
			rawText:       rawText,
			complexReason: "complex_shell",
		})
	}
}

func (lx *chainLexer) abortComplex(reason string, truncated bool, command string, segEnd int) []rawSegment {
	lx.segmentComplex = reason
	lx.finishSegment(false, command, segEnd)
	if truncated && len(lx.segments) > 0 {
		lx.segments[len(lx.segments)-1].truncated = true
	}
	return lx.segments
}

func lexRawSegments(command string) []rawSegment {
	var lx chainLexer
	i := 0
	for i < len(command) {
		ch, size := utf8.DecodeRuneInString(command[i:])
		switch ch {
		case ' ', '\t':
			lx.flushToken()
			i += size
		case '\n', '\r':
			hasTrailing := strings.TrimSpace(command[i+size:]) != ""
			return lx.abortComplex("complex_shell", hasTrailing, command, i)
		case ';':
			if i+1 < len(command) && command[i+1] == ';' {
				return []rawSegment{{complexReason: "complex_shell", truncated: true}}
			}
			lx.finishSegment(true, command, i)
			lx.expectSegment = false
			i++
			lx.segStart = i
		case '&':
			if i > lx.segStart && (command[i-1] == '>' || command[i-1] == '<') &&
				i+1 < len(command) && ((command[i+1] >= '0' && command[i+1] <= '9') || command[i+1] == '-') {
				lx.segmentComplex = "complex_shell"
				i++
				continue
			}
			if i+1 < len(command) && command[i+1] == '>' {
				lx.segmentComplex = "complex_shell"
				i++
				continue
			}
			if i+1 >= len(command) || command[i+1] != '&' || (i+2 < len(command) && command[i+2] == '&') {
				hasTrailing := strings.TrimSpace(command[i+1:]) != ""
				return lx.abortComplex("complex_shell", hasTrailing, command, i)
			}
			lx.finishSegment(true, command, i)
			lx.expectSegment = true
			i += 2
			lx.segStart = i
		case '|', '>', '<', '(', ')', '{', '}', '$', '`', '*', '?', '[', ']':
			lx.segmentComplex = "complex_shell"
			i += size
		case '#':
			if !lx.inToken {
				hasNewline := strings.ContainsAny(command[i+size:], "\n\r")
				return lx.abortComplex("complex_shell", hasNewline, command, i)
			}
			lx.current.WriteRune(ch)
			i += size
		case '\\':
			i++
			if i >= len(command) {
				return []rawSegment{{complexReason: "complex_shell", truncated: true}}
			}
			next, nSize := utf8.DecodeRuneInString(command[i:])
			if next == '\n' || next == '\r' {
				return []rawSegment{{complexReason: "complex_shell", truncated: true}}
			}
			lx.inToken = true
			lx.current.WriteRune(next)
			i += nSize
		case '\'':
			lx.inToken = true
			i++
			closed := false
			for i < len(command) {
				qch, qSize := utf8.DecodeRuneInString(command[i:])
				i += qSize
				if qch == '\'' {
					closed = true
					break
				}
				if qch == '\n' || qch == '\r' {
					return []rawSegment{{complexReason: "complex_shell", truncated: true}}
				}
				lx.current.WriteRune(qch)
			}
			if !closed {
				return []rawSegment{{complexReason: "unclosed_quote", truncated: true}}
			}
		case '"':
			lx.inToken = true
			i++
			closed := false
			for i < len(command) {
				qch, qSize := utf8.DecodeRuneInString(command[i:])
				i += qSize
				switch qch {
				case '"':
					closed = true
				case '$', '`', '\n', '\r':
					lx.segmentComplex = "complex_shell"
				case '\\':
					if i >= len(command) {
						return []rawSegment{{complexReason: "unclosed_quote", truncated: true}}
					}
					esc, eSize := utf8.DecodeRuneInString(command[i:])
					i += eSize
					switch esc {
					case '"', '\\':
						lx.current.WriteRune(esc)
					case '$', '`', '\n', '\r':
						lx.segmentComplex = "complex_shell"
					default:
						lx.current.WriteByte('\\')
						lx.current.WriteRune(esc)
					}
				default:
					lx.current.WriteRune(qch)
				}
				if closed {
					break
				}
			}
			if !closed {
				return []rawSegment{{complexReason: "unclosed_quote", truncated: true}}
			}
		default:
			if !lx.inToken && ch == '~' {
				lx.hasUnquotedTilde = true
			}
			if ch == '=' {
				lx.unquotedEq = true
			}
			lx.inToken = true
			lx.current.WriteRune(ch)
			i += size
		}
	}

	lx.flushToken()
	rawText := ""
	if lx.segStart <= len(command) {
		rawText = strings.TrimSpace(command[lx.segStart:])
	}
	if lx.segmentComplex != "" {
		lx.segments = append(lx.segments, rawSegment{
			rawText:       rawText,
			complexReason: lx.segmentComplex,
		})
	} else if len(lx.tokens) > 0 {
		lx.segments = append(lx.segments, rawSegment{
			tokens:  lx.tokens,
			rawText: rawText,
		})
	} else if lx.expectSegment {
		lx.segments = append(lx.segments, rawSegment{
			rawText:       rawText,
			complexReason: "complex_shell",
		})
	}
	return lx.segments
}

func isEnvAssignment(word string, unquotedEq bool) bool {
	if !unquotedEq {
		return false
	}
	name, _, ok := strings.Cut(word, "=")
	if !ok || name == "" {
		return false
	}
	first := name[0]
	if !((first >= 'a' && first <= 'z') || (first >= 'A' && first <= 'Z') || first == '_') {
		return false
	}
	for i := 1; i < len(name); i++ {
		b := name[i]
		isAlnum := (b >= '0' && b <= '9') || (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z')
		if !isAlnum && b != '_' {
			return false
		}
	}
	return true
}

func isShellKeywordOrWrapper(word string) bool {
	switch word {
	case "if", "then", "else", "elif", "fi",
		"for", "while", "until", "case", "esac", "do", "done",
		"select", "function", "!", "eval", "exec",
		"command", "builtin", "pushd", "popd", "time", "source", ".":
		return true
	default:
		return false
	}
}

func isExecWrapperBasename(name string) bool {
	switch name {
	case "env", "sudo", "xargs", "nohup", "timeout", "nice", "ionice", "stdbuf", "time":
		return true
	default:
		return false
	}
}

func extractRemoveTargets(args []string) []string {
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

func baseName(program string) string {
	if program == "" || strings.HasSuffix(program, "/") {
		return ""
	}
	return filepath.Base(program)
}

// ChainFingerprint computes the exact SHA-256 fingerprint matching
// evertrace-pi/src/recovery.rs:chain_fingerprint.
func ChainFingerprint(command, cwd string) string {
	h := sha256.New()
	h.Write([]byte("evertrace.pi_bash_recovery.v1\x00"))
	var lenBuf [8]byte
	binary.LittleEndian.PutUint64(lenBuf[:], uint64(len(cwd)))
	h.Write(lenBuf[:])
	h.Write([]byte(cwd))
	binary.LittleEndian.PutUint64(lenBuf[:], uint64(len(command)))
	h.Write(lenBuf[:])
	h.Write([]byte(command))
	return hex.EncodeToString(h.Sum(nil))
}

// PayloadFingerprint computes the exact SHA-256 fingerprint matching
// evertrace-pi/src/recovery.rs:payload_fingerprint.
func PayloadFingerprint(payload string) string {
	h := sha256.New()
	h.Write([]byte("evertrace.pi_bash_untyped_payload.v1\x00"))
	h.Write([]byte(payload))
	return hex.EncodeToString(h.Sum(nil))
}
