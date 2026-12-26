package shelllex

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"path/filepath"
	"slices"
	"strings"
	"unicode/utf8"

	"evertrace/edge/wire"
)

const MaxCommandBytes = 64 * 1024

type BashInputCheck uint8

const (
	BashInputClassifiable BashInputCheck = iota + 1
	BashInputMissingOrTruncated
	BashInputExceedsClassifierBudget
)

func CheckCommandBudget(command string) BashInputCheck {
	if len(command) > MaxCommandBytes {
		return BashInputExceedsClassifierBudget
	}
	return BashInputClassifiable
}

type SegmentKind uint8

const (
	SegmentCommand SegmentKind = iota + 1
	SegmentComplexShell
)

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

type BashCommandInput struct {
	Command            string
	Cwd                string
	WorktreeRoot       string
	KnownWorktreeRoots []string
	ProtectedPaths     []wire.ProtectedPath
}

func SplitBashChain(command, observedCwd string) []Segment {
	if len(command) > MaxCommandBytes {
		return []Segment{{Kind: SegmentComplexShell, Reason: "command_too_large"}}
	}
	effectiveCwd, ok := wire.NormalizeAbsolutePath(observedCwd)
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

func ClassifyBashCommand(input BashCommandInput) wire.DestructiveClassification {
	fp := ChainFingerprint(input.Command, input.Cwd)
	normCwd, okCwd := wire.NormalizeAbsolutePath(input.Cwd)
	normWT, okWT := wire.NormalizeAbsolutePath(input.WorktreeRoot)
	if !okCwd || normCwd != input.Cwd || !okWT || normWT != input.WorktreeRoot {
		return wire.UnknownClassification(fp, "ambiguous_worktree")
	}
	segments := SplitBashChain(input.Command, input.Cwd)
	return ClassifySegments(fp, segments, input)
}

func ClassifySegments(fp string, segments []Segment, input BashCommandInput) wire.DestructiveClassification {
	if len(segments) == 0 {
		return wire.UnsupportedClassification(fp, "empty_command")
	}
	var matchedHits []wire.DestructiveClassification
	lastUnsupportedReason := "unsupported_tool"

	for _, seg := range segments {
		if seg.Kind == SegmentComplexShell {
			if len(matchedHits) == 0 {
				return wire.UnknownClassification(fp, seg.Reason)
			}
			return MergeMatchedHits(fp, matchedHits)
		}
		res := classifySegment(seg, input)
		switch res.DetectionStatus {
		case wire.DetectionUnknown:
			if len(matchedHits) == 0 {
				return wire.UnknownClassification(fp, res.ReasonCode)
			}
			return MergeMatchedHits(fp, matchedHits)
		case wire.DetectionMatched:
			matchedHits = append(matchedHits, res)
		case wire.DetectionUnsupported:
			lastUnsupportedReason = res.ReasonCode
		}
	}
	if len(matchedHits) == 0 {
		return wire.UnsupportedClassification(fp, lastUnsupportedReason)
	}
	return MergeMatchedHits(fp, matchedHits)
}

// ClassifyBashPretoolCommand pre-screens commands hook-side with WorktreeRoot="/" so relative cd escapes still reach the daemon.
func ClassifyBashPretoolCommand(
	fp string,
	command string,
	envelopeCwd string,
	hasEnvelopeCwd bool,
	observedCwd string,
) wire.DestructiveClassification {
	if hasEnvelopeCwd && envelopeCwd != observedCwd {
		return wire.UnknownClassification(fp, "host_cwd_mismatch")
	}
	normCwd, ok := wire.NormalizeAbsolutePath(observedCwd)
	if !ok {
		return wire.UnknownClassification(fp, "ambiguous_worktree")
	}
	segments := SplitBashChain(command, normCwd)
	var protectedPaths []wire.ProtectedPath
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

type ShellChainTargets struct {
	Targets         []string
	HasUnknownCwd   bool
	ancestorTargets []string
}

func ExtractShellChainTargets(command, startCwd string, knownWorktreeRoots []string) ShellChainTargets {
	return extractShellChainTargetsDepth(command, startCwd, knownWorktreeRoots, 0)
}

func extractShellChainTargetsDepth(
	command string,
	startCwd string,
	knownWorktreeRoots []string,
	depth int,
) ShellChainTargets {
	normCwd, ok := wire.NormalizeAbsolutePath(startCwd)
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
		var protectedPaths []wire.ProtectedPath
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
		case wire.DetectionMatched:
			appendMatchedTargets(seg, res, knownWorktreeRoots, &out)
		case wire.DetectionUnknown:
			appendUnknownCommandTargetsDepth(seg, knownWorktreeRoots, depth, &out)
		case wire.DetectionUnsupported:
			appendUnsupportedCandidateTargets(seg, res, normCwd, knownWorktreeRoots, &out)
		}
	}
	return out
}

func ExtractMatchedSegmentTargets(command, startCwd string, knownWorktreeRoots []string) []string {
	return ExtractShellChainTargets(command, startCwd, knownWorktreeRoots).Targets
}

func appendMatchedTargets(
	seg Segment,
	res wire.DestructiveClassification,
	knownWorktreeRoots []string,
	out *ShellChainTargets,
) {
	switch {
	case res.DestructiveClass == wire.ClassGitWorktreeRemove:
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

func appendUnknownCommandTargetsDepth(
	seg Segment,
	knownWorktreeRoots []string,
	depth int,
	out *ShellChainTargets,
) {
	progName := baseName(seg.Program)
	switch progName {
	case "rm", "unlink", "rmdir":
		rawTargets := wire.ExtractPositionalArgs(seg.Args)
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
				for _, raw := range wire.ExtractPositionalArgs(seg.Args[2:]) {
					if strings.HasPrefix(raw, "/") {
						appendResolvedPathTargets("", false, []string{raw}, knownWorktreeRoots, false, out)
					}
				}
			}
			return
		}
		if len(seg.Args) >= 2 && seg.Args[0] == "worktree" && seg.Args[1] == "remove" {
			rawTargets := wire.ExtractPositionalArgs(seg.Args[2:])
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
		appendShellInterpreterScriptTargets(
			plainArgsToComplex(seg.Args), seg.EffectiveCwd, seg.CwdKnown, knownWorktreeRoots, depth, out,
		)
	default:
		if seg.CwdKnown && seg.EffectiveCwd != "" {
			out.Targets = append(out.Targets, seg.EffectiveCwd)
		} else {
			out.HasUnknownCwd = true
		}
	}
}

func plainArgsToComplex(args []string) []complexToken {
	out := make([]complexToken, len(args))
	for i, a := range args {
		out[i] = complexToken{text: a}
	}
	return out
}

func appendUnsupportedCandidateTargets(
	seg Segment,
	res wire.DestructiveClassification,
	normCwd string,
	knownWorktreeRoots []string,
	out *ShellChainTargets,
) {
	progName := baseName(seg.Program)
	switch progName {
	case "rm", "unlink", "rmdir":
		if res.ReasonCode == "unsupported_remove_options" {
			rawTargets := wire.ExtractPositionalArgs(seg.Args)
			if len(rawTargets) > 0 {
				allowAncestor := progName == "rm" && isRecursiveRemoveArgs(seg.Args)
				appendResolvedPathTargets(
					seg.EffectiveCwd, seg.CwdKnown, rawTargets, knownWorktreeRoots, allowAncestor, out,
				)
			}
		}
	case "mv", "cp":
		appendComplexMoveOrCopyTargets(
			plainArgsToComplex(seg.Args), progName == "mv", seg.EffectiveCwd, seg.CwdKnown, knownWorktreeRoots, out,
		)
	case "truncate", "shred":
		appendComplexPositionalTargets(
			plainArgsToComplex(seg.Args), seg.EffectiveCwd, seg.CwdKnown, knownWorktreeRoots, out,
		)
	case "dd":
		appendComplexDDTargets(
			plainArgsToComplex(seg.Args), seg.EffectiveCwd, seg.CwdKnown, knownWorktreeRoots, out,
		)
	case "tee":
		appendComplexTeeTargets(
			plainArgsToComplex(seg.Args), seg.EffectiveCwd, seg.CwdKnown, knownWorktreeRoots, out,
		)
	case "find":
		appendComplexFindTargets(
			plainArgsToComplex(seg.Args), seg.EffectiveCwd, seg.CwdKnown, knownWorktreeRoots, out,
		)
	case "sed":
		appendComplexSedTargets(
			plainArgsToComplex(seg.Args), seg.EffectiveCwd, seg.CwdKnown, knownWorktreeRoots, out,
		)
	case "git":
		appendComplexGitTargets(
			seg.Program, plainArgsToComplex(seg.Args), seg.EffectiveCwd, seg.CwdKnown, normCwd, knownWorktreeRoots, out,
		)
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
		resolved, ok := wire.ResolvePath(cwd, raw)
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
		if normRoot, ok := wire.NormalizeAbsolutePath(root); ok &&
			normRoot != resolved && wire.PathHasPrefix(normRoot, resolved) {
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
	normPath, ok := wire.NormalizeAbsolutePath(path)
	if !ok {
		return false
	}
	for _, root := range roots {
		if normRoot, ok := wire.NormalizeAbsolutePath(root); ok &&
			normRoot != normPath && wire.PathHasPrefix(normRoot, normPath) {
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
	norm, ok := wire.NormalizeAbsolutePath(prefix)
	if !ok || norm == "/" {
		return "", false
	}
	return norm, true
}

// WorktreeOutcome classifies recovery barrier scope: OutcomeMatched (single worktree),
// OutcomeNotAdmitted (outside tracked worktrees), or OutcomeProbe (ambiguous/mixed, fail-closed).
type WorktreeOutcome uint8

const (
	OutcomeMatched WorktreeOutcome = iota + 1
	OutcomeNotAdmitted
	OutcomeProbe
)

type WorktreeDecision struct {
	Outcome        WorktreeOutcome
	WorktreeRoot   string
	MatchedTargets bool
}

// ResolveActiveWorktreeForPath returns the deepest active worktree covering path, or ("", false) on no match or depth tie.
func ResolveActiveWorktreeForPath(path string, activeWorktreeRoots []string) (string, bool) {
	normPath, ok := wire.NormalizeAbsolutePath(path)
	if !ok {
		return "", false
	}
	var (
		bestRoot  string
		bestDepth int
		tied      bool
	)
	for _, root := range activeWorktreeRoots {
		normRoot, ok := wire.NormalizeAbsolutePath(root)
		if !ok || !wire.PathHasPrefix(normPath, normRoot) {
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

// ResolveShellChainWorktree resolves worktree scope for a shell chain; canonicalize may be nil (identity fallback).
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
	protectedPaths *[]wire.ProtectedPath,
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
		for _, target := range wire.ExtractPositionalArgs(seg.Args) {
			if resolved, ok := wire.ResolvePath(seg.EffectiveCwd, target); ok {
				*protectedPaths = append(*protectedPaths, wire.ProtectedPath{
					Path: resolved,
					Kind: wire.ProtectedTracked,
				})
			}
		}
	case "git":
		if len(seg.Args) >= 2 && seg.Args[0] == "worktree" && seg.Args[1] == "remove" {
			targets := wire.ExtractPositionalArgs(seg.Args[2:])
			if len(targets) == 1 {
				if resolved, ok := wire.ResolvePath(seg.EffectiveCwd, targets[0]); ok {
					if !slices.Contains(*knownWorktreeRoots, resolved) {
						*knownWorktreeRoots = append(*knownWorktreeRoots, resolved)
					}
				}
			}
		}
	}
}

func classifySegment(seg Segment, parent BashCommandInput) wire.DestructiveClassification {
	progName := baseName(seg.Program)
	fp := ChainFingerprint(seg.Program, seg.EffectiveCwd)
	if !seg.CwdKnown {
		if progName == "git" {
			return wire.UnknownClassification(fp, "unknown_cwd")
		}
		if progName == "rm" || progName == "unlink" || progName == "rmdir" {
			for _, target := range wire.ExtractPositionalArgs(seg.Args) {
				if !filepath.IsAbs(target) {
					return wire.UnknownClassification(fp, "unknown_cwd")
				}
			}
		}
	}
	res := ClassifyDestructiveCommand(DestructiveCommandInput{
		Program:            seg.Program,
		Args:               seg.Args,
		Cwd:                seg.EffectiveCwd,
		WorktreeRoot:       parent.WorktreeRoot,
		KnownWorktreeRoots: parent.KnownWorktreeRoots,
		ProtectedPaths:     parent.ProtectedPaths,
	})
	if res.DetectionStatus == wire.DetectionUnsupported &&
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
	protectedPaths []wire.ProtectedPath,
	fp string,
) wire.DestructiveClassification {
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
						return wire.UnsupportedClassification(fp, "unsupported_remove_options")
					}
				}
			default:
				return wire.UnsupportedClassification(fp, "unsupported_remove_options")
			}
		} else {
			rawTargets = append(rawTargets, arg)
		}
	}
	if !recursive {
		return wire.UnsupportedClassification(fp, "unsupported_remove_options")
	}
	if len(rawTargets) == 0 {
		return wire.UnsupportedClassification(fp, "missing_file_target")
	}

	var class wire.DestructiveClass
	matchedSet := make(map[string]struct{})
	for _, value := range rawTargets {
		if wire.HasDotOrParentSegment(value) {
			return wire.UnknownClassification(fp, "non_strict_file_target")
		}
		if wire.HasDynamicGlobOrVar(value) {
			return wire.UnknownClassification(fp, "dynamic_file_target")
		}
		target, ok := wire.ResolvePath(cwd, value)
		if !ok {
			return wire.UnknownClassification(fp, "dynamic_file_target")
		}
		if !wire.PathHasPrefix(target, worktreeRoot) {
			return wire.UnknownClassification(fp, "target_outside_worktree")
		}
		for _, known := range protectedPaths {
			knownNorm, ok := wire.NormalizeAbsolutePath(known.Path)
			if !ok {
				continue
			}
			if knownNorm == target || wire.PathHasPrefix(knownNorm, target) {
				candidate := wire.ProtectedKindToClass(known.Kind)
				if class != "" && class != candidate {
					return wire.UnknownClassification(fp, "mixed_destructive_classes")
				}
				class = candidate
				matchedSet[knownNorm] = struct{}{}
			}
		}
	}
	if class == "" {
		return wire.UnsupportedClassification(fp, "file_not_in_supported_recovery_set")
	}
	matchedPaths := make([]string, 0, len(matchedSet))
	for p := range matchedSet {
		matchedPaths = append(matchedPaths, p)
	}
	slices.Sort(matchedPaths)
	return wire.MatchedClassification(fp, class, worktreeRoot, matchedPaths, wire.ScopeStandard)
}

func MergeMatchedHits(fp string, hits []wire.DestructiveClassification) wire.DestructiveClassification {
	if len(hits) == 0 || hits[0].TargetWorktree == "" {
		return wire.UnknownClassification(fp, "ambiguous_worktree")
	}
	firstWT := hits[0].TargetWorktree
	for _, hit := range hits[1:] {
		if hit.TargetWorktree != firstWT {
			return wire.UnknownClassification(fp, "cross_worktree_ambiguity")
		}
	}

	var (
		scope       wire.UntrackedCaptureScope
		chosenClass wire.DestructiveClass
		pathSet     = make(map[string]struct{})
		fileClasses = make(map[uint8]struct{})
	)
	for _, hit := range hits {
		class := hit.DestructiveClass
		if class == "" {
			return wire.UnknownClassification(fp, "ambiguous_destructive_class")
		}
		var hitScope wire.UntrackedCaptureScope
		if class == wire.ClassGitWorktreeRemove {
			hitScope = wire.ScopeStandardAndIgnored
		} else if hit.UntrackedCaptureScope != "" {
			hitScope = hit.UntrackedCaptureScope
		} else {
			hitScope = wire.ScopeStandard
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
		return wire.UnknownClassification(fp, "mixed_destructive_classes")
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
		scope = wire.ScopeStandard
	}
	return wire.MatchedClassification(fp, chosenClass, firstWT, paths, scope)
}

func mergeUntrackedScope(a, b wire.UntrackedCaptureScope) wire.UntrackedCaptureScope {
	if a == wire.ScopeStandardAndIgnored || b == wire.ScopeStandardAndIgnored {
		return wire.ScopeStandardAndIgnored
	}
	if a != b {
		return wire.ScopeStandardAndIgnored
	}
	return a
}

func isFileRemoveClass(c wire.DestructiveClass) bool {
	switch c {
	case wire.ClassTrackedFileRemove, wire.ClassAttemptAnchorRemove, wire.ClassRegisteredArtifactRemove:
		return true
	default:
		return false
	}
}

func classRank(c wire.DestructiveClass) uint8 {
	switch c {
	case wire.ClassUnclassifiedToolMutation:
		return 0
	case wire.ClassTrackedFileRemove:
		return 1
	case wire.ClassRegisteredArtifactRemove:
		return 2
	case wire.ClassAttemptAnchorRemove:
		return 3
	case wire.ClassGitRestoreDiscard:
		return 4
	case wire.ClassGitSwitchDiscardChanges:
		return 5
	case wire.ClassGitCheckoutForce:
		return 6
	case wire.ClassGitClean:
		return 7
	case wire.ClassGitResetHard:
		return 8
	case wire.ClassGitWorktreeRemove:
		return 9
	default:
		return 0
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
		if next, ok := wire.NormalizeAbsolutePath(target); ok {
			*effectiveCwd = next
			*cwdKnown = true
		} else {
			*cwdKnown = false
		}
		return
	}
	if *cwdKnown {
		if next, ok := wire.NormalizeAbsolutePath(*effectiveCwd + "/" + target); ok {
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

func baseName(program string) string {
	if program == "" || strings.HasSuffix(program, "/") {
		return ""
	}
	return filepath.Base(program)
}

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

func PayloadFingerprint(payload string) string {
	h := sha256.New()
	h.Write([]byte("evertrace.pi_bash_untyped_payload.v1\x00"))
	h.Write([]byte(payload))
	return hex.EncodeToString(h.Sum(nil))
}
