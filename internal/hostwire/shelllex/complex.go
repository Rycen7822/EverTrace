package shelllex

import (
	"path/filepath"
	"slices"
	"strings"
	"unicode/utf8"

	"evertrace/internal/hostwire/codex"
)

type complexToken struct {
	text             string
	unquotedEq       bool
	hasUnquotedTilde bool
	hasDynamicGlob   bool
	hasDynamicVar    bool
}

type complexSubcmd struct {
	tokens       []complexToken
	outRedirects []complexToken
}

type unwrapResult struct {
	inner       []complexToken
	cwdMutating bool
	sawXargs    bool
	chdirArgs   []complexToken
}

func lexTokensToComplex(tokens []lexToken) []complexToken {
	out := make([]complexToken, len(tokens))
	for i, t := range tokens {
		out[i] = complexToken{
			text:             t.text,
			unquotedEq:       t.unquotedEq,
			hasUnquotedTilde: t.hasUnquotedTilde,
		}
	}
	return out
}

func isCwdMutatingCommand(tokens []lexToken) bool {
	return unwrapCommandWrappers(lexTokensToComplex(tokens)).cwdMutating
}

func hasComplexCwdMutatingSubcmd(rawText string) bool {
	for _, sub := range scanComplexSubcommands(rawText, 0) {
		if len(sub.tokens) == 0 {
			continue
		}
		if unwrapCommandWrappers(sub.tokens).cwdMutating {
			return true
		}
	}
	return false
}

func checkGitEnvAssignment(tok complexToken, cwdMut *bool, chdir *[]complexToken) {
	name, val, ok := strings.Cut(tok.text, "=")
	if !ok || val == "" {
		return
	}
	switch name {
	case "GIT_WORK_TREE":
		*cwdMut = true
		*chdir = append(*chdir, derivedOptArgToken(tok, val))
	case "GIT_DIR", "GIT_COMMON_DIR":
		*cwdMut = true
		gd := strings.TrimRight(val, "/")
		if dir := filepath.Dir(gd); dir != "" && dir != "." {
			*chdir = append(*chdir, derivedOptArgToken(tok, dir))
		}
		*chdir = append(*chdir, derivedOptArgToken(tok, val))
	}
}

func unwrapCommandWrappers(tokens []complexToken) unwrapResult {
	var res unwrapResult
	cur := tokens
	for len(cur) > 0 {
		for len(cur) > 0 && isEnvAssignment(cur[0].text, cur[0].unquotedEq) {
			checkGitEnvAssignment(cur[0], &res.cwdMutating, &res.chdirArgs)
			cur = cur[1:]
		}
		if len(cur) == 0 {
			break
		}
		word := cur[0].text
		switch word {
		case "!":
			cur = cur[1:]
			continue
		case "cd", "pushd", "popd", "eval", "source", ".":
			res.cwdMutating = true
			res.inner = cur
			return res
		case "command", "builtin":
			cur = skipSimpleWrapperOpts(cur[1:])
			continue
		case "exec":
			cur = skipExecOpts(cur[1:])
			continue
		}
		switch baseName(word) {
		case "env":
			var cwdMut bool
			var chdir []complexToken
			cur, cwdMut, chdir = peelEnvWrapper(cur[1:])
			if cwdMut {
				res.cwdMutating = true
			}
			res.chdirArgs = append(res.chdirArgs, chdir...)
			continue
		case "sudo":
			var cwdMut bool
			var chdir []complexToken
			cur, cwdMut, chdir = peelSudoWrapper(cur[1:])
			if cwdMut {
				res.cwdMutating = true
			}
			res.chdirArgs = append(res.chdirArgs, chdir...)
			continue
		case "nice":
			cur = skipNiceOpts(cur[1:])
			continue
		case "timeout":
			cur = skipTimeoutOpts(cur[1:])
			continue
		case "nohup":
			cur = skipNohupOpts(cur[1:])
			continue
		case "stdbuf":
			cur = skipStdbufOpts(cur[1:])
			continue
		case "ionice":
			cur = skipIoniceOpts(cur[1:])
			continue
		case "time":
			cur = skipTimeOpts(cur[1:])
			continue
		case "xargs":
			res.sawXargs = true
			cur = skipXargsOpts(cur[1:])
			continue
		default:
			res.inner = cur
			return res
		}
	}
	return res
}

func skipSimpleWrapperOpts(args []complexToken) []complexToken {
	i := 0
	for i < len(args) {
		a := args[i].text
		if a == "--" {
			return args[i+1:]
		}
		if strings.HasPrefix(a, "-") && len(a) > 1 {
			i++
			continue
		}
		break
	}
	return args[i:]
}

func skipExecOpts(args []complexToken) []complexToken {
	i := 0
	for i < len(args) {
		a := args[i].text
		if a == "--" {
			return args[i+1:]
		}
		if !strings.HasPrefix(a, "-") || a == "-" {
			break
		}
		nextI := i + 1
		if !strings.HasPrefix(a, "--") {
			for j := 1; j < len(a); j++ {
				if a[j] == 'a' {
					if j == len(a)-1 && nextI < len(args) {
						nextI++
					}
					break
				}
			}
		}
		i = nextI
	}
	return args[i:]
}

func derivedOptArgToken(src complexToken, val string) complexToken {
	return complexToken{
		text:             val,
		hasUnquotedTilde: strings.HasPrefix(val, "~"),
		hasDynamicGlob:   src.hasDynamicGlob && hasGlobMeta(val),
		hasDynamicVar:    src.hasDynamicVar,
	}
}

func peelEnvWrapper(args []complexToken) ([]complexToken, bool, []complexToken) {
	cwdMut := false
	var chdir []complexToken
	i := 0
	for i < len(args) {
		a := args[i].text
		if a == "--" {
			i++
			break
		}
		if a == "-" {
			i++
			continue
		}
		if !strings.HasPrefix(a, "-") {
			if isEnvAssignment(a, args[i].unquotedEq) {
				checkGitEnvAssignment(args[i], &cwdMut, &chdir)
				i++
				continue
			}
			break
		}
		switch {
		case a == "--chdir":
			cwdMut = true
			if i+1 < len(args) {
				i++
				if args[i].text != "" {
					chdir = append(chdir, args[i])
				}
			}
			i++
		case strings.HasPrefix(a, "--chdir="):
			cwdMut = true
			if dir := strings.TrimPrefix(a, "--chdir="); dir != "" {
				chdir = append(chdir, derivedOptArgToken(args[i], dir))
			}
			i++
		case a == "--split-string":
			cwdMut = true
			if i+1 < len(args) {
				i++
				chdir = append(chdir, scanEnvSplitStringChdir(args[i].text)...)
			}
			i++
		case strings.HasPrefix(a, "--split-string="):
			cwdMut = true
			raw := strings.TrimPrefix(a, "--split-string=")
			chdir = append(chdir, scanEnvSplitStringChdir(raw)...)
			i++
		case a == "--unset" || a == "--argv0":
			i++
			if i < len(args) {
				i++
			}
		case strings.HasPrefix(a, "--"):
			i++
		default:
			nextI := i + 1
			for j := 1; j < len(a); j++ {
				switch a[j] {
				case 'C':
					cwdMut = true
					if j+1 < len(a) {
						chdir = append(chdir, derivedOptArgToken(args[i], a[j+1:]))
					} else if nextI < len(args) {
						if args[nextI].text != "" {
							chdir = append(chdir, args[nextI])
						}
						nextI++
					}
					j = len(a)
				case 'S':
					cwdMut = true
					if j+1 < len(a) {
						chdir = append(chdir, scanEnvSplitStringChdir(a[j+1:])...)
					} else if nextI < len(args) {
						chdir = append(chdir, scanEnvSplitStringChdir(args[nextI].text)...)
						nextI++
					}
					j = len(a)
				case 'u', 'a':
					if j == len(a)-1 && nextI < len(args) {
						nextI++
					}
					j = len(a)
				}
			}
			i = nextI
		}
	}
	return args[i:], cwdMut, chdir
}

func scanEnvSplitStringChdir(splitStr string) []complexToken {
	if strings.TrimSpace(splitStr) == "" {
		return nil
	}
	subs := scanComplexSubcommands(splitStr, 1)
	if len(subs) == 0 || len(subs[0].tokens) == 0 {
		return nil
	}
	_, _, chdir := peelEnvWrapper(subs[0].tokens)
	return chdir
}

func peelSudoWrapper(args []complexToken) ([]complexToken, bool, []complexToken) {
	cwdMut := false
	var chdir []complexToken
	i := 0
	for i < len(args) {
		a := args[i].text
		if a == "--" {
			i++
			break
		}
		if !strings.HasPrefix(a, "-") || a == "-" {
			if isEnvAssignment(a, args[i].unquotedEq) {
				checkGitEnvAssignment(args[i], &cwdMut, &chdir)
				i++
				continue
			}
			break
		}
		switch {
		case a == "--chdir" || a == "--chroot":
			cwdMut = true
			if i+1 < len(args) {
				i++
				if args[i].text != "" {
					chdir = append(chdir, args[i])
				}
			}
			i++
		case strings.HasPrefix(a, "--chdir="):
			cwdMut = true
			if dir := strings.TrimPrefix(a, "--chdir="); dir != "" {
				chdir = append(chdir, derivedOptArgToken(args[i], dir))
			}
			i++
		case strings.HasPrefix(a, "--chroot="):
			cwdMut = true
			if dir := strings.TrimPrefix(a, "--chroot="); dir != "" {
				chdir = append(chdir, derivedOptArgToken(args[i], dir))
			}
			i++
		case a == "--login":
			cwdMut = true
			i++
		case a == "--user" || a == "--group" || a == "--close-from" ||
			a == "--host" || a == "--prompt" || a == "--role" ||
			a == "--type" || a == "--command-timeout" || a == "--other-user" ||
			a == "--login-class" || a == "--auth-type":
			i++
			if i < len(args) {
				i++
			}
		case strings.HasPrefix(a, "--"):
			i++
		default:
			nextI := i + 1
			for j := 1; j < len(a); j++ {
				switch a[j] {
				case 'D', 'R':
					cwdMut = true
					if j+1 < len(a) {
						chdir = append(chdir, derivedOptArgToken(args[i], a[j+1:]))
					} else if nextI < len(args) {
						if args[nextI].text != "" {
							chdir = append(chdir, args[nextI])
						}
						nextI++
					}
					j = len(a)
				case 'i':
					cwdMut = true
				case 'u', 'g', 'C', 'h', 'p', 'r', 't', 'T', 'U', 'c', 'a':
					if j == len(a)-1 && nextI < len(args) {
						nextI++
					}
					j = len(a)
				}
			}
			i = nextI
		}
	}
	return args[i:], cwdMut, chdir
}

func skipNiceOpts(args []complexToken) []complexToken {
	i := 0
	for i < len(args) {
		a := args[i].text
		if a == "--" {
			return args[i+1:]
		}
		if a == "-n" || a == "--adjustment" {
			i++
			if i < len(args) {
				i++
			}
			continue
		}
		if strings.HasPrefix(a, "--adjustment=") || (strings.HasPrefix(a, "-n") && len(a) > 2) {
			i++
			continue
		}
		if isNiceNumericFlag(a) {
			i++
			continue
		}
		break
	}
	return args[i:]
}

func isNiceNumericFlag(a string) bool {
	if len(a) < 2 || (a[0] != '-' && a[0] != '+') {
		return false
	}
	start := 1
	if a[0] == '-' && len(a) >= 3 && a[1] == '-' {
		start = 2
	}
	for k := start; k < len(a); k++ {
		if a[k] < '0' || a[k] > '9' {
			return false
		}
	}
	return true
}

func skipTimeoutOpts(args []complexToken) []complexToken {
	i := 0
	for i < len(args) {
		a := args[i].text
		if a == "--" {
			i++
			break
		}
		if !strings.HasPrefix(a, "-") || a == "-" {
			break
		}
		switch {
		case a == "--kill-after" || a == "--signal":
			i++
			if i < len(args) {
				i++
			}
		case strings.HasPrefix(a, "--"):
			i++
		default:
			nextI := i + 1
			for j := 1; j < len(a); j++ {
				if a[j] == 'k' || a[j] == 's' {
					if j == len(a)-1 && nextI < len(args) {
						nextI++
					}
					break
				}
			}
			i = nextI
		}
	}
	if i < len(args) {
		// Skip required DURATION operand.
		i++
	}
	return args[i:]
}

func skipNohupOpts(args []complexToken) []complexToken {
	if len(args) > 0 && args[0].text == "--" {
		return args[1:]
	}
	return args
}

func skipStdbufOpts(args []complexToken) []complexToken {
	i := 0
	for i < len(args) {
		a := args[i].text
		if a == "--" {
			return args[i+1:]
		}
		if !strings.HasPrefix(a, "-") || a == "-" {
			break
		}
		switch {
		case a == "--input" || a == "--output" || a == "--error":
			i++
			if i < len(args) {
				i++
			}
		case strings.HasPrefix(a, "--"):
			i++
		default:
			nextI := i + 1
			for j := 1; j < len(a); j++ {
				if a[j] == 'i' || a[j] == 'o' || a[j] == 'e' {
					if j == len(a)-1 && nextI < len(args) {
						nextI++
					}
					break
				}
			}
			i = nextI
		}
	}
	return args[i:]
}

func skipIoniceOpts(args []complexToken) []complexToken {
	i := 0
	for i < len(args) {
		a := args[i].text
		if a == "--" {
			return args[i+1:]
		}
		if !strings.HasPrefix(a, "-") || a == "-" {
			break
		}
		switch {
		case a == "--class" || a == "--classdata" || a == "--pid" || a == "--pgid" || a == "--uid":
			i++
			if i < len(args) {
				i++
			}
		case strings.HasPrefix(a, "--"):
			i++
		default:
			nextI := i + 1
			for j := 1; j < len(a); j++ {
				switch a[j] {
				case 'c', 'n', 'p', 'P', 'u':
					if j == len(a)-1 && nextI < len(args) {
						nextI++
					}
					j = len(a)
				}
			}
			i = nextI
		}
	}
	return args[i:]
}

func skipTimeOpts(args []complexToken) []complexToken {
	i := 0
	for i < len(args) {
		a := args[i].text
		if a == "--" {
			return args[i+1:]
		}
		if !strings.HasPrefix(a, "-") || a == "-" {
			break
		}
		switch {
		case a == "--format" || a == "--output":
			i++
			if i < len(args) {
				i++
			}
		case strings.HasPrefix(a, "--"):
			i++
		default:
			nextI := i + 1
			for j := 1; j < len(a); j++ {
				if a[j] == 'f' || a[j] == 'o' {
					if j == len(a)-1 && nextI < len(args) {
						nextI++
					}
					break
				}
			}
			i = nextI
		}
	}
	return args[i:]
}

func skipXargsOpts(args []complexToken) []complexToken {
	i := 0
	for i < len(args) {
		a := args[i].text
		if a == "--" {
			return args[i+1:]
		}
		if !strings.HasPrefix(a, "-") || a == "-" {
			break
		}
		switch {
		case a == "--arg-file" || a == "--delimiter" || a == "--eof" ||
			a == "--replace" || a == "--max-lines" || a == "--max-args" ||
			a == "--max-procs" || a == "--max-chars" || a == "--process-slot-var":
			i++
			if i < len(args) {
				i++
			}
		case strings.HasPrefix(a, "--"):
			i++
		default:
			nextI := i + 1
			for j := 1; j < len(a); j++ {
				switch a[j] {
				case 'a', 'd', 'E', 'I', 'L', 'n', 'P', 's':
					if j == len(a)-1 && nextI < len(args) {
						nextI++
					}
					j = len(a)
				case 'e', 'i', 'l':
					j = len(a)
				}
			}
			i = nextI
		}
	}
	return args[i:]
}

const (
	redirNone uint8 = iota
	redirOut
	redirIn
)

func scanComplexSubcommands(rawText string, depth int) []complexSubcmd {
	if depth > 4 || strings.TrimSpace(rawText) == "" {
		return nil
	}
	var (
		subcmds          []complexSubcmd
		nested           []complexSubcmd
		curTokens        []complexToken
		curOutRedirs     []complexToken
		cur              strings.Builder
		inToken          bool
		unquotedEq       bool
		hasUnquotedTilde bool
		hasDynamicGlob   bool
		hasDynamicVar    bool
		pendingRedir     uint8
	)

	flushTok := func() {
		if !inToken {
			return
		}
		tok := complexToken{
			text:             cur.String(),
			unquotedEq:       unquotedEq,
			hasUnquotedTilde: hasUnquotedTilde,
			hasDynamicGlob:   hasDynamicGlob,
			hasDynamicVar:    hasDynamicVar,
		}
		cur.Reset()
		inToken = false
		unquotedEq = false
		hasUnquotedTilde = false
		hasDynamicGlob = false
		hasDynamicVar = false
		switch pendingRedir {
		case redirOut:
			curOutRedirs = append(curOutRedirs, tok)
			pendingRedir = redirNone
		case redirIn:
			pendingRedir = redirNone
		default:
			curTokens = append(curTokens, tok)
		}
	}

	flushSubcmd := func() {
		flushTok()
		pendingRedir = redirNone
		if len(curTokens) > 0 || len(curOutRedirs) > 0 {
			subcmds = append(subcmds, complexSubcmd{
				tokens:       curTokens,
				outRedirects: curOutRedirs,
			})
			curTokens = nil
			curOutRedirs = nil
		}
	}

	dropFdPrefixOrFlush := func() {
		if inToken && !unquotedEq && !hasUnquotedTilde && !hasDynamicGlob && !hasDynamicVar &&
			isAllASCIIUnsignedDigits(cur.String()) {
			cur.Reset()
			inToken = false
			return
		}
		flushTok()
	}

	i := 0
	for i < len(rawText) {
		ch, size := utf8.DecodeRuneInString(rawText[i:])
		switch ch {
		case ' ', '\t':
			flushTok()
			i += size
		case '\n', '\r', ';', '(', ')':
			flushSubcmd()
			i += size
		case '|':
			flushSubcmd()
			if i+1 < len(rawText) && (rawText[i+1] == '|' || rawText[i+1] == '&') {
				i += 2
			} else {
				i++
			}
		case '&':
			if i+1 < len(rawText) && rawText[i+1] == '>' {
				flushTok()
				i += 2
				if i < len(rawText) && rawText[i] == '>' {
					i++
				}
				pendingRedir = redirOut
				continue
			}
			flushSubcmd()
			if i+1 < len(rawText) && rawText[i+1] == '&' {
				i += 2
			} else {
				i++
			}
		case '>':
			if i+1 < len(rawText) && rawText[i+1] == '(' {
				flushTok()
				end, ok := findBalancedParen(rawText, i+2)
				nested = append(nested, scanComplexSubcommands(rawText[i+2:end], depth+1)...)
				if ok {
					i = end + 1
				} else {
					i = len(rawText)
				}
				continue
			}
			dropFdPrefixOrFlush()
			i++
			if i < len(rawText) && (rawText[i] == '>' || rawText[i] == '|') {
				i++
			}
			if i < len(rawText) && rawText[i] == '&' {
				i++
				if i < len(rawText) && ((rawText[i] >= '0' && rawText[i] <= '9') || rawText[i] == '-') {
					if rawText[i] == '-' {
						i++
					} else {
						for i < len(rawText) && rawText[i] >= '0' && rawText[i] <= '9' {
							i++
						}
					}
				} else {
					pendingRedir = redirOut
				}
			} else {
				pendingRedir = redirOut
			}
		case '<':
			if i+1 < len(rawText) && rawText[i+1] == '(' {
				flushTok()
				end, ok := findBalancedParen(rawText, i+2)
				nested = append(nested, scanComplexSubcommands(rawText[i+2:end], depth+1)...)
				if ok {
					i = end + 1
				} else {
					i = len(rawText)
				}
				continue
			}
			dropFdPrefixOrFlush()
			if i+1 < len(rawText) && rawText[i+1] == '>' {
				i += 2
				pendingRedir = redirOut
				continue
			}
			if i+1 < len(rawText) && rawText[i+1] == '&' {
				i += 2
				if i < len(rawText) && rawText[i] == '-' {
					i++
				} else {
					for i < len(rawText) && rawText[i] >= '0' && rawText[i] <= '9' {
						i++
					}
				}
				continue
			}
			i++
			if i < len(rawText) && rawText[i] == '<' {
				i++
				if i < len(rawText) && (rawText[i] == '<' || rawText[i] == '-') {
					i++
				}
			}
			pendingRedir = redirIn
		case '{', '}':
			if !inToken && isBraceKeywordBoundary(rawText, i+1) {
				flushSubcmd()
				i++
				continue
			}
			inToken = true
			hasDynamicGlob = true
			cur.WriteRune(ch)
			i++
		case '*', '?', '[', ']':
			inToken = true
			hasDynamicGlob = true
			cur.WriteRune(ch)
			i++
		case '$':
			inToken = true
			hasDynamicVar = true
			cur.WriteByte('$')
			if i+1 < len(rawText) && rawText[i+1] == '(' {
				end, ok := findBalancedParen(rawText, i+2)
				if !(i+2 < len(rawText) && rawText[i+2] == '(') {
					nested = append(nested, scanComplexSubcommands(rawText[i+2:end], depth+1)...)
				}
				if ok {
					i = end + 1
				} else {
					i = len(rawText)
				}
				continue
			}
			i++
		case '`':
			inToken = true
			hasDynamicVar = true
			cur.WriteByte('`')
			end, ok := findClosingBacktick(rawText, i+1)
			nested = append(nested, scanComplexSubcommands(rawText[i+1:end], depth+1)...)
			if ok {
				i = end + 1
			} else {
				i = len(rawText)
			}
		case '#':
			if !inToken {
				for i < len(rawText) && rawText[i] != '\n' && rawText[i] != '\r' {
					i++
				}
				continue
			}
			cur.WriteRune(ch)
			i += size
		case '\\':
			i++
			if i >= len(rawText) {
				break
			}
			next, nSize := utf8.DecodeRuneInString(rawText[i:])
			i += nSize
			if next == '\n' || next == '\r' {
				continue
			}
			inToken = true
			cur.WriteRune(next)
		case '\'':
			inToken = true
			i++
			for i < len(rawText) {
				qch, qSize := utf8.DecodeRuneInString(rawText[i:])
				i += qSize
				if qch == '\'' {
					break
				}
				cur.WriteRune(qch)
			}
		case '"':
			inToken = true
			i++
			closed := false
			for i < len(rawText) && !closed {
				qch, qSize := utf8.DecodeRuneInString(rawText[i:])
				i += qSize
				switch qch {
				case '"':
					closed = true
				case '$':
					hasDynamicVar = true
					cur.WriteByte('$')
					if i < len(rawText) && rawText[i] == '(' {
						end, ok := findBalancedParen(rawText, i+1)
						if !(i+1 < len(rawText) && rawText[i+1] == '(') {
							nested = append(nested, scanComplexSubcommands(rawText[i+1:end], depth+1)...)
						}
						if ok {
							i = end + 1
						} else {
							i = len(rawText)
						}
					}
				case '`':
					hasDynamicVar = true
					cur.WriteByte('`')
					end, ok := findClosingBacktick(rawText, i)
					nested = append(nested, scanComplexSubcommands(rawText[i:end], depth+1)...)
					if ok {
						i = end + 1
					} else {
						i = len(rawText)
					}
				case '\\':
					if i >= len(rawText) {
						closed = true
						break
					}
					esc, eSize := utf8.DecodeRuneInString(rawText[i:])
					i += eSize
					switch esc {
					case '"', '\\', '$', '`':
						cur.WriteRune(esc)
					case '\n', '\r':
					default:
						cur.WriteByte('\\')
						cur.WriteRune(esc)
					}
				default:
					cur.WriteRune(qch)
				}
			}
		default:
			if !inToken && ch == '~' {
				hasUnquotedTilde = true
			}
			if ch == '=' {
				unquotedEq = true
			}
			inToken = true
			cur.WriteRune(ch)
			i += size
		}
	}

	flushSubcmd()
	return append(subcmds, nested...)
}

func isAllASCIIUnsignedDigits(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

func isBraceKeywordBoundary(s string, nextIdx int) bool {
	if nextIdx >= len(s) {
		return true
	}
	switch s[nextIdx] {
	case ' ', '\t', '\n', '\r', ';', '|', '&', ')':
		return true
	default:
		return false
	}
}

func findBalancedParen(s string, start int) (int, bool) {
	depth := 1
	inSingle := false
	inDouble := false
	for i := start; i < len(s); i++ {
		ch := s[i]
		if inSingle {
			if ch == '\'' {
				inSingle = false
			}
			continue
		}
		if ch == '\\' {
			i++
			continue
		}
		if inDouble {
			if ch == '"' {
				inDouble = false
			}
			continue
		}
		switch ch {
		case '\'':
			inSingle = true
		case '"':
			inDouble = true
		case '(':
			depth++
		case ')':
			depth--
			if depth == 0 {
				return i, true
			}
		}
	}
	return len(s), false
}

func findClosingBacktick(s string, start int) (int, bool) {
	for i := start; i < len(s); i++ {
		if s[i] == '\\' {
			i++
			continue
		}
		if s[i] == '`' {
			return i, true
		}
	}
	return len(s), false
}

func hasGlobMeta(s string) bool {
	return strings.IndexAny(s, "*?[]{}") >= 0
}

func hasUnsafeBraceExpansion(raw string) bool {
	i := 0
	for i < len(raw) {
		idx := strings.IndexByte(raw[i:], '{')
		if idx < 0 {
			return false
		}
		braceStart := i + idx
		depth := 0
		closed := false
		for j := braceStart; j < len(raw); j++ {
			switch raw[j] {
			case '{':
				depth++
			case '}':
				depth--
				if depth == 0 {
					inner := raw[braceStart+1 : j]
					if strings.Contains(inner, "/") || strings.Contains(inner, "..") {
						return true
					}
					i = j + 1
					closed = true
				}
			}
			if closed {
				break
			}
		}
		if !closed {
			tail := raw[braceStart+1:]
			return strings.Contains(tail, "/") || strings.Contains(tail, "..")
		}
	}
	return false
}

func stripGlobTail(raw string) string {
	parts := strings.Split(raw, "/")
	for k, p := range parts {
		if hasGlobMeta(p) {
			if k == 0 {
				return "."
			}
			prefix := strings.Join(parts[:k], "/")
			if prefix == "" && strings.HasPrefix(raw, "/") {
				return "/"
			}
			return prefix
		}
	}
	return raw
}

func appendComplexPathTarget(
	cwd string,
	cwdKnown bool,
	tok complexToken,
	knownWorktreeRoots []string,
	allowAncestorMatch bool,
	out *ShellChainTargets,
) bool {
	if tok.text == "" {
		return false
	}
	if tok.hasDynamicVar || tok.hasUnquotedTilde {
		out.HasUnknownCwd = true
		return false
	}
	raw := tok.text
	isGlob := tok.hasDynamicGlob
	if isGlob {
		if hasUnsafeBraceExpansion(raw) {
			out.HasUnknownCwd = true
			return false
		}
		raw = stripGlobTail(raw)
	}
	if !cwdKnown && !strings.HasPrefix(raw, "/") {
		out.HasUnknownCwd = true
		return false
	}
	resolved, ok := codex.ResolvePath(cwd, raw)
	if !ok {
		out.HasUnknownCwd = true
		return false
	}
	if resolved == "/" {
		out.HasUnknownCwd = true
		return false
	}
	out.Targets = append(out.Targets, resolved)
	if allowAncestorMatch || isGlob {
		appendAncestorWorktrees(resolved, knownWorktreeRoots, out)
	}
	if parent, ok := parentBeforeDotDot(cwd, raw); ok && parent != resolved {
		out.Targets = append(out.Targets, parent)
		if allowAncestorMatch || isGlob {
			appendAncestorWorktrees(parent, knownWorktreeRoots, out)
		}
	}
	return true
}

func appendComplexSegmentTargets(
	seg Segment,
	normCwd string,
	knownWorktreeRoots []string,
	depth int,
	out *ShellChainTargets,
) {
	if !seg.CwdKnown {
		out.HasUnknownCwd = true
	}
	baseCwd := seg.EffectiveCwd
	baseCwdKnown := seg.CwdKnown
	if !baseCwdKnown && seg.preCwdKnown {
		baseCwd = seg.preCwd
		baseCwdKnown = true
	}
	if strings.TrimSpace(seg.RawText) == "" {
		if seg.CwdKnown && seg.EffectiveCwd != "" {
			out.Targets = append(out.Targets, seg.EffectiveCwd)
		}
		return
	}

	beforeTargets := len(out.Targets)
	beforeUnknown := out.HasUnknownCwd
	subcmds := scanComplexSubcommands(seg.RawText, 0)
	for _, sub := range subcmds {
		for _, redir := range sub.outRedirects {
			if redir.text == "" || redir.text == "/dev/null" || redir.text == "-" {
				continue
			}
			appendComplexPathTarget(seg.EffectiveCwd, seg.CwdKnown, redir, knownWorktreeRoots, false, out)
		}
		if len(sub.tokens) == 0 {
			continue
		}
		unwrap := unwrapCommandWrappers(sub.tokens)
		if unwrap.cwdMutating {
			out.HasUnknownCwd = true
			for _, dirTok := range unwrap.chdirArgs {
				appendComplexPathTarget(baseCwd, baseCwdKnown, dirTok, knownWorktreeRoots, false, out)
			}
		}
		if len(unwrap.inner) == 0 {
			continue
		}
		cmdCwd := seg.EffectiveCwd
		cmdCwdKnown := seg.CwdKnown && !unwrap.cwdMutating
		appendComplexInnerCommandTargets(
			unwrap.inner,
			unwrap.sawXargs,
			cmdCwd,
			cmdCwdKnown,
			normCwd,
			knownWorktreeRoots,
			depth,
			out,
		)
	}

	if len(out.Targets) == beforeTargets && out.HasUnknownCwd == beforeUnknown {
		if seg.CwdKnown && seg.EffectiveCwd != "" {
			out.Targets = append(out.Targets, seg.EffectiveCwd)
		} else {
			out.HasUnknownCwd = true
		}
	}
}

func appendComplexInnerCommandTargets(
	tokens []complexToken,
	sawXargs bool,
	cmdCwd string,
	cmdCwdKnown bool,
	normCwd string,
	knownWorktreeRoots []string,
	depth int,
	out *ShellChainTargets,
) {
	progTok := tokens[0]
	if progTok.hasDynamicVar || progTok.hasDynamicGlob || progTok.hasUnquotedTilde {
		out.HasUnknownCwd = true
		return
	}
	progName := baseName(progTok.text)
	args := tokens[1:]

	switch progName {
	case "cd", "pushd", "popd", "eval", "source", ".":
		out.HasUnknownCwd = true
	case "sh", "bash", "zsh", "dash", "ksh", "fish", "cmd", "powershell":
		out.HasUnknownCwd = true
		appendShellInterpreterScriptTargets(args, cmdCwd, cmdCwdKnown, knownWorktreeRoots, depth, out)
	case "rm", "unlink", "rmdir":
		if sawXargs {
			out.HasUnknownCwd = true
		}
		appendComplexRemoveTargets(args, cmdCwd, cmdCwdKnown, knownWorktreeRoots, out)
	case "mv", "cp":
		if sawXargs {
			out.HasUnknownCwd = true
		}
		appendComplexMoveOrCopyTargets(args, progName == "mv", cmdCwd, cmdCwdKnown, knownWorktreeRoots, out)
	case "truncate", "shred":
		if sawXargs {
			out.HasUnknownCwd = true
		}
		appendComplexPositionalTargets(args, cmdCwd, cmdCwdKnown, knownWorktreeRoots, out)
	case "dd":
		appendComplexDDTargets(args, cmdCwd, cmdCwdKnown, knownWorktreeRoots, out)
	case "tee":
		appendComplexTeeTargets(args, cmdCwd, cmdCwdKnown, knownWorktreeRoots, out)
	case "find":
		appendComplexFindTargets(args, cmdCwd, cmdCwdKnown, knownWorktreeRoots, out)
	case "sed":
		appendComplexSedTargets(args, cmdCwd, cmdCwdKnown, knownWorktreeRoots, out)
	case "git":
		if sawXargs {
			out.HasUnknownCwd = true
		}
		appendComplexGitTargets(progTok.text, args, cmdCwd, cmdCwdKnown, normCwd, knownWorktreeRoots, out)
	}
}

func appendShellInterpreterScriptTargets(
	args []complexToken,
	cmdCwd string,
	cmdCwdKnown bool,
	knownWorktreeRoots []string,
	depth int,
	out *ShellChainTargets,
) {
	if depth >= 4 {
		return
	}
	for i := 0; i < len(args); i++ {
		a := args[i].text
		if a == "--" {
			break
		}
		if !strings.HasPrefix(a, "-") || a == "-" {
			break
		}
		isCFlag := a == "-c" || (!strings.HasPrefix(a, "--") && strings.ContainsRune(a[1:], 'c'))
		if isCFlag && i+1 < len(args) {
			if cmdCwdKnown && cmdCwd != "" {
				nested := extractShellChainTargetsDepth(args[i+1].text, cmdCwd, knownWorktreeRoots, depth+1)
				out.Targets = append(out.Targets, nested.Targets...)
				out.ancestorTargets = append(out.ancestorTargets, nested.ancestorTargets...)
			}
			return
		}
	}
}

func appendComplexRemoveTargets(
	args []complexToken,
	cmdCwd string,
	cmdCwdKnown bool,
	knownWorktreeRoots []string,
	out *ShellChainTargets,
) {
	endOfOpts := false
	recursive := false
	extractedAny := false
	for _, tok := range args {
		if !endOfOpts && tok.text == "--" {
			endOfOpts = true
			continue
		}
		if !endOfOpts && strings.HasPrefix(tok.text, "-") && tok.text != "-" {
			if tok.hasDynamicVar {
				out.HasUnknownCwd = true
			}
			if tok.text == "--recursive" ||
				(!strings.HasPrefix(tok.text, "--") && strings.ContainsAny(tok.text[1:], "rR")) {
				recursive = true
			}
			continue
		}
		if appendComplexPathTarget(cmdCwd, cmdCwdKnown, tok, knownWorktreeRoots, recursive, out) {
			extractedAny = true
		}
	}
	if !extractedAny && !out.HasUnknownCwd {
		if cmdCwdKnown && cmdCwd != "" {
			out.Targets = append(out.Targets, cmdCwd)
		} else {
			out.HasUnknownCwd = true
		}
	}
}

func appendComplexMoveOrCopyTargets(
	args []complexToken,
	isMove bool,
	cmdCwd string,
	cmdCwdKnown bool,
	knownWorktreeRoots []string,
	out *ShellChainTargets,
) {
	allowAncestor := isMove
	if !isMove {
		allowAncestor = isRecursiveCopyTokens(args)
	}
	endOfOpts := false
	for i := 0; i < len(args); i++ {
		tok := args[i]
		a := tok.text
		if !endOfOpts && a == "--" {
			endOfOpts = true
			continue
		}
		if !endOfOpts && strings.HasPrefix(a, "-") && a != "-" {
			if tok.hasDynamicVar {
				out.HasUnknownCwd = true
			}
			switch {
			case a == "--target-directory":
				if i+1 < len(args) {
					i++
					appendComplexPathTarget(cmdCwd, cmdCwdKnown, args[i], knownWorktreeRoots, allowAncestor, out)
				}
			case strings.HasPrefix(a, "--target-directory="):
				if dir := strings.TrimPrefix(a, "--target-directory="); dir != "" {
					appendComplexPathTarget(
						cmdCwd, cmdCwdKnown, derivedOptArgToken(tok, dir), knownWorktreeRoots, allowAncestor, out,
					)
				}
			case a == "--suffix":
				i++
			case !strings.HasPrefix(a, "--"):
				for j := 1; j < len(a); j++ {
					switch a[j] {
					case 't':
						if j+1 < len(a) {
							appendComplexPathTarget(
								cmdCwd, cmdCwdKnown, derivedOptArgToken(tok, a[j+1:]),
								knownWorktreeRoots, allowAncestor, out,
							)
						} else if i+1 < len(args) {
							i++
							appendComplexPathTarget(
								cmdCwd, cmdCwdKnown, args[i], knownWorktreeRoots, allowAncestor, out,
							)
						}
						j = len(a)
					case 'S':
						if j+1 == len(a) && i+1 < len(args) {
							i++
						}
						j = len(a)
					}
				}
			}
			continue
		}
		if !isMove && a == "/dev/null" {
			continue
		}
		appendComplexPathTarget(cmdCwd, cmdCwdKnown, tok, knownWorktreeRoots, allowAncestor, out)
	}
}

func isRecursiveCopyTokens(args []complexToken) bool {
	for i := 0; i < len(args); i++ {
		a := args[i].text
		if a == "--" {
			return false
		}
		if !strings.HasPrefix(a, "-") || a == "-" {
			continue
		}
		if a == "--recursive" || a == "--archive" {
			return true
		}
		if a == "--target-directory" || a == "--suffix" {
			i++
			continue
		}
		if strings.HasPrefix(a, "--") {
			continue
		}
		for j := 1; j < len(a); j++ {
			switch a[j] {
			case 'r', 'R', 'a':
				return true
			case 't', 'S':
				if j+1 == len(a) {
					i++
				}
				j = len(a)
			}
		}
	}
	return false
}

func appendComplexDDTargets(
	args []complexToken,
	cmdCwd string,
	cmdCwdKnown bool,
	knownWorktreeRoots []string,
	out *ShellChainTargets,
) {
	for _, tok := range args {
		if strings.HasPrefix(tok.text, "of=") {
			val := strings.TrimPrefix(tok.text, "of=")
			if val != "" && val != "/dev/null" {
				appendComplexPathTarget(
					cmdCwd, cmdCwdKnown, derivedOptArgToken(tok, val), knownWorktreeRoots, false, out,
				)
			}
		}
	}
}

func appendComplexPositionalTargets(
	args []complexToken,
	cmdCwd string,
	cmdCwdKnown bool,
	knownWorktreeRoots []string,
	out *ShellChainTargets,
) {
	endOfOpts := false
	for i := 0; i < len(args); i++ {
		tok := args[i]
		a := tok.text
		if !endOfOpts && a == "--" {
			endOfOpts = true
			continue
		}
		if !endOfOpts && strings.HasPrefix(a, "-") && a != "-" {
			if a == "--size" || a == "--reference" || a == "--iterations" || a == "--random-source" {
				i++
				continue
			}
			if !strings.HasPrefix(a, "--") {
				for j := 1; j < len(a); j++ {
					switch a[j] {
					case 's', 'r', 'n':
						if j+1 == len(a) {
							i++
						}
						j = len(a)
					}
				}
			}
			continue
		}
		appendComplexPathTarget(cmdCwd, cmdCwdKnown, tok, knownWorktreeRoots, false, out)
	}
}

func appendComplexTeeTargets(
	args []complexToken,
	cmdCwd string,
	cmdCwdKnown bool,
	knownWorktreeRoots []string,
	out *ShellChainTargets,
) {
	endOfOpts := false
	for _, tok := range args {
		a := tok.text
		if !endOfOpts && a == "--" {
			endOfOpts = true
			continue
		}
		if !endOfOpts && strings.HasPrefix(a, "-") && a != "-" {
			continue
		}
		if a == "-" || a == "/dev/null" {
			continue
		}
		appendComplexPathTarget(cmdCwd, cmdCwdKnown, tok, knownWorktreeRoots, false, out)
	}
}

func appendComplexFindTargets(
	args []complexToken,
	cmdCwd string,
	cmdCwdKnown bool,
	knownWorktreeRoots []string,
	out *ShellChainTargets,
) {
	mutating := false
	var roots []complexToken
	inRoots := true
	for i := 0; i < len(args); i++ {
		tok := args[i]
		a := tok.text
		if inRoots {
			if a == "-H" || a == "-L" || a == "-P" || strings.HasPrefix(a, "-O") {
				continue
			}
			if a == "-D" {
				i++
				continue
			}
			if strings.HasPrefix(a, "-") || a == "(" || a == "!" {
				inRoots = false
			} else {
				roots = append(roots, tok)
				continue
			}
		}
		switch a {
		case "-delete", "-exec", "-execdir", "-ok", "-okdir":
			mutating = true
		}
	}
	if !mutating {
		return
	}
	if len(roots) == 0 {
		if cmdCwdKnown && cmdCwd != "" {
			appendComplexPathTarget(cmdCwd, true, complexToken{text: "."}, knownWorktreeRoots, true, out)
		} else {
			out.HasUnknownCwd = true
		}
		return
	}
	for _, r := range roots {
		appendComplexPathTarget(cmdCwd, cmdCwdKnown, r, knownWorktreeRoots, true, out)
	}
}

func appendComplexSedTargets(
	args []complexToken,
	cmdCwd string,
	cmdCwdKnown bool,
	knownWorktreeRoots []string,
	out *ShellChainTargets,
) {
	inPlace := false
	hasExprOpt := false
	endOfOpts := false
	var pos []complexToken
	for i := 0; i < len(args); i++ {
		tok := args[i]
		a := tok.text
		if !endOfOpts && a == "--" {
			endOfOpts = true
			continue
		}
		if !endOfOpts && strings.HasPrefix(a, "-") && a != "-" {
			switch {
			case a == "-e" || a == "-f" || a == "--expression" || a == "--file":
				hasExprOpt = true
				i++
			case strings.HasPrefix(a, "--expression=") || strings.HasPrefix(a, "--file="):
				hasExprOpt = true
			case a == "--in-place" || strings.HasPrefix(a, "--in-place="):
				inPlace = true
			case !strings.HasPrefix(a, "--"):
				for j := 1; j < len(a); j++ {
					switch a[j] {
					case 'i':
						inPlace = true
						j = len(a)
					case 'e', 'f':
						hasExprOpt = true
						if j+1 == len(a) {
							i++
						}
						j = len(a)
					}
				}
			}
			continue
		}
		pos = append(pos, tok)
	}
	if !inPlace {
		return
	}
	files := pos
	if !hasExprOpt && len(files) > 0 {
		files = files[1:]
	}
	for _, f := range files {
		appendComplexPathTarget(cmdCwd, cmdCwdKnown, f, knownWorktreeRoots, false, out)
	}
}

func appendComplexGitTargets(
	program string,
	args []complexToken,
	cmdCwd string,
	cmdCwdKnown bool,
	normCwd string,
	knownWorktreeRoots []string,
	out *ShellChainTargets,
) {
	gitCwd := cmdCwd
	gitCwdKnown := cmdCwdKnown
	var extraTargets []complexToken
	var dotDotParents []string

	subIdx := -1
	for i := 0; i < len(args); i++ {
		tok := args[i]
		a := tok.text
		if a == "--" {
			return
		}
		if !strings.HasPrefix(a, "-") || a == "-" {
			subIdx = i
			break
		}
		var (
			dirTok complexToken
			hasDir bool
		)
		switch {
		case a == "-C":
			if i+1 >= len(args) {
				return
			}
			i++
			dirTok = args[i]
			hasDir = true
		case strings.HasPrefix(a, "-C") && len(a) > 2:
			dirTok = derivedOptArgToken(tok, a[2:])
			hasDir = true
		case a == "--work-tree":
			if i+1 >= len(args) {
				return
			}
			i++
			extraTargets = append(extraTargets, args[i])
		case strings.HasPrefix(a, "--work-tree="):
			val := strings.TrimPrefix(a, "--work-tree=")
			extraTargets = append(extraTargets, derivedOptArgToken(tok, val))
		case a == "--git-dir":
			if i+1 >= len(args) {
				return
			}
			i++
			gd := strings.TrimRight(args[i].text, "/")
			if dir := filepath.Dir(gd); dir != "" && dir != "." {
				extraTargets = append(extraTargets, derivedOptArgToken(args[i], dir))
			}
		case strings.HasPrefix(a, "--git-dir="):
			gd := strings.TrimRight(strings.TrimPrefix(a, "--git-dir="), "/")
			if dir := filepath.Dir(gd); dir != "" && dir != "." {
				extraTargets = append(extraTargets, derivedOptArgToken(tok, dir))
			}
		case a == "-c", a == "--config-env", a == "--namespace",
			a == "--super-prefix", a == "--exec-path":
			if i+1 >= len(args) {
				return
			}
			i++
		}
		if hasDir {
			if dirTok.hasDynamicVar || dirTok.hasUnquotedTilde || dirTok.hasDynamicGlob {
				gitCwdKnown = false
				continue
			}
			if !gitCwdKnown && !strings.HasPrefix(dirTok.text, "/") {
				gitCwdKnown = false
				continue
			}
			if parent, ok := parentBeforeDotDot(gitCwd, dirTok.text); ok {
				dotDotParents = append(dotDotParents, parent)
			}
			if next, ok := codex.ResolvePath(gitCwd, dirTok.text); ok && next != "/" {
				gitCwd = next
				gitCwdKnown = true
			} else {
				gitCwdKnown = false
			}
		}
	}
	if subIdx < 0 || subIdx >= len(args) {
		return
	}

	subTok := args[subIdx]
	if subTok.hasDynamicVar {
		if gitCwdKnown && gitCwd != "" {
			out.Targets = append(out.Targets, gitCwd)
		} else {
			out.HasUnknownCwd = true
		}
		for _, et := range extraTargets {
			appendComplexPathTarget(gitCwd, gitCwdKnown, et, knownWorktreeRoots, false, out)
		}
		out.Targets = append(out.Targets, dotDotParents...)
		return
	}
	if subTok.text == "rm" {
		if gitCwdKnown && gitCwd != "" {
			out.Targets = append(out.Targets, gitCwd)
		} else {
			out.HasUnknownCwd = true
		}
		for _, et := range extraTargets {
			appendComplexPathTarget(gitCwd, gitCwdKnown, et, knownWorktreeRoots, false, out)
		}
		out.Targets = append(out.Targets, dotDotParents...)
		return
	}

	plainArgs := make([]string, len(args)-subIdx)
	for i := subIdx; i < len(args); i++ {
		plainArgs[i-subIdx] = args[i].text
	}
	subSeg := Segment{
		Kind:         SegmentCommand,
		Program:      program,
		Args:         plainArgs,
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
		for _, et := range extraTargets {
			appendComplexPathTarget(gitCwd, gitCwdKnown, et, knownWorktreeRoots, false, out)
		}
		out.Targets = append(out.Targets, dotDotParents...)
	case codex.DetectionUnknown:
		appendUnknownCommandTargetsDepth(subSeg, knownWorktreeRoots, 0, out)
		for _, et := range extraTargets {
			appendComplexPathTarget(gitCwd, gitCwdKnown, et, knownWorktreeRoots, false, out)
		}
		out.Targets = append(out.Targets, dotDotParents...)
	}
}
