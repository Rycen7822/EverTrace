package adapter

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"unicode"
	"unicode/utf8"

	"evertrace/core/security"
	"evertrace/edge/wire"
)

func SessionSourceFingerprint(id security.FileIdentity) string {
	raw := fmt.Sprintf("%d:%d:%d:%d:%d:%d:%d",
		id.Dev, id.Ino, id.Size,
		id.MtimeSec, id.MtimeNsec,
		id.CtimeSec, id.CtimeNsec,
	)
	sum := sha256.Sum256([]byte(raw))
	return hex.EncodeToString(sum[:])
}

func SessionSourceRevision(id security.FileIdentity) string {
	raw := fmt.Sprintf("%d:%d", id.Dev, id.Ino)
	sum := sha256.Sum256([]byte(raw))
	return hex.EncodeToString(sum[:])
}

func ValidCalendarDateTime(year, month, day, hour, minute, second int) bool {
	var days int
	switch month {
	case 1, 3, 5, 7, 8, 10, 12:
		days = 31
	case 4, 6, 9, 11:
		days = 30
	case 2:
		if year%4 == 0 && (year%100 != 0 || year%400 == 0) {
			days = 29
		} else {
			days = 28
		}
	default:
		return false
	}
	return day >= 1 && day <= days && hour >= 0 && hour < 24 && minute >= 0 && minute < 60 && second >= 0 && second < 60
}

func MarshalPrettyJSON(v any) ([]byte, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(v); err != nil {
		return nil, ErrInstallInvalidType
	}
	out := buf.Bytes()
	if int64(len(out)) > MaxInstallFileBytes {
		return nil, ErrInstallResourceExhausted
	}
	return out, nil
}

func NormalizeLexicalAllowDot(raw string) (string, bool) {
	if raw == "" || len(raw) > wire.MaxPathBytes || raw[0] != '/' || !utf8.ValidString(raw) {
		return "", false
	}
	for _, r := range raw {
		if unicode.IsControl(r) {
			return "", false
		}
	}
	var parts []string
	for _, seg := range strings.Split(raw, "/") {
		switch seg {
		case "", ".":
		case "..":
			return "", false
		default:
			parts = append(parts, seg)
		}
	}
	if len(parts) == 0 {
		return "/", true
	}
	return "/" + strings.Join(parts, "/"), true
}

func ResolveHomeDirFromEnv(home, envOverride, defaultRel string, allowDot bool) (string, error) {
	normPath := wire.NormalizeLexicalAbsolute
	if allowDot {
		normPath = NormalizeLexicalAllowDot
	}
	homeNorm := ""
	if home != "" {
		var ok bool
		homeNorm, ok = normPath(home)
		if !ok {
			return "", ErrInstallInvalidType
		}
	}
	var candidate string
	if envOverride != "" {
		for _, r := range envOverride {
			if unicode.IsControl(r) {
				return "", ErrInstallInvalidType
			}
		}
		switch {
		case envOverride == "~":
			if homeNorm == "" {
				return "", ErrInstallInvalidType
			}
			candidate = homeNorm
		case strings.HasPrefix(envOverride, "~/"):
			if homeNorm == "" {
				return "", ErrInstallInvalidType
			}
			rest := strings.TrimLeft(envOverride[2:], "/")
			if rest == "" {
				candidate = homeNorm
			} else {
				candidate = homeNorm + "/" + rest
			}
		default:
			candidate = envOverride
		}
	} else {
		if homeNorm == "" {
			return "", ErrInstallInvalidType
		}
		candidate = filepath.Join(homeNorm, defaultRel)
	}
	resolved, ok := normPath(candidate)
	if !ok {
		return "", ErrInstallInvalidType
	}
	return resolved, nil
}

type HostHomeRoots struct {
	HomeDir         string
	CodexHome       string
	CodexHomeErr    error
	PiAgentDir      string
	PiAgentDirErr   error
	GeminiRootDir   string
	GeminiConfigDir string
	GeminiConfigErr error
}

func ResolveHostHomes(lookupEnv func(string) (string, bool)) HostHomeRoots {
	if lookupEnv == nil {
		lookupEnv = os.LookupEnv
	}
	get := func(k string) string {
		v, _ := lookupEnv(k)
		return v
	}

	rawHome := get("HOME")
	var out HostHomeRoots
	if normHome, ok := wire.NormalizeLexicalAbsolute(rawHome); ok {
		out.HomeDir = normHome
	}

	codexEnv := get("CODEX_HOME")
	if codexEnv != "" {
		if norm, ok := wire.NormalizeLexicalAbsolute(codexEnv); ok {
			out.CodexHome = norm
		} else {
			out.CodexHomeErr = ErrInstallInvalidType
		}
	} else if out.HomeDir != "" {
		out.CodexHome = filepath.Join(out.HomeDir, ".codex")
	} else {
		out.CodexHomeErr = ErrInstallInvalidType
	}

	piDir, piErr := ResolveHomeDirFromEnv(rawHome, get("PI_CODING_AGENT_DIR"), filepath.Join(".pi", "agent"), true)
	if piErr == nil {
		out.PiAgentDir = piDir
	} else {
		out.PiAgentDirErr = piErr
	}

	geminiDir, geminiErr := ResolveHomeDirFromEnv(rawHome, get("EVERTRACE_AGY_HOME"), ".gemini", false)
	if geminiErr == nil {
		out.GeminiRootDir = geminiDir
		out.GeminiConfigDir = filepath.Join(geminiDir, "config")
	} else {
		out.GeminiConfigErr = geminiErr
	}
	return out
}
