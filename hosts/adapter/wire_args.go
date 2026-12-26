package adapter

import (
	"path/filepath"
	"strings"

	"evertrace/edge/wire"
)

func FormatHookCommand(hookPath, dataRoot string) (string, error) {
	qHook, err := ShellQuotePath(hookPath)
	if err != nil {
		return "", err
	}
	qSnap, err := ShellQuotePath(filepath.Join(dataRoot, wire.SnapshotRelPath))
	if err != nil {
		return "", err
	}
	return qHook + " --runtime-snapshot " + qSnap, nil
}

func ParseHookCommand(command, dataRoot string) (string, error) {
	rawSnap := filepath.Join(dataRoot, wire.SnapshotRelPath)
	qRawSnap, err := ShellQuotePath(rawSnap)
	if err != nil {
		return "", err
	}
	quoted, ok := strings.CutSuffix(command, " --runtime-snapshot "+qRawSnap)
	if !ok {
		normRoot, okNorm := wire.NormalizeLexicalAbsolute(dataRoot)
		if !okNorm {
			return "", ErrInstallInvalidType
		}
		qNormSnap, err := ShellQuotePath(filepath.Join(normRoot, wire.SnapshotRelPath))
		if err != nil {
			return "", err
		}
		quoted, ok = strings.CutSuffix(command, " --runtime-snapshot "+qNormSnap)
		if !ok {
			return "", ErrInstallInvalidType
		}
	}
	if len(quoted) < 2 || quoted[0] != '\'' || quoted[len(quoted)-1] != '\'' {
		return "", ErrInstallInvalidType
	}
	rawHook := strings.ReplaceAll(quoted[1:len(quoted)-1], `'\''`, "'")
	normHook, ok := wire.NormalizeLexicalAbsolute(rawHook)
	if !ok {
		return "", ErrInstallInvalidType
	}
	reQuoted, err := ShellQuotePath(rawHook)
	if err != nil || reQuoted != quoted {
		return "", ErrInstallInvalidType
	}
	return normHook, nil
}

func FormatMCPLocatorArgs(configPath, hostExecutable, hostConfig string) ([]string, error) {
	if !wire.ValidLexicalAbsolutePath(configPath) {
		return nil, ErrInstallInvalidType
	}
	args := []string{"--config", configPath, "--mcp"}
	if hostExecutable != "" || hostConfig != "" {
		if !wire.ValidLexicalAbsolutePath(hostExecutable) || !wire.ValidLexicalAbsolutePath(hostConfig) {
			return nil, ErrInstallInvalidType
		}
		args = append(args, "--host-executable", hostExecutable, "--host-config", hostConfig)
	}
	return args, nil
}

func ParseMCPLocatorArgs(
	args []string,
	expectedConfig, expectedHostConfig string,
	allowInteriorDot bool,
) (cfgPath, hostExe, hostCfg string, hasHost bool, err error) {
	validPath := func(p string) bool {
		if allowInteriorDot {
			_, ok := NormalizeLexicalAllowDot(p)
			return ok
		}
		return wire.ValidLexicalAbsolutePath(p)
	}
	switch len(args) {
	case 3:
		if args[0] != "--config" || args[2] != "--mcp" || !validPath(args[1]) {
			return "", "", "", false, ErrInstallInvalidType
		}
		if expectedConfig != "" && args[1] != expectedConfig {
			return "", "", "", false, ErrInstallInvalidType
		}
		return args[1], "", "", false, nil
	case 7:
		if args[0] != "--config" || args[2] != "--mcp" ||
			args[3] != "--host-executable" || args[5] != "--host-config" ||
			!validPath(args[1]) || !validPath(args[4]) || !validPath(args[6]) {
			return "", "", "", false, ErrInstallInvalidType
		}
		if (expectedConfig != "" && args[1] != expectedConfig) ||
			(expectedHostConfig != "" && args[6] != expectedHostConfig) {
			return "", "", "", false, ErrInstallInvalidType
		}
		return args[1], args[4], args[6], true, nil
	default:
		return "", "", "", false, ErrInstallInvalidType
	}
}

func ApplyInstallPlan(plan *InstallPlan, postPublish func() error) (*TxResult, error) {
	if plan == nil {
		return nil, ErrInstallInvalidType
	}
	tx := NewTx()
	defer tx.Close()

	for _, pf := range plan.Files {
		if !pf.Delete {
			if err := EnsureInstallParent(filepath.Dir(pf.Path)); err != nil {
				return nil, err
			}
			f, err := tx.Stage(pf.Path, pf.Content)
			if err != nil {
				return nil, err
			}
			mode := pf.Mode
			if mode == 0 {
				mode = 0o600
			}
			f.SetMode(mode)
		} else {
			if _, err := tx.StageDelete(pf.Path); err != nil {
				return nil, err
			}
		}
	}
	return tx.Commit(postPublish)
}
