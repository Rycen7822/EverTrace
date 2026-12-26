package mcpstdio

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"evertrace/core/config"
	"evertrace/edge/ipc"
)

const (
	ProtocolVersion = "2025-11-25"

	ToolName = "evertrace"

	ToolDescription = "Local memory & runbook tool. " +
		"search: query memories/methods/digests (optional '; mode=fast|deep source=user scope=repo:<id> lifecycle=terminal'). " +
		"get: expand full text for any ref (or history:<file> for code edit chain). " +
		"add: save a concise durable conclusion/preference (queued for review; also accepts work_annotation JSON). " +
		"workspace defaults to @active (or /abs/path, repo:<id>, wt:<id>)."

	StaticInstructions = "Use evertrace search, get, and add to query and save local project memory and methods."

	FrameTimeout = 12 * time.Second

	MaxBatchItems = 256

	MaxToolDefinitionBytes = 1_000

	OnlyMCPModeMessage = "evertrace-mcp only accepts evertrace --mcp (no other CLI mode)"

	toolDefinitionJSON = `{"description":"` + ToolDescription + `",` +
		`"inputSchema":{"additionalProperties":false,"properties":{` +
		`"action":{"enum":["search","get","add","organize"],"type":"string"},` +
		`"input":{"maxLength":4096,"minLength":1,"type":"string"},` +
		`"refs":{"items":{"maxLength":512,"minLength":1,"type":"string"},"maxItems":32,"type":"array"},` +
		`"workspace":{"default":"@active","description":"@active (default), /abs/path, repo:<id>, or wt:<id>",` +
		`"maxLength":4096,"minLength":1,"type":"string"}},` +
		`"required":["action","input"],"type":"object"},"name":"` + ToolName + `"}`
)

var SupportedProtocolVersions = []string{
	ProtocolVersion,
	"2025-06-18",
	"2025-03-26",
	"2024-11-05",
}

func NegotiateProtocolVersion(offered string) string {
	if slices.Contains(SupportedProtocolVersions, offered) {
		return offered
	}
	return ProtocolVersion
}

func ToolDefinitionJSON() (json.RawMessage, error) {
	return json.RawMessage(toolDefinitionJSON), nil
}

// HostLocator holds validated absolute host executable and config paths passed
// on argv for daemon-side /proc/<peer_pid>/cmdline verification (never sent on wire).
type HostLocator struct {
	Executable string
	Config     string
}

type CLIArgs struct {
	Version     bool
	ConfigPath  string
	HostLocator *HostLocator
}

var ErrInvalidArgs = errors.New(OnlyMCPModeMessage)

func ParseMCPArgs(args []string) (CLIArgs, error) {
	if len(args) == 0 {
		return CLIArgs{}, ErrInvalidArgs
	}
	if len(args) == 1 && args[0] == "--version" {
		return CLIArgs{Version: true}, nil
	}

	var out CLIArgs
	i := 0
	if args[i] == "--config" {
		i++
		if i >= len(args) || args[i] == "" || strings.HasPrefix(args[i], "--") {
			return CLIArgs{}, ErrInvalidArgs
		}
		out.ConfigPath = args[i]
		i++
	}
	if i >= len(args) || args[i] != "--mcp" {
		return CLIArgs{}, ErrInvalidArgs
	}
	i++

	if i == len(args) {
		return out, nil
	}
	if args[i] != "--host-executable" || i+4 != len(args) {
		return CLIArgs{}, ErrInvalidArgs
	}
	exe, cfgFlag, cfg := args[i+1], args[i+2], args[i+3]
	if cfgFlag != "--host-config" ||
		exe == "" || strings.HasPrefix(exe, "--") || !filepath.IsAbs(exe) ||
		cfg == "" || strings.HasPrefix(cfg, "--") || !filepath.IsAbs(cfg) {
		return CLIArgs{}, ErrInvalidArgs
	}
	out.HostLocator = &HostLocator{Executable: exe, Config: cfg}
	return out, nil
}

func ResolveConfigPath(explicit string, lookupEnv func(string) (string, bool)) (string, error) {
	return config.DiscoverPathWithEnv(explicit, lookupEnv)
}

func ResolveSocketPath(explicitConfig string) (string, error) {
	cfgPath, err := ResolveConfigPath(explicitConfig, os.LookupEnv)
	if err != nil {
		return "", err
	}
	effective, err := config.LoadFile(cfgPath)
	if err != nil {
		return "", fmt.Errorf("load config %q: %w", cfgPath, err)
	}
	dataDir, err := config.ResolveDataDir(effective.Config().Runtime.DataDir)
	if err != nil {
		return "", fmt.Errorf("resolve runtime.data_dir: %w", err)
	}
	return filepath.Join(dataDir, ipc.SocketRelPath), nil
}
