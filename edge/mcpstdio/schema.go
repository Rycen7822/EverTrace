package mcpstdio

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"evertrace/core/codec"
	"evertrace/core/config"
	"evertrace/core/model"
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

	MaxPendingReturns = ipc.MaxPendingMcpReturns

	MaxToolDefinitionBytes = 1_000

	OnlyMCPModeMessage = "evertrace-mcp only accepts evertrace --mcp (no other CLI mode)"
)

var SupportedProtocolVersions = []string{
	ProtocolVersion,
	"2025-06-18",
	"2025-03-26",
	"2024-11-05",
}

func NegotiateProtocolVersion(offered string) string {
	for _, supported := range SupportedProtocolVersions {
		if offered == supported {
			return supported
		}
	}
	return ProtocolVersion
}

type ToolSchema struct {
	Name        string          `json:"name"`
	Description string          `json:"description"`
	InputSchema ToolInputSchema `json:"inputSchema"`
}

type ToolInputSchema struct {
	Type                 string         `json:"type"`
	Properties           ToolInputProps `json:"properties"`
	Required             []string       `json:"required"`
	AdditionalProperties bool           `json:"additionalProperties"`
}

type ToolInputProps struct {
	Action    ToolEnumProp      `json:"action"`
	Workspace ToolWorkspaceProp `json:"workspace"`
	Input     ToolStringProp    `json:"input"`
	Refs      ToolRefsProp      `json:"refs"`
}

type ToolEnumProp struct {
	Type string   `json:"type"`
	Enum []string `json:"enum"`
}

type ToolWorkspaceProp struct {
	Type        string `json:"type"`
	MinLength   int    `json:"minLength"`
	MaxLength   int    `json:"maxLength"`
	Default     string `json:"default"`
	Description string `json:"description"`
}

type ToolStringProp struct {
	Type      string `json:"type"`
	MinLength int    `json:"minLength"`
	MaxLength int    `json:"maxLength"`
}

type ToolRefsProp struct {
	Type     string         `json:"type"`
	Items    ToolStringProp `json:"items"`
	MaxItems int            `json:"maxItems"`
}

func ToolDefinition() ToolSchema {
	return ToolSchema{
		Name:        ToolName,
		Description: ToolDescription,
		InputSchema: ToolInputSchema{
			Type: "object",
			Properties: ToolInputProps{
				Action: ToolEnumProp{
					Type: "string",
					Enum: []string{
						string(model.McpActionSearch),
						string(model.McpActionGet),
						string(model.McpActionAdd),
						string(model.McpActionOrganize),
					},
				},
				Workspace: ToolWorkspaceProp{
					Type:        "string",
					MinLength:   1,
					MaxLength:   model.MaxMCPWorkspace,
					Default:     "@active",
					Description: "@active (default), /abs/path, repo:<id>, or wt:<id>",
				},
				Input: ToolStringProp{
					Type:      "string",
					MinLength: 1,
					MaxLength: model.MaxMCPInput,
				},
				Refs: ToolRefsProp{
					Type: "array",
					Items: ToolStringProp{
						Type:      "string",
						MinLength: 1,
						MaxLength: model.MaxMCPRefBytes,
					},
					MaxItems: model.MaxMCPRefs,
				},
			},
			Required:             []string{"action", "input"},
			AdditionalProperties: false,
		},
	}
}

func ToolDefinitionJSON() (json.RawMessage, error) {
	b, err := codec.MarshalCanonical(ToolDefinition())
	if err != nil {
		return nil, err
	}
	return json.RawMessage(b), nil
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
	exe := args[i+1]
	cfgFlag := args[i+2]
	cfg := args[i+3]
	if cfgFlag != "--host-config" ||
		exe == "" || strings.HasPrefix(exe, "--") || !filepath.IsAbs(exe) ||
		cfg == "" || strings.HasPrefix(cfg, "--") || !filepath.IsAbs(cfg) {
		return CLIArgs{}, ErrInvalidArgs
	}
	out.HostLocator = &HostLocator{
		Executable: exe,
		Config:     cfg,
	}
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
