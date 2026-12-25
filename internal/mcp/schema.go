// Package mcp implements the zero-SQLite, zero-net/http stdio JSON-RPC 2.0
// Model Context Protocol (MCP) transport layer for EverTrace.
package mcp

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"evertrace/internal/codec"
	"evertrace/internal/config"
	"evertrace/internal/ipc"
	"evertrace/internal/model"
)

const (
	// ProtocolVersion is the default and newest supported MCP protocol version.
	ProtocolVersion = "2025-11-25"

	// ToolName is the sole MCP tool exposed by EverTrace.
	ToolName = "evertrace"

	// ToolDescription matches Rust MCP_TOOL_DESCRIPTION byte-for-byte.
	ToolDescription = "Local memory & runbook tool. " +
		"search: query memories/methods/digests (optional '; mode=fast|deep source=user scope=repo:<id> lifecycle=terminal'). " +
		"get: expand full text for any ref (or history:<file> for code edit chain). " +
		"add: save a concise durable conclusion/preference (queued for review; also accepts work_annotation JSON). " +
		"workspace defaults to @active (or /abs/path, repo:<id>, wt:<id>)."

	// StaticInstructions matches Rust MCP_STATIC_INSTRUCTIONS byte-for-byte.
	StaticInstructions = "When an EverTrace due cue appears, call search(@due)."

	// FrameTimeout is the per-RPC UDS frame timeout used by the MCP bridge.
	FrameTimeout = 12 * time.Second

	// MaxBatchItems caps JSON-RPC 2.0 batch array length per stdio line.
	MaxBatchItems = 256

	// MaxPendingReturns caps procedure-bearing search acknowledgements per batch.
	MaxPendingReturns = ipc.MaxPendingMcpReturns

	// MaxToolDefinitionBytes is the hard closed schema byte ceiling (< 1,000 B).
	MaxToolDefinitionBytes = 1_000

	// OnlyMCPModeMessage is the exact stderr error emitted by evertrace-mcp on invalid CLI args.
	OnlyMCPModeMessage = "evertrace-mcp only accepts evertrace --mcp (no other CLI mode)"
)

// SupportedProtocolVersions enumerates accepted MCP protocol versions in preference order.
var SupportedProtocolVersions = []string{
	ProtocolVersion,
	"2025-06-18",
	"2025-03-26",
	"2024-11-05",
}

// NegotiateProtocolVersion echoes an exact supported protocol version or falls
// back to ProtocolVersion ("2025-11-25").
func NegotiateProtocolVersion(offered string) string {
	for _, supported := range SupportedProtocolVersions {
		if offered == supported {
			return supported
		}
	}
	return ProtocolVersion
}

// ToolSchema describes the closed single-tool MCP tool definition.
type ToolSchema struct {
	Name        string          `json:"name"`
	Description string          `json:"description"`
	InputSchema ToolInputSchema `json:"inputSchema"`
}

// ToolInputSchema is the closed JSON Schema for the `evertrace` MCP tool.
type ToolInputSchema struct {
	Type                 string         `json:"type"`
	Properties           ToolInputProps `json:"properties"`
	Required             []string       `json:"required"`
	AdditionalProperties bool           `json:"additionalProperties"`
}

// ToolInputProps defines the four closed properties of the `evertrace` tool.
type ToolInputProps struct {
	Action    ToolEnumProp      `json:"action"`
	Workspace ToolWorkspaceProp `json:"workspace"`
	Input     ToolStringProp    `json:"input"`
	Refs      ToolRefsProp      `json:"refs"`
}

// ToolEnumProp describes the closed `action` enum property.
type ToolEnumProp struct {
	Type string   `json:"type"`
	Enum []string `json:"enum"`
}

// ToolWorkspaceProp describes the optional `workspace` property defaulting to `@active`.
type ToolWorkspaceProp struct {
	Type        string `json:"type"`
	MinLength   int    `json:"minLength"`
	MaxLength   int    `json:"maxLength"`
	Default     string `json:"default"`
	Description string `json:"description"`
}

// ToolStringProp describes a bounded non-empty string property.
type ToolStringProp struct {
	Type      string `json:"type"`
	MinLength int    `json:"minLength"`
	MaxLength int    `json:"maxLength"`
}

// ToolRefsProp describes the optional bounded `refs` array property.
type ToolRefsProp struct {
	Type     string         `json:"type"`
	Items    ToolStringProp `json:"items"`
	MaxItems int            `json:"maxItems"`
}

// ToolDefinition returns the single closed `evertrace` MCP tool definition.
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

// ToolDefinitionJSON returns the compact canonical JSON encoding of ToolDefinition
// without HTML escaping (strictly < 1,000 bytes).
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

// CLIArgs holds parsed arguments for the dedicated `evertrace-mcp` binary.
type CLIArgs struct {
	Version     bool
	ConfigPath  string
	HostLocator *HostLocator
}

// ErrInvalidArgs indicates rejected CLI arguments for `evertrace-mcp`.
var ErrInvalidArgs = errors.New(OnlyMCPModeMessage)

// ParseMCPArgs parses the strict CLI grammar accepted by `evertrace-mcp`:
//
//   - `--version` (must be sole argument)
//   - `[--config PATH] --mcp [--host-executable ABS_EXE --host-config ABS_CFG]`
//
// Any other combination returns ErrInvalidArgs.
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

// ResolveConfigPath resolves the EverTrace config path with exact precedence:
// explicit `--config` > `EVERTRACE_CONFIG` > `$HOME/.evertrace/config.toml`.
func ResolveConfigPath(explicit string, lookupEnv func(string) (string, bool)) (string, error) {
	if explicit != "" {
		return explicit, nil
	}
	if lookupEnv == nil {
		lookupEnv = os.LookupEnv
	}
	if p, ok := lookupEnv("EVERTRACE_CONFIG"); ok {
		return p, nil
	}
	home, ok := lookupEnv("HOME")
	if !ok || home == "" {
		return "", errors.New("HOME unavailable for default EverTrace configuration")
	}
	return filepath.Join(home, ".evertrace", "config.toml"), nil
}

// ResolveSocketPath loads and validates the EverTrace TOML configuration and
// returns `<resolved_data_dir>/runtime/evertraced-v1.sock`.
func ResolveSocketPath(explicitConfig string) (string, error) {
	cfgPath, err := ResolveConfigPath(explicitConfig, os.LookupEnv)
	if err != nil {
		return "", err
	}
	raw, err := os.ReadFile(cfgPath)
	if err != nil {
		return "", fmt.Errorf("read config %q: %w", cfgPath, err)
	}
	effective, err := config.ParseTOML(string(raw))
	if err != nil {
		return "", fmt.Errorf("parse config %q: %w", cfgPath, err)
	}
	dataDir, err := ipc.ResolveDataDirFromEnv(effective.Config().Runtime.DataDir)
	if err != nil {
		return "", fmt.Errorf("resolve runtime.data_dir: %w", err)
	}
	return filepath.Join(dataDir, ipc.SocketRelPath), nil
}
