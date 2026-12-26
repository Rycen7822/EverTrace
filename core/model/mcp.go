package model

import (
	"bytes"
	"errors"
	"fmt"

	"evertrace/core/codec"
)

const (
	MCPProtocolVersion    = "2025-11-25"
	MCPToolName           = "evertrace"
	MCPToolDescription    = "Local memory & runbook tool. search: query memories/methods/digests (optional '; mode=fast|deep source=user scope=repo:<id> lifecycle=terminal'). get: expand full text for any ref (or history:<file> for code edit chain). add: save a concise durable conclusion/preference (queued for review; also accepts work_annotation JSON). workspace defaults to @active (or /abs/path, repo:<id>, wt:<id>)."
	MCPStaticInstructions = "When an EverTrace due cue appears, call search(@due)."
	MaxMCPInput           = 4096
	MaxMCPWorkspace       = 4096
	MaxMCPRefs            = 32
	MaxMCPRefBytes        = 512
)

type McpAction string

const (
	McpActionSearch   McpAction = "search"
	McpActionGet      McpAction = "get"
	McpActionAdd      McpAction = "add"
	McpActionOrganize McpAction = "organize"
)

func (a McpAction) Valid() bool {
	switch a {
	case McpActionSearch, McpActionGet, McpActionAdd, McpActionOrganize:
		return true
	default:
		return false
	}
}

func (a *McpAction) UnmarshalText(b []byte) error {
	v := McpAction(b)
	if !v.Valid() {
		return errors.New("model: unknown mcp action")
	}
	*a = v
	return nil
}

type McpToolInput struct {
	Action    McpAction                 `json:"action"`
	Workspace string                    `json:"workspace"`
	Input     string                    `json:"input"`
	Refs      codec.NonNilSlice[string] `json:"refs"`
}

func (m *McpToolInput) UnmarshalJSON(data []byte) error {
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 || trimmed[0] != '{' {
		return NewError(ErrorInvalidInput, "mcp tool input must be a json object")
	}
	type rawInput struct {
		Action    codec.Opt[McpAction]           `json:"action"`
		Workspace codec.Opt[string]              `json:"workspace"`
		Input     codec.Opt[string]              `json:"input"`
		Refs      codec.Opt[[]codec.Opt[string]] `json:"refs"`
	}
	var raw rawInput
	if err := codec.UnmarshalStrict(data, &raw); err != nil {
		return err
	}
	if !raw.Action.Set || !raw.Action.Valid || !raw.Action.Value.Valid() {
		return NewError(ErrorInvalidInput, "missing or invalid mcp action")
	}
	if !raw.Input.Set || !raw.Input.Valid {
		return NewError(ErrorInvalidInput, "missing or invalid mcp input")
	}
	ws := "@active"
	if raw.Workspace.Set {
		if !raw.Workspace.Valid {
			return NewError(ErrorInvalidInput, "mcp workspace must be a string")
		}
		ws = raw.Workspace.Value
	}
	refs := make(codec.NonNilSlice[string], 0)
	if raw.Refs.Set {
		if !raw.Refs.Valid {
			return NewError(ErrorInvalidInput, "mcp refs must be an array")
		}
		refs = make(codec.NonNilSlice[string], len(raw.Refs.Value))
		for i, item := range raw.Refs.Value {
			if !item.Valid {
				return NewError(ErrorInvalidInput, "mcp refs entries must be strings")
			}
			refs[i] = item.Value
		}
	}
	*m = McpToolInput{
		Action:    raw.Action.Value,
		Workspace: ws,
		Input:     raw.Input.Value,
		Refs:      refs,
	}
	return nil
}

func (m McpToolInput) Validate() error {
	if !m.Action.Valid() {
		return NewError(ErrorInvalidInput, "invalid mcp action")
	}
	if len(m.Workspace) == 0 || len(m.Workspace) > MaxMCPWorkspace {
		return NewError(ErrorInvalidInput, "invalid mcp workspace")
	}
	if len(m.Input) == 0 || len(m.Input) > MaxMCPInput {
		return NewError(ErrorInvalidInput, "invalid mcp input length")
	}
	if len(m.Refs) > MaxMCPRefs {
		return NewError(ErrorInvalidInput, "too many mcp refs")
	}
	for _, ref := range m.Refs {
		if len(ref) == 0 || len(ref) > MaxMCPRefBytes {
			return NewError(ErrorInvalidInput, "invalid mcp ref length")
		}
	}
	return nil
}

func (m McpToolInput) String() string {
	return fmt.Sprintf("McpToolInput{action=%s workspace=[redacted] input_bytes=%d refs_count=%d}", m.Action, len(m.Input), len(m.Refs))
}
