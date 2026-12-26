package wire

import (
	"crypto/hmac"
	"errors"
	"strings"
	"unicode"
	"unicode/utf8"

	"evertrace/core/canonical"
	"evertrace/edge/jsonscan"
)

const (
	BindingProtocolRevision uint32 = 1

	BoundWorkspacePrefix = "@bound:v1:"

	EvertraceToolName = "mcp__evertrace__evertrace"

	DefaultWorkspace = "@active"

	MaxPathBytes = 4096

	MaxBindingInputBytes = 4096

	MaxBindingRefs = 32

	MaxBindingRefBytes = 512

	mcpCanonicalCallTag     = "evertrace.mcp_canonical_call"
	mcpCanonicalCallVersion = 1
)

var (
	ErrInvalidWorkspace = errors.New("hostwire: invalid public or internal workspace")
	ErrInvalidCall      = errors.New("hostwire: invalid canonical MCP call")
	ErrInvalidAnchor    = errors.New("hostwire: invalid binding anchor")
)

type PublicWorkspaceKind uint8

const (
	WorkspaceActive PublicWorkspaceKind = iota + 1
	WorkspaceRepository
	WorkspaceWorktree
	WorkspacePathHint
)

type PublicWorkspace struct {
	Kind  PublicWorkspaceKind
	Value string
}

func ParsePublicWorkspace(value string) (PublicWorkspace, error) {
	if value == DefaultWorkspace {
		return PublicWorkspace{Kind: WorkspaceActive}, nil
	}
	if ValidPrefixedUUIDv7(value, "repo") {
		return PublicWorkspace{Kind: WorkspaceRepository, Value: value}, nil
	}
	if ValidPrefixedUUIDv7(value, "wt") {
		return PublicWorkspace{Kind: WorkspaceWorktree, Value: value}, nil
	}
	path := strings.TrimPrefix(value, "path_hint:")
	if ValidLexicalAbsolutePath(path) {
		return PublicWorkspace{Kind: WorkspacePathHint, Value: path}, nil
	}
	return PublicWorkspace{}, ErrInvalidWorkspace
}

func (w PublicWorkspace) Canonical() string {
	switch w.Kind {
	case WorkspaceActive:
		return DefaultWorkspace
	case WorkspaceRepository, WorkspaceWorktree:
		return w.Value
	case WorkspacePathHint:
		return "path_hint:" + w.Value
	default:
		return ""
	}
}

type TransportWorkspaceKind uint8

const (
	TransportPublic TransportWorkspaceKind = iota + 1
	TransportBoundClaim
)

type TransportWorkspace struct {
	Kind       TransportWorkspaceKind
	Public     PublicWorkspace
	BoundToken string
}

func ParseTransportWorkspace(value string) (TransportWorkspace, error) {
	if token, ok := strings.CutPrefix(value, BoundWorkspacePrefix); ok {
		if validOpaqueToken(token) {
			return TransportWorkspace{
				Kind:       TransportBoundClaim,
				BoundToken: token,
			}, nil
		}
		return TransportWorkspace{}, ErrInvalidWorkspace
	}
	pub, err := ParsePublicWorkspace(value)
	if err != nil {
		return TransportWorkspace{}, err
	}
	return TransportWorkspace{
		Kind:   TransportPublic,
		Public: pub,
	}, nil
}

type CanonicalBindingCall struct {
	Action    string   `json:"action"`
	Workspace string   `json:"workspace"`
	Input     string   `json:"input"`
	Refs      []string `json:"refs"`
}

// UnmarshalJSON strictly decodes CanonicalBindingCall, defaulting omitted workspace to "@active" and refs to [].
func (c *CanonicalBindingCall) UnmarshalJSON(data []byte) error {
	fields, err := jsonscan.DecodeUniqueJSONObject(data)
	if err != nil {
		return ErrInvalidCall
	}
	var (
		action    string
		hasAction bool
		workspace = DefaultWorkspace
		input     string
		hasInput  bool
		refs      = []string{}
	)
	for k, raw := range fields {
		switch k {
		case "action":
			s, ok := jsonscan.DecodeJSONStringExact(raw)
			if !ok {
				return ErrInvalidCall
			}
			action = s
			hasAction = true
		case "workspace":
			s, ok := jsonscan.DecodeJSONStringExact(raw)
			if !ok {
				return ErrInvalidCall
			}
			workspace = s
		case "input":
			s, ok := jsonscan.DecodeJSONStringExact(raw)
			if !ok {
				return ErrInvalidCall
			}
			input = s
			hasInput = true
		case "refs":
			parsedRefs, ok := jsonscan.DecodeJSONStringSliceExact(raw)
			if !ok {
				return ErrInvalidCall
			}
			refs = parsedRefs
		default:
			return ErrInvalidCall
		}
	}
	if !hasAction || !hasInput {
		return ErrInvalidCall
	}
	*c = CanonicalBindingCall{
		Action:    action,
		Workspace: workspace,
		Input:     input,
		Refs:      refs,
	}
	return nil
}

func (c CanonicalBindingCall) MarshalJSON() ([]byte, error) {
	refs := c.Refs
	if refs == nil {
		refs = []string{}
	}
	type wire struct {
		Action    string   `json:"action"`
		Workspace string   `json:"workspace"`
		Input     string   `json:"input"`
		Refs      []string `json:"refs"`
	}
	return jsonscan.MarshalCompactNoEscape(wire{
		Action:    c.Action,
		Workspace: c.Workspace,
		Input:     c.Input,
		Refs:      refs,
	})
}

func (c CanonicalBindingCall) Validate() error {
	if !validAction(c.Action) || !validCallBody(c.Input, c.Refs) {
		return ErrInvalidCall
	}
	if _, err := ParsePublicWorkspace(c.Workspace); err != nil {
		return ErrInvalidCall
	}
	return nil
}

func (c CanonicalBindingCall) ValidateTransport() error {
	if !validAction(c.Action) || !validCallBody(c.Input, c.Refs) {
		return ErrInvalidCall
	}
	if _, err := ParseTransportWorkspace(c.Workspace); err != nil {
		return ErrInvalidCall
	}
	return nil
}

// CanonicalBytes returns the HMAC-signed canonical JSON for a public call
// (normalizing bare /abs/path to path_hint:/abs/path and preserving refs order).
func (c CanonicalBindingCall) CanonicalBytes() ([]byte, error) {
	if err := c.Validate(); err != nil {
		return nil, err
	}
	pub, err := ParsePublicWorkspace(c.Workspace)
	if err != nil {
		return nil, ErrInvalidCall
	}
	refs := c.Refs
	if refs == nil {
		refs = []string{}
	}
	type canonicalRef struct {
		Action    string   `json:"action"`
		Workspace string   `json:"workspace"`
		Input     string   `json:"input"`
		Refs      []string `json:"refs"`
	}
	out, err := jsonscan.MarshalCompactNoEscape(canonicalRef{
		Action:    c.Action,
		Workspace: pub.Canonical(),
		Input:     c.Input,
		Refs:      refs,
	})
	if err != nil {
		return nil, ErrInvalidCall
	}
	return out, nil
}

func MCPCallAuthTag(call CanonicalBindingCall, key []byte) ([32]byte, error) {
	canonical, err := call.CanonicalBytes()
	if err != nil {
		return [32]byte{}, err
	}
	return MCPCallAuthTagBytes(canonical, key), nil
}

func VerifyMCPCallAuthTag(call CanonicalBindingCall, key []byte, provided [32]byte) (bool, error) {
	expected, err := MCPCallAuthTag(call, key)
	if err != nil {
		return false, err
	}
	return hmac.Equal(expected[:], provided[:]), nil
}

func MCPCallAuthTagBytes(canonicalBytes, key []byte) [32]byte {
	tag, _ := canonical.HMACSHA256(
		key,
		mcpCanonicalCallTag,
		mcpCanonicalCallVersion,
		canonical.Bytes(canonicalBytes),
	)
	return tag
}

func ValidatedBoundWorkspace(call CanonicalBindingCall, issuedWorkspace string) (string, error) {
	tw, err := ParseTransportWorkspace(issuedWorkspace)
	if err != nil || tw.Kind != TransportBoundClaim {
		return "", ErrInvalidCall
	}
	if err := call.Validate(); err != nil {
		return "", ErrInvalidCall
	}
	return issuedWorkspace, nil
}

type BindingAnchor struct {
	SessionID string  `json:"session_id"`
	TurnID    string  `json:"turn_id"`
	ToolUseID string  `json:"tool_use_id"`
	AgentID   *string `json:"agent_id"`
}

func (a BindingAnchor) Validate() error {
	for _, v := range []string{a.SessionID, a.TurnID, a.ToolUseID} {
		if !ValidBoundedText(v, 256) {
			return ErrInvalidAnchor
		}
	}
	if a.AgentID != nil && !ValidBoundedText(*a.AgentID, 256) {
		return ErrInvalidAnchor
	}
	return nil
}

func validAction(action string) bool {
	switch action {
	case "search", "get", "add", "organize":
		return true
	default:
		return false
	}
}

func validCallBody(input string, refs []string) bool {
	if input == "" || len(input) > MaxBindingInputBytes || len(refs) > MaxBindingRefs {
		return false
	}
	for _, r := range refs {
		if r == "" || len(r) > MaxBindingRefBytes {
			return false
		}
	}
	return true
}

func validOpaqueToken(token string) bool {
	if len(token) < 32 || len(token) > 128 {
		return false
	}
	for i := 0; i < len(token); i++ {
		b := token[i]
		isAlnum := (b >= '0' && b <= '9') || (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z')
		if !isAlnum && b != '-' && b != '_' {
			return false
		}
	}
	return true
}

func ValidPrefixedUUIDv7(value, prefix string) bool {
	head, rest, ok := strings.Cut(value, ":")
	if !ok || head != prefix || len(rest) != 36 {
		return false
	}
	for i := 0; i < 36; i++ {
		b := rest[i]
		switch i {
		case 8, 13, 18, 23:
			if b != '-' {
				return false
			}
		case 14:
			if b != '7' {
				return false
			}
		case 19:
			if b != '8' && b != '9' && b != 'a' && b != 'b' {
				return false
			}
		default:
			if !((b >= '0' && b <= '9') || (b >= 'a' && b <= 'f')) {
				return false
			}
		}
	}
	return true
}

func ValidLexicalAbsolutePath(value string) bool {
	if value == "" || len(value) > MaxPathBytes || value[0] != '/' || !utf8.ValidString(value) {
		return false
	}
	for _, r := range value {
		if unicode.IsControl(r) {
			return false
		}
	}
	for _, seg := range strings.Split(value, "/") {
		if seg == "." || seg == ".." {
			return false
		}
	}
	return true
}

func NormalizeLexicalAbsolute(raw string) (string, bool) {
	if !ValidLexicalAbsolutePath(raw) {
		return "", false
	}
	var parts []string
	for _, seg := range strings.Split(raw, "/") {
		if seg == "" {
			continue
		}
		parts = append(parts, seg)
	}
	if len(parts) == 0 {
		return "/", true
	}
	return "/" + strings.Join(parts, "/"), true
}

// NormalizeAbsolutePath resolves . and .. on an absolute path, returning ("", false) on NUL or if .. traverses above /.
func NormalizeAbsolutePath(raw string) (string, bool) {
	if raw == "" || raw[0] != '/' {
		return "", false
	}
	for i := 0; i < len(raw); i++ {
		if raw[i] == 0 {
			return "", false
		}
	}
	var stack []string
	for _, seg := range strings.Split(raw, "/") {
		switch seg {
		case "", ".":
		case "..":
			if len(stack) == 0 {
				return "", false
			}
			stack = stack[:len(stack)-1]
		default:
			stack = append(stack, seg)
		}
	}
	if len(stack) == 0 {
		return "/", true
	}
	return "/" + strings.Join(stack, "/"), true
}

func PathHasPrefix(path, prefix string) bool {
	if path == "" || prefix == "" || path[0] != '/' || prefix[0] != '/' {
		return false
	}
	if prefix == "/" {
		return true
	}
	if path == prefix {
		return true
	}
	return len(path) > len(prefix) && strings.HasPrefix(path, prefix) && path[len(prefix)] == '/'
}

func ValidBoundedText(value string, maxBytes int) bool {
	if value == "" || len(value) > maxBytes || !utf8.ValidString(value) {
		return false
	}
	for _, r := range value {
		if unicode.IsControl(r) {
			return false
		}
	}
	return true
}
