// Package codex implements zero-SQLite Codex wire types, workspace/MCP binding
// canonicalization, HMAC-SHA256 authentication, strict RFC3339 source_time
// normalization, native hook envelopes, and deterministic destructive command
// classification.
package codex

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"
	"strings"
	"unicode"
	"unicode/utf8"
)

const (
	// BindingProtocolRevision is the MCP workspace binding protocol revision.
	BindingProtocolRevision uint32 = 1

	// BoundWorkspacePrefix marks an opaque daemon-issued bound workspace token.
	BoundWorkspacePrefix = "@bound:v1:"

	// EvertraceToolName is the canonical Codex/Pi MCP tool name for EverTrace.
	EvertraceToolName = "mcp__evertrace__evertrace"

	// DefaultWorkspace is the default public workspace when omitted.
	DefaultWorkspace = "@active"

	// MaxPathBytes is the maximum permitted path length in hook/binding payloads.
	MaxPathBytes = 4096

	// MaxBindingInputBytes caps CanonicalBindingCall.Input length.
	MaxBindingInputBytes = 4096

	// MaxBindingRefs caps CanonicalBindingCall.Refs count.
	MaxBindingRefs = 32

	// MaxBindingRefBytes caps each element of CanonicalBindingCall.Refs.
	MaxBindingRefBytes = 512

	mcpCanonicalCallTag     = "evertrace.mcp_canonical_call"
	mcpCanonicalCallVersion = 1
)

var (
	ErrInvalidWorkspace = errors.New("codex: invalid public or internal workspace")
	ErrInvalidCall      = errors.New("codex: invalid canonical MCP call")
	ErrInvalidAnchor    = errors.New("codex: invalid binding anchor")
)

// PublicWorkspaceKind enumerates the closed set of public workspace forms.
type PublicWorkspaceKind uint8

const (
	WorkspaceActive PublicWorkspaceKind = iota + 1
	WorkspaceRepository
	WorkspaceWorktree
	WorkspacePathHint
)

// PublicWorkspace represents a validated public MCP workspace selector.
// It NEVER accepts internal `@bound:v1:` tokens.
type PublicWorkspace struct {
	Kind  PublicWorkspaceKind
	Value string // empty for Active; full id (`repo:...`/`wt:...`) or absolute path for PathHint
}

// ParsePublicWorkspace parses a public workspace selector:
//   - `@active`
//   - `repo:<uuid-v7>`
//   - `wt:<uuid-v7>`
//   - `path_hint:<lexical-abs-path>`
//   - bare `<lexical-abs-path>` (stored as PathHint and canonicalized to `path_hint:<abs>`)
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

// Canonical renders the workspace into its canonical form used for HMAC binding.
// Bare `/abs/path` is normalized to `path_hint:/abs/path`.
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

// TransportWorkspaceKind distinguishes public selectors from `@bound:v1:` claims.
type TransportWorkspaceKind uint8

const (
	TransportPublic TransportWorkspaceKind = iota + 1
	TransportBoundClaim
)

// TransportWorkspace accepts either a PublicWorkspace or a `@bound:v1:<token>` claim.
type TransportWorkspace struct {
	Kind       TransportWorkspaceKind
	Public     PublicWorkspace
	BoundToken string
}

// ParseTransportWorkspace parses a transport-layer workspace value.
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

// CanonicalBindingCall is the closed MCP EverTrace tool argument schema.
type CanonicalBindingCall struct {
	Action    string   `json:"action"`
	Workspace string   `json:"workspace"`
	Input     string   `json:"input"`
	Refs      []string `json:"refs"`
}

// UnmarshalJSON strictly decodes a CanonicalBindingCall with exact case-sensitive
// keys, unknown-field rejection, duplicate-key rejection, and defaults
// (`workspace = "@active"`, `refs = []`).
func (c *CanonicalBindingCall) UnmarshalJSON(data []byte) error {
	fields, err := decodeExactJSONObject(data)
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
			if err := decodeStrictString(raw, &action); err != nil {
				return ErrInvalidCall
			}
			hasAction = true
		case "workspace":
			if err := decodeStrictString(raw, &workspace); err != nil {
				return ErrInvalidCall
			}
		case "input":
			if err := decodeStrictString(raw, &input); err != nil {
				return ErrInvalidCall
			}
			hasInput = true
		case "refs":
			parsedRefs, err := decodeStrictStringSlice(raw)
			if err != nil {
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

// MarshalJSON encodes CanonicalBindingCall with a non-null `refs` array.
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
	return marshalCompactNoEscapeHTML(wire{
		Action:    c.Action,
		Workspace: c.Workspace,
		Input:     c.Input,
		Refs:      refs,
	})
}

// Validate validates a public CanonicalBindingCall (rejects `@bound:v1:`).
func (c CanonicalBindingCall) Validate() error {
	if !validAction(c.Action) || !validCallBody(c.Input, c.Refs) {
		return ErrInvalidCall
	}
	if _, err := ParsePublicWorkspace(c.Workspace); err != nil {
		return ErrInvalidCall
	}
	return nil
}

// ValidateTransport validates a CanonicalBindingCall permitting `@bound:v1:` claims.
func (c CanonicalBindingCall) ValidateTransport() error {
	if !validAction(c.Action) || !validCallBody(c.Input, c.Refs) {
		return ErrInvalidCall
	}
	if _, err := ParseTransportWorkspace(c.Workspace); err != nil {
		return ErrInvalidCall
	}
	return nil
}

// CanonicalBytes serializes a validated public CanonicalBindingCall into the
// exact canonical JSON byte slice signed by HMAC-SHA256. Bare `/abs/path`
// workspaces are normalized to `path_hint:/abs/path`, and `refs` order is
// preserved verbatim.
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
	out, err := marshalCompactNoEscapeHTML(canonicalRef{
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

// MCPCallAuthTag computes the domain-separated ETC1 HMAC-SHA256 tag
// (`evertrace.mcp_canonical_call`, v1) over call.CanonicalBytes().
func MCPCallAuthTag(call CanonicalBindingCall, key []byte) ([32]byte, error) {
	canonical, err := call.CanonicalBytes()
	if err != nil {
		return [32]byte{}, err
	}
	return MCPCallAuthTagBytes(canonical, key), nil
}

// VerifyMCPCallAuthTag verifies an ETC1 HMAC-SHA256 tag for a canonical MCP call
// in constant time.
func VerifyMCPCallAuthTag(call CanonicalBindingCall, key []byte, provided [32]byte) (bool, error) {
	expected, err := MCPCallAuthTag(call, key)
	if err != nil {
		return false, err
	}
	return hmac.Equal(expected[:], provided[:]), nil
}

// MCPCallAuthTagBytes computes the ETC1 HMAC-SHA256 tag over raw canonical bytes.
func MCPCallAuthTagBytes(canonicalBytes, key []byte) [32]byte {
	encoded := encodeETC1Bytes(mcpCanonicalCallTag, mcpCanonicalCallVersion, canonicalBytes)
	mac := hmac.New(sha256.New, key)
	mac.Write(encoded)
	var out [32]byte
	copy(out[:], mac.Sum(nil))
	return out
}

// VerifyMCPCallAuthTagBytes verifies an ETC1 HMAC-SHA256 tag over raw canonical
// bytes in constant time.
func VerifyMCPCallAuthTagBytes(canonicalBytes, key []byte, provided [32]byte) bool {
	expected := MCPCallAuthTagBytes(canonicalBytes, key)
	return hmac.Equal(expected[:], provided[:])
}

func encodeETC1Bytes(schemaTag string, schemaVersion uint32, payload []byte) []byte {
	out := make([]byte, 0, 4+8+len(schemaTag)+4+1+8+len(payload))
	out = append(out, "ETC1"...)
	var u64 [8]byte
	binary.BigEndian.PutUint64(u64[:], uint64(len(schemaTag)))
	out = append(out, u64[:]...)
	out = append(out, schemaTag...)
	var u32 [4]byte
	binary.BigEndian.PutUint32(u32[:], schemaVersion)
	out = append(out, u32[:]...)
	out = append(out, 'Y')
	binary.BigEndian.PutUint64(u64[:], uint64(len(payload)))
	out = append(out, u64[:]...)
	out = append(out, payload...)
	return out
}

// ValidatedBoundWorkspace verifies issuedWorkspace is a valid `@bound:v1:`
// claim and call is a valid public CanonicalBindingCall.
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

// BindingAnchor identifies the session/turn/tool execution anchor for a binding.
type BindingAnchor struct {
	SessionID string  `json:"session_id"`
	TurnID    string  `json:"turn_id"`
	ToolUseID string  `json:"tool_use_id"`
	AgentID   *string `json:"agent_id"`
}

// Validate checks BindingAnchor field lengths and rejects control characters.
func (a BindingAnchor) Validate() error {
	for _, v := range []string{a.SessionID, a.TurnID, a.ToolUseID} {
		if !validBoundedText(v, 256) {
			return ErrInvalidAnchor
		}
	}
	if a.AgentID != nil && !validBoundedText(*a.AgentID, 256) {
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

// ValidPrefixedUUIDv7 validates `<prefix>:<lowercase-hyphenated-uuid-v7>`.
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

// ValidLexicalAbsolutePath validates that value is a non-empty absolute Unix
// path within 4096 bytes containing no control characters and no `.` or `..`
// path segments.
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

// NormalizeLexicalAbsolute validates raw as a strict lexical absolute path
// (rejecting `.` and `..` segments) and returns its cleaned form without
// redundant slashes or trailing slash (except `/`).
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

// NormalizeAbsolutePath resolves `.` and `..` components on an absolute path,
// matching Rust recovery::normalize_absolute / pi::normalize_absolute_path.
// Returns ("", false) if raw is not absolute, contains NUL, or `..` traverses
// above `/`.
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

// PathHasPrefix reports whether path equals prefix or lies strictly beneath
// prefix on a path-component boundary (both assumed normalized absolute paths).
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

func validBoundedText(value string, maxBytes int) bool {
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

func marshalCompactNoEscapeHTML(v any) ([]byte, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		return nil, err
	}
	out := buf.Bytes()
	if len(out) > 0 && out[len(out)-1] == '\n' {
		out = out[:len(out)-1]
	}
	return out, nil
}

func decodeExactJSONObject(data []byte) (map[string]json.RawMessage, error) {
	if !utf8.Valid(data) {
		return nil, ErrInvalidCall
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	tok, err := dec.Token()
	if err != nil {
		return nil, err
	}
	delim, ok := tok.(json.Delim)
	if !ok || delim != '{' {
		return nil, ErrInvalidCall
	}
	fields := make(map[string]json.RawMessage)
	for dec.More() {
		keyTok, err := dec.Token()
		if err != nil {
			return nil, err
		}
		key, ok := keyTok.(string)
		if !ok {
			return nil, ErrInvalidCall
		}
		if _, dup := fields[key]; dup {
			return nil, ErrInvalidCall
		}
		var raw json.RawMessage
		if err := dec.Decode(&raw); err != nil {
			return nil, err
		}
		fields[key] = raw
	}
	endTok, err := dec.Token()
	if err != nil {
		return nil, err
	}
	if d, ok := endTok.(json.Delim); !ok || d != '}' {
		return nil, ErrInvalidCall
	}
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		return nil, ErrInvalidCall
	}
	return fields, nil
}

func decodeStrictString(raw json.RawMessage, dst *string) error {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || trimmed[0] != '"' {
		return ErrInvalidCall
	}
	return json.Unmarshal(trimmed, dst)
}

func decodeStrictOptString(raw json.RawMessage) (*string, error) {
	trimmed := bytes.TrimSpace(raw)
	if bytes.Equal(trimmed, []byte("null")) {
		return nil, nil
	}
	var s string
	if err := decodeStrictString(trimmed, &s); err != nil {
		return nil, err
	}
	return &s, nil
}

func decodeStrictStringSlice(raw json.RawMessage) ([]string, error) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || trimmed[0] != '[' {
		return nil, ErrInvalidCall
	}
	var rawItems []json.RawMessage
	if err := json.Unmarshal(trimmed, &rawItems); err != nil {
		return nil, ErrInvalidCall
	}
	out := make([]string, len(rawItems))
	for i, item := range rawItems {
		if err := decodeStrictString(item, &out[i]); err != nil {
			return nil, ErrInvalidCall
		}
	}
	return out, nil
}
