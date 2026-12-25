package model

import (
	"bytes"
	"errors"
	"fmt"
	"math"
	"strings"
	"unicode"

	"evertrace/internal/canonical"
	"evertrace/internal/codec"
)

// --- Unified Scope ---

type ScopeKind string

const (
	ScopeGlobal     ScopeKind = "global"
	ScopeRepository ScopeKind = "repository"
	ScopeWorktree   ScopeKind = "worktree"
	ScopeTask       ScopeKind = "task"
)

// Scope unifies Rust's separate AtomScope / ProcedureScope / MemoryScope types
// with exact specificity order: Task(4) > Worktree(3) > Repository(2) > Global(1).
type Scope struct {
	Kind         ScopeKind    `json:"kind"`
	TaskID       TaskID       `json:"task_id,omitempty"`
	RepositoryID RepositoryID `json:"repository_instance_id,omitempty"`
	WorktreeID   WorktreeID   `json:"worktree_instance_id,omitempty"`
}

func GlobalScope() Scope { return Scope{Kind: ScopeGlobal} }
func RepositoryScope(repo RepositoryID) Scope {
	return Scope{Kind: ScopeRepository, RepositoryID: repo}
}
func WorktreeScope(repo RepositoryID, wt WorktreeID) Scope {
	return Scope{Kind: ScopeWorktree, RepositoryID: repo, WorktreeID: wt}
}
func TaskScope(task TaskID) Scope {
	return Scope{Kind: ScopeTask, TaskID: task}
}

func (s Scope) Specificity() uint8 {
	switch s.Kind {
	case ScopeTask:
		return 4
	case ScopeWorktree:
		return 3
	case ScopeRepository:
		return 2
	case ScopeGlobal:
		return 1
	default:
		return 0
	}
}

func (s Scope) IsLocal() bool { return s.Kind != ScopeGlobal }

func (s Scope) Validate() error {
	switch s.Kind {
	case ScopeGlobal:
		if s.TaskID != "" || s.RepositoryID != "" || s.WorktreeID != "" {
			return NewError(ErrorInvalidInput, "global scope must not carry scope IDs")
		}
		return nil
	case ScopeRepository:
		if s.TaskID != "" || s.WorktreeID != "" || s.RepositoryID.Validate() != nil {
			return NewError(ErrorInvalidInput, "repository scope requires valid repository_id only")
		}
		return nil
	case ScopeWorktree:
		if s.TaskID != "" || s.RepositoryID.Validate() != nil || s.WorktreeID.Validate() != nil {
			return NewError(ErrorInvalidInput, "worktree scope requires valid repository_id and worktree_id")
		}
		return nil
	case ScopeTask:
		if s.RepositoryID != "" || s.WorktreeID != "" || s.TaskID.Validate() != nil {
			return NewError(ErrorInvalidInput, "task scope requires valid task_id only")
		}
		return nil
	default:
		return NewError(ErrorInvalidInput, "unknown scope kind")
	}
}

// ValidateForProcedure restricts Scope to Global, Repository, or Worktree (no Task).
func (s Scope) ValidateForProcedure() error {
	if s.Kind == ScopeTask {
		return NewError(ErrorInvalidInput, "procedure scope cannot be task")
	}
	return s.Validate()
}

// Contains reports whether s encloses candidate (Global > Repository > Worktree; exact match for Task).
func (s Scope) Contains(candidate Scope) bool {
	if s.Kind == ScopeGlobal {
		return true
	}
	switch s.Kind {
	case ScopeTask:
		return candidate.Kind == ScopeTask && s.TaskID == candidate.TaskID
	case ScopeWorktree:
		return candidate.Kind == ScopeWorktree &&
			s.RepositoryID == candidate.RepositoryID &&
			s.WorktreeID == candidate.WorktreeID
	case ScopeRepository:
		return (candidate.Kind == ScopeRepository || candidate.Kind == ScopeWorktree) &&
			s.RepositoryID == candidate.RepositoryID
	default:
		return false
	}
}

// CanonicalValue encodes Scope into deterministic ETC1 representation.
func (s Scope) CanonicalValue() canonical.Value {
	switch s.Kind {
	case ScopeTask:
		return canonical.Map(
			canonical.Entry("kind", canonical.String("task")),
			canonical.Entry("task_id", canonical.String(s.TaskID.String())),
		)
	case ScopeWorktree:
		return canonical.Map(
			canonical.Entry("kind", canonical.String("worktree")),
			canonical.Entry("repository_instance_id", canonical.String(s.RepositoryID.String())),
			canonical.Entry("worktree_instance_id", canonical.String(s.WorktreeID.String())),
		)
	case ScopeRepository:
		return canonical.Map(
			canonical.Entry("kind", canonical.String("repository")),
			canonical.Entry("repository_instance_id", canonical.String(s.RepositoryID.String())),
		)
	default:
		return canonical.Map(canonical.Entry("kind", canonical.String("global")))
	}
}

func (s *Scope) UnmarshalJSON(data []byte) error {
	tag, err := codec.PeekTag(data, "kind")
	if err != nil {
		return err
	}
	switch ScopeKind(tag) {
	case ScopeGlobal:
		var v struct {
			Kind string `json:"kind"`
		}
		if err := codec.UnmarshalStrict(data, &v); err != nil {
			return err
		}
		*s = GlobalScope()
		return nil
	case ScopeTask:
		var v struct {
			Kind   string `json:"kind"`
			TaskID TaskID `json:"task_id"`
		}
		if err := codec.UnmarshalStrict(data, &v); err != nil {
			return err
		}
		out := TaskScope(v.TaskID)
		if err := out.Validate(); err != nil {
			return err
		}
		*s = out
		return nil
	case ScopeRepository:
		var v struct {
			Kind         string       `json:"kind"`
			RepositoryID RepositoryID `json:"repository_instance_id"`
		}
		if err := codec.UnmarshalStrict(data, &v); err != nil {
			return err
		}
		out := RepositoryScope(v.RepositoryID)
		if err := out.Validate(); err != nil {
			return err
		}
		*s = out
		return nil
	case ScopeWorktree:
		var v struct {
			Kind         string       `json:"kind"`
			RepositoryID RepositoryID `json:"repository_instance_id"`
			WorktreeID   WorktreeID   `json:"worktree_instance_id"`
		}
		if err := codec.UnmarshalStrict(data, &v); err != nil {
			return err
		}
		out := WorktreeScope(v.RepositoryID, v.WorktreeID)
		if err := out.Validate(); err != nil {
			return err
		}
		*s = out
		return nil
	default:
		return fmt.Errorf("%w: kind=%q", codec.ErrUnknownDiscriminator, tag)
	}
}

func (s Scope) MarshalJSON() ([]byte, error) {
	if err := s.Validate(); err != nil {
		return nil, err
	}
	switch s.Kind {
	case ScopeGlobal:
		return codec.MarshalCanonical(struct {
			Kind ScopeKind `json:"kind"`
		}{Kind: ScopeGlobal})
	case ScopeTask:
		return codec.MarshalCanonical(struct {
			Kind   ScopeKind `json:"kind"`
			TaskID TaskID    `json:"task_id"`
		}{Kind: ScopeTask, TaskID: s.TaskID})
	case ScopeRepository:
		return codec.MarshalCanonical(struct {
			Kind         ScopeKind    `json:"kind"`
			RepositoryID RepositoryID `json:"repository_instance_id"`
		}{Kind: ScopeRepository, RepositoryID: s.RepositoryID})
	case ScopeWorktree:
		return codec.MarshalCanonical(struct {
			Kind         ScopeKind    `json:"kind"`
			RepositoryID RepositoryID `json:"repository_instance_id"`
			WorktreeID   WorktreeID   `json:"worktree_instance_id"`
		}{Kind: ScopeWorktree, RepositoryID: s.RepositoryID, WorktreeID: s.WorktreeID})
	default:
		return nil, NewError(ErrorInvalidInput, "unknown scope kind")
	}
}

// CoreScopeIdentity is the adjacently tagged L3 Core scope (`global` or `repository`).
type CoreScopeIdentity struct {
	Kind         ScopeKind    `json:"kind"`
	RepositoryID RepositoryID `json:"id,omitempty"`
}

func GlobalCoreScope() CoreScopeIdentity { return CoreScopeIdentity{Kind: ScopeGlobal} }
func RepositoryCoreScope(repo RepositoryID) CoreScopeIdentity {
	return CoreScopeIdentity{Kind: ScopeRepository, RepositoryID: repo}
}

func (c CoreScopeIdentity) Validate() error {
	switch c.Kind {
	case ScopeGlobal:
		if c.RepositoryID != "" {
			return NewError(ErrorInvalidInput, "global core scope must not have repository id")
		}
		return nil
	case ScopeRepository:
		return c.RepositoryID.Validate()
	default:
		return NewError(ErrorInvalidInput, "invalid core scope kind")
	}
}

func (c CoreScopeIdentity) AsScope() Scope {
	if c.Kind == ScopeRepository {
		return RepositoryScope(c.RepositoryID)
	}
	return GlobalScope()
}

func (c CoreScopeIdentity) ProjectionID() (CoreProjectionID, error) {
	if err := c.Validate(); err != nil {
		return "", err
	}
	var val canonical.Value
	if c.Kind == ScopeGlobal {
		val = canonical.String("global")
	} else {
		val = canonical.String(c.RepositoryID.String())
	}
	d, err := canonical.SHA256("evertrace.core.scope", 1, val)
	if err != nil {
		return "", err
	}
	return CoreProjectionIDFromDigest(d), nil
}

func (c CoreScopeIdentity) MarshalJSON() ([]byte, error) {
	if err := c.Validate(); err != nil {
		return nil, err
	}
	if c.Kind == ScopeGlobal {
		return codec.MarshalAdjacent("kind", "global", "id", nil, false)
	}
	return codec.MarshalAdjacent("kind", "repository", "id", c.RepositoryID, true)
}

func (c *CoreScopeIdentity) UnmarshalJSON(data []byte) error {
	tag, content, hasContent, err := codec.UnmarshalAdjacent(data, "kind", "id")
	if err != nil {
		return err
	}
	switch ScopeKind(tag) {
	case ScopeGlobal:
		if hasContent {
			return NewError(ErrorInvalidInput, "global core scope must not include id")
		}
		*c = GlobalCoreScope()
		return nil
	case ScopeRepository:
		if !hasContent {
			return NewError(ErrorInvalidInput, "repository core scope requires id")
		}
		var id RepositoryID
		if err := codec.UnmarshalStrict(content, &id); err != nil {
			return err
		}
		*c = RepositoryCoreScope(id)
		return nil
	default:
		return fmt.Errorf("%w: kind=%q", codec.ErrUnknownDiscriminator, tag)
	}
}

// --- Layer 0 TrustState & TrustEvidence ---

type TrustState string

const (
	TrustTrusted   TrustState = "trusted"
	TrustUntrusted TrustState = "untrusted"
	TrustUnknown   TrustState = "unknown"
)

func (t TrustState) Valid() bool {
	return t == TrustTrusted || t == TrustUntrusted || t == TrustUnknown
}

func (t *TrustState) UnmarshalText(b []byte) error {
	v := TrustState(b)
	if !v.Valid() {
		return NewError(ErrorInvalidInput, "invalid trust state")
	}
	*t = v
	return nil
}

// TrustEvidence lives in Layer 0 (internal/model) so Layer 1 adapters never import Layer 2 repo.
type TrustEvidence struct {
	State                   TrustState `json:"state"`
	CanonicalRepositoryPath string     `json:"canonical_repository_path,omitempty"`
	HostKind                string     `json:"host_kind,omitempty"`
	PolicySourceKind        string     `json:"policy_source_kind,omitempty"`
	SourceRevision          string     `json:"source_revision,omitempty"`
	ContentDigest           string     `json:"content_digest,omitempty"`
	EvidenceRefs            []string   `json:"evidence_refs,omitempty"`
}

func (e TrustEvidence) Validate() error {
	if !e.State.Valid() {
		return NewError(ErrorInvalidInput, "invalid trust state")
	}
	if e.CanonicalRepositoryPath != "" {
		if len(e.CanonicalRepositoryPath) > 4096 || hasControlChars(e.CanonicalRepositoryPath) || !strings.HasPrefix(e.CanonicalRepositoryPath, "/") {
			return NewError(ErrorInvalidInput, "invalid canonical repository path")
		}
	}
	if e.ContentDigest != "" && !isLowerHex64(e.ContentDigest) {
		return NewError(ErrorInvalidInput, "invalid trust content digest")
	}
	seen := make(map[string]struct{}, len(e.EvidenceRefs))
	for _, ref := range e.EvidenceRefs {
		if ref == "" || len(ref) > 512 || hasControlChars(ref) {
			return NewError(ErrorInvalidInput, "invalid trust evidence ref")
		}
		if _, dup := seen[ref]; dup {
			return NewError(ErrorInvalidInput, "duplicate trust evidence ref")
		}
		seen[ref] = struct{}{}
	}
	return nil
}

// --- Microsecond Timestamp & Precision Validator ---

type EventTimeProvenanceKind string

const (
	EventTimeSourceTimestamp    EventTimeProvenanceKind = "source_timestamp"
	EventTimeRecordedAtFallback EventTimeProvenanceKind = "recorded_at_fallback"
)

// EventTimeProvenance describes timestamp origin without claiming external clock truth.
type EventTimeProvenance struct {
	Kind             EventTimeProvenanceKind `json:"kind"`
	UTCOffsetSeconds int32                   `json:"utc_offset_seconds,omitempty"`
	PrecisionUS      uint32                  `json:"precision_us,omitempty"`
	UncertaintyUS    *uint64                 `json:"uncertainty_us,omitempty"`
}

func IsValidPrecisionUS(precisionUS uint32) bool {
	switch precisionUS {
	case 1, 10, 100, 1_000, 10_000, 100_000, 1_000_000:
		return true
	default:
		return false
	}
}

func (p EventTimeProvenance) Validate(eventTimeUS, recordedAtUS int64) error {
	if eventTimeUS < 0 || recordedAtUS < 0 {
		return NewError(ErrorInvalidInput, "timestamps must be non-negative microseconds")
	}
	switch p.Kind {
	case EventTimeSourceTimestamp:
		if p.UTCOffsetSeconds < -86_340 || p.UTCOffsetSeconds > 86_340 || p.UTCOffsetSeconds%60 != 0 {
			return NewError(ErrorInvalidInput, "invalid utc_offset_seconds")
		}
		if !IsValidPrecisionUS(p.PrecisionUS) {
			return NewError(ErrorInvalidInput, "invalid precision_us")
		}
		if eventTimeUS%int64(p.PrecisionUS) != 0 {
			return NewError(ErrorInvalidInput, "event_time_us does not align with precision_us")
		}
		if p.UncertaintyUS != nil && *p.UncertaintyUS > math.MaxInt64 {
			return NewError(ErrorInvalidInput, "uncertainty_us exceeds i64 max")
		}
		return nil
	case EventTimeRecordedAtFallback:
		if eventTimeUS != recordedAtUS {
			return NewError(ErrorInvalidInput, "recorded_at_fallback requires event_time_us == recorded_at_us")
		}
		return nil
	default:
		return NewError(ErrorInvalidInput, "invalid event_time_provenance kind")
	}
}

func (p EventTimeProvenance) MarshalJSON() ([]byte, error) {
	switch p.Kind {
	case EventTimeSourceTimestamp:
		return codec.MarshalCanonical(struct {
			Kind             EventTimeProvenanceKind `json:"kind"`
			UTCOffsetSeconds int32                   `json:"utc_offset_seconds"`
			PrecisionUS      uint32                  `json:"precision_us"`
			UncertaintyUS    *uint64                 `json:"uncertainty_us,omitempty"`
		}{
			Kind:             p.Kind,
			UTCOffsetSeconds: p.UTCOffsetSeconds,
			PrecisionUS:      p.PrecisionUS,
			UncertaintyUS:    p.UncertaintyUS,
		})
	case EventTimeRecordedAtFallback:
		return codec.MarshalCanonical(struct {
			Kind EventTimeProvenanceKind `json:"kind"`
		}{Kind: p.Kind})
	default:
		return nil, NewError(ErrorInvalidInput, "invalid event_time_provenance kind")
	}
}

func (p *EventTimeProvenance) UnmarshalJSON(data []byte) error {
	tag, err := codec.PeekTag(data, "kind")
	if err != nil {
		return err
	}
	switch EventTimeProvenanceKind(tag) {
	case EventTimeSourceTimestamp:
		var v struct {
			Kind             EventTimeProvenanceKind `json:"kind"`
			UTCOffsetSeconds int32                   `json:"utc_offset_seconds"`
			PrecisionUS      uint32                  `json:"precision_us"`
			UncertaintyUS    *uint64                 `json:"uncertainty_us"`
		}
		if err := codec.UnmarshalStrict(data, &v); err != nil {
			return err
		}
		*p = EventTimeProvenance{
			Kind:             EventTimeSourceTimestamp,
			UTCOffsetSeconds: v.UTCOffsetSeconds,
			PrecisionUS:      v.PrecisionUS,
			UncertaintyUS:    v.UncertaintyUS,
		}
		return nil
	case EventTimeRecordedAtFallback:
		var v struct {
			Kind EventTimeProvenanceKind `json:"kind"`
		}
		if err := codec.UnmarshalStrict(data, &v); err != nil {
			return err
		}
		*p = EventTimeProvenance{Kind: EventTimeRecordedAtFallback}
		return nil
	default:
		return fmt.Errorf("%w: kind=%q", codec.ErrUnknownDiscriminator, tag)
	}
}

// ValidateTimestampPair checks microsecond timestamp invariants and clock-skew rules:
// without EventTimeProvenance, event_time_us <= recorded_at_us is required;
// with EventTimeProvenance, external event clocks may lead recorded_at_us.
func ValidateTimestampPair(eventTimeUS, recordedAtUS int64, prov *EventTimeProvenance) error {
	if eventTimeUS < 0 || recordedAtUS < 0 {
		return NewError(ErrorInvalidInput, "timestamps must be non-negative microseconds")
	}
	if prov != nil {
		return prov.Validate(eventTimeUS, recordedAtUS)
	}
	if eventTimeUS > recordedAtUS {
		return NewError(ErrorInvalidInput, "event_time_us exceeds recorded_at_us without provenance")
	}
	return nil
}

// --- MCP Tool Wire Input ---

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

// String redacts workspace and input contents to prevent log leakage.
func (m McpToolInput) String() string {
	return fmt.Sprintf("McpToolInput{action=%s workspace=[redacted] input_bytes=%d refs_count=%d}", m.Action, len(m.Input), len(m.Refs))
}

// --- Shared Validation Helpers ---

func hasControlChars(s string) bool {
	for _, r := range s {
		if unicode.IsControl(r) {
			return true
		}
	}
	return false
}

func hasControlCharsExceptNewline(s string) bool {
	for _, r := range s {
		if unicode.IsControl(r) && r != '\n' {
			return true
		}
	}
	return false
}

func validIdentifier(s string, maxBytes int) bool {
	if len(s) == 0 || len(s) > maxBytes {
		return false
	}
	for i := 0; i < len(s); i++ {
		b := s[i]
		ok := (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || (b >= '0' && b <= '9') ||
			b == ':' || b == '_' || b == '-' || b == '.'
		if !ok {
			return false
		}
	}
	return true
}

func validBoundedText(s string, maxBytes int) bool {
	return len(s) > 0 && len(s) <= maxBytes && !hasControlChars(s)
}

func validTrimmedText(s string, maxBytes int) bool {
	return strings.TrimSpace(s) != "" && len(s) <= maxBytes && !hasControlChars(s)
}

func validMultilineText(s string, maxBytes int) bool {
	return strings.TrimSpace(s) != "" && len(s) <= maxBytes && !hasControlCharsExceptNewline(s)
}

func strictlySortedStrings[T ~string](vals []T) bool {
	for i := 1; i < len(vals); i++ {
		if vals[i-1] >= vals[i] {
			return false
		}
	}
	return true
}

func containsAllStrings[T ~string](haystack, needles []T) bool {
	if len(needles) == 0 {
		return true
	}
	set := make(map[T]struct{}, len(haystack))
	for _, v := range haystack {
		set[v] = struct{}{}
	}
	for _, n := range needles {
		if _, ok := set[n]; !ok {
			return false
		}
	}
	return true
}

func isStrictSupersetStrings[T ~string](sup, sub []T) bool {
	return len(sup) > len(sub) && containsAllStrings(sup, sub)
}
