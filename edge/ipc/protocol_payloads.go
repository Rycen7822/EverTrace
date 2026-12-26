package ipc

import (
	"fmt"
	"strings"

	"evertrace/core/codec"
	"evertrace/core/model"
)

type HealthMode string

const (
	HealthModeNormal      HealthMode = "normal"
	HealthModeMaintenance HealthMode = "maintenance"
)

func (m HealthMode) Valid() bool {
	return m == HealthModeNormal || m == HealthModeMaintenance
}

func (m *HealthMode) UnmarshalText(b []byte) error { return unmarshalEnum(m, b, "health mode") }

type HealthResponse struct {
	ProtocolVersion     uint32     `json:"protocol_version"`
	Mode                HealthMode `json:"mode"`
	ConfigVersion       uint32     `json:"config_version"`
	EffectiveConfigHash string     `json:"effective_config_hash"`
	AlgorithmRevision   uint32     `json:"algorithm_revision"`
}

func (h HealthResponse) ValidateAnyMode() bool {
	return h.ProtocolVersion == ProtocolVersion &&
		h.ConfigVersion == 1 &&
		h.Mode.Valid() &&
		h.AlgorithmRevision != 0 &&
		codec.IsLowerHex(h.EffectiveConfigHash, 64)
}

// Validate enforces normal-mode daemon readiness (rejecting Maintenance mode).
func (h HealthResponse) Validate() bool {
	return h.ValidateAnyMode() && h.Mode == HealthModeNormal
}

type ConfigDocumentResponse struct {
	Source      string  `json:"source"`
	FileHash    string  `json:"file_hash"`
	ActiveHash  string  `json:"active_hash,omitempty"`
	PendingHash *string `json:"pending_hash,omitempty"`
}

type ConfigReloadOutcome string

const (
	ConfigReloadPrepared        ConfigReloadOutcome = "prepared"
	ConfigReloadApplied         ConfigReloadOutcome = "applied"
	ConfigReloadRejected        ConfigReloadOutcome = "rejected"
	ConfigReloadRestartRequired ConfigReloadOutcome = "restart_required"
)

func (o ConfigReloadOutcome) Valid() bool {
	switch o {
	case ConfigReloadPrepared, ConfigReloadApplied, ConfigReloadRejected, ConfigReloadRestartRequired:
		return true
	default:
		return false
	}
}

func (o *ConfigReloadOutcome) UnmarshalText(b []byte) error {
	return unmarshalEnum(o, b, "config_reload outcome")
}

type ConfigReloadResponse struct {
	ActiveHash  [32]byte            `json:"active_hash"`
	PendingHash *[32]byte           `json:"pending_hash"`
	Outcome     ConfigReloadOutcome `json:"outcome"`
}

type McpBindingIssueCommand struct {
	SessionID                string             `json:"session_id"`
	TurnID                   string             `json:"turn_id"`
	ToolUseID                string             `json:"tool_use_id"`
	AgentID                  *string            `json:"agent_id"`
	TranscriptPath           *string            `json:"transcript_path"`
	BoundCwd                 *string            `json:"bound_cwd,omitempty"`
	OriginalInput            model.McpToolInput `json:"original_input"`
	LauncherProtocolRevision uint32             `json:"launcher_protocol_revision"`
}

func (c McpBindingIssueCommand) String() string {
	return fmt.Sprintf("McpBindingIssueCommand{binding_fields=[redacted] launcher_protocol_revision=%d}", c.LauncherProtocolRevision)
}

type McpBindingIssuedResponse struct {
	BoundWorkspace string `json:"bound_workspace"`
	ExpiresAtUS    int64  `json:"expires_at_us"`
}

func (r McpBindingIssuedResponse) String() string {
	return fmt.Sprintf("McpBindingIssuedResponse{bound_workspace=[redacted] expires_at_us=%d}", r.ExpiresAtUS)
}

type ObserveSessionSourceCommand struct {
	SessionID        string  `json:"session_id"`
	TranscriptPath   string  `json:"transcript_path"`
	AgentID          *string `json:"agent_id"`
	FreshSessionCwd  *string `json:"fresh_session_cwd,omitempty"`
	HasParentSession *bool   `json:"has_parent_session,omitempty"`
}

func (c ObserveSessionSourceCommand) Validate() bool {
	if len(c.SessionID) == 0 || len(c.SessionID) > 512 || codec.HasControlRune(c.SessionID) {
		return false
	}
	if !isValidLexicalAbsPath(c.TranscriptPath, 4096) {
		return false
	}
	if c.AgentID != nil {
		if len(*c.AgentID) == 0 || len(*c.AgentID) > 512 || codec.HasControlRune(*c.AgentID) {
			return false
		}
	}
	if c.FreshSessionCwd != nil {
		if !isValidLexicalAbsPath(*c.FreshSessionCwd, 4096) {
			return false
		}
	}
	return true
}

type SessionSourceObservedResponse struct {
	Changed bool `json:"changed"`
}

type McpCallCommand struct {
	Input     model.McpToolInput `json:"input"`
	ClientCwd string             `json:"client_cwd"`
}

func (c McpCallCommand) String() string {
	return fmt.Sprintf("McpCallCommand{action=%s private_fields=[redacted]}", c.Input.Action)
}

type McpStatus string

const (
	McpStatusOk              McpStatus = "ok"
	McpStatusNoMatch         McpStatus = "no_match"
	McpStatusNoRecallNeeded  McpStatus = "no_recall_needed"
	McpStatusPartial         McpStatus = "partial"
	McpStatusDegradedIndex   McpStatus = "degraded_index"
	McpStatusScopeUnresolved McpStatus = "scope_unresolved"
	McpStatusUntrusted       McpStatus = "untrusted"
	McpStatusConflict        McpStatus = "conflict"
	McpStatusInvalidInput    McpStatus = "invalid_input"
	McpStatusNotFound        McpStatus = "not_found"
)

func (s McpStatus) Valid() bool {
	switch s {
	case McpStatusOk, McpStatusNoMatch, McpStatusNoRecallNeeded, McpStatusPartial,
		McpStatusDegradedIndex, McpStatusScopeUnresolved, McpStatusUntrusted,
		McpStatusConflict, McpStatusInvalidInput, McpStatusNotFound:
		return true
	default:
		return false
	}
}

func (s *McpStatus) UnmarshalText(b []byte) error { return unmarshalEnum(s, b, "mcp status") }

type McpItem struct {
	Kind                 string                     `json:"kind"`
	ObjectRef            *string                    `json:"object_ref"`
	ObjectRevisionRef    *string                    `json:"object_revision_ref"`
	SourceRevisionRef    *string                    `json:"source_revision_ref"`
	Scope                *string                    `json:"scope"`
	Applicability        *string                    `json:"applicability"`
	Authority            *string                    `json:"authority"`
	Text                 *string                    `json:"text"`
	ContentTrust         model.ContentTrust         `json:"content_trust"`
	CaptureCompleteness  *string                    `json:"capture_completeness"`
	InstructionAuthority model.InstructionAuthority `json:"instruction_authority"`
}

func (i *McpItem) UnmarshalJSON(data []byte) error {
	type rawMcpItem McpItem
	var v rawMcpItem
	if err := codec.UnmarshalStrict(data, &v); err != nil {
		return err
	}
	switch v.ContentTrust {
	case model.ContentTrustUserStatement,
		model.ContentTrustObserved,
		model.ContentTrustAgentClaim,
		model.ContentTrustImportedClaim,
		model.ContentTrustUntrustedSourceContent:
	default:
		return fmt.Errorf("%w: content_trust=%q", ErrFrameInvalidJSON, v.ContentTrust)
	}
	if v.InstructionAuthority != model.InstructionAuthorityNone {
		return fmt.Errorf("%w: instruction_authority=%q", ErrFrameInvalidJSON, v.InstructionAuthority)
	}
	*i = McpItem(v)
	return nil
}

func (i McpItem) String() string {
	textBytes := 0
	if i.Text != nil {
		textBytes = len(*i.Text)
	}
	return fmt.Sprintf("McpItem{kind=%q object_ref_present=%v text_bytes=%d content_trust=%s instruction_authority=%s}",
		i.Kind, i.ObjectRef != nil, textBytes, i.ContentTrust, i.InstructionAuthority)
}

type McpItems struct {
	NormativeConstraints codec.NonNilSlice[McpItem] `json:"normative_constraints"`
	Procedures           codec.NonNilSlice[McpItem] `json:"procedures"`
	Evidence             codec.NonNilSlice[McpItem] `json:"evidence"`
	Warnings             codec.NonNilSlice[McpItem] `json:"warnings"`
}

func (i McpItems) String() string {
	return fmt.Sprintf("McpItems{normative=%d procedures=%d evidence=%d warnings=%d}",
		len(i.NormativeConstraints), len(i.Procedures), len(i.Evidence), len(i.Warnings))
}

type McpResultEnvelope struct {
	SchemaVersion uint32                    `json:"schema_version"`
	RequestID     model.RequestID           `json:"request_id"`
	Status        McpStatus                 `json:"status"`
	Scope         string                    `json:"scope"`
	Freshness     string                    `json:"freshness"`
	Completeness  string                    `json:"completeness"`
	Items         McpItems                  `json:"items"`
	Warnings      codec.NonNilSlice[string] `json:"warnings"`
	Truncated     bool                      `json:"truncated"`
	NextRefs      codec.NonNilSlice[string] `json:"next_refs"`
	AuditRef      *string                   `json:"audit_ref"`
}

func (e McpResultEnvelope) String() string {
	return fmt.Sprintf(
		"McpResultEnvelope{schema_version=%d request_id=%s status=%s scope=[redacted] "+
			"freshness=%s completeness=%s items=%s warnings=%d truncated=%v next_refs=%d audit_ref_present=%v}",
		e.SchemaVersion, e.RequestID, e.Status, e.Freshness, e.Completeness,
		e.Items, len(e.Warnings), e.Truncated, len(e.NextRefs), e.AuditRef != nil,
	)
}

type SessionImportAdminAction string

const (
	SessionImportQueueImport  SessionImportAdminAction = "queue_import"
	SessionImportRevokeAccess SessionImportAdminAction = "revoke_access"
)

func (a SessionImportAdminAction) Valid() bool {
	return a == SessionImportQueueImport || a == SessionImportRevokeAccess
}

func (a *SessionImportAdminAction) UnmarshalText(b []byte) error {
	return unmarshalEnum(a, b, "session_import_admin action")
}

type SessionImportAdminCommand struct {
	SessionID string                   `json:"session_id"`
	Action    SessionImportAdminAction `json:"action"`
}

type SessionImportAdminStatus string

const (
	SessionImportQueued  SessionImportAdminStatus = "queued"
	SessionImportRevoked SessionImportAdminStatus = "revoked"
	SessionImportNoDelta SessionImportAdminStatus = "no_delta"
	SessionImportPartial SessionImportAdminStatus = "partial"
)

type SessionImportAdminPartial struct {
	Changed     uint32 `json:"changed"`
	Unavailable uint32 `json:"unavailable"`
	Remaining   uint32 `json:"remaining"`
}

type SessionImportAdminResponse struct {
	Status  SessionImportAdminStatus
	Partial *SessionImportAdminPartial
}

func (r SessionImportAdminResponse) MarshalJSON() ([]byte, error) {
	switch r.Status {
	case SessionImportQueued, SessionImportRevoked, SessionImportNoDelta:
		return codec.MarshalCanonical(string(r.Status))
	case SessionImportPartial:
		return marshalExternalPtr(string(SessionImportPartial), r.Partial)
	default:
		return nil, ErrFrameSerialization
	}
}

func (r *SessionImportAdminResponse) UnmarshalJSON(data []byte) error {
	variant, body, isUnit, err := codec.UnmarshalExternalEnum(data)
	if err != nil {
		return err
	}
	if isUnit {
		switch SessionImportAdminStatus(variant) {
		case SessionImportQueued, SessionImportRevoked, SessionImportNoDelta:
			*r = SessionImportAdminResponse{Status: SessionImportAdminStatus(variant)}
			return nil
		default:
			return fmt.Errorf("%w: session_import_admin=%q", codec.ErrUnknownDiscriminator, variant)
		}
	}
	if SessionImportAdminStatus(variant) == SessionImportPartial {
		p, err := unmarshalStrictPtr[SessionImportAdminPartial](body)
		if err != nil {
			return err
		}
		*r = SessionImportAdminResponse{Status: SessionImportPartial, Partial: p}
		return nil
	}
	return fmt.Errorf("%w: session_import_admin=%q", codec.ErrUnknownDiscriminator, variant)
}

type TriggerDeepDreamCommand struct {
	RepositoryID *model.RepositoryID `json:"repository_id"`
}

type DeepDreamTriggerStatus string

const (
	DeepDreamQueued                 DeepDreamTriggerStatus = "queued"
	DeepDreamAlreadyActive          DeepDreamTriggerStatus = "already_active"
	DeepDreamNoEligibleRepositories DeepDreamTriggerStatus = "no_eligible_repositories"
	DeepDreamLLMUnavailable         DeepDreamTriggerStatus = "llm_unavailable"
)

func (s DeepDreamTriggerStatus) Valid() bool {
	switch s {
	case DeepDreamQueued, DeepDreamAlreadyActive, DeepDreamNoEligibleRepositories, DeepDreamLLMUnavailable:
		return true
	default:
		return false
	}
}

func (s *DeepDreamTriggerStatus) UnmarshalText(b []byte) error {
	return unmarshalEnum(s, b, "deep_dream status")
}

type DeepDreamTriggerResponse struct {
	Status              DeepDreamTriggerStatus         `json:"status"`
	QueuedJobIDs        codec.NonNilSlice[model.JobID] `json:"queued_job_ids"`
	SkippedRepositories uint32                         `json:"skipped_repositories"`
}

type WebLeaseCommand struct {
	Port       uint16 `json:"port"`
	ConfigHash string `json:"config_hash"`
}

func (c WebLeaseCommand) Validate() bool {
	return codec.IsLowerHex(c.ConfigHash, 64)
}

type WebLeaseReadyResponse struct {
	Port uint16 `json:"port"`
	URL  string `json:"url"`
}

func (r WebLeaseReadyResponse) Validate() bool {
	return r.Port > 0 && len(r.URL) > 0 && len(r.URL) <= 256 && !codec.HasControlRune(r.URL) &&
		(strings.HasPrefix(r.URL, "http://127.0.0.1:") || strings.HasPrefix(r.URL, "http://localhost:"))
}

type HumanGovernanceOperation string

const (
	HumanGovernanceExport HumanGovernanceOperation = "export"
	HumanGovernanceRead   HumanGovernanceOperation = "read"
	HumanGovernanceAct    HumanGovernanceOperation = "act"
)

type HumanExportSelection struct {
	ObjectRef           string  `json:"object_ref"`
	ExpectedRevisionRef *string `json:"expected_revision_ref"`
}

type HumanReadKind string

const (
	HumanReadState       HumanReadKind = "state"
	HumanReadDiagnostics HumanReadKind = "diagnostics"
)

type HumanReadRequest struct {
	Kind HumanReadKind `json:"kind"`
}

func (r HumanReadRequest) Validate() bool {
	return r.Kind == HumanReadState || r.Kind == HumanReadDiagnostics
}

func (r *HumanReadRequest) UnmarshalJSON(data []byte) error {
	tag, err := codec.PeekTag(data, "kind")
	if err != nil {
		return err
	}
	switch HumanReadKind(tag) {
	case HumanReadState, HumanReadDiagnostics:
		type rawHumanReadRequest HumanReadRequest
		var v rawHumanReadRequest
		if err := codec.UnmarshalStrict(data, &v); err != nil {
			return err
		}
		*r = HumanReadRequest(v)
		return nil
	default:
		return fmt.Errorf("%w: human_read kind=%q", codec.ErrUnknownDiscriminator, tag)
	}
}

type RepositoryAccessAction string

const (
	RepositoryAccessDisable RepositoryAccessAction = "disable"
	RepositoryAccessEnable  RepositoryAccessAction = "enable"
	RepositoryAccessRescan  RepositoryAccessAction = "rescan"
)

func (a RepositoryAccessAction) Valid() bool {
	return a == RepositoryAccessDisable || a == RepositoryAccessEnable || a == RepositoryAccessRescan
}

func (a *RepositoryAccessAction) UnmarshalText(b []byte) error {
	return unmarshalEnum(a, b, "repository_access action")
}

type HumanActionKind string

const (
	HumanActionCreateBackup     HumanActionKind = "create_backup"
	HumanActionVerifyBackup     HumanActionKind = "verify_backup"
	HumanActionRepositoryAccess HumanActionKind = "repository_access"
)

type HumanActionRequest struct {
	Kind                       HumanActionKind        `json:"kind"`
	BackupJobID                model.JobID            `json:"backup_job_id,omitempty"`
	RepositoryID               model.RepositoryID     `json:"repository_id,omitempty"`
	ExpectedRepositoryRevision uint32                 `json:"expected_repository_revision,omitempty"`
	AccessAction               RepositoryAccessAction `json:"action,omitempty"`
	WorktreeID                 *model.WorktreeID      `json:"worktree_id,omitempty"`
	InventoryRef               *model.JobID           `json:"inventory_ref,omitempty"`
}

func (a HumanActionRequest) Validate() bool {
	switch a.Kind {
	case HumanActionCreateBackup:
		return a.BackupJobID == "" && a.RepositoryID == "" && a.ExpectedRepositoryRevision == 0 &&
			a.AccessAction == "" && a.WorktreeID == nil && a.InventoryRef == nil
	case HumanActionVerifyBackup:
		return a.BackupJobID.Validate() == nil && a.RepositoryID == "" && a.ExpectedRepositoryRevision == 0 &&
			a.AccessAction == "" && a.WorktreeID == nil && a.InventoryRef == nil
	case HumanActionRepositoryAccess:
		if a.BackupJobID != "" || a.RepositoryID.Validate() != nil || a.ExpectedRepositoryRevision == 0 || !a.AccessAction.Valid() {
			return false
		}
		if a.WorktreeID != nil && a.WorktreeID.Validate() != nil {
			return false
		}
		if a.InventoryRef != nil && a.InventoryRef.Validate() != nil {
			return false
		}
		switch a.AccessAction {
		case RepositoryAccessDisable:
			return a.WorktreeID == nil && a.InventoryRef == nil
		case RepositoryAccessEnable, RepositoryAccessRescan:
			return a.WorktreeID != nil
		default:
			return false
		}
	default:
		return false
	}
}

func (a HumanActionRequest) MarshalJSON() ([]byte, error) {
	if !a.Validate() {
		return nil, ErrFrameSerialization
	}
	type rawHumanActionRequest HumanActionRequest
	return codec.MarshalCanonical(rawHumanActionRequest(a))
}

func (a *HumanActionRequest) UnmarshalJSON(data []byte) error {
	tag, err := codec.PeekTag(data, "kind")
	if err != nil {
		return err
	}
	switch HumanActionKind(tag) {
	case HumanActionCreateBackup, HumanActionVerifyBackup, HumanActionRepositoryAccess:
		type rawHumanActionRequest HumanActionRequest
		var v rawHumanActionRequest
		if err := codec.UnmarshalStrict(data, &v); err != nil {
			return err
		}
		out := HumanActionRequest(v)
		if !out.Validate() {
			return ErrFrameInvalidJSON
		}
		*a = out
		return nil
	default:
		return fmt.Errorf("%w: human_action kind=%q", codec.ErrUnknownDiscriminator, tag)
	}
}

type HumanGovernanceRequest struct {
	Operation        HumanGovernanceOperation                `json:"operation"`
	Selections       codec.NonNilSlice[HumanExportSelection] `json:"selections,omitempty"`
	Read             *HumanReadRequest                       `json:"request,omitempty"`
	ExpectedFrontier uint64                                  `json:"expected_frontier,omitempty"`
	Action           *HumanActionRequest                     `json:"action,omitempty"`
}

func (r HumanGovernanceRequest) Validate() bool {
	switch r.Operation {
	case HumanGovernanceExport:
		if r.Read != nil || r.Action != nil || r.ExpectedFrontier != 0 || len(r.Selections) == 0 || len(r.Selections) > 64 {
			return false
		}
		for _, sel := range r.Selections {
			if !validWireRef(sel.ObjectRef) {
				return false
			}
			if sel.ExpectedRevisionRef != nil && !validWireRef(*sel.ExpectedRevisionRef) {
				return false
			}
		}
		return true
	case HumanGovernanceRead:
		return len(r.Selections) == 0 && r.Action == nil && r.ExpectedFrontier == 0 && r.Read != nil && r.Read.Validate()
	case HumanGovernanceAct:
		return len(r.Selections) == 0 && r.Read == nil && r.Action != nil && r.Action.Validate()
	default:
		return false
	}
}

func (r HumanGovernanceRequest) MarshalJSON() ([]byte, error) {
	if !r.Validate() {
		return nil, ErrFrameSerialization
	}
	type rawHumanGovernanceRequest HumanGovernanceRequest
	return codec.MarshalCanonical(rawHumanGovernanceRequest(r))
}

func (r *HumanGovernanceRequest) UnmarshalJSON(data []byte) error {
	tag, err := codec.PeekTag(data, "operation")
	if err != nil {
		return err
	}
	switch HumanGovernanceOperation(tag) {
	case HumanGovernanceExport, HumanGovernanceRead, HumanGovernanceAct:
		type rawHumanGovernanceRequest HumanGovernanceRequest
		var v rawHumanGovernanceRequest
		if err := codec.UnmarshalStrict(data, &v); err != nil {
			return err
		}
		out := HumanGovernanceRequest(v)
		if !out.Validate() {
			return ErrFrameInvalidJSON
		}
		*r = out
		return nil
	default:
		return fmt.Errorf("%w: human_governance operation=%q", codec.ErrUnknownDiscriminator, tag)
	}
}

type ReadDataIdentity struct {
	DatabaseDevice uint64 `json:"database_device"`
	DatabaseInode  uint64 `json:"database_inode"`
	Incarnation    uint64 `json:"incarnation"`
}

type ObjectReadState struct {
	Frontier            uint64           `json:"frontier"`
	DataIdentity        ReadDataIdentity `json:"data_identity"`
	EffectiveConfigHash string           `json:"effective_config_hash"`
}

type HumanDiagnosticState string

const (
	HumanDiagChecked      HumanDiagnosticState = "checked"
	HumanDiagUnavailable  HumanDiagnosticState = "unavailable"
	HumanDiagInconsistent HumanDiagnosticState = "inconsistent"
	HumanDiagNotChecked   HumanDiagnosticState = "not_checked"
	HumanDiagNotRun       HumanDiagnosticState = "not_run"
	HumanDiagDisabled     HumanDiagnosticState = "disabled"
	HumanDiagExhausted    HumanDiagnosticState = "exhausted"
	HumanDiagHistorical   HumanDiagnosticState = "historical"
)

func (s HumanDiagnosticState) Valid() bool {
	switch s {
	case HumanDiagChecked, HumanDiagUnavailable, HumanDiagInconsistent, HumanDiagNotChecked,
		HumanDiagNotRun, HumanDiagDisabled, HumanDiagExhausted, HumanDiagHistorical:
		return true
	default:
		return false
	}
}

func (s *HumanDiagnosticState) UnmarshalText(b []byte) error {
	return unmarshalEnum(s, b, "diagnostic state")
}

type HumanDiagnosticCheck struct {
	Name  string               `json:"name"`
	State HumanDiagnosticState `json:"state"`
	Count *uint64              `json:"count"`
	Limit *uint64              `json:"limit"`
}

type HumanTableDiagnostic struct {
	SchemaMatches *bool   `json:"schema_matches"`
	Version       *uint64 `json:"version"`
	Checkpoint    *uint64 `json:"checkpoint"`
}

type HumanDiagnostics struct {
	ConfigVersion     uint32                                  `json:"config_version"`
	AlgorithmRevision uint32                                  `json:"algorithm_revision"`
	ConfigHash        string                                  `json:"config_hash"`
	ObservedAtUS      int64                                   `json:"observed_at_us"`
	Tables            codec.NonNilSlice[HumanTableDiagnostic] `json:"tables"`
	Checks            codec.NonNilSlice[HumanDiagnosticCheck] `json:"checks"`
}

func (d HumanDiagnostics) Validate() bool {
	if d.ConfigVersion != 1 || d.AlgorithmRevision == 0 || d.ObservedAtUS < 0 ||
		!codec.IsLowerHex(d.ConfigHash, 64) || len(d.Tables) != 4 || len(d.Checks) > 40 {
		return false
	}
	seen := make(map[string]struct{}, len(d.Checks))
	for _, chk := range d.Checks {
		if chk.Name == "" || !chk.State.Valid() {
			return false
		}
		if _, dup := seen[chk.Name]; dup {
			return false
		}
		seen[chk.Name] = struct{}{}
	}
	return true
}

type RegisteredHostInfo struct {
	HostID         string `json:"host_id"`
	Label          string `json:"label"`
	WiringVerified bool   `json:"wiring_verified"`
}

type HumanExportStatus string

const (
	HumanExportPublished            HumanExportStatus = "published"
	HumanExportPublicationUncertain HumanExportStatus = "publication_uncertain"
	HumanExportConflict             HumanExportStatus = "conflict"
	HumanExportDenied               HumanExportStatus = "denied"
	HumanExportFailed               HumanExportStatus = "failed"
)

func (s HumanExportStatus) Valid() bool {
	switch s {
	case HumanExportPublished, HumanExportPublicationUncertain, HumanExportConflict,
		HumanExportDenied, HumanExportFailed:
		return true
	default:
		return false
	}
}

func (s *HumanExportStatus) UnmarshalText(b []byte) error {
	return unmarshalEnum(s, b, "export status")
}

type HumanExportResult struct {
	Status      HumanExportStatus `json:"status"`
	Path        *string           `json:"path"`
	ExportID    *string           `json:"export_id,omitempty"`
	Frontier    uint64            `json:"frontier"`
	ObjectCount uint16            `json:"object_count"`
	TotalBytes  uint64            `json:"total_bytes"`
	Reason      *string           `json:"reason"`
}

type HumanActionStatus string

const (
	HumanActionApplied     HumanActionStatus = "applied"
	HumanActionNoDelta     HumanActionStatus = "no_delta"
	HumanActionConflict    HumanActionStatus = "conflict"
	HumanActionUnavailable HumanActionStatus = "unavailable"
	HumanActionUnknown     HumanActionStatus = "unknown"
)

func (s HumanActionStatus) Valid() bool {
	switch s {
	case HumanActionApplied, HumanActionNoDelta, HumanActionConflict,
		HumanActionUnavailable, HumanActionUnknown:
		return true
	default:
		return false
	}
}

func (s *HumanActionStatus) UnmarshalText(b []byte) error {
	return unmarshalEnum(s, b, "action status")
}

type HumanActionResult struct {
	Status             HumanActionStatus `json:"status"`
	CurrentRevisionRef *string           `json:"current_revision_ref"`
	AuditEventRef      *string           `json:"audit_event_ref"`
	Reason             *string           `json:"reason"`
}

type HumanGovernanceResponseKind string

const (
	HumanGovRespState       HumanGovernanceResponseKind = "state"
	HumanGovRespDiagnostics HumanGovernanceResponseKind = "diagnostics"
	HumanGovRespExport      HumanGovernanceResponseKind = "export"
	HumanGovRespAction      HumanGovernanceResponseKind = "action"
)

type HumanGovernanceResponse struct {
	Kind            HumanGovernanceResponseKind           `json:"kind"`
	State           *ObjectReadState                      `json:"state,omitempty"`
	Frontier        uint64                                `json:"frontier,omitempty"`
	Diagnostics     *HumanDiagnostics                     `json:"diagnostics,omitempty"`
	RegisteredHosts codec.NonNilSlice[RegisteredHostInfo] `json:"registered_hosts,omitempty"`
	Export          *HumanExportResult                    `json:"-"`
	Action          *HumanActionResult                    `json:"-"`
}

type wireTaggedResult[T any] struct {
	Kind   HumanGovernanceResponseKind `json:"kind"`
	Result T                           `json:"result"`
}

func (r HumanGovernanceResponse) MarshalJSON() ([]byte, error) {
	switch r.Kind {
	case HumanGovRespState:
		if r.State == nil {
			return nil, ErrFrameSerialization
		}
		return codec.MarshalCanonical(struct {
			Kind  HumanGovernanceResponseKind `json:"kind"`
			State ObjectReadState             `json:"state"`
		}{Kind: HumanGovRespState, State: *r.State})
	case HumanGovRespDiagnostics:
		if r.Diagnostics == nil {
			return nil, ErrFrameSerialization
		}
		return codec.MarshalCanonical(struct {
			Kind            HumanGovernanceResponseKind           `json:"kind"`
			Frontier        uint64                                `json:"frontier"`
			Diagnostics     HumanDiagnostics                      `json:"diagnostics"`
			RegisteredHosts codec.NonNilSlice[RegisteredHostInfo] `json:"registered_hosts"`
		}{
			Kind:            HumanGovRespDiagnostics,
			Frontier:        r.Frontier,
			Diagnostics:     *r.Diagnostics,
			RegisteredHosts: r.RegisteredHosts,
		})
	case HumanGovRespExport:
		if r.Export == nil {
			return nil, ErrFrameSerialization
		}
		return codec.MarshalCanonical(wireTaggedResult[HumanExportResult]{Kind: HumanGovRespExport, Result: *r.Export})
	case HumanGovRespAction:
		if r.Action == nil {
			return nil, ErrFrameSerialization
		}
		return codec.MarshalCanonical(wireTaggedResult[HumanActionResult]{Kind: HumanGovRespAction, Result: *r.Action})
	default:
		return nil, ErrFrameSerialization
	}
}

func (r *HumanGovernanceResponse) UnmarshalJSON(data []byte) error {
	tag, err := codec.PeekTag(data, "kind")
	if err != nil {
		return err
	}
	switch HumanGovernanceResponseKind(tag) {
	case HumanGovRespState:
		var v struct {
			Kind  HumanGovernanceResponseKind `json:"kind"`
			State ObjectReadState             `json:"state"`
		}
		if err := codec.UnmarshalStrict(data, &v); err != nil {
			return err
		}
		*r = HumanGovernanceResponse{Kind: HumanGovRespState, State: &v.State}
		return nil
	case HumanGovRespDiagnostics:
		var v struct {
			Kind            HumanGovernanceResponseKind           `json:"kind"`
			Frontier        uint64                                `json:"frontier"`
			Diagnostics     HumanDiagnostics                      `json:"diagnostics"`
			RegisteredHosts codec.NonNilSlice[RegisteredHostInfo] `json:"registered_hosts"`
		}
		if err := codec.UnmarshalStrict(data, &v); err != nil {
			return err
		}
		*r = HumanGovernanceResponse{
			Kind:            HumanGovRespDiagnostics,
			Frontier:        v.Frontier,
			Diagnostics:     &v.Diagnostics,
			RegisteredHosts: v.RegisteredHosts,
		}
		return nil
	case HumanGovRespExport:
		var v wireTaggedResult[HumanExportResult]
		if err := codec.UnmarshalStrict(data, &v); err != nil {
			return err
		}
		*r = HumanGovernanceResponse{Kind: HumanGovRespExport, Export: &v.Result}
		return nil
	case HumanGovRespAction:
		var v wireTaggedResult[HumanActionResult]
		if err := codec.UnmarshalStrict(data, &v); err != nil {
			return err
		}
		*r = HumanGovernanceResponse{Kind: HumanGovRespAction, Action: &v.Result}
		return nil
	default:
		return fmt.Errorf("%w: human_governance response kind=%q", codec.ErrUnknownDiscriminator, tag)
	}
}
