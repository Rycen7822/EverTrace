package ipc

import (
	"fmt"
	"strings"

	"evertrace/internal/codec"
	"evertrace/internal/hostwire"
	"evertrace/internal/model"
)

// --- Health & Host Canary Payloads ---

type HealthMode string

const (
	HealthModeNormal      HealthMode = "normal"
	HealthModeMaintenance HealthMode = "maintenance"
)

func (m HealthMode) Valid() bool {
	return m == HealthModeNormal || m == HealthModeMaintenance
}

func (m *HealthMode) UnmarshalText(b []byte) error { return unmarshalEnum(m, b, "health mode") }

type HostCanaryStatus string

const (
	HostCanaryNotRun          HostCanaryStatus = "not_run"
	HostCanaryRunning         HostCanaryStatus = "running"
	HostCanaryUnavailable     HostCanaryStatus = "unavailable"
	HostCanaryBudgetExceeded  HostCanaryStatus = "budget_exceeded"
	HostCanaryEvidenceMissing HostCanaryStatus = "evidence_missing"
	HostCanaryTimedOut        HostCanaryStatus = "timed_out"
	HostCanaryIdentityChanged HostCanaryStatus = "identity_changed"
	HostCanaryInterrupted     HostCanaryStatus = "interrupted"
	HostCanaryObserved        HostCanaryStatus = "observed"
)

func (s HostCanaryStatus) Valid() bool {
	switch s {
	case HostCanaryNotRun, HostCanaryRunning, HostCanaryUnavailable, HostCanaryBudgetExceeded,
		HostCanaryEvidenceMissing, HostCanaryTimedOut, HostCanaryIdentityChanged,
		HostCanaryInterrupted, HostCanaryObserved:
		return true
	default:
		return false
	}
}

func (s *HostCanaryStatus) UnmarshalText(b []byte) error {
	return unmarshalEnum(s, b, "host_canary status")
}

type HostCanaryDiagnostic struct {
	Status                 HostCanaryStatus `json:"status"`
	NativeDeliveryObserved bool             `json:"native_delivery_observed"`
	McpClaimConsumed       bool             `json:"mcp_claim_consumed"`
	CaptureReceiptObserved bool             `json:"capture_receipt_observed"`
	SimulatedLocalSmoke    bool             `json:"simulated_local_smoke,omitempty"`
}

func (d HostCanaryDiagnostic) Validate() bool {
	if !d.Status.Valid() {
		return false
	}
	if d.CaptureReceiptObserved && !d.NativeDeliveryObserved {
		return false
	}
	switch d.Status {
	case HostCanaryObserved:
		return d.NativeDeliveryObserved && d.McpClaimConsumed
	case HostCanaryEvidenceMissing:
		return true
	default:
		return !d.NativeDeliveryObserved && !d.McpClaimConsumed && !d.CaptureReceiptObserved
	}
}

type HealthResponse struct {
	ProtocolVersion     uint32                `json:"protocol_version"`
	Mode                HealthMode            `json:"mode"`
	ConfigVersion       uint32                `json:"config_version"`
	EffectiveConfigHash string                `json:"effective_config_hash"`
	AlgorithmRevision   uint32                `json:"algorithm_revision"`
	HostCanary          *HostCanaryDiagnostic `json:"host_canary,omitempty"`
}

// ValidateAnyMode validates structural HealthResponse invariants across all
// valid operating modes (Normal and Maintenance).
func (h HealthResponse) ValidateAnyMode() bool {
	return h.ProtocolVersion == ProtocolVersion &&
		(h.HostCanary == nil || h.HostCanary.Validate()) &&
		h.ConfigVersion == 1 &&
		h.Mode.Valid() &&
		h.AlgorithmRevision != 0 &&
		isLowerHex64(h.EffectiveConfigHash)
}

// Validate enforces normal-mode daemon readiness matching Rust HealthResponse::validate.
func (h HealthResponse) Validate() bool {
	return h.ValidateAnyMode() && h.Mode == HealthModeNormal
}

// --- Config Payloads ---

type ConfigWriteCommand struct {
	Source           string `json:"source"`
	ExpectedFileHash string `json:"expected_file_hash"`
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

type RunHostCanaryCommand struct {
	HostExecutable string `json:"host_executable"`
	HostConfig     string `json:"host_config"`
}

type RunRegisteredHostCanaryCommand struct {
	HostID     string  `json:"host_id"`
	HostConfig *string `json:"host_config,omitempty"`
}

// --- Recovery Payloads ---

type RecoveryBarrierLocator struct {
	SpoolRecordID            string                         `json:"spool_record_id"`
	RecoveryCaptureRequestID model.RecoveryCaptureRequestID `json:"recovery_capture_request_id"`
	PendingRevisionID        model.RevisionID               `json:"pending_revision_id"`
	TargetPath               string                         `json:"target_path,omitempty"`
	TargetPaths              []string                       `json:"target_paths,omitempty"`
	ToolName                 string                         `json:"tool_name,omitempty"`
	ProtectedTargets         []string                       `json:"protected_targets,omitempty"`
}

func (l RecoveryBarrierLocator) Validate() bool {
	if len(l.SpoolRecordID) == 0 || len(l.SpoolRecordID) > 256 {
		return false
	}
	for i := 0; i < len(l.SpoolRecordID); i++ {
		b := l.SpoolRecordID[i]
		ok := (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || (b >= '0' && b <= '9') ||
			b == '-' || b == '_' || b == ':' || b == '.'
		if !ok {
			return false
		}
	}
	if l.TargetPath != "" && !isValidLexicalAbsPath(l.TargetPath, 4096) {
		return false
	}
	if len(l.TargetPaths) > MaxRecoveryBarrierTargetPaths {
		return false
	}
	for _, p := range l.TargetPaths {
		if !isValidLexicalAbsPath(p, 4096) {
			return false
		}
	}
	if len(l.ToolName) > 512 || hasControlChars(l.ToolName) {
		return false
	}
	if len(l.ProtectedTargets) > MaxRecoveryBarrierTargetPaths {
		return false
	}
	for _, p := range l.ProtectedTargets {
		if !isValidLexicalAbsPath(p, 4096) {
			return false
		}
	}
	return l.RecoveryCaptureRequestID.Validate() == nil && l.PendingRevisionID.Validate() == nil
}

type RecoveryRequestStatus string

const (
	RecoveryRequestPending  RecoveryRequestStatus = "pending"
	RecoveryRequestComplete RecoveryRequestStatus = "complete"
	RecoveryRequestPartial  RecoveryRequestStatus = "partial"
	RecoveryRequestSkipped  RecoveryRequestStatus = "skipped"
	RecoveryRequestFailed   RecoveryRequestStatus = "failed"
	RecoveryRequestTimedOut RecoveryRequestStatus = "timed_out"
)

func (s RecoveryRequestStatus) Valid() bool {
	switch s {
	case RecoveryRequestPending, RecoveryRequestComplete, RecoveryRequestPartial,
		RecoveryRequestSkipped, RecoveryRequestFailed, RecoveryRequestTimedOut:
		return true
	default:
		return false
	}
}

func (s RecoveryRequestStatus) IsTerminal() bool {
	return s.Valid() && s != RecoveryRequestPending
}

func (s *RecoveryRequestStatus) UnmarshalText(b []byte) error {
	return unmarshalEnum(s, b, "recovery request status")
}

type RecoveryTerminalResponse struct {
	RecoveryCaptureRequestID model.RecoveryCaptureRequestID `json:"recovery_capture_request_id"`
	PendingRevisionID        model.RevisionID               `json:"pending_revision_id"`
	TerminalRevisionID       model.RevisionID               `json:"terminal_revision_id"`
	Status                   RecoveryRequestStatus          `json:"status"`
	RecoveryBundleID         *model.RecoveryBundleID        `json:"recovery_bundle_id"`
	DurableTerminalProven    bool                           `json:"durable_terminal_proven"`
}

func (r RecoveryTerminalResponse) Validate() bool {
	return r.RecoveryCaptureRequestID.Validate() == nil &&
		r.PendingRevisionID.Validate() == nil &&
		r.TerminalRevisionID.Validate() == nil &&
		r.Status.IsTerminal() &&
		r.PendingRevisionID != r.TerminalRevisionID &&
		r.DurableTerminalProven &&
		(r.Status != RecoveryRequestComplete || (r.RecoveryBundleID != nil && r.RecoveryBundleID.Validate() == nil))
}

type RecoveryApplicationKind string

const (
	RecoveryApplicationPatch        RecoveryApplicationKind = "patch"
	RecoveryApplicationFileRestore  RecoveryApplicationKind = "file_restore"
	RecoveryApplicationIndexRestore RecoveryApplicationKind = "index_restore"
	RecoveryApplicationMixed        RecoveryApplicationKind = "mixed"
)

func (k RecoveryApplicationKind) Valid() bool {
	switch k {
	case RecoveryApplicationPatch, RecoveryApplicationFileRestore, RecoveryApplicationIndexRestore, RecoveryApplicationMixed:
		return true
	default:
		return false
	}
}

func (k *RecoveryApplicationKind) UnmarshalText(b []byte) error {
	return unmarshalEnum(k, b, "recovery application kind")
}

type RequestRecoveryCommand struct {
	RecoveryBundleID         model.RecoveryBundleID  `json:"recovery_bundle_id"`
	TargetWorktreeInstanceID model.WorktreeID        `json:"target_worktree_instance_id"`
	ApplicationKind          RecoveryApplicationKind `json:"application_kind"`
}

func (c RequestRecoveryCommand) Validate() bool {
	return c.RecoveryBundleID.Validate() == nil &&
		c.TargetWorktreeInstanceID.Validate() == nil &&
		c.ApplicationKind.Valid()
}

type RecoveryApplicationStatus string

const (
	RecoveryApplicationApplied          RecoveryApplicationStatus = "applied"
	RecoveryApplicationPartiallyApplied RecoveryApplicationStatus = "partially_applied"
	RecoveryApplicationFailed           RecoveryApplicationStatus = "failed"
	RecoveryApplicationUnknown          RecoveryApplicationStatus = "unknown"
)

func (s RecoveryApplicationStatus) Valid() bool {
	switch s {
	case RecoveryApplicationApplied, RecoveryApplicationPartiallyApplied,
		RecoveryApplicationFailed, RecoveryApplicationUnknown:
		return true
	default:
		return false
	}
}

func (s *RecoveryApplicationStatus) UnmarshalText(b []byte) error {
	return unmarshalEnum(s, b, "recovery application status")
}

type RecoveryUnsupportedReason string

const (
	RecoveryUnsupportedApplicationKind        RecoveryUnsupportedReason = "unsupported_application_kind"
	RecoveryUnsupportedAmbiguousPatchContent  RecoveryUnsupportedReason = "ambiguous_patch_content"
	RecoveryUnsupportedPatchShape             RecoveryUnsupportedReason = "unsupported_patch_shape"
	RecoveryUnsupportedRedactedContent        RecoveryUnsupportedReason = "redacted_content"
	RecoveryUnsupportedIncompleteBundle       RecoveryUnsupportedReason = "incomplete_bundle"
	RecoveryUnsupportedTargetUnavailable      RecoveryUnsupportedReason = "target_unavailable"
	RecoveryUnsupportedPatchPreflightFailed   RecoveryUnsupportedReason = "patch_preflight_failed"
	RecoveryUnsupportedPhysicalPreflightUnavl RecoveryUnsupportedReason = "physical_preflight_unavailable"
	RecoveryUnsupportedPhysicalPreflightRaced RecoveryUnsupportedReason = "physical_preflight_raced"
)

func (r RecoveryUnsupportedReason) Valid() bool {
	switch r {
	case RecoveryUnsupportedApplicationKind, RecoveryUnsupportedAmbiguousPatchContent,
		RecoveryUnsupportedPatchShape, RecoveryUnsupportedRedactedContent,
		RecoveryUnsupportedIncompleteBundle, RecoveryUnsupportedTargetUnavailable,
		RecoveryUnsupportedPatchPreflightFailed, RecoveryUnsupportedPhysicalPreflightUnavl,
		RecoveryUnsupportedPhysicalPreflightRaced:
		return true
	default:
		return false
	}
}

func (r *RecoveryUnsupportedReason) UnmarshalText(b []byte) error {
	return unmarshalEnum(r, b, "recovery unsupported reason")
}

type RecoveryActionResponse struct {
	RecoveryApplicationID *model.RecoveryApplicationID `json:"recovery_application_id"`
	ApplicationStatus     *RecoveryApplicationStatus   `json:"application_status"`
	Replayed              bool                         `json:"replayed"`
	UnsupportedReason     *RecoveryUnsupportedReason   `json:"unsupported_reason"`
}

func (r RecoveryActionResponse) Validate() bool {
	supported := r.RecoveryApplicationID != nil &&
		r.RecoveryApplicationID.Validate() == nil &&
		r.ApplicationStatus != nil &&
		r.ApplicationStatus.Valid() &&
		r.UnsupportedReason == nil
	unsupported := r.RecoveryApplicationID == nil &&
		r.ApplicationStatus == nil &&
		r.UnsupportedReason != nil &&
		r.UnsupportedReason.Valid() &&
		!r.Replayed
	return supported || unsupported
}

// --- MCP & Session Observation Payloads ---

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
	if len(c.SessionID) == 0 || len(c.SessionID) > 512 || hasControlChars(c.SessionID) {
		return false
	}
	if !isValidLexicalAbsPath(c.TranscriptPath, 4096) {
		return false
	}
	if c.AgentID != nil {
		if len(*c.AgentID) == 0 || len(*c.AgentID) > 512 || hasControlChars(*c.AgentID) {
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

type McpReturnedCommand struct {
	RequestID model.RequestID `json:"request_id"`
}

// --- MCP Result Envelope ---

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

// --- Recall Cue ---

// FromHostwireCue converts and validates a hostwire.RecallCueSnapshot into model.RecallCueSnapshot.
func FromHostwireCue(c hostwire.RecallCueSnapshot) (model.RecallCueSnapshot, error) {
	laneID, err := model.ParseExecutionLaneID(c.ExecutionLaneID)
	if err != nil {
		return model.RecallCueSnapshot{}, err
	}
	attemptID, err := model.ParsePresentationAttemptID(c.PresentationAttemptID)
	if err != nil {
		return model.RecallCueSnapshot{}, err
	}
	out := model.RecallCueSnapshot{
		SessionID:             c.SessionID,
		ExecutionLaneID:       laneID,
		HostLaneKey:           c.HostLaneKey,
		AdapterManifestID:     c.AdapterManifestID,
		RuntimeGeneration:     c.RuntimeGeneration,
		RecallNeedHash:        [32]byte(c.RecallNeedHash),
		PresentationAttemptID: attemptID,
		ExpiresAtUS:           c.ExpiresAtUs,
		Checksum:              [32]byte(c.Checksum),
	}
	if err := out.Validate(); err != nil {
		return model.RecallCueSnapshot{}, err
	}
	return out, nil
}

type PresentationAttemptState string

const (
	PresentationClaimedForBoundary  PresentationAttemptState = "claimed_for_boundary"
	PresentationFailedPreEmit       PresentationAttemptState = "failed_pre_emit"
	PresentationEmitted             PresentationAttemptState = "emitted"
	PresentationHostPresented       PresentationAttemptState = "host_presented"
	PresentationPresentationUnknown PresentationAttemptState = "presentation_unknown"
)

func (s PresentationAttemptState) Valid() bool {
	switch s {
	case PresentationClaimedForBoundary, PresentationFailedPreEmit, PresentationEmitted,
		PresentationHostPresented, PresentationPresentationUnknown:
		return true
	default:
		return false
	}
}

func (s PresentationAttemptState) IsValidHookOutcome() bool {
	return s == PresentationEmitted || s == PresentationFailedPreEmit || s == PresentationPresentationUnknown
}

func (s *PresentationAttemptState) UnmarshalText(b []byte) error {
	return unmarshalEnum(s, b, "presentation attempt state")
}

type RecallCueAction string

const (
	RecallCueAuthorize RecallCueAction = "authorize"
	RecallCueOutcome   RecallCueAction = "outcome"
)

type RecallCueCommand struct {
	Action   RecallCueAction          `json:"action"`
	Snapshot model.RecallCueSnapshot  `json:"snapshot"`
	Outcome  PresentationAttemptState `json:"outcome,omitempty"`
}

type wireRecallCueAuthorize struct {
	Action   RecallCueAction         `json:"action"`
	Snapshot model.RecallCueSnapshot `json:"snapshot"`
}

type wireRecallCueOutcome struct {
	Action   RecallCueAction          `json:"action"`
	Snapshot model.RecallCueSnapshot  `json:"snapshot"`
	Outcome  PresentationAttemptState `json:"outcome"`
}

func (c RecallCueCommand) Validate() bool {
	if c.Snapshot.Validate() != nil {
		return false
	}
	switch c.Action {
	case RecallCueAuthorize:
		return c.Outcome == ""
	case RecallCueOutcome:
		return c.Outcome.Valid()
	default:
		return false
	}
}

func (c RecallCueCommand) MarshalJSON() ([]byte, error) {
	switch c.Action {
	case RecallCueAuthorize:
		return codec.MarshalCanonical(wireRecallCueAuthorize{Action: RecallCueAuthorize, Snapshot: c.Snapshot})
	case RecallCueOutcome:
		return codec.MarshalCanonical(wireRecallCueOutcome{Action: RecallCueOutcome, Snapshot: c.Snapshot, Outcome: c.Outcome})
	default:
		return nil, ErrFrameSerialization
	}
}

func (c *RecallCueCommand) UnmarshalJSON(data []byte) error {
	tag, err := codec.PeekTag(data, "action")
	if err != nil {
		return err
	}
	switch RecallCueAction(tag) {
	case RecallCueAuthorize:
		var v wireRecallCueAuthorize
		if err := codec.UnmarshalStrict(data, &v); err != nil {
			return err
		}
		*c = RecallCueCommand{Action: RecallCueAuthorize, Snapshot: v.Snapshot}
		return nil
	case RecallCueOutcome:
		var v wireRecallCueOutcome
		if err := codec.UnmarshalStrict(data, &v); err != nil {
			return err
		}
		if !v.Outcome.Valid() {
			return fmt.Errorf("%w: missing recall cue outcome", ErrFrameInvalidJSON)
		}
		*c = RecallCueCommand{Action: RecallCueOutcome, Snapshot: v.Snapshot, Outcome: v.Outcome}
		return nil
	default:
		return fmt.Errorf("%w: recall_cue action=%q", codec.ErrUnknownDiscriminator, tag)
	}
}

type RecallCueStatus string

const (
	RecallCueStatusAuthorized      RecallCueStatus = "authorized"
	RecallCueStatusOutcomeAccepted RecallCueStatus = "outcome_accepted"
)

func (s RecallCueStatus) Valid() bool {
	return s == RecallCueStatusAuthorized || s == RecallCueStatusOutcomeAccepted
}

func (s *RecallCueStatus) UnmarshalText(b []byte) error {
	return unmarshalEnum(s, b, "recall_cue status")
}

type RecallCueResponse struct {
	Status RecallCueStatus `json:"status"`
}

// --- Session Import Admin & Deep Dream ---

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

// --- WebLease (Go v2 in-process WebUI control plane) ---

type WebLeaseCommand struct {
	Port       uint16 `json:"port"`
	ConfigHash string `json:"config_hash"`
}

func (c WebLeaseCommand) Validate() bool {
	return isLowerHex64(c.ConfigHash)
}

type WebLeaseReadyResponse struct {
	Port uint16 `json:"port"`
	URL  string `json:"url"`
}

func (r WebLeaseReadyResponse) Validate() bool {
	return r.Port > 0 && len(r.URL) > 0 && len(r.URL) <= 256 && !hasControlChars(r.URL) &&
		(strings.HasPrefix(r.URL, "http://127.0.0.1:") || strings.HasPrefix(r.URL, "http://localhost:"))
}

// --- CLI-Subset HumanGovernance (retires all 8 unwired Web* RPCs & UDS byte-windowing) ---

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

// HumanReadRequest retains ONLY CLI-needed read operations (State, Diagnostics).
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

// HumanActionRequest retains ONLY CLI-needed action operations (CreateBackup,
// VerifyBackup, RepositoryAccess).
type HumanActionRequest struct {
	Kind                       HumanActionKind
	BackupJobID                model.JobID
	RepositoryID               model.RepositoryID
	ExpectedRepositoryRevision uint32
	AccessAction               RepositoryAccessAction
	WorktreeID                 *model.WorktreeID
	InventoryRef               *model.JobID
}

type wireHumanActionCreateBackup struct {
	Kind HumanActionKind `json:"kind"`
}

type wireHumanActionVerifyBackup struct {
	Kind        HumanActionKind `json:"kind"`
	BackupJobID model.JobID     `json:"backup_job_id"`
}

type wireHumanActionRepositoryAccess struct {
	Kind                       HumanActionKind        `json:"kind"`
	RepositoryID               model.RepositoryID     `json:"repository_id"`
	ExpectedRepositoryRevision uint32                 `json:"expected_repository_revision"`
	Action                     RepositoryAccessAction `json:"action"`
	WorktreeID                 *model.WorktreeID      `json:"worktree_id"`
	InventoryRef               *model.JobID           `json:"inventory_ref"`
}

func (a HumanActionRequest) Validate() bool {
	switch a.Kind {
	case HumanActionCreateBackup:
		return true
	case HumanActionVerifyBackup:
		return a.BackupJobID.Validate() == nil
	case HumanActionRepositoryAccess:
		if a.RepositoryID.Validate() != nil || a.ExpectedRepositoryRevision == 0 || !a.AccessAction.Valid() {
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
	switch a.Kind {
	case HumanActionCreateBackup:
		return codec.MarshalCanonical(wireHumanActionCreateBackup{Kind: HumanActionCreateBackup})
	case HumanActionVerifyBackup:
		return codec.MarshalCanonical(wireHumanActionVerifyBackup{
			Kind:        HumanActionVerifyBackup,
			BackupJobID: a.BackupJobID,
		})
	case HumanActionRepositoryAccess:
		return codec.MarshalCanonical(wireHumanActionRepositoryAccess{
			Kind:                       HumanActionRepositoryAccess,
			RepositoryID:               a.RepositoryID,
			ExpectedRepositoryRevision: a.ExpectedRepositoryRevision,
			Action:                     a.AccessAction,
			WorktreeID:                 a.WorktreeID,
			InventoryRef:               a.InventoryRef,
		})
	default:
		return nil, ErrFrameSerialization
	}
}

func (a *HumanActionRequest) UnmarshalJSON(data []byte) error {
	tag, err := codec.PeekTag(data, "kind")
	if err != nil {
		return err
	}
	switch HumanActionKind(tag) {
	case HumanActionCreateBackup:
		var v wireHumanActionCreateBackup
		if err := codec.UnmarshalStrict(data, &v); err != nil {
			return err
		}
		*a = HumanActionRequest{Kind: HumanActionCreateBackup}
		return nil
	case HumanActionVerifyBackup:
		var v wireHumanActionVerifyBackup
		if err := codec.UnmarshalStrict(data, &v); err != nil {
			return err
		}
		if err := v.BackupJobID.Validate(); err != nil {
			return err
		}
		*a = HumanActionRequest{Kind: HumanActionVerifyBackup, BackupJobID: v.BackupJobID}
		return nil
	case HumanActionRepositoryAccess:
		var v wireHumanActionRepositoryAccess
		if err := codec.UnmarshalStrict(data, &v); err != nil {
			return err
		}
		*a = HumanActionRequest{
			Kind:                       HumanActionRepositoryAccess,
			RepositoryID:               v.RepositoryID,
			ExpectedRepositoryRevision: v.ExpectedRepositoryRevision,
			AccessAction:               v.Action,
			WorktreeID:                 v.WorktreeID,
			InventoryRef:               v.InventoryRef,
		}
		return nil
	default:
		return fmt.Errorf("%w: human_action kind=%q", codec.ErrUnknownDiscriminator, tag)
	}
}

type HumanGovernanceRequest struct {
	Operation        HumanGovernanceOperation
	Selections       codec.NonNilSlice[HumanExportSelection]
	Read             *HumanReadRequest
	ExpectedFrontier uint64
	Action           *HumanActionRequest
}

type wireHumanGovExportReq struct {
	Operation  HumanGovernanceOperation                `json:"operation"`
	Selections codec.NonNilSlice[HumanExportSelection] `json:"selections"`
}

type wireHumanGovReadReq struct {
	Operation HumanGovernanceOperation `json:"operation"`
	Request   HumanReadRequest         `json:"request"`
}

type wireHumanGovActReq struct {
	Operation        HumanGovernanceOperation `json:"operation"`
	ExpectedFrontier uint64                   `json:"expected_frontier"`
	Action           HumanActionRequest       `json:"action"`
}

func (r HumanGovernanceRequest) Validate() bool {
	switch r.Operation {
	case HumanGovernanceExport:
		if len(r.Selections) == 0 || len(r.Selections) > 64 {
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
		return r.Read != nil && r.Read.Validate()
	case HumanGovernanceAct:
		return r.Action != nil && r.Action.Validate()
	default:
		return false
	}
}

func (r HumanGovernanceRequest) MarshalJSON() ([]byte, error) {
	switch r.Operation {
	case HumanGovernanceExport:
		return codec.MarshalCanonical(wireHumanGovExportReq{
			Operation:  HumanGovernanceExport,
			Selections: r.Selections,
		})
	case HumanGovernanceRead:
		if r.Read == nil {
			return nil, ErrFrameSerialization
		}
		return codec.MarshalCanonical(wireHumanGovReadReq{
			Operation: HumanGovernanceRead,
			Request:   *r.Read,
		})
	case HumanGovernanceAct:
		if r.Action == nil {
			return nil, ErrFrameSerialization
		}
		return codec.MarshalCanonical(wireHumanGovActReq{
			Operation:        HumanGovernanceAct,
			ExpectedFrontier: r.ExpectedFrontier,
			Action:           *r.Action,
		})
	default:
		return nil, ErrFrameSerialization
	}
}

func (r *HumanGovernanceRequest) UnmarshalJSON(data []byte) error {
	tag, err := codec.PeekTag(data, "operation")
	if err != nil {
		return err
	}
	switch HumanGovernanceOperation(tag) {
	case HumanGovernanceExport:
		var v wireHumanGovExportReq
		if err := codec.UnmarshalStrict(data, &v); err != nil {
			return err
		}
		*r = HumanGovernanceRequest{Operation: HumanGovernanceExport, Selections: v.Selections}
		return nil
	case HumanGovernanceRead:
		var v wireHumanGovReadReq
		if err := codec.UnmarshalStrict(data, &v); err != nil {
			return err
		}
		*r = HumanGovernanceRequest{Operation: HumanGovernanceRead, Read: &v.Request}
		return nil
	case HumanGovernanceAct:
		var v wireHumanGovActReq
		if err := codec.UnmarshalStrict(data, &v); err != nil {
			return err
		}
		*r = HumanGovernanceRequest{
			Operation:        HumanGovernanceAct,
			ExpectedFrontier: v.ExpectedFrontier,
			Action:           &v.Action,
		}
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
	Host              *HostCanaryDiagnostic                   `json:"host"`
}

func (d HumanDiagnostics) Validate() bool {
	if d.ConfigVersion != 1 || d.AlgorithmRevision == 0 || d.ObservedAtUS < 0 ||
		!isLowerHex64(d.ConfigHash) || len(d.Tables) != 4 || len(d.Checks) > 40 {
		return false
	}
	if d.Host != nil && !d.Host.Validate() {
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
	HumanGovRespConflict    HumanGovernanceResponseKind = "conflict"
)

type HumanGovernanceResponse struct {
	Kind               HumanGovernanceResponseKind
	State              *ObjectReadState
	Frontier           uint64
	Diagnostics        *HumanDiagnostics
	RegisteredHosts    codec.NonNilSlice[RegisteredHostInfo]
	Export             *HumanExportResult
	Action             *HumanActionResult
	CurrentFrontier    uint64
	CurrentRevisionRef *string
}

type wireHumanGovStateResp struct {
	Kind  HumanGovernanceResponseKind `json:"kind"`
	State ObjectReadState             `json:"state"`
}

type wireHumanGovDiagnosticsResp struct {
	Kind            HumanGovernanceResponseKind           `json:"kind"`
	Frontier        uint64                                `json:"frontier"`
	Diagnostics     HumanDiagnostics                      `json:"diagnostics"`
	RegisteredHosts codec.NonNilSlice[RegisteredHostInfo] `json:"registered_hosts"`
}

type wireHumanGovExportResp struct {
	Kind   HumanGovernanceResponseKind `json:"kind"`
	Result HumanExportResult           `json:"result"`
}

type wireHumanGovActionResp struct {
	Kind   HumanGovernanceResponseKind `json:"kind"`
	Result HumanActionResult           `json:"result"`
}

type wireHumanGovConflictResp struct {
	Kind               HumanGovernanceResponseKind `json:"kind"`
	CurrentFrontier    uint64                      `json:"current_frontier"`
	CurrentRevisionRef *string                     `json:"current_revision_ref"`
}

func (r HumanGovernanceResponse) MarshalJSON() ([]byte, error) {
	switch r.Kind {
	case HumanGovRespState:
		if r.State == nil {
			return nil, ErrFrameSerialization
		}
		return codec.MarshalCanonical(wireHumanGovStateResp{Kind: HumanGovRespState, State: *r.State})
	case HumanGovRespDiagnostics:
		if r.Diagnostics == nil {
			return nil, ErrFrameSerialization
		}
		return codec.MarshalCanonical(wireHumanGovDiagnosticsResp{
			Kind:            HumanGovRespDiagnostics,
			Frontier:        r.Frontier,
			Diagnostics:     *r.Diagnostics,
			RegisteredHosts: r.RegisteredHosts,
		})
	case HumanGovRespExport:
		if r.Export == nil {
			return nil, ErrFrameSerialization
		}
		return codec.MarshalCanonical(wireHumanGovExportResp{Kind: HumanGovRespExport, Result: *r.Export})
	case HumanGovRespAction:
		if r.Action == nil {
			return nil, ErrFrameSerialization
		}
		return codec.MarshalCanonical(wireHumanGovActionResp{Kind: HumanGovRespAction, Result: *r.Action})
	case HumanGovRespConflict:
		return codec.MarshalCanonical(wireHumanGovConflictResp{
			Kind:               HumanGovRespConflict,
			CurrentFrontier:    r.CurrentFrontier,
			CurrentRevisionRef: r.CurrentRevisionRef,
		})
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
		var v wireHumanGovStateResp
		if err := codec.UnmarshalStrict(data, &v); err != nil {
			return err
		}
		*r = HumanGovernanceResponse{Kind: HumanGovRespState, State: &v.State}
		return nil
	case HumanGovRespDiagnostics:
		var v wireHumanGovDiagnosticsResp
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
		var v wireHumanGovExportResp
		if err := codec.UnmarshalStrict(data, &v); err != nil {
			return err
		}
		*r = HumanGovernanceResponse{Kind: HumanGovRespExport, Export: &v.Result}
		return nil
	case HumanGovRespAction:
		var v wireHumanGovActionResp
		if err := codec.UnmarshalStrict(data, &v); err != nil {
			return err
		}
		*r = HumanGovernanceResponse{Kind: HumanGovRespAction, Action: &v.Result}
		return nil
	case HumanGovRespConflict:
		var v wireHumanGovConflictResp
		if err := codec.UnmarshalStrict(data, &v); err != nil {
			return err
		}
		*r = HumanGovernanceResponse{
			Kind:               HumanGovRespConflict,
			CurrentFrontier:    v.CurrentFrontier,
			CurrentRevisionRef: v.CurrentRevisionRef,
		}
		return nil
	default:
		return fmt.Errorf("%w: human_governance response kind=%q", codec.ErrUnknownDiscriminator, tag)
	}
}
