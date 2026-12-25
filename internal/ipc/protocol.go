package ipc

import (
	"bytes"
	"encoding/json"
	"encoding/json/jsontext"
	"errors"
	"fmt"
	"io"
	"strings"
	"unicode/utf8"

	"evertrace/internal/codec"
	"evertrace/internal/model"
)

// ClientKind identifies the caller class authenticating over evertraced-v1.sock.
type ClientKind string

const (
	ClientCLI  ClientKind = "cli"
	ClientHook ClientKind = "hook"
	ClientMCP  ClientKind = "mcp"
	ClientWeb  ClientKind = "web"
)

func (k ClientKind) Valid() bool {
	switch k {
	case ClientCLI, ClientHook, ClientMCP, ClientWeb:
		return true
	default:
		return false
	}
}

func (k *ClientKind) UnmarshalText(b []byte) error {
	v := ClientKind(b)
	if !v.Valid() {
		return fmt.Errorf("%w: client_kind=%q", ErrFrameInvalidJSON, string(b))
	}
	*k = v
	return nil
}

// Handshake is the mandatory first client frame on every UDS connection.
type Handshake struct {
	ProtocolVersion uint32     `json:"protocol_version"`
	ClientKind      ClientKind `json:"client_kind"`
	BuildID         string     `json:"build_id"`
	MaxFrame        uint32     `json:"max_frame"`
}

// HandshakeAck is the daemon's handshake response establishing negotiated_max.
type HandshakeAck struct {
	ProtocolVersion uint32 `json:"protocol_version"`
	BuildID         string `json:"build_id"`
	MaxFrame        uint32 `json:"max_frame"`
}

// Notification is the closed set of asynchronous daemon-to-client notifications.
type Notification string

const (
	NotificationServerStopping Notification = "server_stopping"
)

func (n Notification) Valid() bool { return n == NotificationServerStopping }

func (n *Notification) UnmarshalText(b []byte) error {
	v := Notification(b)
	if !v.Valid() {
		return fmt.Errorf("%w: notification=%q", ErrFrameInvalidJSON, string(b))
	}
	*n = v
	return nil
}

// NotificationEnvelope wraps a server notification body.
type NotificationEnvelope struct {
	Notification Notification `json:"notification"`
}

// ClientEnvelopeKind discriminates client-to-server wire frames.
type ClientEnvelopeKind string

const (
	ClientEnvelopeHandshake ClientEnvelopeKind = "handshake"
	ClientEnvelopeCommand   ClientEnvelopeKind = "command"
)

// ClientEnvelope is the adjacently tagged (`kind` + `body`) client wire frame.
type ClientEnvelope struct {
	Kind      ClientEnvelopeKind
	Handshake *Handshake
	Command   *CommandEnvelope
}

func (e ClientEnvelope) MarshalJSON() ([]byte, error) {
	switch e.Kind {
	case ClientEnvelopeHandshake:
		if e.Handshake == nil {
			return nil, ErrFrameSerialization
		}
		return codec.MarshalAdjacent("kind", string(ClientEnvelopeHandshake), "body", *e.Handshake, true)
	case ClientEnvelopeCommand:
		if e.Command == nil {
			return nil, ErrFrameSerialization
		}
		return codec.MarshalAdjacent("kind", string(ClientEnvelopeCommand), "body", *e.Command, true)
	default:
		return nil, ErrFrameSerialization
	}
}

func (e *ClientEnvelope) UnmarshalJSON(data []byte) error {
	tag, body, hasBody, err := codec.UnmarshalAdjacent(data, "kind", "body")
	if err != nil {
		return err
	}
	if !hasBody {
		return fmt.Errorf("%w: missing body", ErrFrameInvalidJSON)
	}
	switch ClientEnvelopeKind(tag) {
	case ClientEnvelopeHandshake:
		var hs Handshake
		if err := codec.UnmarshalStrict(body, &hs); err != nil {
			return err
		}
		if !hs.ClientKind.Valid() {
			return fmt.Errorf("%w: missing client_kind", ErrFrameInvalidJSON)
		}
		*e = ClientEnvelope{Kind: ClientEnvelopeHandshake, Handshake: &hs}
		return nil
	case ClientEnvelopeCommand:
		var cmd CommandEnvelope
		if err := codec.UnmarshalStrict(body, &cmd); err != nil {
			return err
		}
		if err := cmd.RequestID.Validate(); err != nil {
			return err
		}
		if cmd.Command.Kind == "" {
			return fmt.Errorf("%w: missing command", ErrFrameInvalidJSON)
		}
		*e = ClientEnvelope{Kind: ClientEnvelopeCommand, Command: &cmd}
		return nil
	default:
		return fmt.Errorf("%w: client envelope kind=%q", codec.ErrUnknownDiscriminator, tag)
	}
}

// ServerEnvelopeKind discriminates server-to-client wire frames.
type ServerEnvelopeKind string

const (
	ServerEnvelopeHandshakeAck ServerEnvelopeKind = "handshake_ack"
	ServerEnvelopeResponse     ServerEnvelopeKind = "response"
	ServerEnvelopeNotification ServerEnvelopeKind = "notification"
	ServerEnvelopeError        ServerEnvelopeKind = "error"
)

// ServerEnvelope is the adjacently tagged (`kind` + `body`) daemon wire frame.
type ServerEnvelope struct {
	Kind         ServerEnvelopeKind
	HandshakeAck *HandshakeAck
	Response     *ResponseEnvelope
	Notification *NotificationEnvelope
	Error        *WireError
}

func (e ServerEnvelope) MarshalJSON() ([]byte, error) {
	switch e.Kind {
	case ServerEnvelopeHandshakeAck:
		if e.HandshakeAck == nil {
			return nil, ErrFrameSerialization
		}
		return codec.MarshalAdjacent("kind", string(ServerEnvelopeHandshakeAck), "body", *e.HandshakeAck, true)
	case ServerEnvelopeResponse:
		if e.Response == nil {
			return nil, ErrFrameSerialization
		}
		return codec.MarshalAdjacent("kind", string(ServerEnvelopeResponse), "body", *e.Response, true)
	case ServerEnvelopeNotification:
		if e.Notification == nil {
			return nil, ErrFrameSerialization
		}
		return codec.MarshalAdjacent("kind", string(ServerEnvelopeNotification), "body", *e.Notification, true)
	case ServerEnvelopeError:
		if e.Error == nil {
			return nil, ErrFrameSerialization
		}
		return codec.MarshalAdjacent("kind", string(ServerEnvelopeError), "body", *e.Error, true)
	default:
		return nil, ErrFrameSerialization
	}
}

func (e *ServerEnvelope) UnmarshalJSON(data []byte) error {
	tag, body, hasBody, err := codec.UnmarshalAdjacent(data, "kind", "body")
	if err != nil {
		return err
	}
	if !hasBody {
		return fmt.Errorf("%w: missing body", ErrFrameInvalidJSON)
	}
	switch ServerEnvelopeKind(tag) {
	case ServerEnvelopeHandshakeAck:
		var ack HandshakeAck
		if err := codec.UnmarshalStrict(body, &ack); err != nil {
			return err
		}
		*e = ServerEnvelope{Kind: ServerEnvelopeHandshakeAck, HandshakeAck: &ack}
		return nil
	case ServerEnvelopeResponse:
		var resp ResponseEnvelope
		if err := codec.UnmarshalStrict(body, &resp); err != nil {
			return err
		}
		if err := resp.RequestID.Validate(); err != nil {
			return err
		}
		if resp.Response.Kind == "" {
			return fmt.Errorf("%w: missing response", ErrFrameInvalidJSON)
		}
		*e = ServerEnvelope{Kind: ServerEnvelopeResponse, Response: &resp}
		return nil
	case ServerEnvelopeNotification:
		var notif NotificationEnvelope
		if err := codec.UnmarshalStrict(body, &notif); err != nil {
			return err
		}
		if !notif.Notification.Valid() {
			return fmt.Errorf("%w: invalid notification", ErrFrameInvalidJSON)
		}
		*e = ServerEnvelope{Kind: ServerEnvelopeNotification, Notification: &notif}
		return nil
	case ServerEnvelopeError:
		var we WireError
		if err := codec.UnmarshalStrict(body, &we); err != nil {
			return err
		}
		if err := we.Validate(); err != nil {
			return err
		}
		*e = ServerEnvelope{Kind: ServerEnvelopeError, Error: &we}
		return nil
	default:
		return fmt.Errorf("%w: server envelope kind=%q", codec.ErrUnknownDiscriminator, tag)
	}
}

// --- Command & Response Envelopes ---

type CommandEnvelope struct {
	RequestID model.RequestID `json:"request_id"`
	Command   Command         `json:"command"`
}

type ResponseEnvelope struct {
	RequestID model.RequestID `json:"request_id"`
	Response  Response        `json:"response"`
}

// CommandKind enumerates all 16 retained RPCs + WebLease (17 total).
type CommandKind string

const (
	CommandHealth                  CommandKind = "health"
	CommandConfigReload            CommandKind = "config_reload"
	CommandConfigRead              CommandKind = "config_read"
	CommandConfigWrite             CommandKind = "config_write"
	CommandRunHostCanary           CommandKind = "run_host_canary"
	CommandRunRegisteredHostCanary CommandKind = "run_registered_host_canary"
	CommandRecoveryBarrier         CommandKind = "recovery_barrier"
	CommandRequestRecovery         CommandKind = "request_recovery"
	CommandIssueMcpBinding         CommandKind = "issue_mcp_binding"
	CommandObserveSessionSource    CommandKind = "observe_session_source"
	CommandMcpCall                 CommandKind = "mcp_call"
	CommandMcpReturned             CommandKind = "mcp_returned"
	CommandRecallCue               CommandKind = "recall_cue"
	CommandSessionImportAdmin      CommandKind = "session_import_admin"
	CommandHumanGovernance         CommandKind = "human_governance"
	CommandTriggerDeepDream        CommandKind = "trigger_deep_dream"
	CommandWebLease                CommandKind = "web_lease"
)

// Command is the closed externally-tagged union of daemon RPC commands.
type Command struct {
	Kind                    CommandKind
	ConfigWrite             *ConfigWriteCommand
	RunHostCanary           *RunHostCanaryCommand
	RunRegisteredHostCanary *RunRegisteredHostCanaryCommand
	RecoveryBarrier         *RecoveryBarrierLocator
	RequestRecovery         *RequestRecoveryCommand
	IssueMcpBinding         *McpBindingIssueCommand
	ObserveSessionSource    *ObserveSessionSourceCommand
	McpCall                 *McpCallCommand
	McpReturned             *McpReturnedCommand
	RecallCue               *RecallCueCommand
	SessionImportAdmin      *SessionImportAdminCommand
	HumanGovernance         *HumanGovernanceRequest
	TriggerDeepDream        *TriggerDeepDreamCommand
	WebLease                *WebLeaseCommand
}

// IsDurable reports whether cmd is a durable mutation that must run to
// completion once admitted even if the client socket disconnects.
func (c Command) IsDurable() bool {
	switch c.Kind {
	case CommandConfigWrite,
		CommandConfigReload,
		CommandSessionImportAdmin,
		CommandRequestRecovery,
		CommandRunRegisteredHostCanary,
		CommandTriggerDeepDream:
		return true
	case CommandHumanGovernance:
		return c.HumanGovernance != nil &&
			(c.HumanGovernance.Operation == HumanGovernanceExport ||
				c.HumanGovernance.Operation == HumanGovernanceAct)
	default:
		return false
	}
}

// IsCancellableRead reports whether cmd is a fast read RPC subject to peer-EOF
// cancellation, pipelining rejection, and WebReadTimeout (8s).
func (c Command) IsCancellableRead(kind ClientKind) bool {
	if c.IsDurable() || c.Kind == CommandWebLease {
		return false
	}
	switch kind {
	case ClientWeb:
		return true
	case ClientCLI:
		switch c.Kind {
		case CommandHealth, CommandConfigRead:
			return true
		case CommandHumanGovernance:
			return c.HumanGovernance != nil && c.HumanGovernance.Operation == HumanGovernanceRead
		default:
			return false
		}
	default:
		return false
	}
}

// AllowedFor enforces the closed Go v2 ClientKind authorization matrix.
func (c Command) AllowedFor(kind ClientKind, verifiedWeb bool) bool {
	switch c.Kind {
	case CommandHealth:
		switch kind {
		case ClientCLI, ClientHook, ClientMCP:
			return true
		case ClientWeb:
			return verifiedWeb
		default:
			return false
		}
	case CommandConfigRead,
		CommandConfigWrite,
		CommandConfigReload,
		CommandRunHostCanary,
		CommandRunRegisteredHostCanary,
		CommandRequestRecovery,
		CommandSessionImportAdmin,
		CommandTriggerDeepDream,
		CommandHumanGovernance:
		return kind == ClientCLI
	case CommandRecoveryBarrier,
		CommandIssueMcpBinding,
		CommandObserveSessionSource,
		CommandRecallCue:
		return kind == ClientHook
	case CommandMcpCall,
		CommandMcpReturned:
		return kind == ClientMCP
	case CommandWebLease:
		return kind == ClientWeb && verifiedWeb
	default:
		return false
	}
}

// Validate performs wire-level semantic validation before dispatch.
func (c Command) Validate() bool {
	switch c.Kind {
	case CommandHealth, CommandConfigReload, CommandConfigRead:
		return true
	case CommandConfigWrite:
		return c.ConfigWrite != nil
	case CommandRunHostCanary:
		return c.RunHostCanary != nil
	case CommandRunRegisteredHostCanary:
		return c.RunRegisteredHostCanary != nil
	case CommandRecoveryBarrier:
		return c.RecoveryBarrier != nil && c.RecoveryBarrier.Validate()
	case CommandRequestRecovery:
		return c.RequestRecovery != nil && c.RequestRecovery.Validate()
	case CommandIssueMcpBinding:
		return c.IssueMcpBinding != nil && c.IssueMcpBinding.OriginalInput.Validate() == nil
	case CommandObserveSessionSource:
		return c.ObserveSessionSource != nil && c.ObserveSessionSource.Validate()
	case CommandMcpCall:
		return c.McpCall != nil && c.McpCall.Input.Validate() == nil
	case CommandMcpReturned:
		return c.McpReturned != nil && c.McpReturned.RequestID.Validate() == nil
	case CommandRecallCue:
		return c.RecallCue != nil && c.RecallCue.Validate()
	case CommandSessionImportAdmin:
		return c.SessionImportAdmin != nil && c.SessionImportAdmin.Action.Valid()
	case CommandHumanGovernance:
		return c.HumanGovernance != nil && c.HumanGovernance.Validate()
	case CommandTriggerDeepDream:
		if c.TriggerDeepDream == nil {
			return false
		}
		if c.TriggerDeepDream.RepositoryID != nil {
			return c.TriggerDeepDream.RepositoryID.Validate() == nil
		}
		return true
	case CommandWebLease:
		return c.WebLease != nil && c.WebLease.Validate()
	default:
		return false
	}
}

func (c Command) MarshalJSON() ([]byte, error) {
	switch c.Kind {
	case CommandHealth:
		return codec.MarshalCanonical(string(CommandHealth))
	case CommandConfigReload:
		return codec.MarshalCanonical(string(CommandConfigReload))
	case CommandConfigRead:
		return codec.MarshalCanonical(string(CommandConfigRead))
	case CommandConfigWrite:
		if c.ConfigWrite == nil {
			return nil, ErrFrameSerialization
		}
		return marshalExternalVariant(string(c.Kind), *c.ConfigWrite)
	case CommandRunHostCanary:
		if c.RunHostCanary == nil {
			return nil, ErrFrameSerialization
		}
		return marshalExternalVariant(string(c.Kind), *c.RunHostCanary)
	case CommandRunRegisteredHostCanary:
		if c.RunRegisteredHostCanary == nil {
			return nil, ErrFrameSerialization
		}
		return marshalExternalVariant(string(c.Kind), *c.RunRegisteredHostCanary)
	case CommandRecoveryBarrier:
		if c.RecoveryBarrier == nil {
			return nil, ErrFrameSerialization
		}
		return marshalExternalVariant(string(c.Kind), *c.RecoveryBarrier)
	case CommandRequestRecovery:
		if c.RequestRecovery == nil {
			return nil, ErrFrameSerialization
		}
		return marshalExternalVariant(string(c.Kind), *c.RequestRecovery)
	case CommandIssueMcpBinding:
		if c.IssueMcpBinding == nil {
			return nil, ErrFrameSerialization
		}
		return marshalExternalVariant(string(c.Kind), *c.IssueMcpBinding)
	case CommandObserveSessionSource:
		if c.ObserveSessionSource == nil {
			return nil, ErrFrameSerialization
		}
		return marshalExternalVariant(string(c.Kind), *c.ObserveSessionSource)
	case CommandMcpCall:
		if c.McpCall == nil {
			return nil, ErrFrameSerialization
		}
		return marshalExternalVariant(string(c.Kind), *c.McpCall)
	case CommandMcpReturned:
		if c.McpReturned == nil {
			return nil, ErrFrameSerialization
		}
		return marshalExternalVariant(string(c.Kind), *c.McpReturned)
	case CommandRecallCue:
		if c.RecallCue == nil {
			return nil, ErrFrameSerialization
		}
		return marshalExternalVariant(string(c.Kind), *c.RecallCue)
	case CommandSessionImportAdmin:
		if c.SessionImportAdmin == nil {
			return nil, ErrFrameSerialization
		}
		return marshalExternalVariant(string(c.Kind), *c.SessionImportAdmin)
	case CommandHumanGovernance:
		if c.HumanGovernance == nil {
			return nil, ErrFrameSerialization
		}
		return marshalExternalVariant(string(c.Kind), *c.HumanGovernance)
	case CommandTriggerDeepDream:
		if c.TriggerDeepDream == nil {
			return nil, ErrFrameSerialization
		}
		return marshalExternalVariant(string(c.Kind), *c.TriggerDeepDream)
	case CommandWebLease:
		if c.WebLease == nil {
			return nil, ErrFrameSerialization
		}
		return marshalExternalVariant(string(c.Kind), *c.WebLease)
	default:
		return nil, ErrFrameSerialization
	}
}

func (c *Command) UnmarshalJSON(data []byte) error {
	variant, body, isUnit, err := unmarshalExternalEnum(data)
	if err != nil {
		return err
	}
	if isUnit {
		switch CommandKind(variant) {
		case CommandHealth, CommandConfigReload, CommandConfigRead:
			*c = Command{Kind: CommandKind(variant)}
			return nil
		default:
			return fmt.Errorf("%w: unit command=%q", codec.ErrUnknownDiscriminator, variant)
		}
	}
	switch CommandKind(variant) {
	case CommandConfigWrite:
		var v ConfigWriteCommand
		if err := codec.UnmarshalStrict(body, &v); err != nil {
			return err
		}
		*c = Command{Kind: CommandConfigWrite, ConfigWrite: &v}
	case CommandRunHostCanary:
		var v RunHostCanaryCommand
		if err := codec.UnmarshalStrict(body, &v); err != nil {
			return err
		}
		*c = Command{Kind: CommandRunHostCanary, RunHostCanary: &v}
	case CommandRunRegisteredHostCanary:
		var v RunRegisteredHostCanaryCommand
		if err := codec.UnmarshalStrict(body, &v); err != nil {
			return err
		}
		*c = Command{Kind: CommandRunRegisteredHostCanary, RunRegisteredHostCanary: &v}
	case CommandRecoveryBarrier:
		var v RecoveryBarrierLocator
		if err := codec.UnmarshalStrict(body, &v); err != nil {
			return err
		}
		*c = Command{Kind: CommandRecoveryBarrier, RecoveryBarrier: &v}
	case CommandRequestRecovery:
		var v RequestRecoveryCommand
		if err := codec.UnmarshalStrict(body, &v); err != nil {
			return err
		}
		*c = Command{Kind: CommandRequestRecovery, RequestRecovery: &v}
	case CommandIssueMcpBinding:
		var v McpBindingIssueCommand
		if err := codec.UnmarshalStrict(body, &v); err != nil {
			return err
		}
		*c = Command{Kind: CommandIssueMcpBinding, IssueMcpBinding: &v}
	case CommandObserveSessionSource:
		var v ObserveSessionSourceCommand
		if err := codec.UnmarshalStrict(body, &v); err != nil {
			return err
		}
		*c = Command{Kind: CommandObserveSessionSource, ObserveSessionSource: &v}
	case CommandMcpCall:
		var v McpCallCommand
		if err := codec.UnmarshalStrict(body, &v); err != nil {
			return err
		}
		*c = Command{Kind: CommandMcpCall, McpCall: &v}
	case CommandMcpReturned:
		var v McpReturnedCommand
		if err := codec.UnmarshalStrict(body, &v); err != nil {
			return err
		}
		if err := v.RequestID.Validate(); err != nil {
			return err
		}
		*c = Command{Kind: CommandMcpReturned, McpReturned: &v}
	case CommandRecallCue:
		var v RecallCueCommand
		if err := codec.UnmarshalStrict(body, &v); err != nil {
			return err
		}
		*c = Command{Kind: CommandRecallCue, RecallCue: &v}
	case CommandSessionImportAdmin:
		var v SessionImportAdminCommand
		if err := codec.UnmarshalStrict(body, &v); err != nil {
			return err
		}
		*c = Command{Kind: CommandSessionImportAdmin, SessionImportAdmin: &v}
	case CommandHumanGovernance:
		var v HumanGovernanceRequest
		if err := codec.UnmarshalStrict(body, &v); err != nil {
			return err
		}
		*c = Command{Kind: CommandHumanGovernance, HumanGovernance: &v}
	case CommandTriggerDeepDream:
		var v TriggerDeepDreamCommand
		if err := codec.UnmarshalStrict(body, &v); err != nil {
			return err
		}
		*c = Command{Kind: CommandTriggerDeepDream, TriggerDeepDream: &v}
	case CommandWebLease:
		var v WebLeaseCommand
		if err := codec.UnmarshalStrict(body, &v); err != nil {
			return err
		}
		*c = Command{Kind: CommandWebLease, WebLease: &v}
	default:
		return fmt.Errorf("%w: command=%q", codec.ErrUnknownDiscriminator, variant)
	}
	return nil
}

// ResponseKind enumerates all 14 retained responses + WebLeaseReady (15 total).
type ResponseKind string

const (
	ResponseHealth                ResponseKind = "health"
	ResponseConfigReload          ResponseKind = "config_reload"
	ResponseConfigDocument        ResponseKind = "config_document"
	ResponseHostCanary            ResponseKind = "host_canary"
	ResponseRecoveryTerminal      ResponseKind = "recovery_terminal"
	ResponseRecoveryAction        ResponseKind = "recovery_action"
	ResponseMcpBindingIssued      ResponseKind = "mcp_binding_issued"
	ResponseSessionSourceObserved ResponseKind = "session_source_observed"
	ResponseMcpResult             ResponseKind = "mcp_result"
	ResponseMcpReturned           ResponseKind = "mcp_returned"
	ResponseRecallCue             ResponseKind = "recall_cue"
	ResponseSessionImportAdmin    ResponseKind = "session_import_admin"
	ResponseHumanGovernance       ResponseKind = "human_governance"
	ResponseDeepDreamTriggered    ResponseKind = "deep_dream_triggered"
	ResponseWebLeaseReady         ResponseKind = "web_lease_ready"
)

// Response is the closed externally-tagged union of daemon RPC responses.
type Response struct {
	Kind                  ResponseKind
	Health                *HealthResponse
	ConfigReload          *ConfigReloadResponse
	ConfigDocument        *ConfigDocumentResponse
	HostCanary            *HostCanaryDiagnostic
	RecoveryTerminal      *RecoveryTerminalResponse
	RecoveryAction        *RecoveryActionResponse
	McpBindingIssued      *McpBindingIssuedResponse
	SessionSourceObserved *SessionSourceObservedResponse
	McpResult             *McpResultEnvelope
	RecallCue             *RecallCueResponse
	SessionImportAdmin    *SessionImportAdminResponse
	HumanGovernance       *HumanGovernanceResponse
	DeepDreamTriggered    *DeepDreamTriggerResponse
	WebLeaseReady         *WebLeaseReadyResponse
}

func (r Response) MarshalJSON() ([]byte, error) {
	switch r.Kind {
	case ResponseMcpReturned:
		return codec.MarshalCanonical(string(ResponseMcpReturned))
	case ResponseHealth:
		if r.Health == nil {
			return nil, ErrFrameSerialization
		}
		return marshalExternalVariant(string(r.Kind), *r.Health)
	case ResponseConfigReload:
		if r.ConfigReload == nil {
			return nil, ErrFrameSerialization
		}
		return marshalExternalVariant(string(r.Kind), *r.ConfigReload)
	case ResponseConfigDocument:
		if r.ConfigDocument == nil {
			return nil, ErrFrameSerialization
		}
		return marshalExternalVariant(string(r.Kind), *r.ConfigDocument)
	case ResponseHostCanary:
		if r.HostCanary == nil {
			return nil, ErrFrameSerialization
		}
		return marshalExternalVariant(string(r.Kind), *r.HostCanary)
	case ResponseRecoveryTerminal:
		if r.RecoveryTerminal == nil {
			return nil, ErrFrameSerialization
		}
		return marshalExternalVariant(string(r.Kind), *r.RecoveryTerminal)
	case ResponseRecoveryAction:
		if r.RecoveryAction == nil {
			return nil, ErrFrameSerialization
		}
		return marshalExternalVariant(string(r.Kind), *r.RecoveryAction)
	case ResponseMcpBindingIssued:
		if r.McpBindingIssued == nil {
			return nil, ErrFrameSerialization
		}
		return marshalExternalVariant(string(r.Kind), *r.McpBindingIssued)
	case ResponseSessionSourceObserved:
		if r.SessionSourceObserved == nil {
			return nil, ErrFrameSerialization
		}
		return marshalExternalVariant(string(r.Kind), *r.SessionSourceObserved)
	case ResponseMcpResult:
		if r.McpResult == nil {
			return nil, ErrFrameSerialization
		}
		return marshalExternalVariant(string(r.Kind), *r.McpResult)
	case ResponseRecallCue:
		if r.RecallCue == nil {
			return nil, ErrFrameSerialization
		}
		return marshalExternalVariant(string(r.Kind), *r.RecallCue)
	case ResponseSessionImportAdmin:
		if r.SessionImportAdmin == nil {
			return nil, ErrFrameSerialization
		}
		return marshalExternalVariant(string(r.Kind), *r.SessionImportAdmin)
	case ResponseHumanGovernance:
		if r.HumanGovernance == nil {
			return nil, ErrFrameSerialization
		}
		return marshalExternalVariant(string(r.Kind), *r.HumanGovernance)
	case ResponseDeepDreamTriggered:
		if r.DeepDreamTriggered == nil {
			return nil, ErrFrameSerialization
		}
		return marshalExternalVariant(string(r.Kind), *r.DeepDreamTriggered)
	case ResponseWebLeaseReady:
		if r.WebLeaseReady == nil {
			return nil, ErrFrameSerialization
		}
		return marshalExternalVariant(string(r.Kind), *r.WebLeaseReady)
	default:
		return nil, ErrFrameSerialization
	}
}

func (r *Response) UnmarshalJSON(data []byte) error {
	variant, body, isUnit, err := unmarshalExternalEnum(data)
	if err != nil {
		return err
	}
	if isUnit {
		if ResponseKind(variant) == ResponseMcpReturned {
			*r = Response{Kind: ResponseMcpReturned}
			return nil
		}
		return fmt.Errorf("%w: unit response=%q", codec.ErrUnknownDiscriminator, variant)
	}
	switch ResponseKind(variant) {
	case ResponseHealth:
		var v HealthResponse
		if err := codec.UnmarshalStrict(body, &v); err != nil {
			return err
		}
		*r = Response{Kind: ResponseHealth, Health: &v}
	case ResponseConfigReload:
		var v ConfigReloadResponse
		if err := codec.UnmarshalStrict(body, &v); err != nil {
			return err
		}
		*r = Response{Kind: ResponseConfigReload, ConfigReload: &v}
	case ResponseConfigDocument:
		var v ConfigDocumentResponse
		if err := codec.UnmarshalStrict(body, &v); err != nil {
			return err
		}
		*r = Response{Kind: ResponseConfigDocument, ConfigDocument: &v}
	case ResponseHostCanary:
		var v HostCanaryDiagnostic
		if err := codec.UnmarshalStrict(body, &v); err != nil {
			return err
		}
		*r = Response{Kind: ResponseHostCanary, HostCanary: &v}
	case ResponseRecoveryTerminal:
		var v RecoveryTerminalResponse
		if err := codec.UnmarshalStrict(body, &v); err != nil {
			return err
		}
		*r = Response{Kind: ResponseRecoveryTerminal, RecoveryTerminal: &v}
	case ResponseRecoveryAction:
		var v RecoveryActionResponse
		if err := codec.UnmarshalStrict(body, &v); err != nil {
			return err
		}
		*r = Response{Kind: ResponseRecoveryAction, RecoveryAction: &v}
	case ResponseMcpBindingIssued:
		var v McpBindingIssuedResponse
		if err := codec.UnmarshalStrict(body, &v); err != nil {
			return err
		}
		*r = Response{Kind: ResponseMcpBindingIssued, McpBindingIssued: &v}
	case ResponseSessionSourceObserved:
		var v SessionSourceObservedResponse
		if err := codec.UnmarshalStrict(body, &v); err != nil {
			return err
		}
		*r = Response{Kind: ResponseSessionSourceObserved, SessionSourceObserved: &v}
	case ResponseMcpResult:
		var v McpResultEnvelope
		if err := codec.UnmarshalStrict(body, &v); err != nil {
			return err
		}
		*r = Response{Kind: ResponseMcpResult, McpResult: &v}
	case ResponseRecallCue:
		var v RecallCueResponse
		if err := codec.UnmarshalStrict(body, &v); err != nil {
			return err
		}
		*r = Response{Kind: ResponseRecallCue, RecallCue: &v}
	case ResponseSessionImportAdmin:
		var v SessionImportAdminResponse
		if err := codec.UnmarshalStrict(body, &v); err != nil {
			return err
		}
		*r = Response{Kind: ResponseSessionImportAdmin, SessionImportAdmin: &v}
	case ResponseHumanGovernance:
		var v HumanGovernanceResponse
		if err := codec.UnmarshalStrict(body, &v); err != nil {
			return err
		}
		*r = Response{Kind: ResponseHumanGovernance, HumanGovernance: &v}
	case ResponseDeepDreamTriggered:
		var v DeepDreamTriggerResponse
		if err := codec.UnmarshalStrict(body, &v); err != nil {
			return err
		}
		*r = Response{Kind: ResponseDeepDreamTriggered, DeepDreamTriggered: &v}
	case ResponseWebLeaseReady:
		var v WebLeaseReadyResponse
		if err := codec.UnmarshalStrict(body, &v); err != nil {
			return err
		}
		*r = Response{Kind: ResponseWebLeaseReady, WebLeaseReady: &v}
	default:
		return fmt.Errorf("%w: response=%q", codec.ErrUnknownDiscriminator, variant)
	}
	return nil
}

// --- Command & Response Payloads ---

type HealthMode string

const (
	HealthModeNormal      HealthMode = "normal"
	HealthModeMaintenance HealthMode = "maintenance"
)

func (m HealthMode) Valid() bool {
	return m == HealthModeNormal || m == HealthModeMaintenance
}

func (m *HealthMode) UnmarshalText(b []byte) error {
	v := HealthMode(b)
	if !v.Valid() {
		return fmt.Errorf("%w: health mode=%q", ErrFrameInvalidJSON, string(b))
	}
	*m = v
	return nil
}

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
	v := HostCanaryStatus(b)
	if !v.Valid() {
		return fmt.Errorf("%w: host_canary status=%q", ErrFrameInvalidJSON, string(b))
	}
	*s = v
	return nil
}

type HostCanaryDiagnostic struct {
	Status                 HostCanaryStatus `json:"status"`
	NativeDeliveryObserved bool             `json:"native_delivery_observed"`
	McpClaimConsumed       bool             `json:"mcp_claim_consumed"`
	CaptureReceiptObserved bool             `json:"capture_receipt_observed"`
	SimulatedLocalSmoke    bool             `json:"simulated_local_smoke,omitempty"`
}

func (d HostCanaryDiagnostic) InstalledPathObserved() bool {
	return d.Status == HostCanaryObserved && d.NativeDeliveryObserved && d.McpClaimConsumed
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
	v := ConfigReloadOutcome(b)
	if !v.Valid() {
		return fmt.Errorf("%w: config_reload outcome=%q", ErrFrameInvalidJSON, string(b))
	}
	*o = v
	return nil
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

type RecoveryBarrierLocator struct {
	SpoolRecordID            string                         `json:"spool_record_id"`
	RecoveryCaptureRequestID model.RecoveryCaptureRequestID `json:"recovery_capture_request_id"`
	PendingRevisionID        model.RevisionID               `json:"pending_revision_id"`
	TargetPath               string                         `json:"target_path,omitempty"`
	TargetPaths              []string                       `json:"target_paths,omitempty"`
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
	v := RecoveryRequestStatus(b)
	if !v.Valid() {
		return fmt.Errorf("%w: recovery request status=%q", ErrFrameInvalidJSON, string(b))
	}
	*s = v
	return nil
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
	v := RecoveryApplicationKind(b)
	if !v.Valid() {
		return fmt.Errorf("%w: recovery application kind=%q", ErrFrameInvalidJSON, string(b))
	}
	*k = v
	return nil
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
	v := RecoveryApplicationStatus(b)
	if !v.Valid() {
		return fmt.Errorf("%w: recovery application status=%q", ErrFrameInvalidJSON, string(b))
	}
	*s = v
	return nil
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
	v := RecoveryUnsupportedReason(b)
	if !v.Valid() {
		return fmt.Errorf("%w: recovery unsupported reason=%q", ErrFrameInvalidJSON, string(b))
	}
	*r = v
	return nil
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

func (s *McpStatus) UnmarshalText(b []byte) error {
	v := McpStatus(b)
	if !v.Valid() {
		return fmt.Errorf("%w: mcp status=%q", ErrFrameInvalidJSON, string(b))
	}
	*s = v
	return nil
}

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
	return fmt.Sprintf("McpResultEnvelope{schema_version=%d request_id=%s status=%s scope=[redacted] freshness=%s completeness=%s items=%s warnings=%d truncated=%v next_refs=%d audit_ref_present=%v}",
		e.SchemaVersion, e.RequestID, e.Status, e.Freshness, e.Completeness, e.Items, len(e.Warnings), e.Truncated, len(e.NextRefs), e.AuditRef != nil)
}

// --- Recall Cue ---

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
	v := PresentationAttemptState(b)
	if !v.Valid() {
		return fmt.Errorf("%w: presentation attempt state=%q", ErrFrameInvalidJSON, string(b))
	}
	*s = v
	return nil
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
		return codec.MarshalCanonical(struct {
			Action   RecallCueAction         `json:"action"`
			Snapshot model.RecallCueSnapshot `json:"snapshot"`
		}{Action: RecallCueAuthorize, Snapshot: c.Snapshot})
	case RecallCueOutcome:
		return codec.MarshalCanonical(struct {
			Action   RecallCueAction          `json:"action"`
			Snapshot model.RecallCueSnapshot  `json:"snapshot"`
			Outcome  PresentationAttemptState `json:"outcome"`
		}{Action: RecallCueOutcome, Snapshot: c.Snapshot, Outcome: c.Outcome})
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
		var v struct {
			Action   RecallCueAction         `json:"action"`
			Snapshot model.RecallCueSnapshot `json:"snapshot"`
		}
		if err := codec.UnmarshalStrict(data, &v); err != nil {
			return err
		}
		*c = RecallCueCommand{Action: RecallCueAuthorize, Snapshot: v.Snapshot}
		return nil
	case RecallCueOutcome:
		var v struct {
			Action   RecallCueAction          `json:"action"`
			Snapshot model.RecallCueSnapshot  `json:"snapshot"`
			Outcome  PresentationAttemptState `json:"outcome"`
		}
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
	v := RecallCueStatus(b)
	if !v.Valid() {
		return fmt.Errorf("%w: recall_cue status=%q", ErrFrameInvalidJSON, string(b))
	}
	*s = v
	return nil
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
	v := SessionImportAdminAction(b)
	if !v.Valid() {
		return fmt.Errorf("%w: session_import_admin action=%q", ErrFrameInvalidJSON, string(b))
	}
	*a = v
	return nil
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
		if r.Partial == nil {
			return nil, ErrFrameSerialization
		}
		return marshalExternalVariant(string(SessionImportPartial), *r.Partial)
	default:
		return nil, ErrFrameSerialization
	}
}

func (r *SessionImportAdminResponse) UnmarshalJSON(data []byte) error {
	variant, body, isUnit, err := unmarshalExternalEnum(data)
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
		var p SessionImportAdminPartial
		if err := codec.UnmarshalStrict(body, &p); err != nil {
			return err
		}
		*r = SessionImportAdminResponse{Status: SessionImportPartial, Partial: &p}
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
	v := DeepDreamTriggerStatus(b)
	if !v.Valid() {
		return fmt.Errorf("%w: deep_dream status=%q", ErrFrameInvalidJSON, string(b))
	}
	*s = v
	return nil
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
		var v struct {
			Kind HumanReadKind `json:"kind"`
		}
		if err := codec.UnmarshalStrict(data, &v); err != nil {
			return err
		}
		*r = HumanReadRequest{Kind: v.Kind}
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
	v := RepositoryAccessAction(b)
	if !v.Valid() {
		return fmt.Errorf("%w: repository_access action=%q", ErrFrameInvalidJSON, string(b))
	}
	*a = v
	return nil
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
		return codec.MarshalCanonical(struct {
			Kind HumanActionKind `json:"kind"`
		}{Kind: HumanActionCreateBackup})
	case HumanActionVerifyBackup:
		return codec.MarshalCanonical(struct {
			Kind        HumanActionKind `json:"kind"`
			BackupJobID model.JobID     `json:"backup_job_id"`
		}{Kind: HumanActionVerifyBackup, BackupJobID: a.BackupJobID})
	case HumanActionRepositoryAccess:
		return codec.MarshalCanonical(struct {
			Kind                       HumanActionKind        `json:"kind"`
			RepositoryID               model.RepositoryID     `json:"repository_id"`
			ExpectedRepositoryRevision uint32                 `json:"expected_repository_revision"`
			Action                     RepositoryAccessAction `json:"action"`
			WorktreeID                 *model.WorktreeID      `json:"worktree_id"`
			InventoryRef               *model.JobID           `json:"inventory_ref"`
		}{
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
		var v struct {
			Kind HumanActionKind `json:"kind"`
		}
		if err := codec.UnmarshalStrict(data, &v); err != nil {
			return err
		}
		*a = HumanActionRequest{Kind: HumanActionCreateBackup}
		return nil
	case HumanActionVerifyBackup:
		var v struct {
			Kind        HumanActionKind `json:"kind"`
			BackupJobID model.JobID     `json:"backup_job_id"`
		}
		if err := codec.UnmarshalStrict(data, &v); err != nil {
			return err
		}
		if err := v.BackupJobID.Validate(); err != nil {
			return err
		}
		*a = HumanActionRequest{Kind: HumanActionVerifyBackup, BackupJobID: v.BackupJobID}
		return nil
	case HumanActionRepositoryAccess:
		var v struct {
			Kind                       HumanActionKind        `json:"kind"`
			RepositoryID               model.RepositoryID     `json:"repository_id"`
			ExpectedRepositoryRevision uint32                 `json:"expected_repository_revision"`
			Action                     RepositoryAccessAction `json:"action"`
			WorktreeID                 *model.WorktreeID      `json:"worktree_id"`
			InventoryRef               *model.JobID           `json:"inventory_ref"`
		}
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
		return codec.MarshalCanonical(struct {
			Operation  HumanGovernanceOperation                `json:"operation"`
			Selections codec.NonNilSlice[HumanExportSelection] `json:"selections"`
		}{Operation: HumanGovernanceExport, Selections: r.Selections})
	case HumanGovernanceRead:
		if r.Read == nil {
			return nil, ErrFrameSerialization
		}
		return codec.MarshalCanonical(struct {
			Operation HumanGovernanceOperation `json:"operation"`
			Request   HumanReadRequest         `json:"request"`
		}{Operation: HumanGovernanceRead, Request: *r.Read})
	case HumanGovernanceAct:
		if r.Action == nil {
			return nil, ErrFrameSerialization
		}
		return codec.MarshalCanonical(struct {
			Operation        HumanGovernanceOperation `json:"operation"`
			ExpectedFrontier uint64                   `json:"expected_frontier"`
			Action           HumanActionRequest       `json:"action"`
		}{Operation: HumanGovernanceAct, ExpectedFrontier: r.ExpectedFrontier, Action: *r.Action})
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
		var v struct {
			Operation  HumanGovernanceOperation                `json:"operation"`
			Selections codec.NonNilSlice[HumanExportSelection] `json:"selections"`
		}
		if err := codec.UnmarshalStrict(data, &v); err != nil {
			return err
		}
		*r = HumanGovernanceRequest{Operation: HumanGovernanceExport, Selections: v.Selections}
		return nil
	case HumanGovernanceRead:
		var v struct {
			Operation HumanGovernanceOperation `json:"operation"`
			Request   HumanReadRequest         `json:"request"`
		}
		if err := codec.UnmarshalStrict(data, &v); err != nil {
			return err
		}
		*r = HumanGovernanceRequest{Operation: HumanGovernanceRead, Read: &v.Request}
		return nil
	case HumanGovernanceAct:
		var v struct {
			Operation        HumanGovernanceOperation `json:"operation"`
			ExpectedFrontier uint64                   `json:"expected_frontier"`
			Action           HumanActionRequest       `json:"action"`
		}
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

func (s ObjectReadState) Validate() bool { return isLowerHex64(s.EffectiveConfigHash) }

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
	v := HumanDiagnosticState(b)
	if !v.Valid() {
		return fmt.Errorf("%w: diagnostic state=%q", ErrFrameInvalidJSON, string(b))
	}
	*s = v
	return nil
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
	v := HumanExportStatus(b)
	if !v.Valid() {
		return fmt.Errorf("%w: export status=%q", ErrFrameInvalidJSON, string(b))
	}
	*s = v
	return nil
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
	v := HumanActionStatus(b)
	if !v.Valid() {
		return fmt.Errorf("%w: action status=%q", ErrFrameInvalidJSON, string(b))
	}
	*s = v
	return nil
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
		return codec.MarshalCanonical(struct {
			Kind   HumanGovernanceResponseKind `json:"kind"`
			Result HumanExportResult           `json:"result"`
		}{Kind: HumanGovRespExport, Result: *r.Export})
	case HumanGovRespAction:
		if r.Action == nil {
			return nil, ErrFrameSerialization
		}
		return codec.MarshalCanonical(struct {
			Kind   HumanGovernanceResponseKind `json:"kind"`
			Result HumanActionResult           `json:"result"`
		}{Kind: HumanGovRespAction, Result: *r.Action})
	case HumanGovRespConflict:
		return codec.MarshalCanonical(struct {
			Kind               HumanGovernanceResponseKind `json:"kind"`
			CurrentFrontier    uint64                      `json:"current_frontier"`
			CurrentRevisionRef *string                     `json:"current_revision_ref"`
		}{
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
		var v struct {
			Kind   HumanGovernanceResponseKind `json:"kind"`
			Result HumanExportResult           `json:"result"`
		}
		if err := codec.UnmarshalStrict(data, &v); err != nil {
			return err
		}
		*r = HumanGovernanceResponse{Kind: HumanGovRespExport, Export: &v.Result}
		return nil
	case HumanGovRespAction:
		var v struct {
			Kind   HumanGovernanceResponseKind `json:"kind"`
			Result HumanActionResult           `json:"result"`
		}
		if err := codec.UnmarshalStrict(data, &v); err != nil {
			return err
		}
		*r = HumanGovernanceResponse{Kind: HumanGovRespAction, Action: &v.Result}
		return nil
	case HumanGovRespConflict:
		var v struct {
			Kind               HumanGovernanceResponseKind `json:"kind"`
			CurrentFrontier    uint64                      `json:"current_frontier"`
			CurrentRevisionRef *string                     `json:"current_revision_ref"`
		}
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

// --- Wire Encoding Helpers ---

func validWireRef(v string) bool {
	return len(v) > 0 && len(v) <= 512 && !hasControlChars(v)
}

func marshalExternalVariant(key string, payload any) ([]byte, error) {
	raw, err := codec.MarshalCanonical(payload)
	if err != nil {
		return nil, err
	}
	var buf bytes.Buffer
	enc := jsontext.NewEncoder(&buf, jsontext.EscapeForHTML(false), jsontext.EscapeForJS(false))
	if err := enc.WriteToken(jsontext.BeginObject); err != nil {
		return nil, err
	}
	if err := enc.WriteToken(jsontext.String(key)); err != nil {
		return nil, err
	}
	if err := enc.WriteValue(raw); err != nil {
		return nil, err
	}
	if err := enc.WriteToken(jsontext.EndObject); err != nil {
		return nil, err
	}
	return bytes.TrimSuffix(buf.Bytes(), []byte{'\n'}), nil
}

func unmarshalExternalEnum(data []byte) (variant string, body json.RawMessage, isUnit bool, err error) {
	if !utf8.Valid(data) {
		return "", nil, false, codec.ErrInvalidUTF8
	}
	dec := jsontext.NewDecoder(
		bytes.NewReader(data),
		jsontext.AllowDuplicateNames(false),
		jsontext.AllowInvalidUTF8(false),
	)
	tok, err := dec.ReadToken()
	if err != nil {
		return "", nil, false, err
	}
	switch tok.Kind() {
	case '"':
		variant = tok.String()
		if extra, err := dec.ReadToken(); err == nil {
			return "", nil, false, fmt.Errorf("%w: unexpected %v", codec.ErrTrailingData, extra.Kind())
		} else if !errors.Is(err, io.EOF) {
			return "", nil, false, err
		}
		return variant, nil, true, nil
	case '{':
		if dec.PeekKind() == '}' {
			return "", nil, false, fmt.Errorf("%w: empty enum object", codec.ErrMissingDiscriminator)
		}
		keyTok, err := dec.ReadToken()
		if err != nil {
			return "", nil, false, err
		}
		key := keyTok.String()
		valRaw, err := dec.ReadValue()
		if err != nil {
			return "", nil, false, err
		}
		valCopy := append(json.RawMessage(nil), valRaw...)
		if dec.PeekKind() != '}' {
			return "", nil, false, fmt.Errorf("%w: external enum must have exactly one key", codec.ErrUnknownField)
		}
		if _, err := dec.ReadToken(); err != nil {
			return "", nil, false, err
		}
		if extra, err := dec.ReadToken(); err == nil {
			return "", nil, false, fmt.Errorf("%w: unexpected %v", codec.ErrTrailingData, extra.Kind())
		} else if !errors.Is(err, io.EOF) {
			return "", nil, false, err
		}
		return key, valCopy, false, nil
	default:
		return "", nil, false, fmt.Errorf("%w: expected string or object enum", ErrFrameInvalidJSON)
	}
}
