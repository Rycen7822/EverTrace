package ipc

import (
	"fmt"

	"evertrace/internal/codec"
)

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
	case CommandHealth, CommandConfigReload, CommandConfigRead:
		return codec.MarshalCanonical(string(c.Kind))
	case CommandConfigWrite:
		return marshalExternalPtr(string(c.Kind), c.ConfigWrite)
	case CommandRunHostCanary:
		return marshalExternalPtr(string(c.Kind), c.RunHostCanary)
	case CommandRunRegisteredHostCanary:
		return marshalExternalPtr(string(c.Kind), c.RunRegisteredHostCanary)
	case CommandRecoveryBarrier:
		return marshalExternalPtr(string(c.Kind), c.RecoveryBarrier)
	case CommandRequestRecovery:
		return marshalExternalPtr(string(c.Kind), c.RequestRecovery)
	case CommandIssueMcpBinding:
		return marshalExternalPtr(string(c.Kind), c.IssueMcpBinding)
	case CommandObserveSessionSource:
		return marshalExternalPtr(string(c.Kind), c.ObserveSessionSource)
	case CommandMcpCall:
		return marshalExternalPtr(string(c.Kind), c.McpCall)
	case CommandMcpReturned:
		return marshalExternalPtr(string(c.Kind), c.McpReturned)
	case CommandRecallCue:
		return marshalExternalPtr(string(c.Kind), c.RecallCue)
	case CommandSessionImportAdmin:
		return marshalExternalPtr(string(c.Kind), c.SessionImportAdmin)
	case CommandHumanGovernance:
		return marshalExternalPtr(string(c.Kind), c.HumanGovernance)
	case CommandTriggerDeepDream:
		return marshalExternalPtr(string(c.Kind), c.TriggerDeepDream)
	case CommandWebLease:
		return marshalExternalPtr(string(c.Kind), c.WebLease)
	default:
		return nil, ErrFrameSerialization
	}
}

func (c *Command) UnmarshalJSON(data []byte) error {
	variant, body, isUnit, err := codec.UnmarshalExternalEnum(data)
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
	out := Command{Kind: CommandKind(variant)}
	switch out.Kind {
	case CommandConfigWrite:
		out.ConfigWrite, err = unmarshalStrictPtr[ConfigWriteCommand](body)
	case CommandRunHostCanary:
		out.RunHostCanary, err = unmarshalStrictPtr[RunHostCanaryCommand](body)
	case CommandRunRegisteredHostCanary:
		out.RunRegisteredHostCanary, err = unmarshalStrictPtr[RunRegisteredHostCanaryCommand](body)
	case CommandRecoveryBarrier:
		out.RecoveryBarrier, err = unmarshalStrictPtr[RecoveryBarrierLocator](body)
	case CommandRequestRecovery:
		out.RequestRecovery, err = unmarshalStrictPtr[RequestRecoveryCommand](body)
	case CommandIssueMcpBinding:
		out.IssueMcpBinding, err = unmarshalStrictPtr[McpBindingIssueCommand](body)
	case CommandObserveSessionSource:
		out.ObserveSessionSource, err = unmarshalStrictPtr[ObserveSessionSourceCommand](body)
	case CommandMcpCall:
		out.McpCall, err = unmarshalStrictPtr[McpCallCommand](body)
	case CommandMcpReturned:
		out.McpReturned, err = unmarshalStrictPtr[McpReturnedCommand](body)
		if err == nil {
			err = out.McpReturned.RequestID.Validate()
		}
	case CommandRecallCue:
		out.RecallCue, err = unmarshalStrictPtr[RecallCueCommand](body)
	case CommandSessionImportAdmin:
		out.SessionImportAdmin, err = unmarshalStrictPtr[SessionImportAdminCommand](body)
	case CommandHumanGovernance:
		out.HumanGovernance, err = unmarshalStrictPtr[HumanGovernanceRequest](body)
	case CommandTriggerDeepDream:
		out.TriggerDeepDream, err = unmarshalStrictPtr[TriggerDeepDreamCommand](body)
	case CommandWebLease:
		out.WebLease, err = unmarshalStrictPtr[WebLeaseCommand](body)
	default:
		return fmt.Errorf("%w: command=%q", codec.ErrUnknownDiscriminator, variant)
	}
	if err != nil {
		return err
	}
	*c = out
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
		return marshalExternalPtr(string(r.Kind), r.Health)
	case ResponseConfigReload:
		return marshalExternalPtr(string(r.Kind), r.ConfigReload)
	case ResponseConfigDocument:
		return marshalExternalPtr(string(r.Kind), r.ConfigDocument)
	case ResponseHostCanary:
		return marshalExternalPtr(string(r.Kind), r.HostCanary)
	case ResponseRecoveryTerminal:
		return marshalExternalPtr(string(r.Kind), r.RecoveryTerminal)
	case ResponseRecoveryAction:
		return marshalExternalPtr(string(r.Kind), r.RecoveryAction)
	case ResponseMcpBindingIssued:
		return marshalExternalPtr(string(r.Kind), r.McpBindingIssued)
	case ResponseSessionSourceObserved:
		return marshalExternalPtr(string(r.Kind), r.SessionSourceObserved)
	case ResponseMcpResult:
		return marshalExternalPtr(string(r.Kind), r.McpResult)
	case ResponseRecallCue:
		return marshalExternalPtr(string(r.Kind), r.RecallCue)
	case ResponseSessionImportAdmin:
		return marshalExternalPtr(string(r.Kind), r.SessionImportAdmin)
	case ResponseHumanGovernance:
		return marshalExternalPtr(string(r.Kind), r.HumanGovernance)
	case ResponseDeepDreamTriggered:
		return marshalExternalPtr(string(r.Kind), r.DeepDreamTriggered)
	case ResponseWebLeaseReady:
		return marshalExternalPtr(string(r.Kind), r.WebLeaseReady)
	default:
		return nil, ErrFrameSerialization
	}
}

func (r *Response) UnmarshalJSON(data []byte) error {
	variant, body, isUnit, err := codec.UnmarshalExternalEnum(data)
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
	out := Response{Kind: ResponseKind(variant)}
	switch out.Kind {
	case ResponseHealth:
		out.Health, err = unmarshalStrictPtr[HealthResponse](body)
	case ResponseConfigReload:
		out.ConfigReload, err = unmarshalStrictPtr[ConfigReloadResponse](body)
	case ResponseConfigDocument:
		out.ConfigDocument, err = unmarshalStrictPtr[ConfigDocumentResponse](body)
	case ResponseHostCanary:
		out.HostCanary, err = unmarshalStrictPtr[HostCanaryDiagnostic](body)
	case ResponseRecoveryTerminal:
		out.RecoveryTerminal, err = unmarshalStrictPtr[RecoveryTerminalResponse](body)
	case ResponseRecoveryAction:
		out.RecoveryAction, err = unmarshalStrictPtr[RecoveryActionResponse](body)
	case ResponseMcpBindingIssued:
		out.McpBindingIssued, err = unmarshalStrictPtr[McpBindingIssuedResponse](body)
	case ResponseSessionSourceObserved:
		out.SessionSourceObserved, err = unmarshalStrictPtr[SessionSourceObservedResponse](body)
	case ResponseMcpResult:
		out.McpResult, err = unmarshalStrictPtr[McpResultEnvelope](body)
	case ResponseRecallCue:
		out.RecallCue, err = unmarshalStrictPtr[RecallCueResponse](body)
	case ResponseSessionImportAdmin:
		out.SessionImportAdmin, err = unmarshalStrictPtr[SessionImportAdminResponse](body)
	case ResponseHumanGovernance:
		out.HumanGovernance, err = unmarshalStrictPtr[HumanGovernanceResponse](body)
	case ResponseDeepDreamTriggered:
		out.DeepDreamTriggered, err = unmarshalStrictPtr[DeepDreamTriggerResponse](body)
	case ResponseWebLeaseReady:
		out.WebLeaseReady, err = unmarshalStrictPtr[WebLeaseReadyResponse](body)
	default:
		return fmt.Errorf("%w: response=%q", codec.ErrUnknownDiscriminator, variant)
	}
	if err != nil {
		return err
	}
	*r = out
	return nil
}
