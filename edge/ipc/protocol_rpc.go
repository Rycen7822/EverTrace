package ipc

type CommandKind string

const (
	CommandHealth               CommandKind = "health"
	CommandConfigReload         CommandKind = "config_reload"
	CommandIssueMcpBinding      CommandKind = "issue_mcp_binding"
	CommandObserveSessionSource CommandKind = "observe_session_source"
	CommandMcpCall              CommandKind = "mcp_call"
	CommandSessionImportAdmin   CommandKind = "session_import_admin"
	CommandHumanGovernance      CommandKind = "human_governance"
	CommandTriggerDeepDream     CommandKind = "trigger_deep_dream"
	CommandWebLease             CommandKind = "web_lease"
)

func (k CommandKind) Valid() bool {
	switch k {
	case CommandHealth, CommandConfigReload, CommandIssueMcpBinding, CommandObserveSessionSource,
		CommandMcpCall, CommandSessionImportAdmin, CommandHumanGovernance, CommandTriggerDeepDream, CommandWebLease:
		return true
	default:
		return false
	}
}

func (k *CommandKind) UnmarshalText(b []byte) error { return unmarshalEnum(k, b, "command kind") }

type Command struct {
	Kind                 CommandKind                  `json:"kind"`
	IssueMcpBinding      *McpBindingIssueCommand      `json:"issue_mcp_binding,omitempty"`
	ObserveSessionSource *ObserveSessionSourceCommand `json:"observe_session_source,omitempty"`
	McpCall              *McpCallCommand              `json:"mcp_call,omitempty"`
	SessionImportAdmin   *SessionImportAdminCommand   `json:"session_import_admin,omitempty"`
	HumanGovernance      *HumanGovernanceRequest      `json:"human_governance,omitempty"`
	TriggerDeepDream     *TriggerDeepDreamCommand     `json:"trigger_deep_dream,omitempty"`
	WebLease             *WebLeaseCommand             `json:"web_lease,omitempty"`
}

func (c Command) IsDurable() bool {
	switch c.Kind {
	case CommandConfigReload,
		CommandSessionImportAdmin,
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

func (c Command) IsCancellableRead(kind ClientKind) bool {
	if c.IsDurable() || c.Kind == CommandWebLease {
		return false
	}
	switch kind {
	case ClientWeb:
		return true
	case ClientCLI:
		switch c.Kind {
		case CommandHealth:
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
	case CommandConfigReload,
		CommandSessionImportAdmin,
		CommandTriggerDeepDream,
		CommandHumanGovernance:
		return kind == ClientCLI
	case CommandIssueMcpBinding,
		CommandObserveSessionSource:
		return kind == ClientHook
	case CommandMcpCall:
		return kind == ClientMCP
	case CommandWebLease:
		return kind == ClientWeb && verifiedWeb
	default:
		return false
	}
}

func (c Command) Validate() bool {
	nonNil := 0
	for _, set := range []bool{
		c.IssueMcpBinding != nil, c.ObserveSessionSource != nil, c.McpCall != nil,
		c.SessionImportAdmin != nil, c.HumanGovernance != nil, c.TriggerDeepDream != nil, c.WebLease != nil,
	} {
		if set {
			nonNil++
		}
	}
	switch c.Kind {
	case CommandHealth, CommandConfigReload:
		return nonNil == 0
	case CommandIssueMcpBinding:
		return nonNil == 1 && c.IssueMcpBinding != nil && c.IssueMcpBinding.OriginalInput.Validate() == nil
	case CommandObserveSessionSource:
		return nonNil == 1 && c.ObserveSessionSource != nil && c.ObserveSessionSource.Validate()
	case CommandMcpCall:
		return nonNil == 1 && c.McpCall != nil && c.McpCall.Input.Validate() == nil
	case CommandSessionImportAdmin:
		return nonNil == 1 && c.SessionImportAdmin != nil && c.SessionImportAdmin.Action.Valid()
	case CommandHumanGovernance:
		return nonNil == 1 && c.HumanGovernance != nil && c.HumanGovernance.Validate()
	case CommandTriggerDeepDream:
		if nonNil != 1 || c.TriggerDeepDream == nil {
			return false
		}
		if c.TriggerDeepDream.RepositoryID != nil {
			return c.TriggerDeepDream.RepositoryID.Validate() == nil
		}
		return true
	case CommandWebLease:
		return nonNil == 1 && c.WebLease != nil && c.WebLease.Validate()
	default:
		return false
	}
}

type ResponseKind string

const (
	ResponseHealth                ResponseKind = "health"
	ResponseConfigReload          ResponseKind = "config_reload"
	ResponseMcpBindingIssued      ResponseKind = "mcp_binding_issued"
	ResponseSessionSourceObserved ResponseKind = "session_source_observed"
	ResponseMcpResult             ResponseKind = "mcp_result"
	ResponseSessionImportAdmin    ResponseKind = "session_import_admin"
	ResponseHumanGovernance       ResponseKind = "human_governance"
	ResponseDeepDreamTriggered    ResponseKind = "deep_dream_triggered"
	ResponseWebLeaseReady         ResponseKind = "web_lease_ready"
)

func (k ResponseKind) Valid() bool {
	switch k {
	case ResponseHealth, ResponseConfigReload, ResponseMcpBindingIssued, ResponseSessionSourceObserved,
		ResponseMcpResult, ResponseSessionImportAdmin, ResponseHumanGovernance, ResponseDeepDreamTriggered, ResponseWebLeaseReady:
		return true
	default:
		return false
	}
}

func (k *ResponseKind) UnmarshalText(b []byte) error { return unmarshalEnum(k, b, "response kind") }

type Response struct {
	Kind                  ResponseKind                   `json:"kind"`
	Health                *HealthResponse                `json:"health,omitempty"`
	ConfigReload          *ConfigReloadResponse          `json:"config_reload,omitempty"`
	McpBindingIssued      *McpBindingIssuedResponse      `json:"mcp_binding_issued,omitempty"`
	SessionSourceObserved *SessionSourceObservedResponse `json:"session_source_observed,omitempty"`
	McpResult             *McpResultEnvelope             `json:"mcp_result,omitempty"`
	SessionImportAdmin    *SessionImportAdminResponse    `json:"session_import_admin,omitempty"`
	HumanGovernance       *HumanGovernanceResponse       `json:"human_governance,omitempty"`
	DeepDreamTriggered    *DeepDreamTriggerResponse      `json:"deep_dream_triggered,omitempty"`
	WebLeaseReady         *WebLeaseReadyResponse         `json:"web_lease_ready,omitempty"`
}

func (r Response) Validate() bool {
	nonNil := 0
	for _, set := range []bool{
		r.Health != nil, r.ConfigReload != nil, r.McpBindingIssued != nil,
		r.SessionSourceObserved != nil, r.McpResult != nil, r.SessionImportAdmin != nil,
		r.HumanGovernance != nil, r.DeepDreamTriggered != nil, r.WebLeaseReady != nil,
	} {
		if set {
			nonNil++
		}
	}
	if nonNil != 1 {
		return false
	}
	switch r.Kind {
	case ResponseHealth:
		return r.Health != nil
	case ResponseConfigReload:
		return r.ConfigReload != nil
	case ResponseMcpBindingIssued:
		return r.McpBindingIssued != nil
	case ResponseSessionSourceObserved:
		return r.SessionSourceObserved != nil
	case ResponseMcpResult:
		return r.McpResult != nil
	case ResponseSessionImportAdmin:
		return r.SessionImportAdmin != nil && r.SessionImportAdmin.Validate()
	case ResponseHumanGovernance:
		return r.HumanGovernance != nil && r.HumanGovernance.Validate()
	case ResponseDeepDreamTriggered:
		return r.DeepDreamTriggered != nil
	case ResponseWebLeaseReady:
		return r.WebLeaseReady != nil
	default:
		return false
	}
}
