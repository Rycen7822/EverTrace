package pi

import "evertrace/edge/wire"

var ReadOnlyTools = []string{
	"read",
	"grep",
	"find",
	"ls",
	wire.EvertraceToolName,
}

func IsReadOnlyTool(toolName string) bool {
	for _, t := range ReadOnlyTools {
		if t == toolName {
			return true
		}
	}
	return false
}

func RenderPreToolUseDeny(reason string) ([]byte, error) {
	if reason == "" {
		reason = "Blocked by EverTrace"
	}
	return wire.NativePreToolUseOutput{
		HookSpecificOutput: wire.NativeHookSpecificOutput{
			HookEventName:            wire.EventPreToolUse,
			PermissionDecision:       wire.DecisionDeny,
			PermissionDecisionReason: reason,
		},
	}.ToJSON()
}
