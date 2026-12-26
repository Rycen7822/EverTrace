package agy

import "encoding/json"

var ReadOnlyTools = []string{
	"read_file",
	"search_web",
	"update_focus",
	"update_steps",
	"read_board",
	"ask_question",
	"list_resources",
	"read_resource",
	"list_plugin_accounts",
}

func IsReadOnlyTool(toolName string, toolArgs json.RawMessage) bool {
	for _, t := range ReadOnlyTools {
		if t == toolName {
			return true
		}
	}
	return IsEvertraceMCPToolCall(toolName, toolArgs)
}
