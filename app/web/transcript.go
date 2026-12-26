package web

import (
	"encoding/json"
	"path"
	"regexp"
	"strconv"
	"strings"

	"evertrace/core/model"
	"evertrace/core/security"
)

type JSONLTurnView struct {
	Role   string `json:"role"`
	Label  string `json:"label"`
	Text   string `json:"text"`
	IsRaw  bool   `json:"is_raw,omitempty"`
	IsMeta bool   `json:"is_meta,omitempty"`
}

var metaTypeLabels = map[string]string{
	"session":               "会话开始",
	"model_change":          "切换模型",
	"thinking_level_change": "思考深度变更",
	"custom_message":        "上下文注入",
	"compaction":            "上下文压缩",
	"branch_summary":        "分支摘要",
}

var agyMetaTypeLabels = map[string]string{
	"SYSTEM_MESSAGE": "系统消息",
	"CHECKPOINT":     "上下文压缩",
	"ERROR_MESSAGE":  "错误消息",
}

var (
	reJSONStrField   = regexp.MustCompile(`"([A-Za-z_][A-Za-z0-9_]*)"\s*:\s*"((?:\\.|[^"\\])*)"`)
	reJSONTruncField = regexp.MustCompile(`"(text|message|output|summary|command)"\s*:\s*"((?:\\.|[^"\\])*)`)
)

func compactToolArgs(raw json.RawMessage, limit int) string {
	trimmed := strings.TrimSpace(string(raw))
	if trimmed == "" || trimmed == "null" {
		return ""
	}
	var s string
	if json.Unmarshal(raw, &s) == nil {
		trimmed = strings.TrimSpace(s)
	}
	runes := []rune(trimmed)
	if len(runes) <= limit {
		return trimmed
	}
	return string(runes[:limit]) + "…"
}

func extractPiBlocks(raw json.RawMessage) (texts []string, toolCalls []string) {
	if len(raw) == 0 {
		return nil, nil
	}
	var s string
	if json.Unmarshal(raw, &s) == nil {
		if t := strings.TrimSpace(s); t != "" {
			texts = append(texts, t)
		}
		return texts, nil
	}
	var blocks []struct {
		Type      string          `json:"type"`
		Text      string          `json:"text"`
		Name      string          `json:"name"`
		Arguments json.RawMessage `json:"arguments"`
	}
	if json.Unmarshal(raw, &blocks) != nil {
		return nil, nil
	}
	for _, b := range blocks {
		switch b.Type {
		case "text":
			if t := strings.TrimSpace(b.Text); t != "" {
				texts = append(texts, t)
			}
		case "toolCall":
			name := firstNonEmpty(b.Name, "tool")
			toolCalls = append(toolCalls, strings.TrimSpace("[调用工具 "+name+"] "+compactToolArgs(b.Arguments, 260)))
		}
	}
	return texts, toolCalls
}

func stripAGYGenericTimestamps(raw string) string {
	lines := strings.Split(raw, "\n")
	idx := 0
	for idx < len(lines) {
		trimmed := strings.TrimSpace(lines[idx])
		if trimmed != "" && !strings.HasPrefix(lines[idx], "Created At:") && !strings.HasPrefix(lines[idx], "Completed At:") {
			break
		}
		idx++
	}
	return strings.TrimSpace(strings.Join(lines[idx:], "\n"))
}

func unescapeJSONFragment(raw string) string {
	if raw == "" {
		return ""
	}
	if strings.HasSuffix(raw, `\`) && !strings.HasSuffix(raw, `\\`) {
		raw = raw[:len(raw)-1]
	}
	var out string
	if json.Unmarshal([]byte(`"`+raw+`"`), &out) == nil {
		return out
	}
	return strings.NewReplacer(`\n`, "\n", `\t`, "\t", `\"`, `"`, `\\`, `\`).Replace(raw)
}

func firstTruncField(stripped, name string) string {
	for _, m := range reJSONTruncField.FindAllStringSubmatch(stripped, -1) {
		if m[1] == name {
			if val := strings.TrimSpace(unescapeJSONFragment(m[2])); val != "" {
				return val
			}
		}
	}
	return ""
}

func scanTopLevelJSONPrefix(stripped string) (map[string]string, map[string]bool) {
	strFields := make(map[string]string)
	present := make(map[string]bool)
	n := len(stripped)
	if n == 0 || stripped[0] != '{' {
		return strFields, present
	}
	readStr := func(start int) (string, int, bool) {
		i, esc := start+1, false
		for i < n {
			c := stripped[i]
			if esc {
				esc = false
			} else if c == '\\' {
				esc = true
			} else if c == '"' {
				return stripped[start+1 : i], i + 1, true
			}
			i++
		}
		return stripped[start+1:], n, false
	}
	skipWS := func(i int, extra byte) int {
		for i < n && (stripped[i] == ' ' || stripped[i] == '\t' || stripped[i] == '\r' || stripped[i] == '\n' || stripped[i] == extra) {
			i++
		}
		return i
	}
	for i := 1; i < n; {
		i = skipWS(i, ',')
		if i >= n || stripped[i] != '"' {
			break
		}
		rawKey, nextI, closed := readStr(i)
		i = nextI
		if !closed {
			break
		}
		key := unescapeJSONFragment(rawKey)
		i = skipWS(i, 0)
		if i >= n || stripped[i] != ':' {
			break
		}
		i = skipWS(i+1, 0)
		present[key] = true
		if i >= n {
			break
		}
		switch stripped[i] {
		case '"':
			rawVal, nextI, closed := readStr(i)
			i = nextI
			if _, ok := strFields[key]; !ok {
				strFields[key] = unescapeJSONFragment(rawVal)
			}
			if !closed {
				return strFields, present
			}
		case '{', '[':
			depth := 1
			for i++; i < n && depth > 0; {
				c := stripped[i]
				if c == '"' {
					_, nextI, closed := readStr(i)
					i = nextI
					if !closed {
						return strFields, present
					}
					continue
				}
				if c == '{' || c == '[' {
					depth++
				} else if c == '}' || c == ']' {
					depth--
				}
				i++
			}
			if depth > 0 {
				return strFields, present
			}
		default:
			for i < n && stripped[i] != ',' && stripped[i] != '}' {
				i++
			}
		}
	}
	return strFields, present
}

func formatAGYTurn(
	topType, rawContent, rawError string,
	sanitized bool,
	rawToolCalls json.RawMessage,
	hasToolCalls, hasThinking, truncated bool,
) *JSONLTurnView {
	switch topType {
	case "USER_INPUT":
		body := rawContent
		if !sanitized {
			body = security.NormalizeAGYUserInput(rawContent)
		}
		body = strings.TrimSpace(body)
		if body == "" {
			if truncated {
				return &JSONLTurnView{Role: "user", Label: "用户", Text: "（长消息预览截断，点击查看完整原文）"}
			}
			return &JSONLTurnView{Role: "system", Label: "用户输入（仅元数据/附件）", Text: "仅包含上下文元数据或附件，无对话正文。", IsMeta: true}
		}
		return &JSONLTurnView{Role: "user", Label: "用户", Text: body}
	case "PLANNER_RESPONSE":
		content := strings.TrimSpace(rawContent)
		errText := strings.TrimSpace(rawError)
		var calls []string
		if len(rawToolCalls) > 0 {
			var arr []struct {
				Name string          `json:"name"`
				Args json.RawMessage `json:"args"`
			}
			if json.Unmarshal(rawToolCalls, &arr) == nil {
				for _, c := range arr {
					name := firstNonEmpty(c.Name, "tool")
					calls = append(calls, strings.TrimSpace("[调用工具 "+name+"] "+compactToolArgs(c.Args, 260)))
				}
			}
		}
		var parts []string
		if content != "" {
			parts = append(parts, content)
		}
		parts = append(parts, calls...)
		if len(parts) == 0 {
			if truncated && hasToolCalls {
				return &JSONLTurnView{Role: "tool", Label: "工具调用", Text: "（工具调用参数较长，点击查看完整原文）"}
			}
			if errText != "" {
				return &JSONLTurnView{Role: "assistant", Label: "助手 · 错误", Text: errText}
			}
			if truncated && !hasThinking {
				return &JSONLTurnView{Role: "assistant", Label: "助手", Text: "（助手回复较长，点击查看完整原文）"}
			}
			msg := "仅包含内部思考块，无对外回复或工具调用。"
			if truncated {
				msg = "（包含较长思考过程，点击查看完整回复）"
			}
			return &JSONLTurnView{Role: "system", Label: "助手思考（已过滤）", Text: msg, IsMeta: true}
		}
		if content == "" && len(calls) > 0 {
			return &JSONLTurnView{Role: "tool", Label: "工具调用", Text: strings.Join(parts, "\n")}
		}
		return &JSONLTurnView{Role: "assistant", Label: "助手", Text: strings.Join(parts, "\n")}
	case "GENERIC":
		errText := strings.TrimSpace(rawError)
		body := firstNonEmpty(stripAGYGenericTimestamps(rawContent), errText)
		if body == "" {
			if truncated {
				body = "（长工具输出预览截断）"
			} else {
				body = "（无文本输出）"
			}
		}
		label := "工具返回"
		if errText != "" {
			label = "工具返回 · 失败"
		}
		return &JSONLTurnView{Role: "tool", Label: label, Text: body}
	default:
		if lbl, ok := agyMetaTypeLabels[topType]; ok {
			body := firstNonEmpty(strings.TrimSpace(rawContent), strings.TrimSpace(rawError), lbl)
			return &JSONLTurnView{Role: "system", Label: lbl, Text: body, IsMeta: true}
		}
		return nil
	}
}

func parseTruncatedJSONL(stripped string, sanitized bool) *JSONLTurnView {
	topFields, topPresent := scanTopLevelJSONPrefix(stripped)
	if turn := formatAGYTurn(
		topFields["type"], topFields["content"], topFields["error"],
		sanitized, nil, topPresent["tool_calls"], topPresent["thinking"], true,
	); turn != nil {
		return turn
	}
	fields := make(map[string]string)
	for _, m := range reJSONStrField.FindAllStringSubmatch(stripped, -1) {
		if _, exists := fields[m[1]]; !exists {
			fields[m[1]] = unescapeJSONFragment(m[2])
		}
	}
	topType := firstNonEmpty(topFields["type"], fields["type"])
	if topType == "custom" {
		ctype := firstNonEmpty(fields["customType"], "custom")
		summary := firstNonEmpty(fields["summary"], fields["cwd"], firstTruncField(stripped, "text"), ctype)
		return &JSONLTurnView{Role: "system", Label: "扩展状态 · " + ctype, Text: summary, IsMeta: true}
	}
	if lbl, ok := metaTypeLabels[topType]; ok {
		summary := firstNonEmpty(fields["summary"], fields["cwd"], firstTruncField(stripped, "text"), firstNonEmpty(fields["customType"], "custom"))
		return &JSONLTurnView{Role: "system", Label: lbl, Text: summary, IsMeta: true}
	}
	if topType != "message" {
		return nil
	}
	role := fields["role"]
	textVal := firstTruncField(stripped, "text")
	switch role {
	case "system", "developer":
		return &JSONLTurnView{Role: "system", Label: "系统指令", Text: firstNonEmpty(textVal, "（系统上下文预览截断）"), IsMeta: true}
	case "user":
		return &JSONLTurnView{Role: "user", Label: "用户", Text: firstNonEmpty(textVal, "（长消息预览截断，点击查看完整原文）")}
	case "toolResult":
		toolName := firstNonEmpty(fields["toolName"], "工具")
		suffix := ""
		if strings.Contains(stripped, `"isError":true`) || strings.Contains(stripped, `"isError": true`) {
			suffix = " · 失败"
		}
		return &JSONLTurnView{Role: "tool", Label: "工具返回 · " + toolName + suffix, Text: firstNonEmpty(textVal, "（长工具输出预览截断，点击查看完整原文）")}
	case "bashExecution":
		cmd, out := fields["command"], firstTruncField(stripped, "output")
		body := out
		if cmd != "" {
			body = strings.TrimSpace("$ " + cmd + "\n" + out)
		}
		return &JSONLTurnView{Role: "tool", Label: "命令执行", Text: firstNonEmpty(body, "（命令输出较长，点击查看完整原文）")}
	case "assistant":
		if textVal == "" && strings.Contains(stripped, `"type":"toolCall"`) {
			name := firstNonEmpty(fields["name"], "tool")
			return &JSONLTurnView{Role: "tool", Label: "工具调用 · " + name, Text: "[调用工具 " + name + "]（参数较长，点击查看完整原文）"}
		}
		if textVal == "" && strings.Contains(stripped, `"type":"thinking"`) {
			return &JSONLTurnView{Role: "assistant", Label: "助手", Text: "（包含较长思考过程，点击查看完整回复）"}
		}
		return &JSONLTurnView{Role: "assistant", Label: "助手", Text: firstNonEmpty(textVal, "（助手回复较长，点击查看完整原文）")}
	default:
		return nil
	}
}

type jsonlEnvelope struct {
	Type          string          `json:"type"`
	CustomType    string          `json:"customType"`
	Data          json.RawMessage `json:"data"`
	Cwd           string          `json:"cwd"`
	ID            string          `json:"id"`
	Provider      string          `json:"provider"`
	ModelID       string          `json:"modelId"`
	ThinkingLevel string          `json:"thinkingLevel"`
	Summary       string          `json:"summary"`
	Content       json.RawMessage `json:"content"`
	Error         string          `json:"error"`
	ToolCalls     json.RawMessage `json:"tool_calls"`
	Message       *struct {
		Role     string          `json:"role"`
		Content  json.RawMessage `json:"content"`
		ToolName string          `json:"toolName"`
		IsError  bool            `json:"isError"`
		Command  string          `json:"command"`
		Output   string          `json:"output"`
		ExitCode *float64        `json:"exitCode"`
	} `json:"message"`
	Payload *struct {
		Type      string          `json:"type"`
		Message   string          `json:"message"`
		Role      string          `json:"role"`
		Content   json.RawMessage `json:"content"`
		Name      string          `json:"name"`
		Arguments string          `json:"arguments"`
		Output    string          `json:"output"`
		Cwd       string          `json:"cwd"`
	} `json:"payload"`
}

func ParseHumanJSONL(text string, sanitized bool) JSONLTurnView {
	stripped := strings.TrimSpace(text)
	if stripped == "" {
		return JSONLTurnView{Role: "raw", Label: "原文", IsRaw: true}
	}
	if !strings.HasPrefix(stripped, "{") {
		return JSONLTurnView{Role: "raw", Label: "文本", Text: stripped}
	}
	var env jsonlEnvelope
	if json.Unmarshal([]byte(stripped), &env) != nil {
		if trunc := parseTruncatedJSONL(stripped, sanitized); trunc != nil {
			return *trunc
		}
		return JSONLTurnView{Role: "raw", Label: "原始片段", Text: stripped, IsRaw: true}
	}

	if env.Type == "message" && env.Message != nil {
		msg := env.Message
		role := firstNonEmpty(msg.Role, "assistant")
		switch role {
		case "user":
			texts, _ := extractPiBlocks(msg.Content)
			return JSONLTurnView{Role: "user", Label: "用户", Text: firstNonEmpty(strings.Join(texts, "\n"), stripped), IsRaw: len(texts) == 0}
		case "assistant":
			texts, calls := extractPiBlocks(msg.Content)
			parts := append(append([]string(nil), texts...), calls...)
			if len(parts) == 0 {
				return JSONLTurnView{Role: "system", Label: "助手思考（已过滤）", Text: "仅包含内部思考块，无对外回复或工具调用。", IsMeta: true}
			}
			if len(texts) == 0 && len(calls) > 0 {
				return JSONLTurnView{Role: "tool", Label: "工具调用", Text: strings.Join(parts, "\n")}
			}
			return JSONLTurnView{Role: "assistant", Label: "助手", Text: strings.Join(parts, "\n")}
		case "toolResult":
			texts, _ := extractPiBlocks(msg.Content)
			label := "工具返回 · " + firstNonEmpty(msg.ToolName, "工具")
			if msg.IsError {
				label += " · 失败"
			}
			return JSONLTurnView{Role: "tool", Label: label, Text: firstNonEmpty(strings.Join(texts, "\n"), "（无文本输出）")}
		case "bashExecution":
			body := msg.Output
			if msg.Command != "" {
				body = strings.TrimSpace("$ " + msg.Command + "\n" + msg.Output)
			}
			label := "命令执行"
			if msg.ExitCode != nil {
				label = "命令执行（exit " + strconv.FormatFloat(*msg.ExitCode, 'f', -1, 64) + "）"
			}
			return JSONLTurnView{Role: "tool", Label: label, Text: firstNonEmpty(body, stripped), IsRaw: body == ""}
		}
	}
	if env.Type == "custom" {
		ctype := firstNonEmpty(env.CustomType, "custom")
		return JSONLTurnView{Role: "system", Label: "扩展状态 · " + ctype, Text: firstNonEmpty(compactToolArgs(env.Data, 220), ctype), IsMeta: true}
	}
	if lbl, ok := metaTypeLabels[env.Type]; ok {
		var info string
		switch env.Type {
		case "session":
			info = "工作目录：" + env.Cwd
			if env.ID != "" {
				info += " · 会话 " + SlicePrefix(env.ID, 12)
			}
		case "model_change":
			info = "模型：" + strings.Trim(env.Provider+"/"+env.ModelID, "/")
		case "thinking_level_change":
			info = "思考深度：" + firstNonEmpty(env.ThinkingLevel, "unknown")
		case "custom_message":
			texts, _ := extractPiBlocks(env.Content)
			info = strings.Join(texts, "\n")
		default:
			info = env.Summary
			if info == "" && env.Type == "compaction" {
				info = "上下文已压缩"
			}
		}
		return JSONLTurnView{Role: "system", Label: lbl, Text: firstNonEmpty(info, stripped), IsRaw: info == "", IsMeta: true}
	}

	var agyContent string
	_ = json.Unmarshal(env.Content, &agyContent)
	if turn := formatAGYTurn(env.Type, agyContent, env.Error, sanitized, env.ToolCalls, false, false, false); turn != nil {
		return *turn
	}

	p := env.Payload
	ptype := env.Type
	if p != nil && p.Type != "" {
		ptype = p.Type
	}
	if p != nil {
		switch ptype {
		case "user_message":
			return JSONLTurnView{Role: "user", Label: "用户", Text: p.Message}
		case "agent_message":
			return JSONLTurnView{Role: "assistant", Label: "助手", Text: p.Message}
		case "message":
			role := firstNonEmpty(p.Role, "assistant")
			var blocks []struct {
				Text string `json:"text"`
			}
			_ = json.Unmarshal(p.Content, &blocks)
			var parts []string
			for _, b := range blocks {
				if b.Text != "" {
					parts = append(parts, b.Text)
				}
			}
			return JSONLTurnView{
				Role: role, Label: role, Text: firstNonEmpty(strings.Join(parts, "\n"), stripped),
				IsRaw: len(parts) == 0, IsMeta: role == "system" || role == "developer",
			}
		case "function_call":
			return JSONLTurnView{Role: "tool", Label: "工具调用 · " + firstNonEmpty(p.Name, "tool"), Text: p.Arguments}
		case "function_call_output":
			return JSONLTurnView{Role: "tool", Label: "工具返回", Text: p.Output}
		case "session_meta":
			body := stripped
			if p.Cwd != "" {
				body = "工作目录：" + p.Cwd
			}
			return JSONLTurnView{Role: "system", Label: "会话元数据", Text: body, IsRaw: p.Cwd == "", IsMeta: true}
		}
	}
	return JSONLTurnView{Role: "raw", Label: firstNonEmpty(ptype, "原文"), Text: stripped, IsRaw: true}
}

func ExtractInlineDirectory(text, sourceKind, presentation, sessionRef string, protectedBytes int64) string {
	switch model.EvidenceSourceKind(sourceKind) {
	case model.EvidenceSourceCodexHook, model.EvidenceSourcePiHook, model.EvidenceSourceAgyHook:
	default:
		return ""
	}
	if presentation != "inline" || protectedBytes <= 0 || protectedBytes > 32768 || int64(len(text)) != protectedBytes {
		return ""
	}
	var payload struct {
		SessionID string `json:"session_id"`
		Cwd       string `json:"cwd"`
	}
	if json.Unmarshal([]byte(text), &payload) != nil || payload.SessionID != sessionRef {
		return ""
	}
	dir := payload.Cwd
	if !strings.HasPrefix(dir, "/") || len(dir) > 4096 {
		return ""
	}
	for _, r := range dir {
		if r < 32 || (r >= 127 && r < 160) {
			return ""
		}
	}
	for _, seg := range strings.Split(dir, "/") {
		if seg == ".." {
			return ""
		}
	}
	if path.Clean(dir) == "" {
		return ""
	}
	return dir
}
