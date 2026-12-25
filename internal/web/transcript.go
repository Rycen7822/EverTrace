package web

import (
	"encoding/json"
	"path"
	"regexp"
	"strings"
)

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
	reAGYStripBlocks = regexp.MustCompile(`(?s)<ADDITIONAL_METADATA>.*?(?:</ADDITIONAL_METADATA>|$)|<USER_SETTINGS_CHANGE>.*?(?:</USER_SETTINGS_CHANGE>|$)`)
)

// UTF8Slice slices raw[start:end] while advancing start past leading UTF-8
// continuation bytes (0x80..0xBF) and backing up end before partial multi-byte
// sequences, matching content.py:_utf8_slice.
func UTF8Slice(raw []byte, start, end int) ([]byte, int, int) {
	if start < 0 {
		start = 0
	}
	if end > len(raw) {
		end = len(raw)
	}
	if start > end {
		start = end
	}
	for start < end && raw[start]&0xC0 == 0x80 {
		start++
	}
	for end > start && end < len(raw) && raw[end]&0xC0 == 0x80 {
		end--
	}
	return raw[start:end], start, end
}

func compactToolArgs(args any, limit int) string {
	if args == nil {
		return ""
	}
	var text string
	if s, ok := args.(string); ok {
		text = strings.TrimSpace(s)
	} else if b, err := json.Marshal(args); err == nil {
		text = string(b)
	}
	runes := []rune(text)
	if len(runes) <= limit {
		return text
	}
	return string(runes[:limit]) + "…"
}

func extractPiBlocks(content any) (texts []string, toolCalls []string) {
	if s, ok := content.(string); ok {
		if trimmed := strings.TrimSpace(s); trimmed != "" {
			texts = append(texts, trimmed)
		}
		return texts, nil
	}
	arr, ok := content.([]any)
	if !ok {
		return nil, nil
	}
	for _, item := range arr {
		block, ok := item.(map[string]any)
		if !ok {
			continue
		}
		btype, _ := block["type"].(string)
		switch btype {
		case "text":
			if t, ok := block["text"].(string); ok && strings.TrimSpace(t) != "" {
				texts = append(texts, strings.TrimSpace(t))
			}
		case "toolCall":
			name, _ := block["name"].(string)
			if name == "" {
				name = "tool"
			}
			line := strings.TrimSpace("[调用工具 " + name + "] " + compactToolArgs(block["arguments"], 260))
			toolCalls = append(toolCalls, line)
		}
	}
	return texts, toolCalls
}

func cleanAGYUserContent(raw string) string {
	const (
		openTag  = "<USER_REQUEST>"
		closeTag = "</USER_REQUEST>"
	)
	pos := 0
	for {
		for pos < len(raw) && (raw[pos] == ' ' || raw[pos] == '\t' || raw[pos] == '\n' || raw[pos] == '\r') {
			pos++
		}
		matched := false
		for _, pair := range [][2]string{
			{"<ADDITIONAL_METADATA>", "</ADDITIONAL_METADATA>"},
			{"<USER_SETTINGS_CHANGE>", "</USER_SETTINGS_CHANGE>"},
		} {
			if strings.HasPrefix(raw[pos:], pair[0]) {
				end := strings.Index(raw[pos+len(pair[0]):], pair[1])
				if end != -1 {
					pos = pos + len(pair[0]) + end + len(pair[1])
					matched = true
					break
				}
			}
		}
		if !matched {
			break
		}
	}
	if relOpen := strings.Index(raw[pos:], openTag); relOpen != -1 {
		openIdx := pos + relOpen
		bodyStart := openIdx + len(openTag)
		if relClose := strings.LastIndex(raw[bodyStart:], closeTag); relClose != -1 {
			closeIdx := bodyStart + relClose
			before := reAGYStripBlocks.ReplaceAllString(raw[:openIdx], "")
			body := raw[bodyStart:closeIdx]
			after := reAGYStripBlocks.ReplaceAllString(raw[closeIdx+len(closeTag):], "")
			return strings.TrimSpace(before + body + after)
		}
	}
	cleaned := reAGYStripBlocks.ReplaceAllString(raw, "")
	cleaned = strings.ReplaceAll(cleaned, openTag, "")
	cleaned = strings.ReplaceAll(cleaned, closeTag, "")
	return strings.TrimSpace(cleaned)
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
	if err := json.Unmarshal([]byte(`"`+raw+`"`), &out); err == nil {
		return out
	}
	r := strings.NewReplacer(`\n`, "\n", `\t`, "\t", `\"`, `"`, `\\`, `\`)
	return r.Replace(raw)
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

// scanTopLevelJSONPrefix performs depth-aware scanning of top-level keys and
// string values in a truncated JSON object prefix so nested tool_calls fields
// never leak as top-level content.
func scanTopLevelJSONPrefix(stripped string) (map[string]string, map[string]bool) {
	strFields := make(map[string]string)
	present := make(map[string]bool)
	n := len(stripped)
	if n == 0 || stripped[0] != '{' {
		return strFields, present
	}

	readJSONString := func(start int) (string, int, bool) {
		i := start + 1
		escaped := false
		for i < n {
			ch := stripped[i]
			if escaped {
				escaped = false
			} else if ch == '\\' {
				escaped = true
			} else if ch == '"' {
				return stripped[start+1 : i], i + 1, true
			}
			i++
		}
		return stripped[start+1:], n, false
	}

	i := 1
	for i < n {
		for i < n && (stripped[i] == ' ' || stripped[i] == '\t' || stripped[i] == '\r' || stripped[i] == '\n' || stripped[i] == ',') {
			i++
		}
		if i >= n || stripped[i] == '}' || stripped[i] != '"' {
			break
		}
		rawKey, nextI, closed := readJSONString(i)
		i = nextI
		if !closed {
			break
		}
		key := unescapeJSONFragment(rawKey)
		for i < n && (stripped[i] == ' ' || stripped[i] == '\t' || stripped[i] == '\r' || stripped[i] == '\n') {
			i++
		}
		if i >= n || stripped[i] != ':' {
			break
		}
		i++
		for i < n && (stripped[i] == ' ' || stripped[i] == '\t' || stripped[i] == '\r' || stripped[i] == '\n') {
			i++
		}
		present[key] = true
		if i >= n {
			break
		}
		ch := stripped[i]
		switch ch {
		case '"':
			rawVal, nextI, closed := readJSONString(i)
			i = nextI
			if _, exists := strFields[key]; !exists {
				strFields[key] = unescapeJSONFragment(rawVal)
			}
			if !closed {
				return strFields, present
			}
		case '{', '[':
			depth := 1
			i++
			for i < n && depth > 0 {
				c := stripped[i]
				if c == '"' {
					_, nextI, closed := readJSONString(i)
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
	topType, rawContent, rawError, ts string,
	sanitized bool,
	rawToolCalls any,
	hasToolCalls, hasThinking, truncated bool,
) *JSONLTurnView {
	switch topType {
	case "USER_INPUT":
		var body string
		if sanitized {
			body = strings.TrimSpace(rawContent)
		} else {
			body = cleanAGYUserContent(rawContent)
		}
		if body == "" {
			if truncated {
				return &JSONLTurnView{Role: "user", Label: "用户", Text: "（长消息预览截断，点击查看完整原文）", Timestamp: ts}
			}
			return &JSONLTurnView{Role: "system", Label: "用户输入（仅元数据/附件）", Text: "仅包含上下文元数据或附件，无对话正文。", Timestamp: ts, IsMeta: true}
		}
		return &JSONLTurnView{Role: "user", Label: "用户", Text: body, Timestamp: ts}
	case "PLANNER_RESPONSE":
		content := strings.TrimSpace(rawContent)
		errText := strings.TrimSpace(rawError)
		var calls []string
		if arr, ok := rawToolCalls.([]any); ok {
			for _, item := range arr {
				c, ok := item.(map[string]any)
				if !ok {
					continue
				}
				name, _ := c["name"].(string)
				if name == "" {
					name = "tool"
				}
				calls = append(calls, strings.TrimSpace("[调用工具 "+name+"] "+compactToolArgs(c["args"], 260)))
			}
		}
		var parts []string
		if content != "" {
			parts = append(parts, content)
		}
		parts = append(parts, calls...)
		if len(parts) == 0 {
			if truncated && hasToolCalls {
				return &JSONLTurnView{Role: "tool", Label: "工具调用", Text: "（工具调用参数较长，点击查看完整原文）", Timestamp: ts}
			}
			if errText != "" {
				return &JSONLTurnView{Role: "assistant", Label: "助手 · 错误", Text: errText, Timestamp: ts}
			}
			if truncated && !hasThinking {
				return &JSONLTurnView{Role: "assistant", Label: "助手", Text: "（助手回复较长，点击查看完整原文）", Timestamp: ts}
			}
			msg := "仅包含内部思考块，无对外回复或工具调用。"
			if truncated {
				msg = "（包含较长思考过程，点击查看完整回复）"
			}
			return &JSONLTurnView{Role: "system", Label: "助手思考（已过滤）", Text: msg, Timestamp: ts, IsMeta: true}
		}
		if content == "" && len(calls) > 0 {
			return &JSONLTurnView{Role: "tool", Label: "工具调用", Text: strings.Join(parts, "\n"), Timestamp: ts}
		}
		return &JSONLTurnView{Role: "assistant", Label: "助手", Text: strings.Join(parts, "\n"), Timestamp: ts}
	case "GENERIC":
		errText := strings.TrimSpace(rawError)
		body := stripAGYGenericTimestamps(rawContent)
		if body == "" {
			body = errText
		}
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
		return &JSONLTurnView{Role: "tool", Label: label, Text: body, Timestamp: ts}
	default:
		if lbl, ok := agyMetaTypeLabels[topType]; ok {
			body := strings.TrimSpace(rawContent)
			if body == "" {
				body = strings.TrimSpace(rawError)
			}
			if body == "" {
				body = lbl
			}
			return &JSONLTurnView{Role: "system", Label: lbl, Text: body, Timestamp: ts, IsMeta: true}
		}
		return nil
	}
}

func parseTruncatedJSONL(stripped string, sanitized bool) *JSONLTurnView {
	topFields, topPresent := scanTopLevelJSONPrefix(stripped)
	agyTS := topFields["created_at"]
	if agyTS == "" {
		agyTS = topFields["timestamp"]
	}
	if turn := formatAGYTurn(
		topFields["type"],
		topFields["content"],
		topFields["error"],
		agyTS,
		sanitized,
		nil,
		topPresent["tool_calls"],
		topPresent["thinking"],
		true,
	); turn != nil {
		return turn
	}

	fields := make(map[string]string)
	for _, m := range reJSONStrField.FindAllStringSubmatch(stripped, -1) {
		if _, exists := fields[m[1]]; !exists {
			fields[m[1]] = unescapeJSONFragment(m[2])
		}
	}
	topType := topFields["type"]
	if topType == "" {
		topType = fields["type"]
	}
	ts := firstNonEmpty(topFields["timestamp"], topFields["created_at"], fields["timestamp"], fields["created_at"])

	if topType == "custom" {
		ctype := firstNonEmpty(fields["customType"], "custom")
		summary := firstNonEmpty(fields["summary"], fields["cwd"], firstTruncField(stripped, "text"), ctype)
		return &JSONLTurnView{Role: "system", Label: "扩展状态 · " + ctype, Text: summary, Timestamp: ts, IsMeta: true}
	}
	if lbl, ok := metaTypeLabels[topType]; ok {
		ctype := firstNonEmpty(fields["customType"], "custom")
		summary := firstNonEmpty(fields["summary"], fields["cwd"], firstTruncField(stripped, "text"), ctype)
		return &JSONLTurnView{Role: "system", Label: lbl, Text: summary, Timestamp: ts, IsMeta: true}
	}

	role := fields["role"]
	if topType != "message" {
		return nil
	}
	switch role {
	case "user", "assistant", "toolResult", "bashExecution", "system", "developer":
	default:
		return nil
	}
	textVal := firstTruncField(stripped, "text")
	switch role {
	case "system", "developer":
		return &JSONLTurnView{Role: "system", Label: "系统指令", Text: firstNonEmpty(textVal, "（系统上下文预览截断）"), Timestamp: ts, IsMeta: true}
	case "user":
		return &JSONLTurnView{Role: "user", Label: "用户", Text: firstNonEmpty(textVal, "（长消息预览截断，点击查看完整原文）"), Timestamp: ts}
	case "toolResult":
		toolName := firstNonEmpty(fields["toolName"], "工具")
		suffix := ""
		if strings.Contains(stripped, `"isError":true`) || strings.Contains(stripped, `"isError": true`) {
			suffix = " · 失败"
		}
		return &JSONLTurnView{Role: "tool", Label: "工具返回 · " + toolName + suffix, Text: firstNonEmpty(textVal, "（长工具输出预览截断，点击查看完整原文）"), Timestamp: ts}
	case "bashExecution":
		cmd := fields["command"]
		out := firstTruncField(stripped, "output")
		body := out
		if cmd != "" {
			body = strings.TrimSpace("$ " + cmd + "\n" + out)
		}
		return &JSONLTurnView{Role: "tool", Label: "命令执行", Text: firstNonEmpty(body, "（命令输出较长，点击查看完整原文）"), Timestamp: ts}
	default:
		if textVal == "" && strings.Contains(stripped, `"type":"toolCall"`) {
			name := firstNonEmpty(fields["name"], "tool")
			return &JSONLTurnView{Role: "tool", Label: "工具调用 · " + name, Text: "[调用工具 " + name + "]（参数较长，点击查看完整原文）", Timestamp: ts}
		}
		if textVal == "" && strings.Contains(stripped, `"type":"thinking"`) {
			return &JSONLTurnView{Role: "assistant", Label: "助手", Text: "（包含较长思考过程，点击查看完整回复）", Timestamp: ts}
		}
		return &JSONLTurnView{Role: "assistant", Label: "助手", Text: firstNonEmpty(textVal, "（助手回复较长，点击查看完整原文）"), Timestamp: ts}
	}
}

// ParseHumanJSONL renders Codex, Pi, and AGY complete or truncated JSONL
// transcript rows into readable turns while hiding thinking blocks and metadata.
func ParseHumanJSONL(text string, sanitized bool) JSONLTurnView {
	stripped := strings.TrimSpace(text)
	if stripped == "" {
		return JSONLTurnView{Role: "raw", Label: "原文", Text: "", IsRaw: true}
	}
	if !strings.HasPrefix(stripped, "{") {
		return JSONLTurnView{Role: "raw", Label: "文本", Text: stripped}
	}
	var obj map[string]any
	if err := json.Unmarshal([]byte(stripped), &obj); err != nil {
		if trunc := parseTruncatedJSONL(stripped, sanitized); trunc != nil {
			return *trunc
		}
		return JSONLTurnView{Role: "raw", Label: "原始片段", Text: stripped, IsRaw: true}
	}
	ts, _ := obj["timestamp"].(string)
	topType, _ := obj["type"].(string)

	// Pi session JSONL format
	if topType == "message" {
		if msg, ok := obj["message"].(map[string]any); ok {
			role, _ := msg["role"].(string)
			if role == "" {
				role = "assistant"
			}
			switch role {
			case "user":
				texts, _ := extractPiBlocks(msg["content"])
				body := strings.Join(texts, "\n")
				return JSONLTurnView{Role: "user", Label: "用户", Text: firstNonEmpty(body, stripped), Timestamp: ts, IsRaw: len(texts) == 0}
			case "assistant":
				texts, toolCalls := extractPiBlocks(msg["content"])
				parts := append(append([]string(nil), texts...), toolCalls...)
				if len(parts) == 0 {
					return JSONLTurnView{Role: "system", Label: "助手思考（已过滤）", Text: "仅包含内部思考块，无对外回复或工具调用。", Timestamp: ts, IsMeta: true}
				}
				if len(texts) == 0 && len(toolCalls) > 0 {
					return JSONLTurnView{Role: "tool", Label: "工具调用", Text: strings.Join(parts, "\n"), Timestamp: ts}
				}
				return JSONLTurnView{Role: "assistant", Label: "助手", Text: strings.Join(parts, "\n"), Timestamp: ts}
			case "toolResult":
				texts, _ := extractPiBlocks(msg["content"])
				toolName, _ := msg["toolName"].(string)
				if toolName == "" {
					toolName = "工具"
				}
				suffix := ""
				if isErr, _ := msg["isError"].(bool); isErr {
					suffix = " · 失败"
				}
				return JSONLTurnView{Role: "tool", Label: "工具返回 · " + toolName + suffix, Text: firstNonEmpty(strings.Join(texts, "\n"), "（无文本输出）"), Timestamp: ts}
			case "bashExecution":
				cmd, _ := msg["command"].(string)
				out, _ := msg["output"].(string)
				body := out
				if cmd != "" {
					body = strings.TrimSpace("$ " + cmd + "\n" + out)
				}
				label := "命令执行"
				if codeVal, ok := msg["exitCode"]; ok && codeVal != nil {
					if f, ok := codeVal.(float64); ok {
						label = "命令执行（exit " + strings.TrimSuffix(strings.TrimSuffix(compactFloat(f), ".0"), ".") + "）"
					}
				}
				return JSONLTurnView{Role: "tool", Label: label, Text: firstNonEmpty(body, stripped), Timestamp: ts, IsRaw: body == ""}
			}
		}
	}
	if topType == "custom" {
		ctype, _ := obj["customType"].(string)
		if ctype == "" {
			ctype = "custom"
		}
		return JSONLTurnView{Role: "system", Label: "扩展状态 · " + ctype, Text: firstNonEmpty(compactToolArgs(obj["data"], 220), ctype), Timestamp: ts, IsMeta: true}
	}
	if lbl, ok := metaTypeLabels[topType]; ok {
		var info string
		switch topType {
		case "session":
			cwd, _ := obj["cwd"].(string)
			sid, _ := obj["id"].(string)
			info = "工作目录：" + cwd
			if sid != "" {
				info += " · 会话 " + SlicePrefix(sid, 12)
			}
		case "model_change":
			prov, _ := obj["provider"].(string)
			mid, _ := obj["modelId"].(string)
			info = "模型：" + strings.Trim(prov+"/"+mid, "/")
		case "thinking_level_change":
			lvl, _ := obj["thinkingLevel"].(string)
			info = "思考深度：" + firstNonEmpty(lvl, "unknown")
		case "custom_message":
			texts, _ := extractPiBlocks(obj["content"])
			info = strings.Join(texts, "\n")
		default:
			sum, _ := obj["summary"].(string)
			if sum == "" && topType == "compaction" {
				sum = "上下文已压缩"
			}
			info = sum
		}
		return JSONLTurnView{Role: "system", Label: lbl, Text: firstNonEmpty(info, stripped), Timestamp: ts, IsRaw: info == "", IsMeta: true}
	}

	// Antigravity (AGY) transcript JSONL format
	agyContent, _ := obj["content"].(string)
	agyErr, _ := obj["error"].(string)
	agyTS, _ := obj["created_at"].(string)
	if agyTS == "" {
		agyTS = ts
	}
	if turn := formatAGYTurn(topType, agyContent, agyErr, agyTS, sanitized, obj["tool_calls"], false, false, false); turn != nil {
		return *turn
	}

	// Codex rollout JSONL format
	payload, _ := obj["payload"].(map[string]any)
	ptype, _ := payload["type"].(string)
	if ptype == "" {
		ptype = topType
	}
	switch ptype {
	case "user_message":
		msg, _ := payload["message"].(string)
		return JSONLTurnView{Role: "user", Label: "用户", Text: msg, Timestamp: ts}
	case "agent_message":
		msg, _ := payload["message"].(string)
		return JSONLTurnView{Role: "assistant", Label: "助手", Text: msg, Timestamp: ts}
	case "message":
		role, _ := payload["role"].(string)
		if role == "" {
			role = "assistant"
		}
		var parts []string
		if arr, ok := payload["content"].([]any); ok {
			for _, item := range arr {
				if b, ok := item.(map[string]any); ok {
					if t, ok := b["text"].(string); ok && t != "" {
						parts = append(parts, t)
					}
				}
			}
		}
		body := strings.Join(parts, "\n")
		return JSONLTurnView{
			Role: role, Label: TranslateEnum(role), Text: firstNonEmpty(body, stripped),
			Timestamp: ts, IsRaw: len(parts) == 0, IsMeta: role == "system" || role == "developer",
		}
	case "function_call":
		name, _ := payload["name"].(string)
		if name == "" {
			name = "tool"
		}
		args, _ := payload["arguments"].(string)
		return JSONLTurnView{Role: "tool", Label: "工具调用 · " + name, Text: args, Timestamp: ts}
	case "function_call_output":
		out, _ := payload["output"].(string)
		return JSONLTurnView{Role: "tool", Label: "工具返回", Text: out, Timestamp: ts}
	case "session_meta":
		cwd, _ := payload["cwd"].(string)
		body := stripped
		if cwd != "" {
			body = "工作目录：" + cwd
		}
		return JSONLTurnView{Role: "system", Label: "会话元数据", Text: body, Timestamp: ts, IsRaw: cwd == "", IsMeta: true}
	default:
		return JSONLTurnView{Role: "raw", Label: firstNonEmpty(TranslateEnum(ptype), "原文"), Text: stripped, Timestamp: ts, IsRaw: true}
	}
}

// ExtractInlineDirectory safely extracts cwd from Codex/Pi/AGY hook inline JSON payloads,
// enforcing exact session_id match, absolute POSIX path without ".." or control chars, <= 32 KiB.
func ExtractInlineDirectory(text, sourceKind, presentation, sessionRef string, protectedBytes int64) string {
	switch sourceKind {
	case "codex_hook", "pi_hook", "agy_hook":
	default:
		return ""
	}
	if presentation != "inline" || protectedBytes <= 0 || protectedBytes > 32768 || int64(len(text)) != protectedBytes {
		return ""
	}
	val, err := decodeStrictJSONObject([]byte(text))
	if err != nil {
		return ""
	}
	sid, _ := val["session_id"].(string)
	if sid != sessionRef {
		return ""
	}
	dir, ok := val["cwd"].(string)
	if !ok || !strings.HasPrefix(dir, "/") || len(dir) > 4096 {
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

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if v != "" {
			return v
		}
	}
	return ""
}

func compactFloat(f float64) string {
	b, err := json.Marshal(f)
	if err != nil {
		return ""
	}
	return string(b)
}
