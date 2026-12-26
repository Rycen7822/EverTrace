package segment

import (
	"bytes"
	"encoding/json"
	"fmt"
	"strconv"
	"strings"

	"evertrace/core/model"
	"evertrace/core/security"
	"evertrace/memory/pipeline/textguard"
	"evertrace/storage/store"
)

// InjectedWrapperTags lists host and memory transport XML tags stripped from transcripts to prevent echo loops.
var InjectedWrapperTags = []string{
	"evertrace_memory",
	"hindsight_memory",
	"hindsight_memories",
	"system-reminder",
	"task-notification",
}

func StripInjectedTransportWrappers(raw string) string {
	out := raw
	for _, tag := range InjectedWrapperTags {
		openPrefix, closeTag := "<"+tag, "</"+tag+">"
		for searchFrom := 0; searchFrom < len(out); {
			relStart := strings.Index(out[searchFrom:], openPrefix)
			if relStart < 0 {
				break
			}
			start := searchFrom + relStart
			afterName := start + len(openPrefix)
			if afterName >= len(out) {
				break
			}
			if b := out[afterName]; b != '>' && b != ' ' && b != '\t' && b != '\n' && b != '\r' && b != '\f' && b != '\v' {
				searchFrom = afterName
				continue
			}
			openEndRel := strings.IndexByte(out[afterName:], '>')
			if openEndRel < 0 {
				break
			}
			bodyStart := afterName + openEndRel + 1
			closeRel := strings.Index(out[bodyStart:], closeTag)
			if closeRel < 0 {
				break
			}
			out = out[:start] + out[bodyStart+closeRel+len(closeTag):]
			searchFrom = start
		}
	}
	return strings.TrimSpace(out)
}

func BoundedProtectedTextWithLimit(protectedText string, maxBytes int) (string, bool) {
	const omittedMarker = " ... [omitted middle] ... "
	return textguard.BoundedHeadTail(textguard.CleanSingleLine(protectedText), omittedMarker, maxBytes, 2, (maxBytes-len(omittedMarker))/2)
}

type ParsedRecordContent struct {
	IsMessage bool
	Role      string
	Text      string
	HasText   bool
}

type receiptMetaJSON struct {
	ProtectedPresentation *model.ProtectedPresentation `json:"protected_presentation"`
	Lifecycle             *struct {
		TerminalEventRef    *string `json:"terminal_event_ref"`
		TerminalKind        *string `json:"terminal_kind"`
		SourceCloseRef      *string `json:"source_close_ref"`
		ParentSessionEndRef *string `json:"parent_session_end_ref"`
		HostFinalReturn     bool    `json:"host_final_return"`
	} `json:"lifecycle"`
}

type surfaceOrObsMetaJSON struct {
	SourceRole    model.SourceRole   `json:"source_role"`
	ContentTrust  model.ContentTrust `json:"content_trust"`
	ProtectedText string             `json:"protected_text"`
}

func unmarshalNonEmptyJSON(raw string, dst any) bool {
	return raw != "" && raw != "{}" && json.Unmarshal([]byte(raw), dst) == nil
}

func RecordHasFinalMarker(rec store.SourceRecord) bool {
	if rec.CloseWatermark != nil {
		return true
	}
	var meta receiptMetaJSON
	if !unmarshalNonEmptyJSON(rec.ReceiptJSON, &meta) || meta.Lifecycle == nil {
		return false
	}
	lc := meta.Lifecycle
	return lc.TerminalEventRef != nil || lc.TerminalKind != nil ||
		lc.SourceCloseRef != nil || lc.ParentSessionEndRef != nil || lc.HostFinalReturn
}

func RecordSourceRole(rec store.SourceRecord) model.SourceRole {
	var m surfaceOrObsMetaJSON
	if rec.SurfaceJSON != nil && unmarshalNonEmptyJSON(*rec.SurfaceJSON, &m) && m.SourceRole != "" {
		return m.SourceRole
	}
	if unmarshalNonEmptyJSON(rec.ObservationJSON, &m) && m.SourceRole != "" {
		return m.SourceRole
	}
	return ""
}

func RecordContentTrust(rec store.SourceRecord) model.ContentTrust {
	var m surfaceOrObsMetaJSON
	if unmarshalNonEmptyJSON(rec.ObservationJSON, &m) && m.ContentTrust != "" {
		return m.ContentTrust
	}
	if rec.SurfaceJSON != nil && unmarshalNonEmptyJSON(*rec.SurfaceJSON, &m) && m.ContentTrust != "" {
		return m.ContentTrust
	}
	return ""
}

func ReadRecordTextWithOrigin(rec store.SourceRecord) (text string, fromSurface bool, ok bool) {
	if rec.SurfaceText != nil {
		return *rec.SurfaceText, true, true
	}
	var m surfaceOrObsMetaJSON
	if rec.SurfaceJSON != nil && unmarshalNonEmptyJSON(*rec.SurfaceJSON, &m) && m.ProtectedText != "" {
		return m.ProtectedText, true, true
	}
	var meta receiptMetaJSON
	if unmarshalNonEmptyJSON(rec.ReceiptJSON, &meta) && meta.ProtectedPresentation != nil {
		if k := meta.ProtectedPresentation.Kind; k == model.PresentationInline || k == model.PresentationPreview {
			return meta.ProtectedPresentation.Text, false, true
		}
	}
	return "", false, false
}

func ParseRecordContent(rec store.SourceRecord, needToolText bool) (ParsedRecordContent, bool) {
	switch model.EvidenceSourceKind(rec.SourceKind) {
	case model.EvidenceSourcePiSessionJSONL:
		return parsePiRecordContent(rec, needToolText)
	case model.EvidenceSourceAgySessionJSONL:
		return parseAgyRecordContent(rec, needToolText)
	default:
		return parseCodexRecordContent(rec, needToolText)
	}
}

func ExtractSynthesisEntry(rec store.SourceRecord) (SynthesisRole, string, bool) {
	parsed, ok := ParseRecordContent(rec, true)
	if !ok {
		return 0, "", false
	}
	if parsed.IsMessage {
		role := RoleContext
		switch parsed.Role {
		case "user":
			role = RoleUser
		case "assistant":
			role = RoleAssistant
		}
		text := parsed.Text
		if role != RoleAssistant {
			text = StripInjectedTransportWrappers(text)
		}
		if strings.TrimSpace(text) == "" {
			return 0, "", false
		}
		return role, text, true
	}
	if !parsed.HasText {
		return 0, "", false
	}
	text := parsed.Text
	switch {
	case strings.HasPrefix(text, "[tool_call:"):
		return RoleToolCall, text, true
	case strings.HasPrefix(text, "[tool_output") || strings.HasPrefix(text, "[bash "):
		return RoleToolResult, text, true
	case strings.HasPrefix(text, "[context]"):
		cleaned := StripInjectedTransportWrappers(strings.TrimPrefix(text, "[context]"))
		if cleaned == "" {
			return 0, "", false
		}
		return RoleContext, "[context] " + cleaned, true
	case strings.HasPrefix(text, "[branch_abandoned]"):
		text = StripInjectedTransportWrappers(text)
		if strings.TrimSpace(text) == "" {
			return 0, "", false
		}
		return RoleContext, text, true
	case model.ObservationRole(rec.ObservationRole) == model.ObservationRoleIntent:
		return RoleToolCall, text, true
	default:
		return RoleToolResult, text, true
	}
}

func classifyRecordItem(rec store.SourceRecord) (BufferItemKind, bool) {
	parsed, ok := ParseRecordContent(rec, false)
	if !ok {
		return BufferItemKind{}, false
	}
	if !parsed.IsMessage {
		return BufferItemKind{IsMessage: false}, true
	}
	text := parsed.Text
	if parsed.Role != "assistant" {
		text = StripInjectedTransportWrappers(text)
	}
	bounded, _ := BoundedProtectedTextWithLimit(text, MaxBoundaryMessageBytes)
	if strings.TrimSpace(bounded) == "" {
		return BufferItemKind{}, false
	}
	return BufferItemKind{IsMessage: true, Role: parsed.Role, Text: bounded}, true
}

// --- Concise typed decoders for Codex, Pi, and AGY transcripts ---

type codexEnvelope struct {
	Type    string `json:"type"`
	Payload struct {
		Type      string          `json:"type"`
		Role      string          `json:"role"`
		Name      string          `json:"name"`
		Arguments string          `json:"arguments"`
		Output    string          `json:"output"`
		Message   *string         `json:"message"`
		Content   json.RawMessage `json:"content"`
		Item      *struct {
			Type    string          `json:"type"`
			Content json.RawMessage `json:"content"`
		} `json:"item"`
	} `json:"payload"`
}

func parseCodexRecordContent(rec store.SourceRecord, needToolText bool) (ParsedRecordContent, bool) {
	surfaceRole := RecordSourceRole(rec)
	hasSurface := rec.SurfaceText != nil || (rec.SurfaceJSON != nil && *rec.SurfaceJSON != "")
	switch model.ObservationRole(rec.ObservationRole) {
	case model.ObservationRoleMessage:
		raw, _, ok := ReadRecordTextWithOrigin(rec)
		if !ok {
			return ParsedRecordContent{}, false
		}
		role, text, ok := extractCodexMessage(surfaceRole, raw, nil)
		if !ok {
			return ParsedRecordContent{}, false
		}
		return ParsedRecordContent{IsMessage: true, Role: role, Text: text, HasText: true}, true

	case model.ObservationRoleIntent, model.ObservationRoleResult, model.ObservationRoleArtifact:
		if !needToolText {
			return ParsedRecordContent{IsMessage: false}, true
		}
		raw, _, ok := ReadRecordTextWithOrigin(rec)
		if !ok || strings.TrimSpace(raw) == "" {
			return ParsedRecordContent{}, false
		}
		return ParsedRecordContent{IsMessage: false, Text: strings.TrimSpace(raw), HasText: true}, true

	case model.ObservationRoleOther:
		raw, _, ok := ReadRecordTextWithOrigin(rec)
		var env codexEnvelope
		if ok && json.Unmarshal([]byte(raw), &env) == nil && env.Type == "response_item" {
			p := env.Payload
			switch p.Type {
			case "reasoning":
				return ParsedRecordContent{}, false
			case "function_call":
				if !needToolText {
					return ParsedRecordContent{IsMessage: false}, true
				}
				name := p.Name
				if name == "" {
					name = "tool"
				}
				txt := fmt.Sprintf("[tool_call:%s]", name)
				if strings.TrimSpace(p.Arguments) != "" {
					txt += " " + p.Arguments
				}
				return ParsedRecordContent{IsMessage: false, Text: txt, HasText: true}, true
			case "function_call_output":
				if !needToolText {
					return ParsedRecordContent{IsMessage: false}, true
				}
				if strings.TrimSpace(p.Output) == "" {
					return ParsedRecordContent{}, false
				}
				return ParsedRecordContent{IsMessage: false, Text: "[tool_output] " + p.Output, HasText: true}, true
			case "message":
				if p.Role == "developer" || p.Role == "system" {
					if !needToolText {
						return ParsedRecordContent{IsMessage: false}, true
					}
					_, txt, extOK := extractCodexMessage(surfaceRole, raw, &env)
					if !extOK {
						return ParsedRecordContent{}, false
					}
					return ParsedRecordContent{IsMessage: false, Text: "[context] " + txt, HasText: true}, true
				}
				role, txt, extOK := extractCodexMessage(surfaceRole, raw, &env)
				if !extOK {
					return ParsedRecordContent{}, false
				}
				return ParsedRecordContent{IsMessage: true, Role: role, Text: txt, HasText: true}, true
			default:
				return ParsedRecordContent{}, false
			}
		}
		if hasSurface {
			if !needToolText {
				return ParsedRecordContent{IsMessage: false}, true
			}
			if !ok || strings.TrimSpace(raw) == "" {
				return ParsedRecordContent{}, false
			}
			return ParsedRecordContent{IsMessage: false, Text: raw, HasText: true}, true
		}
		return ParsedRecordContent{}, false

	default:
		return ParsedRecordContent{}, false
	}
}

func extractCodexMessage(surfaceRole model.SourceRole, raw string, parsed *codexEnvelope) (string, string, bool) {
	role := "message"
	switch surfaceRole {
	case model.SourceRoleUser:
		role = "user"
	case model.SourceRoleAssistant:
		role = "assistant"
	}
	if parsed == nil {
		var env codexEnvelope
		if json.Unmarshal([]byte(raw), &env) == nil && env.Type != "" {
			parsed = &env
		}
	}
	extracted := raw
	if parsed != nil {
		p := parsed.Payload
		switch parsed.Type {
		case "event_msg":
			switch p.Type {
			case "user_message":
				role = "user"
				if p.Message != nil {
					extracted = *p.Message
				}
			case "agent_message":
				role = "assistant"
				if p.Message != nil {
					extracted = *p.Message
				}
			case "item_completed":
				if p.Item != nil {
					if p.Item.Type == "UserMessage" {
						role = "user"
					} else if p.Item.Type == "AgentMessage" {
						role = "assistant"
					}
					if txt, ok := decodeTextBlocks(p.Item.Content, "", " "); ok {
						extracted = txt
					}
				}
			}
		case "response_item":
			if p.Role == "user" || p.Role == "assistant" {
				role = p.Role
			}
			if txt, ok := decodeTextBlocks(p.Content, "", " "); ok {
				extracted = txt
			}
		}
	}
	if strings.TrimSpace(extracted) == "" {
		return "", "", false
	}
	return role, extracted, true
}

type piEnvelope struct {
	Type    string          `json:"type"`
	Summary string          `json:"summary"`
	Content json.RawMessage `json:"content"`
	Message *struct {
		Role               string          `json:"role"`
		Content            json.RawMessage `json:"content"`
		ToolName           string          `json:"toolName"`
		IsError            bool            `json:"isError"`
		ExcludeFromContext bool            `json:"excludeFromContext"`
		Command            string          `json:"command"`
		Output             string          `json:"output"`
		ExitCode           *int64          `json:"exitCode"`
		Summary            string          `json:"summary"`
	} `json:"message"`
}

func parsePiRecordContent(rec store.SourceRecord, needToolText bool) (ParsedRecordContent, bool) {
	if r := model.ObservationRole(rec.ObservationRole); r == model.ObservationRoleStateProbe || r == model.ObservationRoleLifecycle || rec.HasUnsupportedClass {
		return ParsedRecordContent{}, false
	}
	raw, _, ok := ReadRecordTextWithOrigin(rec)
	if !ok {
		return ParsedRecordContent{}, false
	}
	var env piEnvelope
	if json.Unmarshal([]byte(raw), &env) != nil {
		return ParsedRecordContent{}, false
	}
	switch env.Type {
	case "branch_summary":
		return taggedNonMessage("[branch_abandoned] ", strings.TrimSpace(env.Summary), needToolText)
	case "custom_message":
		txt, ok := decodeTextBlocks(env.Content, "text", "\n")
		if !ok {
			return ParsedRecordContent{}, false
		}
		return taggedNonMessage("[context] ", txt, needToolText)
	case "message":
		if env.Message == nil {
			return ParsedRecordContent{}, false
		}
		m := env.Message
		switch m.Role {
		case "user":
			txt, ok := decodeTextBlocks(m.Content, "text", "\n")
			if !ok {
				return ParsedRecordContent{}, false
			}
			return ParsedRecordContent{IsMessage: true, Role: "user", Text: txt, HasText: true}, true
		case "assistant":
			if len(bytes.TrimSpace(m.Content)) == 0 {
				return ParsedRecordContent{}, false
			}
			txt, hasText := decodeTextBlocks(m.Content, "text", "\n")
			return composeAssistantContent(txt, hasText, decodePiToolCalls(m.Content), needToolText)
		case "toolResult":
			name := strings.TrimSpace(m.ToolName)
			if name == "" {
				name = "tool"
			}
			suffix := ""
			if m.IsError {
				suffix = ":err"
			}
			res := ParsedRecordContent{IsMessage: false}
			if needToolText {
				body, _ := decodeTextBlocks(m.Content, "text", "\n")
				res.Text = fmt.Sprintf("[tool_output:%s%s]", name, suffix)
				if body != "" {
					res.Text += " " + body
				}
				res.HasText = true
			}
			return res, true
		case "bashExecution":
			if m.ExcludeFromContext {
				return ParsedRecordContent{}, false
			}
			res := ParsedRecordContent{IsMessage: false}
			if needToolText {
				exitStr := "?"
				if m.ExitCode != nil {
					exitStr = strconv.FormatInt(*m.ExitCode, 10)
				}
				res.Text = fmt.Sprintf("[bash exit=%s] $ %s", exitStr, strings.TrimSpace(m.Command))
				if out := strings.TrimSpace(m.Output); out != "" {
					res.Text += "\n" + out
				}
				res.HasText = true
			}
			return res, true
		case "branchSummary":
			return taggedNonMessage("[branch_abandoned] ", strings.TrimSpace(m.Summary), needToolText)
		case "custom":
			txt, ok := decodeTextBlocks(m.Content, "text", "\n")
			if !ok {
				return ParsedRecordContent{}, false
			}
			return taggedNonMessage("[context] ", txt, needToolText)
		}
	}
	return ParsedRecordContent{}, false
}

type agyEnvelope struct {
	Type      string          `json:"type"`
	Content   *string         `json:"content"`
	Error     string          `json:"error"`
	ToolCalls []toolCallBlock `json:"tool_calls"`
}

type toolCallBlock struct {
	Type      string          `json:"type"`
	Name      string          `json:"name"`
	Text      string          `json:"text"`
	Arguments json.RawMessage `json:"arguments"`
	Args      json.RawMessage `json:"args"`
}

func parseAgyRecordContent(rec store.SourceRecord, needToolText bool) (ParsedRecordContent, bool) {
	if r := model.ObservationRole(rec.ObservationRole); r == model.ObservationRoleStateProbe || r == model.ObservationRoleLifecycle || rec.HasUnsupportedClass {
		return ParsedRecordContent{}, false
	}
	raw, fromSurface, ok := ReadRecordTextWithOrigin(rec)
	if !ok {
		return ParsedRecordContent{}, false
	}
	var env agyEnvelope
	if json.Unmarshal([]byte(raw), &env) != nil {
		return ParsedRecordContent{}, false
	}
	switch env.Type {
	case "USER_INPUT":
		if env.Content == nil {
			return ParsedRecordContent{}, false
		}
		content := *env.Content
		if !fromSurface {
			content = security.NormalizeAGYUserInput(content)
		}
		if trimmed := strings.TrimSpace(content); trimmed != "" {
			return ParsedRecordContent{IsMessage: true, Role: "user", Text: trimmed, HasText: true}, true
		}
	case "PLANNER_RESPONSE":
		txt := ""
		if env.Content != nil {
			txt = strings.TrimSpace(*env.Content)
		}
		calls := make([]string, 0, len(env.ToolCalls))
		for _, tc := range env.ToolCalls {
			calls = append(calls, formatToolCall(tc.Name, tc.Args))
		}
		return composeAssistantContent(txt, txt != "", calls, needToolText)
	case "GENERIC":
		errStr := strings.TrimSpace(env.Error)
		suffix := ""
		if errStr != "" {
			suffix = ":err"
		}
		res := ParsedRecordContent{IsMessage: false}
		if needToolText {
			body := ""
			if env.Content != nil {
				body = strings.TrimSpace(stripAgyGenericTimestamps(*env.Content))
			}
			if body == "" {
				body = errStr
			}
			res.Text = fmt.Sprintf("[tool_output%s]", suffix)
			if body != "" {
				res.Text += " " + body
			}
			res.HasText = true
		}
		return res, true
	}
	return ParsedRecordContent{}, false
}

func taggedNonMessage(prefix, body string, needToolText bool) (ParsedRecordContent, bool) {
	if body == "" {
		return ParsedRecordContent{}, false
	}
	res := ParsedRecordContent{IsMessage: false}
	if needToolText {
		res.Text = prefix + body
		res.HasText = true
	}
	return res, true
}

func composeAssistantContent(text string, hasText bool, toolCalls []string, needToolText bool) (ParsedRecordContent, bool) {
	if hasText {
		if needToolText && len(toolCalls) > 0 {
			text += "\n" + strings.Join(toolCalls, "\n")
		}
		return ParsedRecordContent{IsMessage: true, Role: "assistant", Text: text, HasText: true}, true
	}
	if len(toolCalls) > 0 {
		res := ParsedRecordContent{IsMessage: false}
		if needToolText {
			res.Text = strings.Join(toolCalls, "\n")
			res.HasText = true
		}
		return res, true
	}
	return ParsedRecordContent{}, false
}

func decodeTextBlocks(raw json.RawMessage, filterType, sep string) (string, bool) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return "", false
	}
	if trimmed[0] == '"' {
		var s string
		if json.Unmarshal(trimmed, &s) == nil {
			if filterType != "" {
				s = strings.TrimSpace(s)
			}
			if strings.TrimSpace(s) != "" {
				return s, true
			}
		}
		return "", false
	}
	if trimmed[0] != '[' {
		return "", false
	}
	var blocks []toolCallBlock
	if json.Unmarshal(trimmed, &blocks) != nil {
		return "", false
	}
	parts := make([]string, 0, len(blocks))
	for _, b := range blocks {
		if filterType != "" && b.Type != filterType {
			continue
		}
		t := b.Text
		if filterType != "" {
			t = strings.TrimSpace(t)
		}
		if strings.TrimSpace(t) != "" {
			parts = append(parts, t)
		}
	}
	if len(parts) == 0 {
		return "", false
	}
	return strings.Join(parts, sep), true
}

func decodePiToolCalls(raw json.RawMessage) []string {
	if trimmed := bytes.TrimSpace(raw); len(trimmed) == 0 || trimmed[0] != '[' {
		return nil
	}
	var blocks []toolCallBlock
	if json.Unmarshal(raw, &blocks) != nil {
		return nil
	}
	var out []string
	for _, b := range blocks {
		if b.Type == "toolCall" {
			out = append(out, formatToolCall(b.Name, b.Arguments))
		}
	}
	return out
}

func formatToolCall(name string, rawArgs json.RawMessage) string {
	if name = strings.TrimSpace(name); name == "" {
		name = "tool"
	}
	if len(rawArgs) > 0 {
		var compact bytes.Buffer
		if json.Compact(&compact, rawArgs) == nil {
			if s := compact.String(); s != "{}" && s != "null" {
				return fmt.Sprintf("[tool_call:%s] %s", name, s)
			}
		}
	}
	return fmt.Sprintf("[tool_call:%s]", name)
}

func stripAgyGenericTimestamps(raw string) string {
	for {
		trimmed := strings.TrimLeft(raw, "\r\n")
		if !strings.HasPrefix(trimmed, "Created At:") && !strings.HasPrefix(trimmed, "Completed At:") {
			return trimmed
		}
		idx := strings.IndexByte(trimmed, '\n')
		if idx < 0 {
			return ""
		}
		raw = trimmed[idx+1:]
	}
}
