package segment

import (
	"bytes"
	"encoding/json"
	"fmt"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"evertrace/internal/model"
	"evertrace/internal/security"
	"evertrace/internal/store"
)

// InjectedWrapperTags lists the exact 5 host/memory transport wrapper tags stripped
// from User and Context entries to prevent memory echo feedback loops.
var InjectedWrapperTags = []string{
	"evertrace_memory",
	"hindsight_memory",
	"hindsight_memories",
	"system-reminder",
	"task-notification",
}

// StripInjectedTransportWrappers removes all 5 InjectedWrapperTags blocks
// (<tag...>...</tag>) and trims surrounding whitespace.
func StripInjectedTransportWrappers(raw string) string {
	out := raw
	for _, tag := range InjectedWrapperTags {
		openPrefix := "<" + tag
		closeTag := "</" + tag + ">"
		searchFrom := 0
		for searchFrom < len(out) {
			relStart := strings.Index(out[searchFrom:], openPrefix)
			if relStart < 0 {
				break
			}
			start := searchFrom + relStart
			afterName := start + len(openPrefix)
			if afterName >= len(out) {
				break
			}
			nextByte := out[afterName]
			validOpen := nextByte == '>' || nextByte == ' ' || nextByte == '\t' || nextByte == '\n' || nextByte == '\r' || nextByte == '\f' || nextByte == '\v'
			if !validOpen {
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
			closeEnd := bodyStart + closeRel + len(closeTag)
			out = out[:start] + out[closeEnd:]
			searchFrom = start
		}
	}
	return strings.TrimSpace(out)
}

// FloorCharBoundary returns the largest valid UTF-8 rune start index <= idx in s.
func FloorCharBoundary(s string, idx int) int {
	if idx >= len(s) {
		return len(s)
	}
	if idx <= 0 {
		return 0
	}
	for idx > 0 && !utf8.RuneStart(s[idx]) {
		idx--
	}
	return idx
}

// CeilCharBoundary returns the smallest valid UTF-8 rune start index >= idx in s.
func CeilCharBoundary(s string, idx int) int {
	if idx <= 0 {
		return 0
	}
	if idx >= len(s) {
		return len(s)
	}
	for idx < len(s) && !utf8.RuneStart(s[idx]) {
		idx++
	}
	return idx
}

// SanitizeSingleLine collapses contiguous control characters into single spaces
// and trims surrounding whitespace.
func SanitizeSingleLine(input string) string {
	hasCtrl := false
	for _, r := range input {
		if unicode.IsControl(r) {
			hasCtrl = true
			break
		}
	}
	if !hasCtrl {
		return strings.TrimSpace(input)
	}
	var out strings.Builder
	out.Grow(len(input))
	inControl := false
	for _, r := range input {
		if unicode.IsControl(r) {
			if !inControl {
				out.WriteByte(' ')
				inControl = true
			}
		} else {
			out.WriteRune(r)
			inControl = false
		}
	}
	return strings.TrimSpace(out.String())
}

// BoundedProtectedTextWithLimit sanitizes text to a single line and performs
// UTF-8 safe head+tail clipping when it exceeds maxBytes.
func BoundedProtectedTextWithLimit(protectedText string, maxBytes int) (string, bool) {
	const omittedMarker = " ... [omitted middle] ... "

	clean := SanitizeSingleLine(protectedText)
	if len(clean) <= maxBytes {
		return clean, false
	}
	if maxBytes <= len(omittedMarker)+2 {
		end := FloorCharBoundary(clean, maxBytes)
		return strings.TrimRightFunc(clean[:end], unicode.IsSpace), true
	}
	contentBudget := maxBytes - len(omittedMarker)
	headBudget := contentBudget / 2
	tailBudget := contentBudget - headBudget
	headEnd := FloorCharBoundary(clean, headBudget)
	tailStart := CeilCharBoundary(clean, len(clean)-tailBudget)
	head := strings.TrimRightFunc(clean[:headEnd], unicode.IsSpace)
	tail := strings.TrimLeftFunc(clean[tailStart:], unicode.IsSpace)
	var out strings.Builder
	out.Grow(len(head) + len(omittedMarker) + len(tail))
	out.WriteString(head)
	out.WriteString(omittedMarker)
	out.WriteString(tail)
	return out.String(), true
}

// ParsedRecordContent is the unified 3-host parsed representation of one source_record.
type ParsedRecordContent struct {
	IsMessage bool
	Role      string // "user" | "assistant" | "message" when IsMessage == true
	Text      string // message text or formatted tool/context text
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

// RecordHasFinalMarker reports whether rec carries a close_watermark or terminal
// lifecycle marker indicating the session ended.
func RecordHasFinalMarker(rec store.SourceRecord) bool {
	if rec.CloseWatermark != nil {
		return true
	}
	if !rec.HasLifecycle && rec.ReceiptJSON == "" {
		return false
	}
	if rec.ReceiptJSON == "" || rec.ReceiptJSON == "{}" {
		return false
	}
	var meta receiptMetaJSON
	if err := json.Unmarshal([]byte(rec.ReceiptJSON), &meta); err != nil || meta.Lifecycle == nil {
		return false
	}
	lc := meta.Lifecycle
	return lc.TerminalEventRef != nil ||
		lc.TerminalKind != nil ||
		lc.SourceCloseRef != nil ||
		lc.ParentSessionEndRef != nil ||
		lc.HostFinalReturn
}

// RecordSourceRole extracts source_role from surface_json or observation_json.
func RecordSourceRole(rec store.SourceRecord) model.SourceRole {
	if rec.SurfaceJSON != nil && *rec.SurfaceJSON != "" && *rec.SurfaceJSON != "{}" {
		var m surfaceOrObsMetaJSON
		if json.Unmarshal([]byte(*rec.SurfaceJSON), &m) == nil && m.SourceRole != "" {
			return m.SourceRole
		}
	}
	if rec.ObservationJSON != "" && rec.ObservationJSON != "{}" {
		var m surfaceOrObsMetaJSON
		if json.Unmarshal([]byte(rec.ObservationJSON), &m) == nil && m.SourceRole != "" {
			return m.SourceRole
		}
	}
	return ""
}

// RecordContentTrust extracts content_trust from observation_json or surface_json.
func RecordContentTrust(rec store.SourceRecord) model.ContentTrust {
	if rec.ObservationJSON != "" && rec.ObservationJSON != "{}" {
		var m surfaceOrObsMetaJSON
		if json.Unmarshal([]byte(rec.ObservationJSON), &m) == nil && m.ContentTrust != "" {
			return m.ContentTrust
		}
	}
	if rec.SurfaceJSON != nil && *rec.SurfaceJSON != "" && *rec.SurfaceJSON != "{}" {
		var m surfaceOrObsMetaJSON
		if json.Unmarshal([]byte(*rec.SurfaceJSON), &m) == nil && m.ContentTrust != "" {
			return m.ContentTrust
		}
	}
	return ""
}

// ReadRecordTextWithOrigin resolves protected text for rec in strict fallback order:
// surface_text -> surface_json.protected_text -> receipt inline -> CAS -> receipt preview.
func ReadRecordTextWithOrigin(rec store.SourceRecord, cas CASReader) (text string, fromSurface bool, ok bool) {
	if rec.SurfaceText != nil {
		return *rec.SurfaceText, true, true
	}
	if rec.SurfaceJSON != nil && *rec.SurfaceJSON != "" && *rec.SurfaceJSON != "{}" {
		var m surfaceOrObsMetaJSON
		if json.Unmarshal([]byte(*rec.SurfaceJSON), &m) == nil && m.ProtectedText != "" {
			return m.ProtectedText, true, true
		}
	}

	var pres *model.ProtectedPresentation
	if rec.ReceiptJSON != "" && rec.ReceiptJSON != "{}" {
		var meta receiptMetaJSON
		if json.Unmarshal([]byte(rec.ReceiptJSON), &meta) == nil {
			pres = meta.ProtectedPresentation
		}
	}
	if pres != nil && pres.Kind == model.PresentationInline {
		return pres.Text, false, true
	}
	if cas != nil && rec.CasRef != "" {
		if raw, err := cas.ReadBounded(rec.CasRef, maxCASReadBytes); err == nil && utf8.Valid(raw) {
			if rec.ProtectedLength <= 0 || int64(len(raw)) == rec.ProtectedLength {
				return string(raw), false, true
			}
		}
	}
	if pres != nil && pres.Kind == model.PresentationPreview {
		return pres.Text, false, true
	}
	return "", false, false
}

// ParseRecordContent parses one source_record across all 3 supported hosts
// (Codex, Pi, AGY) into a unified message or tool representation.
func ParseRecordContent(rec store.SourceRecord, cas CASReader, needToolText bool) (ParsedRecordContent, bool) {
	switch model.EvidenceSourceKind(rec.SourceKind) {
	case model.EvidenceSourcePiSessionJSONL:
		return parsePiRecordContent(rec, cas, needToolText)
	case model.EvidenceSourceAgySessionJSONL:
		return parseAgyRecordContent(rec, cas, needToolText)
	default:
		return parseCodexRecordContent(rec, cas, needToolText)
	}
}

// ExtractSynthesisEntry extracts a role-tagged, wrapper-stripped trajectory entry
// suitable for L1 episode synthesis.
func ExtractSynthesisEntry(rec store.SourceRecord, cas CASReader) (SynthesisRole, string, bool) {
	parsed, ok := ParseRecordContent(rec, cas, true)
	if !ok {
		return 0, "", false
	}
	if parsed.IsMessage {
		var synthRole SynthesisRole
		switch parsed.Role {
		case "user":
			synthRole = RoleUser
		case "assistant":
			synthRole = RoleAssistant
		default:
			synthRole = RoleContext
		}
		text := parsed.Text
		if synthRole == RoleUser || synthRole == RoleContext {
			text = StripInjectedTransportWrappers(text)
		}
		if strings.TrimSpace(text) == "" {
			return 0, "", false
		}
		return synthRole, text, true
	}

	if !parsed.HasText {
		return 0, "", false
	}
	text := parsed.Text
	var synthRole SynthesisRole
	switch {
	case strings.HasPrefix(text, "[tool_call:"):
		synthRole = RoleToolCall
	case strings.HasPrefix(text, "[tool_output") || strings.HasPrefix(text, "[bash "):
		synthRole = RoleToolResult
	case strings.HasPrefix(text, "[context]"):
		synthRole = RoleContext
		cleanedBody := StripInjectedTransportWrappers(strings.TrimPrefix(text, "[context]"))
		if cleanedBody == "" {
			return 0, "", false
		}
		text = "[context] " + cleanedBody
	case strings.HasPrefix(text, "[branch_abandoned]"):
		synthRole = RoleContext
		text = StripInjectedTransportWrappers(text)
		if strings.TrimSpace(text) == "" {
			return 0, "", false
		}
	case model.ObservationRole(rec.ObservationRole) == model.ObservationRoleIntent:
		synthRole = RoleToolCall
	default:
		synthRole = RoleToolResult
	}
	return synthRole, text, true
}

func classifyRecordItem(rec store.SourceRecord, cas CASReader) (BufferItemKind, bool) {
	parsed, ok := ParseRecordContent(rec, cas, false)
	if !ok {
		return BufferItemKind{}, false
	}
	if parsed.IsMessage {
		text := parsed.Text
		if parsed.Role != "assistant" {
			text = StripInjectedTransportWrappers(text)
		}
		bounded, _ := BoundedProtectedTextWithLimit(text, MaxBoundaryMessageBytes)
		if strings.TrimSpace(bounded) == "" {
			return BufferItemKind{}, false
		}
		return BufferItemKind{
			IsMessage: true,
			Role:      parsed.Role,
			Text:      bounded,
		}, true
	}
	return BufferItemKind{IsMessage: false}, true
}

func parseCodexRecordContent(rec store.SourceRecord, cas CASReader, needToolText bool) (ParsedRecordContent, bool) {
	surfaceRole := RecordSourceRole(rec)
	hasSurface := rec.SurfaceText != nil || (rec.SurfaceJSON != nil && *rec.SurfaceJSON != "")
	switch model.ObservationRole(rec.ObservationRole) {
	case model.ObservationRoleMessage:
		raw, _, ok := ReadRecordTextWithOrigin(rec, cas)
		if !ok {
			return ParsedRecordContent{}, false
		}
		role, text, ok := extractMessageFull(surfaceRole, raw)
		if !ok {
			return ParsedRecordContent{}, false
		}
		return ParsedRecordContent{IsMessage: true, Role: role, Text: text, HasText: true}, true

	case model.ObservationRoleIntent, model.ObservationRoleResult, model.ObservationRoleArtifact:
		if !needToolText {
			return ParsedRecordContent{IsMessage: false}, true
		}
		raw, _, ok := ReadRecordTextWithOrigin(rec, cas)
		if !ok {
			return ParsedRecordContent{}, false
		}
		trimmed := strings.TrimSpace(raw)
		if trimmed == "" {
			return ParsedRecordContent{}, false
		}
		return ParsedRecordContent{IsMessage: false, Text: trimmed, HasText: true}, true

	case model.ObservationRoleOther:
		raw, _, ok := ReadRecordTextWithOrigin(rec, cas)
		if ok {
			if obj, parsedOK := parseJSONObject(raw); parsedOK && jsonStringField(obj, "type") == "response_item" {
				payload, payloadOK := jsonObjectField(obj, "payload")
				if !payloadOK {
					return ParsedRecordContent{}, false
				}
				switch jsonStringField(payload, "type") {
				case "reasoning":
					return ParsedRecordContent{}, false
				case "function_call":
					if !needToolText {
						return ParsedRecordContent{IsMessage: false}, true
					}
					name := jsonStringField(payload, "name")
					if name == "" {
						name = "tool"
					}
					args := jsonStringField(payload, "arguments")
					var text string
					if strings.TrimSpace(args) == "" {
						text = fmt.Sprintf("[tool_call:%s]", name)
					} else {
						text = fmt.Sprintf("[tool_call:%s] %s", name, args)
					}
					return ParsedRecordContent{IsMessage: false, Text: text, HasText: true}, true
				case "function_call_output":
					if !needToolText {
						return ParsedRecordContent{IsMessage: false}, true
					}
					output := jsonStringField(payload, "output")
					if strings.TrimSpace(output) == "" {
						return ParsedRecordContent{}, false
					}
					return ParsedRecordContent{
						IsMessage: false,
						Text:      fmt.Sprintf("[tool_output] %s", output),
						HasText:   true,
					}, true
				case "message":
					role := jsonStringField(payload, "role")
					if role == "developer" || role == "system" {
						if !needToolText {
							return ParsedRecordContent{IsMessage: false}, true
						}
						_, extracted, extOK := extractMessageFromJSON(surfaceRole, raw, obj)
						if !extOK {
							return ParsedRecordContent{}, false
						}
						return ParsedRecordContent{
							IsMessage: false,
							Text:      fmt.Sprintf("[context] %s", extracted),
							HasText:   true,
						}, true
					}
					mappedRole, text, extOK := extractMessageFromJSON(surfaceRole, raw, obj)
					if !extOK {
						return ParsedRecordContent{}, false
					}
					return ParsedRecordContent{IsMessage: true, Role: mappedRole, Text: text, HasText: true}, true
				default:
					return ParsedRecordContent{}, false
				}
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
		// state_probe, lifecycle, or unknown observation role.
		return ParsedRecordContent{}, false
	}
}

func parsePiRecordContent(rec store.SourceRecord, cas CASReader, needToolText bool) (ParsedRecordContent, bool) {
	role := model.ObservationRole(rec.ObservationRole)
	if role == model.ObservationRoleStateProbe || role == model.ObservationRoleLifecycle || rec.HasUnsupportedClass {
		return ParsedRecordContent{}, false
	}
	raw, _, ok := ReadRecordTextWithOrigin(rec, cas)
	if !ok {
		return ParsedRecordContent{}, false
	}
	obj, ok := parseJSONObject(raw)
	if !ok {
		return ParsedRecordContent{}, false
	}
	switch jsonStringField(obj, "type") {
	case "branch_summary":
		summary := strings.TrimSpace(jsonStringField(obj, "summary"))
		if summary == "" {
			return ParsedRecordContent{}, false
		}
		res := ParsedRecordContent{IsMessage: false}
		if needToolText {
			res.Text = fmt.Sprintf("[branch_abandoned] %s", summary)
			res.HasText = true
		}
		return res, true

	case "custom_message":
		text, textOK := extractPiTextOnly(obj["content"])
		if !textOK {
			return ParsedRecordContent{}, false
		}
		res := ParsedRecordContent{IsMessage: false}
		if needToolText {
			res.Text = fmt.Sprintf("[context] %s", text)
			res.HasText = true
		}
		return res, true

	case "message":
		msgObj, msgOK := jsonObjectField(obj, "message")
		if !msgOK {
			return ParsedRecordContent{}, false
		}
		switch jsonStringField(msgObj, "role") {
		case "user":
			text, textOK := extractPiTextOnly(msgObj["content"])
			if !textOK {
				return ParsedRecordContent{}, false
			}
			return ParsedRecordContent{IsMessage: true, Role: "user", Text: text, HasText: true}, true

		case "assistant":
			contentRaw, exists := msgObj["content"]
			if !exists {
				return ParsedRecordContent{}, false
			}
			text, hasText := extractPiTextOnly(contentRaw)
			toolCalls := extractPiToolCalls(contentRaw)
			return composeAssistantContent(text, hasText, toolCalls, needToolText)

		case "toolResult":
			toolName := strings.TrimSpace(jsonStringField(msgObj, "toolName"))
			if toolName == "" {
				toolName = "tool"
			}
			isErr := jsonBoolField(msgObj, "isError")
			suffix := ""
			if isErr {
				suffix = ":err"
			}
			res := ParsedRecordContent{IsMessage: false}
			if needToolText {
				body, _ := extractPiTextOnly(msgObj["content"])
				if body == "" {
					res.Text = fmt.Sprintf("[tool_output:%s%s]", toolName, suffix)
				} else {
					res.Text = fmt.Sprintf("[tool_output:%s%s] %s", toolName, suffix, body)
				}
				res.HasText = true
			}
			return res, true

		case "bashExecution":
			if jsonBoolField(msgObj, "excludeFromContext") {
				return ParsedRecordContent{}, false
			}
			res := ParsedRecordContent{IsMessage: false}
			if needToolText {
				cmd := strings.TrimSpace(jsonStringField(msgObj, "command"))
				output := strings.TrimSpace(jsonStringField(msgObj, "output"))
				exitStr := "?"
				if code, hasCode := jsonInt64Field(msgObj, "exitCode"); hasCode {
					exitStr = strconv.FormatInt(code, 10)
				}
				if output == "" {
					res.Text = fmt.Sprintf("[bash exit=%s] $ %s", exitStr, cmd)
				} else {
					res.Text = fmt.Sprintf("[bash exit=%s] $ %s\n%s", exitStr, cmd, output)
				}
				res.HasText = true
			}
			return res, true

		case "branchSummary":
			summary := strings.TrimSpace(jsonStringField(msgObj, "summary"))
			if summary == "" {
				return ParsedRecordContent{}, false
			}
			res := ParsedRecordContent{IsMessage: false}
			if needToolText {
				res.Text = fmt.Sprintf("[branch_abandoned] %s", summary)
				res.HasText = true
			}
			return res, true

		case "custom":
			text, textOK := extractPiTextOnly(msgObj["content"])
			if !textOK {
				return ParsedRecordContent{}, false
			}
			res := ParsedRecordContent{IsMessage: false}
			if needToolText {
				res.Text = fmt.Sprintf("[context] %s", text)
				res.HasText = true
			}
			return res, true

		default:
			return ParsedRecordContent{}, false
		}
	default:
		return ParsedRecordContent{}, false
	}
}

func parseAgyRecordContent(rec store.SourceRecord, cas CASReader, needToolText bool) (ParsedRecordContent, bool) {
	role := model.ObservationRole(rec.ObservationRole)
	if role == model.ObservationRoleStateProbe || role == model.ObservationRoleLifecycle || rec.HasUnsupportedClass {
		return ParsedRecordContent{}, false
	}
	raw, fromSurface, ok := ReadRecordTextWithOrigin(rec, cas)
	if !ok {
		return ParsedRecordContent{}, false
	}
	obj, ok := parseJSONObject(raw)
	if !ok {
		return ParsedRecordContent{}, false
	}
	switch jsonStringField(obj, "type") {
	case "USER_INPUT":
		content, hasContent := jsonStringFieldOK(obj, "content")
		if !hasContent {
			return ParsedRecordContent{}, false
		}
		if !fromSurface {
			content = security.NormalizeAGYUserInput(content)
		}
		trimmed := strings.TrimSpace(content)
		if trimmed == "" {
			return ParsedRecordContent{}, false
		}
		return ParsedRecordContent{IsMessage: true, Role: "user", Text: trimmed, HasText: true}, true

	case "PLANNER_RESPONSE":
		text := strings.TrimSpace(jsonStringField(obj, "content"))
		hasText := text != ""
		toolCalls := extractAgyToolCalls(obj["tool_calls"])
		return composeAssistantContent(text, hasText, toolCalls, needToolText)

	case "GENERIC":
		errStr := strings.TrimSpace(jsonStringField(obj, "error"))
		suffix := ""
		if errStr != "" {
			suffix = ":err"
		}
		res := ParsedRecordContent{IsMessage: false}
		if needToolText {
			rawBody := strings.TrimSpace(stripAgyGenericTimestamps(jsonStringField(obj, "content")))
			body := rawBody
			if body == "" {
				body = errStr
			}
			if body == "" {
				res.Text = fmt.Sprintf("[tool_output%s]", suffix)
			} else {
				res.Text = fmt.Sprintf("[tool_output%s] %s", suffix, body)
			}
			res.HasText = true
		}
		return res, true

	default:
		return ParsedRecordContent{}, false
	}
}

func composeAssistantContent(text string, hasText bool, toolCalls []string, needToolText bool) (ParsedRecordContent, bool) {
	if hasText {
		out := text
		if needToolText && len(toolCalls) > 0 {
			out = out + "\n" + strings.Join(toolCalls, "\n")
		}
		return ParsedRecordContent{IsMessage: true, Role: "assistant", Text: out, HasText: true}, true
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

func extractPiTextOnly(raw json.RawMessage) (string, bool) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return "", false
	}
	if trimmed[0] == '"' {
		var s string
		if json.Unmarshal(trimmed, &s) == nil {
			s = strings.TrimSpace(s)
			if s != "" {
				return s, true
			}
		}
		return "", false
	}
	if trimmed[0] != '[' {
		return "", false
	}
	var blocks []json.RawMessage
	if json.Unmarshal(trimmed, &blocks) != nil {
		return "", false
	}
	parts := make([]string, 0, len(blocks))
	for _, blkRaw := range blocks {
		blk, ok := parseJSONObjectBytes(blkRaw)
		if !ok || jsonStringField(blk, "type") != "text" {
			continue
		}
		t := strings.TrimSpace(jsonStringField(blk, "text"))
		if t != "" {
			parts = append(parts, t)
		}
	}
	if len(parts) == 0 {
		return "", false
	}
	return strings.Join(parts, "\n"), true
}

func extractPiToolCalls(raw json.RawMessage) []string {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || trimmed[0] != '[' {
		return nil
	}
	var blocks []json.RawMessage
	if json.Unmarshal(trimmed, &blocks) != nil {
		return nil
	}
	var out []string
	for _, blkRaw := range blocks {
		blk, ok := parseJSONObjectBytes(blkRaw)
		if !ok || jsonStringField(blk, "type") != "toolCall" {
			continue
		}
		out = append(out, formatToolCallEntry(blk, "arguments"))
	}
	return out
}

func extractAgyToolCalls(raw json.RawMessage) []string {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || trimmed[0] != '[' {
		return nil
	}
	var calls []json.RawMessage
	if json.Unmarshal(trimmed, &calls) != nil {
		return nil
	}
	var out []string
	for _, callRaw := range calls {
		call, ok := parseJSONObjectBytes(callRaw)
		if !ok {
			continue
		}
		out = append(out, formatToolCallEntry(call, "args"))
	}
	return out
}

func formatToolCallEntry(obj map[string]json.RawMessage, argsKey string) string {
	name := strings.TrimSpace(jsonStringField(obj, "name"))
	if name == "" {
		name = "tool"
	}
	var argsStr string
	if rawArgs, exists := obj[argsKey]; exists {
		var compact bytes.Buffer
		if json.Compact(&compact, rawArgs) == nil {
			s := compact.String()
			if s != "{}" && s != "null" {
				argsStr = s
			}
		}
	}
	if argsStr == "" {
		return fmt.Sprintf("[tool_call:%s]", name)
	}
	return fmt.Sprintf("[tool_call:%s] %s", name, argsStr)
}

func stripAgyGenericTimestamps(raw string) string {
	cur := raw
	for {
		trimmed := strings.TrimLeft(cur, "\r\n")
		if strings.HasPrefix(trimmed, "Created At:") || strings.HasPrefix(trimmed, "Completed At:") {
			idx := strings.IndexByte(trimmed, '\n')
			if idx < 0 {
				return ""
			}
			cur = trimmed[idx+1:]
		} else {
			return trimmed
		}
	}
}

func extractMessageFull(surfaceRole model.SourceRole, raw string) (string, string, bool) {
	obj, ok := parseJSONObject(raw)
	if !ok {
		return extractMessageFromJSON(surfaceRole, raw, nil)
	}
	return extractMessageFromJSON(surfaceRole, raw, obj)
}

func extractMessageFromJSON(surfaceRole model.SourceRole, raw string, obj map[string]json.RawMessage) (string, string, bool) {
	defaultRole := "message"
	switch surfaceRole {
	case model.SourceRoleUser:
		defaultRole = "user"
	case model.SourceRoleAssistant:
		defaultRole = "assistant"
	}

	role := defaultRole
	extracted := raw
	if obj != nil {
		switch jsonStringField(obj, "type") {
		case "event_msg":
			if payload, ok := jsonObjectField(obj, "payload"); ok {
				switch jsonStringField(payload, "type") {
				case "user_message":
					role = "user"
					if m, ok := jsonStringFieldOK(payload, "message"); ok {
						extracted = m
					}
				case "agent_message":
					role = "assistant"
					if m, ok := jsonStringFieldOK(payload, "message"); ok {
						extracted = m
					}
				case "item_completed":
					if item, ok := jsonObjectField(payload, "item"); ok {
						switch jsonStringField(item, "type") {
						case "UserMessage":
							role = "user"
						case "AgentMessage":
							role = "assistant"
						}
						if text, ok := extractCodexContentText(item["content"]); ok {
							extracted = text
						}
					}
				}
			}
		case "response_item":
			if payload, ok := jsonObjectField(obj, "payload"); ok {
				switch jsonStringField(payload, "role") {
				case "user":
					role = "user"
				case "assistant":
					role = "assistant"
				}
				if text, ok := extractCodexContentText(payload["content"]); ok {
					extracted = text
				}
			}
		}
	}
	if strings.TrimSpace(extracted) == "" {
		return "", "", false
	}
	return role, extracted, true
}

func extractCodexContentText(raw json.RawMessage) (string, bool) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return "", false
	}
	if trimmed[0] == '"' {
		var s string
		if json.Unmarshal(trimmed, &s) == nil && strings.TrimSpace(s) != "" {
			return s, true
		}
		return "", false
	}
	if trimmed[0] != '[' {
		return "", false
	}
	var items []json.RawMessage
	if json.Unmarshal(trimmed, &items) != nil {
		return "", false
	}
	parts := make([]string, 0, len(items))
	for _, itRaw := range items {
		it, ok := parseJSONObjectBytes(itRaw)
		if !ok {
			continue
		}
		t := jsonStringField(it, "text")
		if strings.TrimSpace(t) != "" {
			parts = append(parts, t)
		}
	}
	if len(parts) == 0 {
		return "", false
	}
	return strings.Join(parts, " "), true
}

// --- Lightweight JSON Helpers ---

func parseJSONObject(raw string) (map[string]json.RawMessage, bool) {
	return parseJSONObjectBytes([]byte(raw))
}

func parseJSONObjectBytes(raw []byte) (map[string]json.RawMessage, bool) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || trimmed[0] != '{' {
		return nil, false
	}
	var obj map[string]json.RawMessage
	if err := json.Unmarshal(trimmed, &obj); err != nil || obj == nil {
		return nil, false
	}
	return obj, true
}

func jsonObjectField(obj map[string]json.RawMessage, key string) (map[string]json.RawMessage, bool) {
	raw, exists := obj[key]
	if !exists {
		return nil, false
	}
	return parseJSONObjectBytes(raw)
}

func jsonStringField(obj map[string]json.RawMessage, key string) string {
	s, _ := jsonStringFieldOK(obj, key)
	return s
}

func jsonStringFieldOK(obj map[string]json.RawMessage, key string) (string, bool) {
	raw, exists := obj[key]
	if !exists {
		return "", false
	}
	var s string
	if err := json.Unmarshal(raw, &s); err != nil {
		return "", false
	}
	return s, true
}

func jsonBoolField(obj map[string]json.RawMessage, key string) bool {
	raw, exists := obj[key]
	if !exists {
		return false
	}
	var b bool
	if err := json.Unmarshal(raw, &b); err != nil {
		return false
	}
	return b
}

func jsonInt64Field(obj map[string]json.RawMessage, key string) (int64, bool) {
	raw, exists := obj[key]
	if !exists {
		return 0, false
	}
	var n int64
	if err := json.Unmarshal(raw, &n); err != nil {
		return 0, false
	}
	return n, true
}
