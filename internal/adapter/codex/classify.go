package codex

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"math"
	"strconv"
	"strings"
	"unicode/utf8"

	"evertrace/internal/adapter"
	hwcodex "evertrace/internal/hostwire/codex"
	"evertrace/internal/hostwire/jsonscan"
	"evertrace/internal/model"
)

// ErrUnsupportedRecord indicates a malformed or schema-violating Codex JSONL record.
// Codex has AllowCorruptLineGaps() == false, so callers fail closed on this error.
var ErrUnsupportedRecord = errors.New("codex: unsupported or malformed rollout record")

// ClassifyRecord implements adapter.SessionAdapter with exact Codex closed-schema
// classification parity (matching evertrace-engine/src/jobs/import/classify.rs).
func (*Adapter) ClassifyRecord(line []byte) (adapter.ClassifiedRecord, error) {
	return ClassifyRecord(line)
}

// ClassifyRecord classifies one Codex rollout JSONL record without silently
// accepting unknown top-level fields or corrupt JSON.
func ClassifyRecord(line []byte) (adapter.ClassifiedRecord, error) {
	if !utf8.Valid(line) {
		return adapter.ClassifiedRecord{}, ErrUnsupportedRecord
	}

	var (
		hasOrdinal   bool
		hasType      bool
		hasPayload   bool
		hasTimestamp bool
		hasMetadata  bool
		recordType   string
		timestamp    *string
		metadataRaw  []byte
		payloadRaw   []byte
	)

	err := jsonscan.ScanRootFieldsStrict(line, func(keySpan jsonscan.RawStr, val []byte) error {
		key, ok := jsonscan.DecodeString(line, keySpan)
		if !ok {
			return ErrUnsupportedRecord
		}
		switch key {
		case "ordinal":
			if hasOrdinal {
				return ErrUnsupportedRecord
			}
			hasOrdinal = true
			if !isOptUint64(val) {
				return ErrUnsupportedRecord
			}
		case "type":
			if hasType {
				return ErrUnsupportedRecord
			}
			hasType = true
			s, ok := jsonscan.ParseLenientString(val)
			if !ok {
				return ErrUnsupportedRecord
			}
			recordType = s
		case "payload":
			if hasPayload {
				return ErrUnsupportedRecord
			}
			hasPayload = true
			payloadRaw = val
		case "timestamp":
			if hasTimestamp {
				return ErrUnsupportedRecord
			}
			hasTimestamp = true
			s, isNull, ok := parseOptString(val)
			if !ok {
				return ErrUnsupportedRecord
			}
			if !isNull {
				v := s
				timestamp = &v
			}
		case "metadata":
			if hasMetadata {
				return ErrUnsupportedRecord
			}
			hasMetadata = true
			if !bytes.Equal(val, []byte("null")) {
				if err := validateResponseMetadata(val); err != nil {
					return ErrUnsupportedRecord
				}
				metadataRaw = val
			}
		default:
			return ErrUnsupportedRecord
		}
		return nil
	})
	if err != nil || !hasType || !hasPayload {
		return adapter.ClassifiedRecord{}, ErrUnsupportedRecord
	}
	if len(metadataRaw) > 0 && recordType != "response_item" {
		return adapter.ClassifiedRecord{}, ErrUnsupportedRecord
	}

	var (
		eventTimeUS   *int64
		eventTimeProv *model.EventTimeProvenance
	)
	if timestamp != nil {
		if parsed, ok := hwcodex.ParseSourceTime(*timestamp); ok {
			ts := parsed.TimestampUs
			eventTimeUS = &ts
			eventTimeProv = &model.EventTimeProvenance{
				Kind:             model.EventTimeSourceTimestamp,
				UTCOffsetSeconds: parsed.Provenance.UTCOffsetSeconds,
				PrecisionUS:      parsed.Provenance.PrecisionUs,
			}
		}
	}

	var out adapter.ClassifiedRecord
	switch recordType {
	case "session_meta", "turn_context":
		out = classifiedStateProbe()
	case "event_msg":
		kind, completed := probeCodexPayload(payloadRaw)
		switch kind {
		case "user_message", "agent_message":
			out = classifiedRole(model.ObservationRoleMessage, true)
		case "item_completed":
			if completed != nil {
				out = *completed
			} else {
				out = classifiedUnsupported(adapter.UnsupportedUnknownRecordType)
			}
		default:
			out = classifiedUnsupported(adapter.UnsupportedUnknownRecordType)
		}
	case "response_item":
		kind, _ := probeCodexPayload(payloadRaw)
		switch kind {
		case "reasoning":
			out = classifiedUnsupported(adapter.UnsupportedReasoning)
		case "message":
			// Forward-compatible response_item (including metadata) stays Other, never Message.
			out = classifiedRole(model.ObservationRoleOther, true)
		case "function_call":
			out = classifiedRole(model.ObservationRoleIntent, false)
		case "function_call_output":
			out = classifiedRole(model.ObservationRoleResult, false)
		default:
			out = classifiedUnsupported(adapter.UnsupportedUnknownRecordType)
		}
	default:
		out = classifiedUnsupported(adapter.UnsupportedUnknownRecordType)
	}
	out.SourceRole = model.SourceRoleImported
	out.EventTimeUS = eventTimeUS
	out.EventTimeProv = eventTimeProv
	return out, nil
}

func classifiedStateProbe() adapter.ClassifiedRecord {
	return adapter.ClassifiedRecord{
		Role:            model.ObservationRoleStateProbe,
		SurfaceEligible: false,
	}
}

func classifiedRole(role model.ObservationRole, surface bool) adapter.ClassifiedRecord {
	return adapter.ClassifiedRecord{
		Role:            role,
		SurfaceEligible: surface,
	}
}

func classifiedUnsupported(reason adapter.UnsupportedRecordReason) adapter.ClassifiedRecord {
	return adapter.ClassifiedRecord{
		Role:              model.ObservationRoleOther,
		SurfaceEligible:   false,
		Unsupported:       true,
		UnsupportedReason: reason,
	}
}

// validateResponseMetadata enforces known field types while ignoring unknown
// forward-compatible keys (e.g. history_sequence, sampled_through_sequence,
// inherited_user_message) inside response_item.metadata.
func validateResponseMetadata(raw []byte) error {
	var (
		hasClientAuthored bool
		hasFallbackLimit  bool
		hasRetainedSource bool
		hasUserOrder      bool
		hasMCPAttribution bool
	)
	return jsonscan.ScanRootFieldsStrict(raw, func(keySpan jsonscan.RawStr, val []byte) error {
		key, ok := jsonscan.DecodeString(raw, keySpan)
		if !ok {
			return ErrUnsupportedRecord
		}
		switch key {
		case "client_authored":
			if hasClientAuthored {
				return ErrUnsupportedRecord
			}
			hasClientAuthored = true
			if !bytes.Equal(val, []byte("true")) && !bytes.Equal(val, []byte("false")) {
				return ErrUnsupportedRecord
			}
		case "fallback_token_limit_override":
			if hasFallbackLimit {
				return ErrUnsupportedRecord
			}
			hasFallbackLimit = true
			if !isOptUint64(val) {
				return ErrUnsupportedRecord
			}
		case "retained_source":
			if hasRetainedSource {
				return ErrUnsupportedRecord
			}
			hasRetainedSource = true
		case "user_input_order":
			if hasUserOrder {
				return ErrUnsupportedRecord
			}
			hasUserOrder = true
			if !isOptUint64(val) {
				return ErrUnsupportedRecord
			}
		case "mcp_attribution":
			if hasMCPAttribution {
				return ErrUnsupportedRecord
			}
			hasMCPAttribution = true
		default:
			// Forward-compatible unknown keys are allowed inside response_item.metadata.
		}
		return nil
	})
}

func probeCodexPayload(raw []byte) (kind string, completed *adapter.ClassifiedRecord) {
	if len(raw) == 0 || raw[0] != '{' {
		return "", nil
	}
	var (
		typeCount     int
		threadIDSeen  bool
		turnIDSeen    bool
		itemSeen      bool
		startedSeen   bool
		completedSeen bool
		eventValid    = true
		itemRaw       []byte
		earlyKind     string
		earlyStop     bool
	)
	err := jsonscan.ScanRootFieldsStrict(raw, func(keySpan jsonscan.RawStr, val []byte) error {
		if earlyStop {
			return nil
		}
		key, ok := jsonscan.DecodeString(raw, keySpan)
		if !ok {
			eventValid = false
			return nil
		}
		switch key {
		case "type":
			typeCount++
			if typeCount > 1 {
				eventValid = false
			}
			if s, ok := jsonscan.ParseLenientString(val); ok {
				kind = s
				if kind != "item_completed" {
					earlyKind = kind
					earlyStop = true
				}
			} else {
				kind = ""
			}
		case "thread_id":
			if threadIDSeen {
				eventValid = false
			}
			threadIDSeen = true
			if _, ok := jsonscan.ParseLenientString(val); !ok {
				eventValid = false
			}
		case "turn_id":
			if turnIDSeen {
				eventValid = false
			}
			turnIDSeen = true
			if _, ok := jsonscan.ParseLenientString(val); !ok {
				eventValid = false
			}
		case "started_at_ms":
			if startedSeen {
				eventValid = false
			}
			startedSeen = true
			if !isOptInt64(val) {
				eventValid = false
			}
		case "completed_at_ms":
			if completedSeen {
				eventValid = false
			}
			completedSeen = true
			if !isStrictInt64(val) {
				eventValid = false
			}
		case "item":
			if itemSeen {
				eventValid = false
			}
			itemSeen = true
			itemRaw = val
		default:
			eventValid = false
		}
		return nil
	})
	if err != nil {
		return "", nil
	}
	if earlyStop {
		return earlyKind, nil
	}
	if kind != "item_completed" {
		return kind, nil
	}
	eventOK := eventValid && threadIDSeen && turnIDSeen && itemSeen
	rec := classifyCompletedItem(eventOK, itemRaw)
	return kind, &rec
}

func classifyCompletedItem(eventOK bool, itemRaw []byte) adapter.ClassifiedRecord {
	fields, err := decodeExactObject(itemRaw)
	if err != nil {
		return classifiedUnsupported(adapter.UnsupportedUnknownRecordType)
	}
	typeVal, ok := fields["type"]
	if !ok {
		return classifiedUnsupported(adapter.UnsupportedUnknownRecordType)
	}
	itemType, ok := jsonscan.ParseLenientString(typeVal)
	if !ok {
		return classifiedUnsupported(adapter.UnsupportedUnknownRecordType)
	}
	if itemType == "Reasoning" {
		return classifiedUnsupported(adapter.UnsupportedReasoning)
	}
	if !eventOK {
		return classifiedUnsupported(adapter.UnsupportedUnknownRecordType)
	}
	switch itemType {
	case "UserMessage":
		if role, ok := validateCompletedUserMessage(fields); ok {
			return classifiedRole(role, true)
		}
	case "AgentMessage":
		if role, ok := validateCompletedAgentMessage(fields); ok {
			return classifiedRole(role, true)
		}
	case "CommandExecution":
		if validateCompletedCommandExecution(fields) {
			return classifiedRole(model.ObservationRoleResult, true)
		}
	}
	return classifiedUnsupported(adapter.UnsupportedUnknownRecordType)
}

func validateCompletedUserMessage(fields map[string]json.RawMessage) (model.ObservationRole, bool) {
	var (
		hasID      bool
		hasContent bool
		nonEmpty   bool
	)
	for k, v := range fields {
		switch k {
		case "type":
		case "id":
			if _, ok := jsonscan.ParseLenientString(v); !ok {
				return "", false
			}
			hasID = true
		case "client_id":
			if _, _, ok := parseOptString(v); !ok {
				return "", false
			}
		case "content":
			ne, ok := validateCompletedContentArray(v, "text", true)
			if !ok {
				return "", false
			}
			hasContent = true
			nonEmpty = ne
		default:
			return "", false
		}
	}
	if !hasID || !hasContent || !nonEmpty {
		return "", false
	}
	return model.ObservationRoleMessage, true
}

func validateCompletedAgentMessage(fields map[string]json.RawMessage) (model.ObservationRole, bool) {
	var (
		hasID      bool
		hasContent bool
		nonEmpty   bool
	)
	for k, v := range fields {
		switch k {
		case "type":
		case "id":
			if _, ok := jsonscan.ParseLenientString(v); !ok {
				return "", false
			}
			hasID = true
		case "content":
			// AgentMessage requires capital-T "Text" and forbids text_elements.
			ne, ok := validateCompletedContentArray(v, "Text", false)
			if !ok {
				return "", false
			}
			hasContent = true
			nonEmpty = ne
		case "phase":
			s, isNull, ok := parseOptString(v)
			if !ok || (!isNull && s != "commentary" && s != "final_answer") {
				return "", false
			}
		case "memory_citation":
			if !bytes.Equal(bytes.TrimSpace(v), []byte("null")) && !validateMemoryCitation(v) {
				return "", false
			}
		case "delivery":
			s, isNull, ok := parseOptString(v)
			if !ok || (!isNull && s != "async") {
				return "", false
			}
		case "questions":
			if !bytes.Equal(bytes.TrimSpace(v), []byte("null")) && !validateMessageQuestions(v) {
				return "", false
			}
		default:
			return "", false
		}
	}
	if !hasID || !hasContent || !nonEmpty {
		return "", false
	}
	return model.ObservationRoleMessage, true
}

func validateCompletedContentArray(raw json.RawMessage, expectedType string, allowTextElements bool) (bool, bool) {
	items, ok := decodeJSONArray(raw)
	if !ok {
		return false, false
	}
	nonEmpty := false
	for _, item := range items {
		fields, err := decodeExactObject(item)
		if err != nil {
			return false, false
		}
		var hasType, hasText bool
		for k, v := range fields {
			switch k {
			case "type":
				s, ok := jsonscan.ParseLenientString(v)
				if !ok || s != expectedType {
					return false, false
				}
				hasType = true
			case "text":
				s, ok := jsonscan.ParseLenientString(v)
				if !ok {
					return false, false
				}
				hasText = true
				if strings.TrimSpace(s) != "" {
					nonEmpty = true
				}
			case "text_elements":
				if !allowTextElements || !validateTextElements(v) {
					return false, false
				}
			default:
				return false, false
			}
		}
		if !hasType || !hasText {
			return false, false
		}
	}
	return nonEmpty, true
}

func validateTextElements(raw json.RawMessage) bool {
	items, ok := decodeJSONArray(raw)
	if !ok {
		return false
	}
	for _, item := range items {
		fields, err := decodeExactObject(item)
		if err != nil {
			return false
		}
		hasByteRange := false
		for k, v := range fields {
			switch k {
			case "byte_range":
				br, err := decodeExactObject(v)
				if err != nil || len(br) != 2 {
					return false
				}
				if !isStrictUint64(br["start"]) || !isStrictUint64(br["end"]) {
					return false
				}
				hasByteRange = true
			case "placeholder":
				if _, _, ok := parseOptString(v); !ok {
					return false
				}
			default:
				return false
			}
		}
		if !hasByteRange {
			return false
		}
	}
	return true
}

func validateMemoryCitation(raw json.RawMessage) bool {
	fields, err := decodeExactObject(raw)
	if err != nil || len(fields) != 2 {
		return false
	}
	entriesRaw, ok1 := fields["entries"]
	rolloutsRaw, ok2 := fields["rolloutIds"]
	if !ok1 || !ok2 {
		return false
	}
	entries, ok := decodeJSONArray(entriesRaw)
	if !ok {
		return false
	}
	for _, e := range entries {
		ef, err := decodeExactObject(e)
		if err != nil || len(ef) != 4 {
			return false
		}
		if _, ok := jsonscan.ParseLenientString(ef["path"]); !ok {
			return false
		}
		if !isStrictUint32(ef["lineStart"]) || !isStrictUint32(ef["lineEnd"]) {
			return false
		}
		if _, ok := jsonscan.ParseLenientString(ef["note"]); !ok {
			return false
		}
	}
	rollouts, ok := decodeJSONArray(rolloutsRaw)
	if !ok {
		return false
	}
	for _, r := range rollouts {
		if _, ok := jsonscan.ParseLenientString(r); !ok {
			return false
		}
	}
	return true
}

func validateMessageQuestions(raw json.RawMessage) bool {
	items, ok := decodeJSONArray(raw)
	if !ok {
		return false
	}
	for _, item := range items {
		fields, err := decodeExactObject(item)
		if err != nil {
			return false
		}
		hasTitle := false
		for k, v := range fields {
			switch k {
			case "title":
				if _, ok := jsonscan.ParseLenientString(v); !ok {
					return false
				}
				hasTitle = true
			case "options":
				if !bytes.Equal(bytes.TrimSpace(v), []byte("null")) {
					opts, ok := decodeJSONArray(v)
					if !ok {
						return false
					}
					for _, opt := range opts {
						if _, ok := jsonscan.ParseLenientString(opt); !ok {
							return false
						}
					}
				}
			default:
				return false
			}
		}
		if !hasTitle {
			return false
		}
	}
	return true
}

func validateCompletedCommandExecution(fields map[string]json.RawMessage) bool {
	var hasID, hasCommand, hasCwd, hasParsedCmd, hasSource, hasStatus bool
	for k, v := range fields {
		switch k {
		case "type":
		case "id":
			if _, ok := jsonscan.ParseLenientString(v); !ok {
				return false
			}
			hasID = true
		case "process_id", "aggregated_output":
			if _, _, ok := parseOptString(v); !ok {
				return false
			}
		case "command":
			items, ok := decodeJSONArray(v)
			if !ok {
				return false
			}
			for _, item := range items {
				if _, ok := jsonscan.ParseLenientString(item); !ok {
					return false
				}
			}
			hasCommand = true
		case "cwd":
			if _, ok := jsonscan.ParseLenientString(v); !ok {
				return false
			}
			hasCwd = true
		case "parsed_cmd":
			if _, ok := decodeJSONArray(v); !ok {
				return false
			}
			hasParsedCmd = true
		case "source":
			s, ok := jsonscan.ParseLenientString(v)
			if !ok {
				return false
			}
			switch s {
			case "agent", "user_shell", "unified_exec_startup", "unified_exec_interaction":
				hasSource = true
			default:
				return false
			}
		case "status":
			s, ok := jsonscan.ParseLenientString(v)
			if !ok {
				return false
			}
			switch s {
			case "completed", "failed", "declined":
				hasStatus = true
			default:
				return false
			}
		case "exit_code":
			if !isOptInt32(v) {
				return false
			}
		case "duration":
			if !bytes.Equal(bytes.TrimSpace(v), []byte("null")) && !validateRustDuration(v) {
				return false
			}
		default:
			return false
		}
	}
	return hasID && hasCommand && hasCwd && hasParsedCmd && hasSource && hasStatus
}

func validateRustDuration(raw json.RawMessage) bool {
	fields, err := decodeExactObject(raw)
	if err != nil || len(fields) != 2 {
		return false
	}
	if !isStrictUint64(fields["secs"]) {
		return false
	}
	nanos, ok := parseStrictUint64(fields["nanos"])
	return ok && nanos < 1_000_000_000
}

// ---- Strict JSON primitive helpers ----

func decodeExactObject(data []byte) (map[string]json.RawMessage, error) {
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 || trimmed[0] != '{' {
		return nil, ErrUnsupportedRecord
	}
	dec := json.NewDecoder(bytes.NewReader(trimmed))
	tok, err := dec.Token()
	if err != nil {
		return nil, err
	}
	if d, ok := tok.(json.Delim); !ok || d != '{' {
		return nil, ErrUnsupportedRecord
	}
	fields := make(map[string]json.RawMessage)
	for dec.More() {
		keyTok, err := dec.Token()
		if err != nil {
			return nil, err
		}
		key, ok := keyTok.(string)
		if !ok {
			return nil, ErrUnsupportedRecord
		}
		if _, dup := fields[key]; dup {
			return nil, ErrUnsupportedRecord
		}
		var val json.RawMessage
		if err := dec.Decode(&val); err != nil {
			return nil, err
		}
		fields[key] = val
	}
	endTok, err := dec.Token()
	if err != nil {
		return nil, err
	}
	if d, ok := endTok.(json.Delim); !ok || d != '}' {
		return nil, ErrUnsupportedRecord
	}
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		return nil, ErrUnsupportedRecord
	}
	return fields, nil
}

func decodeJSONArray(raw json.RawMessage) ([]json.RawMessage, bool) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || trimmed[0] != '[' {
		return nil, false
	}
	var items []json.RawMessage
	if err := json.Unmarshal(trimmed, &items); err != nil {
		return nil, false
	}
	return items, true
}

func parseOptString(raw []byte) (value string, isNull bool, ok bool) {
	trimmed := bytes.TrimSpace(raw)
	if bytes.Equal(trimmed, []byte("null")) {
		return "", true, true
	}
	s, ok := jsonscan.ParseLenientString(trimmed)
	if !ok {
		return "", false, false
	}
	return s, false, true
}

func parseStrictUint64(raw []byte) (uint64, bool) {
	s := string(bytes.TrimSpace(raw))
	if s == "" || s[0] == '-' || strings.ContainsAny(s, ".eE") {
		return 0, false
	}
	v, err := strconv.ParseUint(s, 10, 64)
	return v, err == nil
}

func isStrictUint64(raw []byte) bool {
	_, ok := parseStrictUint64(raw)
	return ok
}

func isStrictUint32(raw []byte) bool {
	v, ok := parseStrictUint64(raw)
	return ok && v <= math.MaxUint32
}

func isOptUint64(raw []byte) bool {
	trimmed := bytes.TrimSpace(raw)
	if bytes.Equal(trimmed, []byte("null")) {
		return true
	}
	return isStrictUint64(trimmed)
}

func isStrictInt64(raw []byte) bool {
	s := string(bytes.TrimSpace(raw))
	if s == "" || strings.ContainsAny(s, ".eE") {
		return false
	}
	_, err := strconv.ParseInt(s, 10, 64)
	return err == nil
}

func isOptInt64(raw []byte) bool {
	trimmed := bytes.TrimSpace(raw)
	if bytes.Equal(trimmed, []byte("null")) {
		return true
	}
	return isStrictInt64(trimmed)
}

func isOptInt32(raw []byte) bool {
	trimmed := bytes.TrimSpace(raw)
	if bytes.Equal(trimmed, []byte("null")) {
		return true
	}
	s := string(trimmed)
	if s == "" || strings.ContainsAny(s, ".eE") {
		return false
	}
	v, err := strconv.ParseInt(s, 10, 64)
	return err == nil && v >= math.MinInt32 && v <= math.MaxInt32
}
