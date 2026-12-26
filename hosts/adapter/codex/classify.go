package codex

import (
	"bytes"
	"encoding/json"
	"errors"
	"strings"
	"unicode/utf8"

	"evertrace/core/model"
	"evertrace/edge/wire"
	"evertrace/hosts/adapter"
)

var ErrUnsupportedRecord = errors.New("codex: unsupported or malformed rollout record")

func (*Adapter) ClassifyRecord(line []byte) (adapter.ClassifiedRecord, error) {
	return ClassifyRecord(line)
}

func ClassifyRecord(line []byte) (adapter.ClassifiedRecord, error) {
	if !utf8.Valid(line) {
		return adapter.ClassifiedRecord{}, ErrUnsupportedRecord
	}

	var top map[string]json.RawMessage
	if err := json.Unmarshal(line, &top); err != nil || top == nil {
		return adapter.ClassifiedRecord{}, ErrUnsupportedRecord
	}
	for k := range top {
		switch k {
		case "ordinal", "type", "payload", "timestamp", "metadata":
		default:
			return adapter.ClassifiedRecord{}, ErrUnsupportedRecord
		}
	}

	typeRaw, hasType := top["type"]
	payloadRaw, hasPayload := top["payload"]
	if !hasType || !hasPayload {
		return adapter.ClassifiedRecord{}, ErrUnsupportedRecord
	}
	var recordType string
	if err := json.Unmarshal(typeRaw, &recordType); err != nil {
		return adapter.ClassifiedRecord{}, ErrUnsupportedRecord
	}

	if metaRaw, ok := top["metadata"]; ok && !isJSONNull(metaRaw) {
		if recordType != "response_item" {
			return adapter.ClassifiedRecord{}, ErrUnsupportedRecord
		}
		var metaObj map[string]json.RawMessage
		if err := json.Unmarshal(metaRaw, &metaObj); err != nil || metaObj == nil {
			return adapter.ClassifiedRecord{}, ErrUnsupportedRecord
		}
	}

	var (
		eventTimeUS   *int64
		eventTimeProv *model.EventTimeProvenance
	)
	if tsRaw, ok := top["timestamp"]; ok && !isJSONNull(tsRaw) {
		var tsStr string
		if err := json.Unmarshal(tsRaw, &tsStr); err != nil {
			return adapter.ClassifiedRecord{}, ErrUnsupportedRecord
		}
		if parsed, ok := wire.ParseSourceTime(tsStr); ok {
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
		out = adapter.ClassifiedRecord{Role: model.ObservationRoleStateProbe}
	case "event_msg":
		out = classifyEventMsg(payloadRaw)
	case "response_item":
		out = classifyResponseItem(payloadRaw)
	default:
		out = classifiedUnsupported(adapter.UnsupportedUnknownRecordType)
	}
	out.SourceRole = model.SourceRoleImported
	out.EventTimeUS = eventTimeUS
	out.EventTimeProv = eventTimeProv
	return out, nil
}

func classifyEventMsg(raw json.RawMessage) adapter.ClassifiedRecord {
	var p struct {
		Type     string          `json:"type"`
		ThreadID string          `json:"thread_id"`
		TurnID   string          `json:"turn_id"`
		Item     json.RawMessage `json:"item"`
	}
	if err := json.Unmarshal(raw, &p); err != nil {
		return classifiedUnsupported(adapter.UnsupportedUnknownRecordType)
	}
	switch p.Type {
	case "user_message", "agent_message":
		return adapter.ClassifiedRecord{Role: model.ObservationRoleMessage, SurfaceEligible: true}
	case "item_completed":
		return classifyCompletedItem(p.ThreadID != "" && p.TurnID != "", p.Item)
	default:
		return classifiedUnsupported(adapter.UnsupportedUnknownRecordType)
	}
}

func classifyCompletedItem(hasContext bool, raw json.RawMessage) adapter.ClassifiedRecord {
	var item struct {
		Type    string `json:"type"`
		ID      string `json:"id"`
		Content []struct {
			Type string `json:"type"`
			Text string `json:"text"`
		} `json:"content"`
		Command []string `json:"command"`
		Cwd     string   `json:"cwd"`
		Status  string   `json:"status"`
	}
	if err := json.Unmarshal(raw, &item); err != nil {
		return classifiedUnsupported(adapter.UnsupportedUnknownRecordType)
	}
	if item.Type == "Reasoning" {
		return classifiedUnsupported(adapter.UnsupportedReasoning)
	}
	if !hasContext || item.ID == "" {
		return classifiedUnsupported(adapter.UnsupportedUnknownRecordType)
	}
	switch item.Type {
	case "UserMessage", "AgentMessage":
		for _, c := range item.Content {
			if strings.EqualFold(c.Type, "text") && strings.TrimSpace(c.Text) != "" {
				return adapter.ClassifiedRecord{Role: model.ObservationRoleMessage, SurfaceEligible: true}
			}
		}
	case "CommandExecution":
		if item.Cwd != "" && item.Status != "" {
			return adapter.ClassifiedRecord{Role: model.ObservationRoleResult, SurfaceEligible: true}
		}
	}
	return classifiedUnsupported(adapter.UnsupportedUnknownRecordType)
}

func classifyResponseItem(raw json.RawMessage) adapter.ClassifiedRecord {
	var p struct {
		Type string `json:"type"`
	}
	if err := json.Unmarshal(raw, &p); err != nil {
		return classifiedUnsupported(adapter.UnsupportedUnknownRecordType)
	}
	switch p.Type {
	case "reasoning":
		return classifiedUnsupported(adapter.UnsupportedReasoning)
	case "message":
		return adapter.ClassifiedRecord{Role: model.ObservationRoleOther, SurfaceEligible: true}
	case "function_call":
		return adapter.ClassifiedRecord{Role: model.ObservationRoleIntent}
	case "function_call_output":
		return adapter.ClassifiedRecord{Role: model.ObservationRoleResult}
	default:
		return classifiedUnsupported(adapter.UnsupportedUnknownRecordType)
	}
}

func classifiedUnsupported(reason adapter.UnsupportedRecordReason) adapter.ClassifiedRecord {
	return adapter.ClassifiedRecord{
		Role:              model.ObservationRoleOther,
		Unsupported:       true,
		UnsupportedReason: reason,
	}
}

func isJSONNull(raw json.RawMessage) bool {
	return bytes.Equal(bytes.TrimSpace(raw), []byte("null"))
}
