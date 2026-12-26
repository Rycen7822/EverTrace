package agy

import (
	"bytes"
	"errors"
	"strings"

	"evertrace/core/model"
	"evertrace/core/security"
	"evertrace/edge/jsonscan"
	"evertrace/edge/wire"
	"evertrace/hosts/adapter"
)

var ErrInvalidTranscriptRecord = errors.New("agy: invalid transcript record")

const (
	// SurfaceFastPathMargin reserves headroom so near-cap float/escape expansion still triggers compaction.
	SurfaceFastPathMargin = 1024
)

func NormalizeUserInput(raw string) string {
	return security.NormalizeAGYUserInput(raw)
}

func RecordSourceTimestamp(line []byte) (wire.ParsedSourceTime, bool) {
	return wire.RecordSourceTimeField(line, "created_at")
}

func (a *Adapter) ClassifyRecord(line []byte) (adapter.ClassifiedRecord, error) {
	return ClassifyRecord(line)
}

func ClassifyRecord(line []byte) (adapter.ClassifiedRecord, error) {
	var (
		recordType   string
		hasType      bool
		createdAt    string
		contentRaw   []byte
		hasContent   bool
		hasToolCalls bool
		hasThinking  bool
		hasError     bool
	)

	err := jsonscan.ScanRootFieldsStrict(line, func(key jsonscan.RawStr, val []byte) error {
		switch matchRootFieldKey(line, key) {
		case fieldType:
			s, ok := jsonscan.ParseLenientString(val)
			recordType = s
			hasType = ok
		case fieldCreatedAt:
			if s, ok := jsonscan.ParseLenientString(val); ok {
				createdAt = s
			} else {
				createdAt = ""
			}
		case fieldContent:
			contentRaw = val
			hasContent = true
		case fieldThinking:
			hasThinking = jsonscan.HasNonEmptyString(val)
		case fieldError:
			hasError = jsonscan.HasNonEmptyString(val)
		case fieldToolCalls:
			hasToolCalls = jsonscan.IsNonEmptyArray(val)
		}
		return nil
	})
	if err != nil || !hasType {
		return adapter.ClassifiedRecord{}, ErrInvalidTranscriptRecord
	}

	var (
		userContent    string
		hasUserContent bool
		contentNonWS   bool
	)
	if hasContent {
		if recordType == "USER_INPUT" {
			if s, ok := jsonscan.ParseLenientString(contentRaw); ok {
				userContent = s
				hasUserContent = true
			}
		} else if recordType == "PLANNER_RESPONSE" {
			contentNonWS = jsonscan.HasNonEmptyString(contentRaw)
		}
	}

	var eventTimeUS *int64
	var eventTimeProv *model.EventTimeProvenance
	if createdAt != "" {
		if ts, ok := wire.ParseSourceTime(createdAt); ok {
			t := ts.TimestampUs
			eventTimeUS = &t
			prov := model.EventTimeProvenance{
				Kind:             model.EventTimeSourceTimestamp,
				UTCOffsetSeconds: ts.Provenance.UTCOffsetSeconds,
				PrecisionUS:      ts.Provenance.PrecisionUs,
			}
			eventTimeProv = &prov
		}
	}

	return classifyFields(recordType, eventTimeUS, eventTimeProv, userContent, hasUserContent, contentNonWS, hasToolCalls, hasThinking, hasError), nil
}

func classifyFields(
	recordType string,
	eventTimeUS *int64,
	eventTimeProv *model.EventTimeProvenance,
	userContent string,
	hasUserContent bool,
	hasPlannerContent bool,
	hasToolCalls bool,
	hasThinking bool,
	hasError bool,
) adapter.ClassifiedRecord {
	res := adapter.ClassifiedRecord{
		EventTimeUS:   eventTimeUS,
		EventTimeProv: eventTimeProv,
	}
	switch recordType {
	case "USER_INPUT":
		res.Role = model.ObservationRoleMessage
		res.SourceRole = model.SourceRoleUser
		res.SurfaceEligible = hasUserContent && strings.TrimSpace(NormalizeUserInput(userContent)) != ""
	case "PLANNER_RESPONSE":
		res.SourceRole = model.SourceRoleAssistant
		switch {
		case hasPlannerContent:
			res.Role = model.ObservationRoleMessage
			res.SurfaceEligible = true
		case hasToolCalls:
			res.Role = model.ObservationRoleIntent
			res.SurfaceEligible = true
		case hasThinking:
			res.Role = model.ObservationRoleOther
			res.Unsupported = true
			res.UnsupportedReason = adapter.UnsupportedReasoning
		case hasError:
			res.Role = model.ObservationRoleLifecycle
		default:
			res.Role = model.ObservationRoleOther
			res.Unsupported = true
			res.UnsupportedReason = adapter.UnsupportedUnknownRecordType
		}
	case "GENERIC":
		res.Role = model.ObservationRoleResult
		res.SourceRole = model.SourceRoleTool
		res.SurfaceEligible = true
	case "SYSTEM_MESSAGE", "CHECKPOINT":
		res.Role = model.ObservationRoleStateProbe
		res.SourceRole = model.SourceRoleHost
	case "ERROR_MESSAGE":
		res.Role = model.ObservationRoleLifecycle
		res.SourceRole = model.SourceRoleHost
	default:
		res.Role = model.ObservationRoleOther
		res.SourceRole = model.SourceRoleImported
		res.Unsupported = true
		res.UnsupportedReason = adapter.UnsupportedUnknownRecordType
	}
	return res
}

type rootFieldTag uint8

const (
	fieldOther rootFieldTag = iota
	fieldType
	fieldCreatedAt
	fieldContent
	fieldThinking
	fieldMedia
	fieldError
	fieldToolCalls
	fieldStepIndex
	fieldSource
	fieldStatus
)

func matchRootFieldKey(data []byte, key jsonscan.RawStr) rootFieldTag {
	if !key.Escaped {
		return classifyFieldName(string(data[key.Start:key.End]))
	}
	decoded, ok := jsonscan.DecodeStringBounded(data, key, 16)
	if !ok {
		return fieldOther
	}
	return classifyFieldName(decoded)
}

func classifyFieldName(name string) rootFieldTag {
	switch name {
	case "type":
		return fieldType
	case "created_at":
		return fieldCreatedAt
	case "content":
		return fieldContent
	case "thinking":
		return fieldThinking
	case "media":
		return fieldMedia
	case "error":
		return fieldError
	case "tool_calls":
		return fieldToolCalls
	case "step_index":
		return fieldStepIndex
	case "source":
		return fieldSource
	case "status":
		return fieldStatus
	default:
		return fieldOther
	}
}

func rawJSONStringHasAGYTags(val []byte) bool {
	if len(val) < 2 || val[0] != '"' || val[len(val)-1] != '"' {
		return false
	}
	inner := val[1 : len(val)-1]
	if bytes.IndexByte(inner, '<') < 0 && bytes.IndexByte(inner, '\\') < 0 {
		return false
	}
	s, ok := jsonscan.ParseLenientString(val)
	return ok && security.NormalizeAGYUserInput(s) != s
}
