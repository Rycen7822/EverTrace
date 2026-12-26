package security

import (
	"bytes"
	"encoding/json"
	"strings"
	"unicode"
)

// SanitizePiSurface removes thinking/redacted_thinking blocks, thinking/thinkingSignature/
// signature fields, and image.data fields (regardless of key order) from a protected Pi
// JSONL record.
//
// Return contract (surface, changed):
//   - If maxBytes <= 0 or the input is not a valid JSON object: returns (nil, false).
//   - If sanitization changed the record: changed is true; callers MUST omit
//     protected_presentation whenever changed is true.
//   - If the resulting bytes still exceed maxBytes (typically 16 KiB): returns (nil, changed)
//     WITHOUT compacting (Pi records > 16 KiB are dropped rather than compacted).
//   - Otherwise returns (effectiveBytes, changed).
func SanitizePiSurface(protected []byte, maxBytes int) ([]byte, bool) {
	if maxBytes <= 0 || !isValidStrictJSON(protected) {
		return nil, false
	}
	var root map[string]json.RawMessage
	if err := json.Unmarshal(protected, &root); err != nil || root == nil {
		return nil, false
	}

	changed := false
	if rawContent, ok := root["content"]; ok {
		if updated, c := sanitizePiContentArray(rawContent); c {
			root["content"] = updated
			changed = true
		}
	}
	if rawMsg, ok := root["message"]; ok {
		if updated, c := sanitizePiMessage(rawMsg); c {
			root["message"] = updated
			changed = true
		}
	}

	if !changed {
		if len(protected) > maxBytes {
			return nil, false
		}
		return protected, false
	}

	encoded, err := marshalJSONNoEscape(root)
	if err != nil {
		return nil, true
	}
	if len(encoded) > maxBytes {
		// Pi invariant: never compact > 16 KiB records; drop surface while keeping changed=true.
		return nil, true
	}
	return encoded, true
}

func sanitizePiMessage(raw json.RawMessage) (json.RawMessage, bool) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || trimmed[0] != '{' {
		return raw, false
	}
	var msg map[string]json.RawMessage
	if err := json.Unmarshal(trimmed, &msg); err != nil || msg == nil {
		return raw, false
	}
	changed := false
	for _, key := range []string{"thinking", "thinkingSignature", "signature"} {
		if _, ok := msg[key]; ok {
			delete(msg, key)
			changed = true
		}
	}
	if rawContent, ok := msg["content"]; ok {
		if updated, c := sanitizePiContentArray(rawContent); c {
			msg["content"] = updated
			changed = true
		}
	}
	if !changed {
		return raw, false
	}
	encoded, err := marshalJSONNoEscape(msg)
	if err != nil {
		return raw, false
	}
	return json.RawMessage(encoded), true
}

func sanitizePiContentArray(raw json.RawMessage) (json.RawMessage, bool) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || trimmed[0] != '[' {
		return raw, false
	}
	var elems []json.RawMessage
	if err := json.Unmarshal(trimmed, &elems); err != nil {
		return raw, false
	}
	out := make([]json.RawMessage, 0, len(elems))
	changed := false
	for _, elem := range elems {
		et := bytes.TrimSpace(elem)
		if len(et) == 0 || et[0] != '{' {
			out = append(out, elem)
			continue
		}
		var blk map[string]json.RawMessage
		if err := json.Unmarshal(et, &blk); err != nil || blk == nil {
			out = append(out, elem)
			continue
		}
		var blkType string
		if rawType, ok := blk["type"]; ok {
			_ = json.Unmarshal(rawType, &blkType)
		}
		if blkType == "thinking" || blkType == "redacted_thinking" {
			changed = true
			continue
		}
		blkChanged := false
		for _, key := range []string{"thinking", "thinkingSignature", "signature"} {
			if _, ok := blk[key]; ok {
				delete(blk, key)
				blkChanged = true
			}
		}
		// Strip "data" on image blocks regardless of original JSON key ordering.
		if blkType == "image" {
			if _, ok := blk["data"]; ok {
				delete(blk, "data")
				blkChanged = true
			}
		}
		if blkChanged {
			changed = true
			encoded, err := marshalJSONNoEscape(blk)
			if err != nil {
				out = append(out, elem)
			} else {
				out = append(out, json.RawMessage(encoded))
			}
		} else {
			out = append(out, elem)
		}
	}
	if !changed {
		return raw, false
	}
	encoded, err := marshalJSONNoEscape(out)
	if err != nil {
		return raw, false
	}
	return json.RawMessage(encoded), true
}

// ---- AGY USER_INPUT normalization ----

var agyHostMetadataTags = [2][2]string{
	{"<ADDITIONAL_METADATA>", "</ADDITIONAL_METADATA>"},
	{"<USER_SETTINGS_CHANGE>", "</USER_SETTINGS_CHANGE>"},
}

// NormalizeAGYUserInput strips AGY host wrapper tags (<ADDITIONAL_METADATA>,
// <USER_SETTINGS_CHANGE>, and outer <USER_REQUEST>) while preserving literal
// tags written by the user inside the outer <USER_REQUEST>...</USER_REQUEST>.
func NormalizeAGYUserInput(raw string) string {
	if open, closeIdx, ok := findOuterUserRequest(raw); ok {
		before := stripAGYHostMetadata(raw[:open])
		body := raw[open+len("<USER_REQUEST>") : closeIdx]
		after := stripAGYHostMetadata(raw[closeIdx+len("</USER_REQUEST>"):])
		return strings.TrimSpace(before + body + after)
	}
	text := stripAGYHostMetadata(raw)
	unwrapped := unwrapTagPair(text, "<USER_REQUEST>", "</USER_REQUEST>")
	if unwrapped == raw {
		return raw
	}
	return strings.TrimSpace(unwrapped)
}

func findOuterUserRequest(raw string) (int, int, bool) {
	pos := 0
	for {
		rest := raw[pos:]
		trimmed := strings.TrimLeftFunc(rest, unicode.IsSpace)
		pos += len(rest) - len(trimmed)
		rest = raw[pos:]
		advanced := false
		for _, pair := range agyHostMetadataTags {
			if strings.HasPrefix(rest, pair[0]) {
				after := rest[len(pair[0]):]
				end := strings.Index(after, pair[1])
				if end >= 0 {
					pos += len(pair[0]) + end + len(pair[1])
					advanced = true
					break
				}
			}
		}
		if !advanced {
			break
		}
	}
	openRel := strings.Index(raw[pos:], "<USER_REQUEST>")
	if openRel < 0 {
		return 0, 0, false
	}
	open := pos + openRel
	bodyStart := open + len("<USER_REQUEST>")
	closeRel := strings.LastIndex(raw[bodyStart:], "</USER_REQUEST>")
	if closeRel < 0 {
		return 0, 0, false
	}
	return open, bodyStart + closeRel, true
}

func stripAGYHostMetadata(input string) string {
	acc := input
	for _, pair := range agyHostMetadataTags {
		acc = stripXMLBlock(acc, pair[0], pair[1])
	}
	return acc
}

func stripXMLBlock(input, openTag, closeTag string) string {
	if !strings.Contains(input, openTag) {
		return input
	}
	var out strings.Builder
	out.Grow(len(input))
	rest := input
	for {
		start := strings.Index(rest, openTag)
		if start < 0 {
			out.WriteString(rest)
			return out.String()
		}
		out.WriteString(rest[:start])
		afterOpen := rest[start+len(openTag):]
		end := strings.Index(afterOpen, closeTag)
		if end >= 0 {
			rest = afterOpen[end+len(closeTag):]
		} else {
			// Unclosed truncated metadata block at tail.
			return out.String()
		}
	}
}

func unwrapTagPair(input, openTag, closeTag string) string {
	if !strings.Contains(input, openTag) && !strings.Contains(input, closeTag) {
		return input
	}
	s := strings.ReplaceAll(input, openTag, "")
	return strings.ReplaceAll(s, closeTag, "")
}

func marshalJSONNoEscape(v any) ([]byte, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		return nil, err
	}
	b := buf.Bytes()
	if len(b) > 0 && b[len(b)-1] == '\n' {
		b = b[:len(b)-1]
	}
	return b, nil
}
