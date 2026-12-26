package pi

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"path/filepath"
	"strings"
	"unicode"
	"unicode/utf8"

	"evertrace/core/model"
	"evertrace/core/security"
	"evertrace/edge/wire"
	"evertrace/hosts/adapter"
)

const (
	MaxRecordBytes     = 64 * 1024
	MaxSessionIDBytes  = 128
	MaxEncodedCwdBytes = 512
	MaxTimestampBytes  = 64

	TitleHeadBytes = 64 * 1024
	TitleTailBytes = 16 * 1024

	defaultWalkMaxEntries = 10_000
)

var (
	ErrInvalidSessionMetadata = errors.New("pi: invalid session path, header, or metadata")
	ErrUnsupported            = errors.New("pi: unsupported session layout or record")
	ErrBudget                 = errors.New("pi: session walk or read budget exceeded")
)

type SessionHeader struct {
	RecordType    string  `json:"type"`
	Version       *uint32 `json:"version,omitempty"`
	ID            string  `json:"id"`
	Timestamp     string  `json:"timestamp"`
	Cwd           string  `json:"cwd"`
	ParentSession *string `json:"parentSession,omitempty"`
}

func ValidSessionID(value string) bool {
	n := len(value)
	if n == 0 || n > MaxSessionIDBytes || !isASCIIAlnum(value[0]) || !isASCIIAlnum(value[n-1]) {
		return false
	}
	for i := 0; i < n; i++ {
		b := value[i]
		if !isASCIIAlnum(b) && b != '.' && b != '_' && b != '-' {
			return false
		}
	}
	return true
}

func ValidEncodedCwdDir(name string) bool {
	if len(name) <= 4 || !strings.HasPrefix(name, "--") || !strings.HasSuffix(name, "--") {
		return false
	}
	inner := name[2 : len(name)-2]
	if inner == "" || len(inner) > MaxEncodedCwdBytes {
		return false
	}
	for _, r := range inner {
		if unicode.IsControl(r) || r == '/' {
			return false
		}
	}
	return true
}

func SessionIDFromName(name string) (string, error) {
	core, ok := strings.CutSuffix(name, ".jsonl")
	if !ok || len(core) < 26 || !validFilenameTimestamp(core[:24]) || core[24] != '_' {
		return "", ErrInvalidSessionMetadata
	}
	id := core[25:]
	if !ValidSessionID(id) {
		return "", ErrInvalidSessionMetadata
	}
	return id, nil
}

func ParseSessionPath(transcript string) (string, string, error) {
	if strings.HasSuffix(transcript, "/") {
		return "", "", ErrInvalidSessionMetadata
	}
	norm, ok := wire.NormalizeLexicalAbsolute(transcript)
	if !ok {
		return "", "", ErrInvalidSessionMetadata
	}
	fileName := filepath.Base(norm)
	if _, err := SessionIDFromName(fileName); err != nil {
		return "", "", err
	}
	parent := filepath.Dir(norm)
	if parent == "/" || parent == "." || parent == "" {
		return "", "", ErrInvalidSessionMetadata
	}
	parentName := filepath.Base(parent)
	if parentName == "----" {
		return "", "", ErrInvalidSessionMetadata
	}
	grandparent := filepath.Dir(parent)
	if grandparent != parent && filepath.Base(grandparent) == "sessions" && ValidEncodedCwdDir(parentName) {
		return grandparent, parentName + "/" + fileName, nil
	}
	return parent, fileName, nil
}

func (*Adapter) CanonicalizeTranscript(absPath string) (adapter.TranscriptLocator, error) {
	rootDir, relPath, err := ParseSessionPath(absPath)
	if err != nil {
		return adapter.TranscriptLocator{}, err
	}
	sessionID, err := SessionIDFromName(filepath.Base(relPath))
	if err != nil {
		return adapter.TranscriptLocator{}, err
	}
	return adapter.TranscriptLocator{
		RootDir:        rootDir,
		RelPath:        relPath,
		WitnessRelPath: relPath,
		SessionID:      sessionID,
	}, nil
}

func ParseSessionHeader(fileName string, raw []byte) (SessionHeader, error) {
	if len(raw) == 0 || len(raw) > MaxRecordBytes || !utf8.Valid(raw) {
		return SessionHeader{}, ErrInvalidSessionMetadata
	}
	expectedID, err := SessionIDFromName(fileName)
	if err != nil {
		return SessionHeader{}, err
	}
	var hdr SessionHeader
	if err := json.Unmarshal(raw, &hdr); err != nil || hdr.RecordType != "session" || hdr.ID != expectedID {
		return SessionHeader{}, ErrInvalidSessionMetadata
	}
	if hdr.Version != nil && (*hdr.Version < 1 || *hdr.Version > 3) {
		return SessionHeader{}, ErrInvalidSessionMetadata
	}
	if hdr.Timestamp == "" || len(hdr.Timestamp) > MaxTimestampBytes || hasControlChars(hdr.Timestamp) {
		return SessionHeader{}, ErrInvalidSessionMetadata
	}
	if _, ok := wire.NormalizeLexicalAbsolute(hdr.Cwd); !ok {
		return SessionHeader{}, ErrInvalidSessionMetadata
	}
	if hdr.ParentSession != nil {
		if _, ok := wire.NormalizeLexicalAbsolute(*hdr.ParentSession); !ok {
			return SessionHeader{}, ErrInvalidSessionMetadata
		}
	}
	return hdr, nil
}

// Pi writes parentSession for both same-dir /fork and cross-dir subagents;
// only a different directory indicates a subagent.
func ParentSessionIsSubagent(rootPath, relPath, parentSession string) bool {
	if parentSession == "" {
		return false
	}
	parentDir := filepath.Dir(parentSession)
	if parentDir == "" || parentDir == "." {
		return false
	}
	return filepath.Dir(filepath.Join(rootPath, relPath)) != parentDir
}

func (*Adapter) WalkPage(
	root *security.ConfinedRoot,
	_ string,
	after string,
	limit int,
	budget adapter.WalkBudget,
) (adapter.WalkPageResult, error) {
	if root == nil {
		return adapter.WalkPageResult{}, ErrInvalidSessionMetadata
	}
	if limit <= 0 {
		return adapter.WalkPageResult{Exhausted: true}, nil
	}
	pager := adapter.NewWalkPager(root, budget, defaultWalkMaxEntries)
	defer pager.Close()

	topEntries, err := pager.ListDir("", ErrBudget)
	if err != nil {
		return adapter.WalkPageResult{}, err
	}

	var (
		res         adapter.WalkPageResult
		lastScanned string
	)
	afterTop, afterChild, _ := strings.Cut(after, "/")
	for _, entry := range topEntries {
		switch entry.Type {
		case security.EntryDirectory:
			if strings.HasSuffix(entry.Name, "-blobs") {
				continue
			}
			if !ValidEncodedCwdDir(entry.Name) {
				return adapter.WalkPageResult{}, ErrUnsupported
			}
			if adapter.CompletedDirectory(entry.Name, after) {
				continue
			}
			children, err := pager.ListDir(entry.Name, ErrBudget)
			if err != nil {
				return adapter.WalkPageResult{}, err
			}
			for i, child := range children {
				if child.Type == security.EntryDirectory && strings.HasSuffix(child.Name, "-blobs") {
					continue
				}
				if child.Type != security.EntryFile {
					return adapter.WalkPageResult{}, ErrUnsupported
				}
				if after != "" && entry.Name == afterTop && child.Name <= afterChild {
					continue
				}
				rel := entry.Name + "/" + child.Name
				lastScanned = rel
				if _, err := SessionIDFromName(child.Name); err != nil {
					res.Unavailable = true
					continue
				}
				res.Entries = append(res.Entries, adapter.WalkEntry{RelPath: rel, FileID: child.Identity})
				if len(res.Entries) == limit {
					if i == len(children)-1 {
						res.NextCursor = entry.Name + "/"
					} else {
						res.NextCursor = rel
					}
					return res, nil
				}
			}

		case security.EntryFile:
			if after != "" && entry.Name <= afterTop {
				continue
			}
			rel := entry.Name
			lastScanned = rel
			if _, err := SessionIDFromName(entry.Name); err != nil {
				res.Unavailable = true
				continue
			}
			res.Entries = append(res.Entries, adapter.WalkEntry{RelPath: rel, FileID: entry.Identity})
			if len(res.Entries) == limit {
				res.NextCursor = rel
				return res, nil
			}

		default:
			return adapter.WalkPageResult{}, ErrUnsupported
		}
	}

	res.NextCursor = lastScanned
	res.Exhausted = true
	return res, nil
}

func (*Adapter) ReadHeader(
	root *security.ConfinedRoot,
	rootPath string,
	relPath string,
	id security.FileIdentity,
) (adapter.SessionCandidate, error) {
	if root == nil {
		return adapter.SessionCandidate{}, ErrInvalidSessionMetadata
	}
	if _, err := security.ValidateStrictRelativePath(relPath); err != nil {
		return adapter.SessionCandidate{}, ErrInvalidSessionMetadata
	}
	fileName := filepath.Base(relPath)
	if _, err := SessionIDFromName(fileName); err != nil {
		return adapter.SessionCandidate{}, err
	}

	ctx := context.Background()
	budget := MaxRecordBytes + TitleHeadBytes + TitleTailBytes + 1
	headerLine, err := root.ReadFirstRecord(ctx, relPath, id, MaxRecordBytes, &budget)
	if err != nil {
		var limErr *security.LimitExceededError
		if errors.As(err, &limErr) && limErr.Kind == security.LimitSingleFile {
			return adapter.SessionCandidate{}, ErrUnsupported
		}
		return adapter.SessionCandidate{}, err
	}
	header, err := ParseSessionHeader(fileName, headerLine)
	if err != nil {
		return adapter.SessionCandidate{}, err
	}

	title := readBoundedSessionTitle(ctx, root, relPath, id, int64(len(headerLine))+1, &budget)

	var startedAtUS *int64
	if ts, ok := wire.SourceTimeUs(header.Timestamp); ok {
		startedAtUS = &ts
	}
	var parentSession string
	if header.ParentSession != nil {
		parentSession = *header.ParentSession
	}

	return adapter.SessionCandidate{
		SessionID:        header.ID,
		SourceInstanceID: "session-pi:" + header.ID,
		SourceFormat:     SourceFormat,
		LayoutRevision:   SessionLayoutRevision,
		RelPath:          relPath,
		FileID:           id,
		MetadataLength:   int64(len(headerLine)),
		Fingerprint:      adapter.SessionSourceFingerprint(id),
		SourceRevision:   adapter.SessionSourceRevision(id),
		WorkspaceHint:    header.Cwd,
		Title:            title,
		ParentSession:    parentSession,
		StartedAtUS:      startedAtUS,
		IsSubagent:       ParentSessionIsSubagent(rootPath, relPath, parentSession),
		HasParentSession: header.ParentSession != nil,
	}, nil
}

func (*Adapter) EnrichBatch(_ context.Context, _ string, _ []adapter.SessionCandidate) {}

func readBoundedSessionTitle(
	ctx context.Context,
	root *security.ConfinedRoot,
	relPath string,
	id security.FileIdentity,
	afterHeaderOffset int64,
	remainingBudget *int,
) string {
	if *remainingBudget <= 0 || afterHeaderOffset >= id.Size {
		return ""
	}
	rr, err := root.OpenRangeReader(ctx, relPath, id)
	if err != nil {
		return ""
	}
	defer rr.Close()

	headCap := min(*remainingBudget, TitleHeadBytes)
	headBytes, _, err := rr.ReadRange(ctx, afterHeaderOffset, headCap)
	if err != nil {
		return ""
	}
	*remainingBudget -= len(headBytes)
	headName, firstUser := ParseTitleFromJSONLChunk(headBytes)

	headEnd := afterHeaderOffset + int64(len(headBytes))
	finalName := headName
	if headEnd < id.Size && *remainingBudget > 0 {
		tailCap := min(*remainingBudget, TitleTailBytes)
		tailOffset := max(id.Size-int64(tailCap), headEnd)
		readOffset := tailOffset
		hasGuardByte := false
		if tailOffset > afterHeaderOffset && tailCap < *remainingBudget {
			readOffset = tailOffset - 1
			tailCap++
			hasGuardByte = true
		}
		if readOffset < id.Size {
			if tailBytes, _, err := rr.ReadRange(ctx, readOffset, tailCap); err == nil {
				*remainingBudget -= len(tailBytes)
				chunk := tailBytes
				if hasGuardByte && len(chunk) > 0 {
					if chunk[0] == '\n' {
						chunk = chunk[1:]
					} else if nl := bytes.IndexByte(chunk, '\n'); nl >= 0 {
						chunk = chunk[nl+1:]
					} else {
						chunk = nil
					}
				}
				if tailName, _ := ParseTitleFromJSONLChunk(chunk); tailName != "" {
					finalName = tailName
				}
			}
		}
	}

	if err := rr.Revalidate(ctx); err != nil {
		return ""
	}
	rawTitle := finalName
	if rawTitle == "" {
		rawTitle = firstUser
	}
	if rawTitle == "" {
		return ""
	}
	return security.SanitizeMetadataTitle(rawTitle)
}

var (
	sessionInfoNeedle = []byte("session_info")
	userNeedle        = []byte("user")
)

func ParseTitleFromJSONLChunk(data []byte) (string, string) {
	var sessionInfoName, firstUserText string
	for len(data) > 0 {
		rawLine, rest, found := bytes.Cut(data, []byte{'\n'})
		data = rest
		if !found {
			data = nil
		}
		line := bytes.TrimSuffix(rawLine, []byte{'\r'})
		if len(line) == 0 || line[0] != '{' {
			continue
		}
		maybeInfo := bytes.Contains(line, sessionInfoNeedle)
		maybeUser := firstUserText == "" && bytes.Contains(line, userNeedle)
		if !maybeInfo && !maybeUser {
			continue
		}
		var row struct {
			Type    string `json:"type"`
			Name    string `json:"name"`
			Message struct {
				Role    string          `json:"role"`
				Content json.RawMessage `json:"content"`
			} `json:"message"`
		}
		if err := json.Unmarshal(line, &row); err != nil {
			continue
		}
		switch row.Type {
		case "session_info":
			if trimmed := strings.TrimSpace(row.Name); trimmed != "" {
				sessionInfoName = trimmed
			}
		case "message":
			if firstUserText == "" && row.Message.Role == "user" {
				firstUserText = extractUserContentText(row.Message.Content)
			}
		}
	}
	return sessionInfoName, firstUserText
}

func extractUserContentText(raw json.RawMessage) string {
	if len(raw) == 0 {
		return ""
	}
	var s string
	if json.Unmarshal(raw, &s) == nil {
		return strings.TrimSpace(s)
	}
	var blocks []struct {
		Type *string `json:"type"`
		Text string  `json:"text"`
	}
	if json.Unmarshal(raw, &blocks) != nil {
		return ""
	}
	for _, b := range blocks {
		if b.Type != nil && *b.Type != "text" && *b.Type != "input_text" {
			continue
		}
		if t := strings.TrimSpace(b.Text); t != "" {
			return t
		}
	}
	return ""
}

func (*Adapter) ExtractEntryID(line []byte) (string, bool) {
	return ExtractEntryID(line)
}

func ExtractEntryID(line []byte) (string, bool) {
	if len(line) == 0 {
		return "", false
	}
	var env struct {
		Type *string `json:"type"`
		ID   *string `json:"id"`
	}
	if err := json.Unmarshal(line, &env); err != nil || env.Type == nil || *env.Type == "session" || env.ID == nil {
		return "", false
	}
	id := *env.ID
	if id == "" || len(id) > MaxSessionIDBytes || hasControlChars(id) {
		return "", false
	}
	return id, true
}

func (*Adapter) ClassifyRecord(line []byte) (adapter.ClassifiedRecord, error) {
	return ClassifyRecord(line)
}

func ClassifyRecord(line []byte) (adapter.ClassifiedRecord, error) {
	if len(line) == 0 {
		return corruptGapRecord(), nil
	}
	var raw map[string]json.RawMessage
	if err := json.Unmarshal(line, &raw); err != nil || raw == nil {
		return corruptGapRecord(), nil
	}

	var recType string
	if tRaw, ok := raw["type"]; !ok || json.Unmarshal(tRaw, &recType) != nil {
		return adapter.ClassifiedRecord{}, ErrUnsupported
	}

	var (
		entryID string
		rootTS  string
		summary string
	)
	_ = unmarshalOptionalString(raw["id"], &entryID)
	_ = unmarshalOptionalString(raw["timestamp"], &rootTS)
	_ = unmarshalOptionalString(raw["summary"], &summary)

	var (
		msgProbe   piMessageProbe
		hasMessage bool
	)
	if msgRaw, ok := raw["message"]; ok {
		hasMessage = true
		msgProbe = decodePiMessageProbe(msgRaw)
	}

	var parsedTime *wire.ParsedSourceTime
	if rootTS != "" {
		if pt, ok := wire.ParseSourceTime(rootTS); ok {
			parsedTime = &pt
		}
	}
	if parsedTime == nil && hasMessage && msgProbe.hasTimestampMS {
		if pt, ok := wire.ParseEpochMillis(msgProbe.timestampMS); ok {
			parsedTime = &pt
		}
	}

	var rec adapter.ClassifiedRecord
	switch recType {
	case "session", "model_change", "thinking_level_change", "usage", "label",
		"session_info", "compaction", "context_edit", "custom", "system":
		rec = adapter.ClassifiedRecord{Role: model.ObservationRoleStateProbe, SourceRole: model.SourceRoleHost}
	case "branch_summary":
		rec = adapter.ClassifiedRecord{
			Role:            model.ObservationRoleOther,
			SourceRole:      model.SourceRoleHost,
			SurfaceEligible: strings.TrimSpace(summary) != "",
		}
	case "custom_message":
		cs := inspectPiContent(raw["content"])
		rec = adapter.ClassifiedRecord{
			Role:            model.ObservationRoleOther,
			SourceRole:      model.SourceRoleHost,
			SurfaceEligible: len(raw["content"]) > 0 && cs.hasNonEmptyText(),
		}
	case "message":
		rec = classifyPiMessageProbe(hasMessage, msgProbe)
	default:
		rec = unsupportedRecord(model.SourceRoleImported, adapter.UnsupportedUnknownRecordType)
	}

	if recType != "session" && entryID != "" && len(entryID) <= MaxSessionIDBytes && !hasControlChars(entryID) {
		rec.EntryID = entryID
	}
	if parsedTime != nil {
		ts := parsedTime.TimestampUs
		rec.EventTimeUS = &ts
		rec.EventTimeProv = &model.EventTimeProvenance{
			Kind:             model.EventTimeSourceTimestamp,
			UTCOffsetSeconds: parsedTime.Provenance.UTCOffsetSeconds,
			PrecisionUS:      parsedTime.Provenance.PrecisionUs,
		}
	}
	return rec, nil
}

func unmarshalOptionalString(raw json.RawMessage, dst *string) bool {
	if len(raw) == 0 {
		return false
	}
	return json.Unmarshal(raw, dst) == nil
}

func corruptGapRecord() adapter.ClassifiedRecord {
	r := unsupportedRecord(model.SourceRoleImported, adapter.UnsupportedCorruptJSON)
	r.CorruptGap = true
	return r
}

func unsupportedRecord(src model.SourceRole, reason adapter.UnsupportedRecordReason) adapter.ClassifiedRecord {
	return adapter.ClassifiedRecord{
		Role:              model.ObservationRoleOther,
		SourceRole:        src,
		Unsupported:       true,
		UnsupportedReason: reason,
	}
}

type piContentSummary struct {
	isNonEmptyStr bool
	isArray       bool
	hasArrayText  bool
	hasToolCall   bool
	hasThinking   bool
}

func (s piContentSummary) hasNonEmptyText() bool {
	return s.isNonEmptyStr || s.hasArrayText
}

type piMessageProbe struct {
	isObject           bool
	hasRole            bool
	role               string
	excludeFromContext bool
	summaryNonEmpty    bool
	hasContent         bool
	content            piContentSummary
	hasTimestampMS     bool
	timestampMS        int64
}

func inspectPiContent(raw json.RawMessage) piContentSummary {
	if len(raw) == 0 {
		return piContentSummary{}
	}
	var s string
	if json.Unmarshal(raw, &s) == nil {
		return piContentSummary{isNonEmptyStr: strings.TrimSpace(s) != ""}
	}
	var blocks []struct {
		Type string `json:"type"`
		Text string `json:"text"`
	}
	if json.Unmarshal(raw, &blocks) != nil {
		return piContentSummary{}
	}
	summary := piContentSummary{isArray: true}
	for _, b := range blocks {
		switch b.Type {
		case "text":
			if strings.TrimSpace(b.Text) != "" {
				summary.hasArrayText = true
			}
		case "toolCall":
			summary.hasToolCall = true
		case "thinking":
			summary.hasThinking = true
		}
	}
	return summary
}

func decodePiMessageProbe(raw json.RawMessage) piMessageProbe {
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(raw, &fields); err != nil || fields == nil {
		return piMessageProbe{}
	}
	probe := piMessageProbe{isObject: true}
	if unmarshalOptionalString(fields["role"], &probe.role) {
		probe.hasRole = true
	}
	if exRaw, ok := fields["excludeFromContext"]; ok {
		_ = json.Unmarshal(exRaw, &probe.excludeFromContext)
	}
	var sumStr string
	if unmarshalOptionalString(fields["summary"], &sumStr) {
		probe.summaryNonEmpty = strings.TrimSpace(sumStr) != ""
	}
	if contentRaw, ok := fields["content"]; ok {
		probe.hasContent = true
		probe.content = inspectPiContent(contentRaw)
	}
	if tsRaw, ok := fields["timestamp"]; ok {
		var ts int64
		if json.Unmarshal(tsRaw, &ts) == nil {
			probe.hasTimestampMS = true
			probe.timestampMS = ts
		}
	}
	return probe
}

func classifyPiMessageProbe(hasMsg bool, msg piMessageProbe) adapter.ClassifiedRecord {
	if !hasMsg || !msg.isObject || !msg.hasRole {
		return unsupportedRecord(model.SourceRoleImported, adapter.UnsupportedUnknownRecordType)
	}
	switch msg.role {
	case "user":
		return adapter.ClassifiedRecord{
			Role:            model.ObservationRoleMessage,
			SourceRole:      model.SourceRoleUser,
			SurfaceEligible: msg.hasContent && msg.content.hasNonEmptyText(),
		}
	case "assistant":
		if !msg.hasContent {
			return unsupportedRecord(model.SourceRoleAssistant, adapter.UnsupportedUnknownRecordType)
		}
		switch {
		case msg.content.isNonEmptyStr || (msg.content.isArray && msg.content.hasArrayText):
			return adapter.ClassifiedRecord{Role: model.ObservationRoleMessage, SourceRole: model.SourceRoleAssistant, SurfaceEligible: true}
		case msg.content.isArray && msg.content.hasToolCall:
			return adapter.ClassifiedRecord{Role: model.ObservationRoleIntent, SourceRole: model.SourceRoleAssistant, SurfaceEligible: true}
		case msg.content.isArray && msg.content.hasThinking:
			return unsupportedRecord(model.SourceRoleAssistant, adapter.UnsupportedReasoning)
		default:
			return unsupportedRecord(model.SourceRoleAssistant, adapter.UnsupportedUnknownRecordType)
		}
	case "toolResult":
		return adapter.ClassifiedRecord{Role: model.ObservationRoleResult, SourceRole: model.SourceRoleTool, SurfaceEligible: true}
	case "bashExecution":
		return adapter.ClassifiedRecord{Role: model.ObservationRoleResult, SourceRole: model.SourceRoleTool, SurfaceEligible: !msg.excludeFromContext}
	case "branchSummary":
		return adapter.ClassifiedRecord{Role: model.ObservationRoleOther, SourceRole: model.SourceRoleHost, SurfaceEligible: msg.summaryNonEmpty}
	case "custom":
		return adapter.ClassifiedRecord{
			Role:            model.ObservationRoleOther,
			SourceRole:      model.SourceRoleHost,
			SurfaceEligible: msg.hasContent && msg.content.hasNonEmptyText(),
		}
	case "compactionSummary", "system":
		return adapter.ClassifiedRecord{Role: model.ObservationRoleStateProbe, SourceRole: model.SourceRoleHost}
	default:
		return unsupportedRecord(model.SourceRoleImported, adapter.UnsupportedUnknownRecordType)
	}
}

func validFilenameTimestamp(value string) bool {
	if len(value) != 24 {
		return false
	}
	for i := 0; i < 24; i++ {
		b := value[i]
		switch i {
		case 4, 7, 13, 16, 19:
			if b != '-' {
				return false
			}
		case 10:
			if b != 'T' {
				return false
			}
		case 23:
			if b != 'Z' {
				return false
			}
		default:
			if b < '0' || b > '9' {
				return false
			}
		}
	}
	return adapter.ValidCalendarDateTime(
		parseDigits(value[0:4]), parseDigits(value[5:7]), parseDigits(value[8:10]),
		parseDigits(value[11:13]), parseDigits(value[14:16]), parseDigits(value[17:19]),
	)
}

func parseDigits(s string) int {
	v := 0
	for i := 0; i < len(s); i++ {
		v = v*10 + int(s[i]-'0')
	}
	return v
}

func isASCIIAlnum(b byte) bool {
	return (b >= '0' && b <= '9') || (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z')
}

func hasControlChars(s string) bool {
	return adapter.HasControlChars(s)
}
