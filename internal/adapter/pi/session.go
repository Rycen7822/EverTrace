package pi

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"evertrace/internal/adapter"
	hwcodex "evertrace/internal/hostwire/codex"
	"evertrace/internal/hostwire/jsonscan"
	"evertrace/internal/model"
	"evertrace/internal/security"
)

const (
	// MaxRecordBytes caps single-line Pi session headers (64 KiB).
	MaxRecordBytes = 64 * 1024
	// MaxSessionIDBytes caps Pi session and entry identifiers (128 B).
	MaxSessionIDBytes = 128
	// MaxEncodedCwdBytes caps the inner segment of `--<encoded_cwd>--` dirs.
	MaxEncodedCwdBytes = 512
	// MaxTimestampBytes caps header timestamp strings.
	MaxTimestampBytes = 64

	// TitleHeadBytes bounds head-window scanning after the header line.
	TitleHeadBytes = 64 * 1024
	// TitleTailBytes bounds tail-window scanning for late `/name` renames.
	TitleTailBytes = 16 * 1024

	defaultWalkMaxEntries = 10_000
)

var (
	ErrInvalidSessionMetadata = errors.New("pi: invalid session path, header, or metadata")
	ErrUnsupported            = errors.New("pi: unsupported session layout or record")
	ErrBudget                 = errors.New("pi: session walk or read budget exceeded")
)

// SessionHeader represents line 1 of a Pi JSONL session transcript (versions 1-3).
type SessionHeader struct {
	RecordType    string  `json:"type"`
	Version       *uint32 `json:"version,omitempty"`
	ID            string  `json:"id"`
	Timestamp     string  `json:"timestamp"`
	Cwd           string  `json:"cwd"`
	ParentSession *string `json:"parentSession,omitempty"`
}

// EffectiveVersion returns the header version, defaulting omitted v1 headers to 1.
func (h SessionHeader) EffectiveVersion() uint32 {
	if h.Version == nil {
		return 1
	}
	return *h.Version
}

// ValidSessionID validates a Pi session identifier: 1..=128 ASCII chars,
// starting and ending with ASCII alphanumeric, interior `[A-Za-z0-9._-]`.
func ValidSessionID(value string) bool {
	n := len(value)
	if n == 0 || n > MaxSessionIDBytes {
		return false
	}
	if !isASCIIAlnum(value[0]) || !isASCIIAlnum(value[n-1]) {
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

// ValidEncodedCwdDir validates a standard Pi `--<encoded_cwd>--` directory name.
// Rejects `"----"`, empty inner segments, `> 512` bytes, `/`, and control chars.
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

// SessionIDFromName extracts and validates `<session_id>` from a strict Pi
// session filename `YYYY-MM-DDTHH-MM-SS-mmmZ_<session_id>.jsonl`.
func SessionIDFromName(name string) (string, error) {
	core, ok := strings.CutSuffix(name, ".jsonl")
	if !ok || len(core) < 26 {
		return "", ErrInvalidSessionMetadata
	}
	if !validFilenameTimestamp(core[:24]) || core[24] != '_' {
		return "", ErrInvalidSessionMetadata
	}
	id := core[25:]
	if !ValidSessionID(id) {
		return "", ErrInvalidSessionMetadata
	}
	return id, nil
}

// ParseSessionPath validates a Pi transcript absolute path and returns
// `(rootDir, relPath)` for either:
//   - Standard layout: `<root>/sessions/--<encoded_cwd>--/<file>.jsonl`
//   - Flat `--session-dir` layout: `<dir>/<file>.jsonl`
func ParseSessionPath(transcript string) (string, string, error) {
	if strings.HasSuffix(transcript, "/") {
		return "", "", ErrInvalidSessionMetadata
	}
	norm, ok := hwcodex.NormalizeLexicalAbsolute(transcript)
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

// CanonicalizeTranscript normalizes a Pi transcript absolute path into a
// TranscriptLocator.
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

// ParseSessionHeader parses and validates line 1 of a Pi session JSONL file
// (versions 1-3, matching filename session ID, lexical absolute cwd and
// optional parentSession, tolerating unknown future fields).
func ParseSessionHeader(fileName string, raw []byte) (SessionHeader, error) {
	if len(raw) == 0 || len(raw) > MaxRecordBytes || !utf8.Valid(raw) {
		return SessionHeader{}, ErrInvalidSessionMetadata
	}
	expectedID, err := SessionIDFromName(fileName)
	if err != nil {
		return SessionHeader{}, err
	}
	var hdr SessionHeader
	if err := json.Unmarshal(raw, &hdr); err != nil {
		return SessionHeader{}, ErrInvalidSessionMetadata
	}
	if hdr.RecordType != "session" {
		return SessionHeader{}, ErrInvalidSessionMetadata
	}
	if hdr.Version != nil && (*hdr.Version < 1 || *hdr.Version > 3) {
		return SessionHeader{}, ErrInvalidSessionMetadata
	}
	if hdr.ID != expectedID {
		return SessionHeader{}, ErrInvalidSessionMetadata
	}
	if hdr.Timestamp == "" || len(hdr.Timestamp) > MaxTimestampBytes || hasControlChars(hdr.Timestamp) {
		return SessionHeader{}, ErrInvalidSessionMetadata
	}
	if _, ok := hwcodex.NormalizeLexicalAbsolute(hdr.Cwd); !ok {
		return SessionHeader{}, ErrInvalidSessionMetadata
	}
	if hdr.ParentSession != nil {
		if _, ok := hwcodex.NormalizeLexicalAbsolute(*hdr.ParentSession); !ok {
			return SessionHeader{}, ErrInvalidSessionMetadata
		}
	}
	return hdr, nil
}

// ParentSessionIsSubagent implements Binding Decision D3 (`catalog.rs:3216-3225`):
//   - Same directory (`filepath.Dir(sessionAbsPath) == filepath.Dir(parentSession)`)
//     is a user `/fork` -> `is_subagent = false`.
//   - Different directory (`filepath.Dir(sessionAbsPath) != filepath.Dir(parentSession)`)
//     is a Pi subagent -> `is_subagent = true`.
func ParentSessionIsSubagent(rootPath, relPath, parentSession string) bool {
	if parentSession == "" {
		return false
	}
	parentDir := filepath.Dir(parentSession)
	if parentDir == "" || parentDir == "." {
		return false
	}
	sessionDir := filepath.Dir(filepath.Join(rootPath, relPath))
	return sessionDir != parentDir
}

// WalkPage walks a confined Pi session root (both standard `--<encoded_cwd>--/`
// subdirectories and flat `--session-dir` layouts) in lexicographical order
// using bounded directory listings and cursor pagination.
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
	ctx := context.Background()
	var cancel context.CancelFunc
	if !budget.Deadline.IsZero() {
		ctx, cancel = context.WithDeadline(ctx, budget.Deadline)
		defer cancel()
	}
	maxEntries := budget.MaxEntries
	if maxEntries <= 0 {
		maxEntries = defaultWalkMaxEntries
	}
	seenEntries := 0

	listDir := func(rel string) ([]security.DirectoryEntry, error) {
		remaining := maxEntries - seenEntries
		if remaining <= 0 {
			return nil, ErrBudget
		}
		entries, err := root.ListDirectory(ctx, rel, remaining)
		if err != nil {
			var limErr *security.LimitExceededError
			if errors.As(err, &limErr) {
				return nil, ErrBudget
			}
			return nil, err
		}
		seenEntries += len(entries)
		return entries, nil
	}

	topEntries, err := listDir("")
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
			if completedDirectory(after, entry.Name) {
				continue
			}
			children, err := listDir(entry.Name)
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
				res.Entries = append(res.Entries, adapter.WalkEntry{
					RelPath: rel,
					FileID:  child.Identity,
				})
				if len(res.Entries) == limit {
					if i == len(children)-1 {
						res.NextCursor = entry.Name + "/"
					} else {
						res.NextCursor = rel
					}
					res.Exhausted = false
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
			res.Entries = append(res.Entries, adapter.WalkEntry{
				RelPath: rel,
				FileID:  entry.Identity,
			})
			if len(res.Entries) == limit {
				res.NextCursor = rel
				res.Exhausted = false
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

// ReadHeader reads only the bounded first header line (<= 64 KiB) plus bounded
// head (64 KiB) and tail (16 KiB) title windows via confined range reads. It
// never loads the entire JSONL file into memory (safe on 1 GB+ Pi transcripts).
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

	afterHeaderOffset := int64(len(headerLine)) + 1
	title := readBoundedSessionTitle(ctx, root, relPath, id, afterHeaderOffset, &budget)

	var startedAtUS *int64
	if ts, ok := hwcodex.SourceTimeUs(header.Timestamp); ok {
		startedAtUS = &ts
	}

	var parentSession string
	hasParent := header.ParentSession != nil
	if header.ParentSession != nil {
		parentSession = *header.ParentSession
	}
	isSubagent := ParentSessionIsSubagent(rootPath, relPath, parentSession)

	return adapter.SessionCandidate{
		SessionID:        header.ID,
		SourceInstanceID: "session-pi:" + header.ID,
		SourceFormat:     SourceFormat,
		LayoutRevision:   SessionLayoutRevision,
		RelPath:          relPath,
		FileID:           id,
		MetadataLength:   int64(len(headerLine)),
		Fingerprint:      sessionSourceFingerprint(id),
		SourceRevision:   sessionSourceRevision(id),
		WorkspaceHint:    header.Cwd,
		Title:            title,
		ParentSession:    parentSession,
		StartedAtUS:      startedAtUS,
		IsSubagent:       isSubagent,
		HasParentSession: hasParent,
	}, nil
}

// EnrichBatch is a no-op for Pi because session titles and subagent flags are
// extracted directly from the bounded header+head+tail windows in ReadHeader.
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
		tailOffset := id.Size - int64(tailCap)
		if tailOffset < headEnd {
			tailOffset = headEnd
		}
		// Read 1 extra leading byte when starting mid-file so we can distinguish
		// an exact line boundary ('\n') from a mid-line fragment safely.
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

// ParseTitleFromJSONLChunk scans a bounded byte slice from a Pi JSONL file and
// returns `(latestSessionInfoName, firstUserMessageText)`. Partial leading and
// trailing lines from arbitrary byte windows are skipped safely, and lines are
// byte-prefiltered before parsing.
func ParseTitleFromJSONLChunk(data []byte) (string, string) {
	var (
		sessionInfoName string
		firstUserText   string
	)
	for len(data) > 0 {
		var rawLine []byte
		if nl := bytes.IndexByte(data, '\n'); nl >= 0 {
			rawLine = data[:nl]
			data = data[nl+1:]
		} else {
			rawLine = data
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
		recType, nameVal, userText := scanPiTitleLine(line, firstUserText == "")
		switch recType {
		case "session_info":
			if trimmed := strings.TrimSpace(nameVal); trimmed != "" {
				sessionInfoName = trimmed
			}
		case "message":
			if firstUserText == "" && userText != "" {
				firstUserText = userText
			}
		}
	}
	return sessionInfoName, firstUserText
}

func scanPiTitleLine(line []byte, wantUser bool) (recType, nameVal, userText string) {
	var (
		gotType string
		gotName string
		rawMsg  []byte
	)
	err := jsonscan.ScanRootFieldsStrict(line, func(key jsonscan.RawStr, val []byte) error {
		switch {
		case rawKeyEquals(line, key, "type"):
			if s, ok := jsonscan.ParseLenientString(val); ok {
				gotType = s
			} else {
				gotType = ""
			}
		case rawKeyEquals(line, key, "name"):
			if s, ok := jsonscan.ParseLenientString(val); ok {
				gotName = s
			} else {
				gotName = ""
			}
		case wantUser && rawKeyEquals(line, key, "message"):
			rawMsg = val
		}
		return nil
	})
	if err != nil {
		return "", "", ""
	}
	if gotType == "session_info" {
		return gotType, gotName, ""
	}
	if gotType == "message" && wantUser && len(rawMsg) > 0 {
		return gotType, "", extractUserMessageText(rawMsg)
	}
	return gotType, "", ""
}

func extractUserMessageText(rawMsg []byte) string {
	var (
		role       string
		rawContent []byte
	)
	if err := jsonscan.ScanRootFieldsStrict(rawMsg, func(key jsonscan.RawStr, val []byte) error {
		switch {
		case rawKeyEquals(rawMsg, key, "role"):
			if s, ok := jsonscan.ParseLenientString(val); ok {
				role = s
			} else {
				role = ""
			}
		case rawKeyEquals(rawMsg, key, "content"):
			rawContent = val
		}
		return nil
	}); err != nil || role != "user" || len(rawContent) == 0 {
		return ""
	}
	if s, ok := jsonscan.ParseLenientString(rawContent); ok {
		return strings.TrimSpace(s)
	}
	return extractFirstArrayText(rawContent)
}

func extractFirstArrayText(rawArray []byte) string {
	pos := 0
	jsonscan.SkipWS(rawArray, &pos)
	if pos >= len(rawArray) || rawArray[pos] != '[' {
		return ""
	}
	pos++
	for {
		jsonscan.SkipWS(rawArray, &pos)
		if pos >= len(rawArray) || rawArray[pos] == ']' {
			return ""
		}
		elemStart := pos
		if !jsonscan.SkipJSONValue(rawArray, &pos) {
			return ""
		}
		elem := rawArray[elemStart:pos]
		if text := extractTextItem(elem); text != "" {
			return text
		}
		jsonscan.SkipWS(rawArray, &pos)
		if pos < len(rawArray) && rawArray[pos] == ',' {
			pos++
			continue
		}
		return ""
	}
}

func extractTextItem(elem []byte) string {
	var (
		hasType bool
		kind    string
		text    string
	)
	if err := jsonscan.ScanRootFieldsStrict(elem, func(key jsonscan.RawStr, val []byte) error {
		switch {
		case rawKeyEquals(elem, key, "type"):
			if s, ok := jsonscan.ParseLenientString(val); ok {
				hasType = true
				kind = s
			} else {
				hasType = true
				kind = "\x00"
			}
		case rawKeyEquals(elem, key, "text"):
			if s, ok := jsonscan.ParseLenientString(val); ok {
				text = s
			} else {
				text = ""
			}
		}
		return nil
	}); err != nil {
		return ""
	}
	if hasType && kind != "text" && kind != "input_text" {
		return ""
	}
	return strings.TrimSpace(text)
}

// ExtractEntryID extracts the non-header entry `id` (1..=128 B, no control
// chars) from a Pi JSONL record without allocating a DOM, for `/fork` prefix
// deduplication. Returns ("", false) for header records (`type == "session"`).
func (*Adapter) ExtractEntryID(line []byte) (string, bool) {
	return ExtractEntryID(line)
}

// ExtractEntryID is the package-level zero-DOM entry ID extractor.
func ExtractEntryID(line []byte) (string, bool) {
	if len(line) == 0 {
		return "", false
	}
	var (
		hasType bool
		recType string
		hasID   bool
		entryID string
	)
	err := jsonscan.ScanRootFieldsStrict(line, func(key jsonscan.RawStr, val []byte) error {
		switch {
		case rawKeyEquals(line, key, "type"):
			if s, ok := jsonscan.ParseLenientString(val); ok {
				hasType = true
				recType = s
			} else {
				hasType = false
				recType = ""
			}
		case rawKeyEquals(line, key, "id"):
			if s, ok := jsonscan.ParseLenientString(val); ok {
				hasID = true
				entryID = s
			} else {
				hasID = false
				entryID = ""
			}
		}
		return nil
	})
	if err != nil || !hasType || recType == "session" || !hasID {
		return "", false
	}
	if entryID == "" || len(entryID) > MaxSessionIDBytes || hasControlChars(entryID) {
		return "", false
	}
	return entryID, true
}

// RecordSourceTimestamp extracts a Pi record's RFC3339 top-level `"timestamp"`
// or fallback `"message.timestamp"` (non-negative epoch ms) in one zero-DOM pass.
func RecordSourceTimestamp(line []byte) (hwcodex.ParsedSourceTime, bool) {
	if len(line) == 0 {
		return hwcodex.ParsedSourceTime{}, false
	}
	var (
		hasRootTS bool
		rootTS    string
		hasMsgTS  bool
		msgTS     int64
	)
	err := jsonscan.ScanRootFieldsStrict(line, func(key jsonscan.RawStr, val []byte) error {
		switch {
		case rawKeyEquals(line, key, "timestamp"):
			if s, ok := jsonscan.ParseLenientString(val); ok {
				hasRootTS = true
				rootTS = s
			} else {
				hasRootTS = false
				rootTS = ""
			}
		case rawKeyEquals(line, key, "message"):
			msgTS, hasMsgTS = extractMessageEpochMillis(val)
		}
		return nil
	})
	if err != nil {
		return hwcodex.ParsedSourceTime{}, false
	}
	if hasRootTS {
		if parsed, ok := hwcodex.ParseSourceTime(rootTS); ok {
			return parsed, true
		}
	}
	if hasMsgTS {
		return hwcodex.ParseEpochMillis(msgTS)
	}
	return hwcodex.ParsedSourceTime{}, false
}

// ClassifyRecord classifies one Pi JSONL line in a single zero-DOM pass.
// Malformed JSON lines return a CorruptGap record (`AllowCorruptLineGaps() == true`);
// valid JSON objects missing `"type"` return ErrUnsupported.
func (*Adapter) ClassifyRecord(line []byte) (adapter.ClassifiedRecord, error) {
	return ClassifyRecord(line)
}

// ClassifyRecord is the package-level zero-DOM Pi record classifier.
func ClassifyRecord(line []byte) (adapter.ClassifiedRecord, error) {
	if len(line) == 0 {
		return corruptGapRecord(), nil
	}
	var (
		hasType         bool
		recType         string
		hasID           bool
		entryID         string
		hasRootTS       bool
		rootTS          string
		summaryNonEmpty bool
		hasContent      bool
		contentSummary  piContentSummary
		hasMessage      bool
		msgProbe        piMessageProbe
	)

	err := jsonscan.ScanRootFieldsStrict(line, func(key jsonscan.RawStr, val []byte) error {
		switch {
		case rawKeyEquals(line, key, "type"):
			if s, ok := jsonscan.ParseLenientString(val); ok {
				hasType = true
				recType = s
			} else {
				hasType = false
				recType = ""
			}
		case rawKeyEquals(line, key, "id"):
			if s, ok := jsonscan.ParseLenientString(val); ok {
				hasID = true
				entryID = s
			} else {
				hasID = false
				entryID = ""
			}
		case rawKeyEquals(line, key, "timestamp"):
			if s, ok := jsonscan.ParseLenientString(val); ok {
				hasRootTS = true
				rootTS = s
			} else {
				hasRootTS = false
				rootTS = ""
			}
		case rawKeyEquals(line, key, "summary"):
			summaryNonEmpty = jsonscan.HasNonEmptyString(val)
		case rawKeyEquals(line, key, "content"):
			hasContent = true
			contentSummary = scanPiContentSummary(val)
		case rawKeyEquals(line, key, "message"):
			hasMessage = true
			msgProbe = scanPiMessageProbe(val)
		}
		return nil
	})
	if err != nil {
		return corruptGapRecord(), nil
	}
	if !hasType {
		return adapter.ClassifiedRecord{}, ErrUnsupported
	}

	var parsedTime *hwcodex.ParsedSourceTime
	if hasRootTS {
		if pt, ok := hwcodex.ParseSourceTime(rootTS); ok {
			parsedTime = &pt
		}
	}
	if parsedTime == nil && hasMessage && msgProbe.hasTimestampMS {
		if pt, ok := hwcodex.ParseEpochMillis(msgProbe.timestampMS); ok {
			parsedTime = &pt
		}
	}

	var rec adapter.ClassifiedRecord
	switch recType {
	case "session", "model_change", "thinking_level_change", "usage", "label",
		"session_info", "compaction", "context_edit", "custom", "system":
		rec = adapter.ClassifiedRecord{
			Role:            model.ObservationRoleStateProbe,
			SourceRole:      model.SourceRoleHost,
			SurfaceEligible: false,
		}
	case "branch_summary":
		rec = adapter.ClassifiedRecord{
			Role:            model.ObservationRoleOther,
			SourceRole:      model.SourceRoleHost,
			SurfaceEligible: summaryNonEmpty,
		}
	case "custom_message":
		rec = adapter.ClassifiedRecord{
			Role:            model.ObservationRoleOther,
			SourceRole:      model.SourceRoleHost,
			SurfaceEligible: hasContent && contentSummary.hasNonEmptyText(),
		}
	case "message":
		rec = classifyPiMessageProbe(hasMessage, msgProbe)
	default:
		rec = adapter.ClassifiedRecord{
			Role:              model.ObservationRoleOther,
			SourceRole:        model.SourceRoleImported,
			Unsupported:       true,
			UnsupportedReason: adapter.UnsupportedUnknownRecordType,
		}
	}

	if recType != "session" && hasID && entryID != "" && len(entryID) <= MaxSessionIDBytes && !hasControlChars(entryID) {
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

func corruptGapRecord() adapter.ClassifiedRecord {
	return adapter.ClassifiedRecord{
		Role:              model.ObservationRoleOther,
		SourceRole:        model.SourceRoleImported,
		Unsupported:       true,
		UnsupportedReason: adapter.UnsupportedCorruptJSON,
		CorruptGap:        true,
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

func scanPiContentSummary(val []byte) piContentSummary {
	pos := 0
	jsonscan.SkipWS(val, &pos)
	if pos >= len(val) {
		return piContentSummary{}
	}
	if val[pos] == '"' {
		return piContentSummary{isNonEmptyStr: jsonscan.HasNonEmptyString(val)}
	}
	if val[pos] != '[' {
		return piContentSummary{}
	}
	summary := piContentSummary{isArray: true}
	pos++
	for {
		jsonscan.SkipWS(val, &pos)
		if pos >= len(val) || val[pos] == ']' {
			return summary
		}
		elemStart := pos
		if !jsonscan.SkipJSONValue(val, &pos) {
			return summary
		}
		elem := val[elemStart:pos]
		kind, hasText := scanPiContentBlock(elem)
		switch kind {
		case "text":
			if hasText {
				summary.hasArrayText = true
			}
		case "toolCall":
			summary.hasToolCall = true
		case "thinking":
			summary.hasThinking = true
		}
		jsonscan.SkipWS(val, &pos)
		if pos < len(val) && val[pos] == ',' {
			pos++
			continue
		}
		return summary
	}
}

func scanPiContentBlock(elem []byte) (kind string, hasNonEmptyText bool) {
	_ = jsonscan.ScanRootFieldsStrict(elem, func(key jsonscan.RawStr, val []byte) error {
		switch {
		case rawKeyEquals(elem, key, "type"):
			if s, ok := jsonscan.ParseLenientString(val); ok {
				kind = s
			} else {
				kind = ""
			}
		case rawKeyEquals(elem, key, "text"):
			hasNonEmptyText = jsonscan.HasNonEmptyString(val)
		}
		return nil
	})
	return kind, hasNonEmptyText
}

func scanPiMessageProbe(val []byte) piMessageProbe {
	var probe piMessageProbe
	err := jsonscan.ScanRootFieldsStrict(val, func(key jsonscan.RawStr, fieldVal []byte) error {
		probe.isObject = true
		switch {
		case rawKeyEquals(val, key, "role"):
			if s, ok := jsonscan.ParseLenientString(fieldVal); ok {
				probe.hasRole = true
				probe.role = s
			} else {
				probe.hasRole = false
				probe.role = ""
			}
		case rawKeyEquals(val, key, "excludeFromContext"):
			if b, ok := parseLenientBool(fieldVal); ok {
				probe.excludeFromContext = b
			} else {
				probe.excludeFromContext = false
			}
		case rawKeyEquals(val, key, "summary"):
			probe.summaryNonEmpty = jsonscan.HasNonEmptyString(fieldVal)
		case rawKeyEquals(val, key, "content"):
			probe.hasContent = true
			probe.content = scanPiContentSummary(fieldVal)
		case rawKeyEquals(val, key, "timestamp"):
			if n, ok := parseLenientInt64(fieldVal); ok {
				probe.hasTimestampMS = true
				probe.timestampMS = n
			} else {
				probe.hasTimestampMS = false
				probe.timestampMS = 0
			}
		}
		return nil
	})
	if err != nil {
		return piMessageProbe{}
	}
	probe.isObject = true
	return probe
}

func classifyPiMessageProbe(hasMsg bool, msg piMessageProbe) adapter.ClassifiedRecord {
	if !hasMsg || !msg.isObject || !msg.hasRole {
		return adapter.ClassifiedRecord{
			Role:              model.ObservationRoleOther,
			SourceRole:        model.SourceRoleImported,
			Unsupported:       true,
			UnsupportedReason: adapter.UnsupportedUnknownRecordType,
		}
	}
	switch msg.role {
	case "user":
		return adapter.ClassifiedRecord{
			Role:            model.ObservationRoleMessage,
			SourceRole:      model.SourceRoleUser,
			SurfaceEligible: msg.hasContent && msg.content.hasNonEmptyText(),
		}
	case "assistant":
		return classifyPiAssistantContent(msg.hasContent, msg.content)
	case "toolResult":
		return adapter.ClassifiedRecord{
			Role:            model.ObservationRoleResult,
			SourceRole:      model.SourceRoleTool,
			SurfaceEligible: true,
		}
	case "bashExecution":
		return adapter.ClassifiedRecord{
			Role:            model.ObservationRoleResult,
			SourceRole:      model.SourceRoleTool,
			SurfaceEligible: !msg.excludeFromContext,
		}
	case "branchSummary":
		return adapter.ClassifiedRecord{
			Role:            model.ObservationRoleOther,
			SourceRole:      model.SourceRoleHost,
			SurfaceEligible: msg.summaryNonEmpty,
		}
	case "custom":
		return adapter.ClassifiedRecord{
			Role:            model.ObservationRoleOther,
			SourceRole:      model.SourceRoleHost,
			SurfaceEligible: msg.hasContent && msg.content.hasNonEmptyText(),
		}
	case "compactionSummary", "system":
		return adapter.ClassifiedRecord{
			Role:            model.ObservationRoleStateProbe,
			SourceRole:      model.SourceRoleHost,
			SurfaceEligible: false,
		}
	default:
		return adapter.ClassifiedRecord{
			Role:              model.ObservationRoleOther,
			SourceRole:        model.SourceRoleImported,
			Unsupported:       true,
			UnsupportedReason: adapter.UnsupportedUnknownRecordType,
		}
	}
}

func classifyPiAssistantContent(hasContent bool, content piContentSummary) adapter.ClassifiedRecord {
	if !hasContent {
		return adapter.ClassifiedRecord{
			Role:              model.ObservationRoleOther,
			SourceRole:        model.SourceRoleAssistant,
			Unsupported:       true,
			UnsupportedReason: adapter.UnsupportedUnknownRecordType,
		}
	}
	if content.isNonEmptyStr {
		return adapter.ClassifiedRecord{
			Role:            model.ObservationRoleMessage,
			SourceRole:      model.SourceRoleAssistant,
			SurfaceEligible: true,
		}
	}
	if !content.isArray {
		return adapter.ClassifiedRecord{
			Role:              model.ObservationRoleOther,
			SourceRole:        model.SourceRoleAssistant,
			Unsupported:       true,
			UnsupportedReason: adapter.UnsupportedUnknownRecordType,
		}
	}
	if content.hasArrayText {
		return adapter.ClassifiedRecord{
			Role:            model.ObservationRoleMessage,
			SourceRole:      model.SourceRoleAssistant,
			SurfaceEligible: true,
		}
	}
	if content.hasToolCall {
		return adapter.ClassifiedRecord{
			Role:            model.ObservationRoleIntent,
			SourceRole:      model.SourceRoleAssistant,
			SurfaceEligible: true,
		}
	}
	if content.hasThinking {
		return adapter.ClassifiedRecord{
			Role:              model.ObservationRoleOther,
			SourceRole:        model.SourceRoleAssistant,
			Unsupported:       true,
			UnsupportedReason: adapter.UnsupportedReasoning,
		}
	}
	return adapter.ClassifiedRecord{
		Role:              model.ObservationRoleOther,
		SourceRole:        model.SourceRoleAssistant,
		Unsupported:       true,
		UnsupportedReason: adapter.UnsupportedUnknownRecordType,
	}
}

func extractMessageEpochMillis(val []byte) (int64, bool) {
	var (
		found bool
		ts    int64
	)
	err := jsonscan.ScanRootFieldsStrict(val, func(key jsonscan.RawStr, fieldVal []byte) error {
		if rawKeyEquals(val, key, "timestamp") {
			if n, ok := parseLenientInt64(fieldVal); ok {
				found = true
				ts = n
			} else {
				found = false
				ts = 0
			}
		}
		return nil
	})
	if err != nil || !found {
		return 0, false
	}
	return ts, true
}

func rawKeyEquals(data []byte, key jsonscan.RawStr, target string) bool {
	if !key.Escaped {
		return string(data[key.Start:key.End]) == target
	}
	decoded, ok := jsonscan.DecodeStringBounded(data, key, len(target)+4)
	return ok && decoded == target
}

func parseLenientBool(val []byte) (bool, bool) {
	trimmed := bytes.TrimSpace(val)
	if bytes.Equal(trimmed, []byte("true")) {
		return true, true
	}
	if bytes.Equal(trimmed, []byte("false")) {
		return false, true
	}
	return false, false
}

func parseLenientInt64(val []byte) (int64, bool) {
	trimmed := bytes.TrimSpace(val)
	if len(trimmed) == 0 {
		return 0, false
	}
	for i, b := range trimmed {
		if i == 0 && b == '-' {
			continue
		}
		if b < '0' || b > '9' {
			return 0, false
		}
	}
	n, err := strconv.ParseInt(string(trimmed), 10, 64)
	if err != nil {
		return 0, false
	}
	return n, true
}

func completedDirectory(after, dirName string) bool {
	if after == "" {
		return false
	}
	afterDir, afterRest, _ := strings.Cut(after, "/")
	if afterDir > dirName {
		return true
	}
	if afterDir < dirName {
		return false
	}
	return afterRest == ""
}

func sessionSourceFingerprint(id security.FileIdentity) string {
	s := fmt.Sprintf(
		"%d:%d:%d:%d:%d:%d:%d",
		id.Dev, id.Ino, id.Size, id.MtimeSec, id.MtimeNsec, id.CtimeSec, id.CtimeNsec,
	)
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])
}

func sessionSourceRevision(id security.FileIdentity) string {
	s := fmt.Sprintf("%d:%d", id.Dev, id.Ino)
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])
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
	year := parseDigits(value[0:4])
	month := parseDigits(value[5:7])
	day := parseDigits(value[8:10])
	hour := parseDigits(value[11:13])
	minute := parseDigits(value[14:16])
	second := parseDigits(value[17:19])

	var days int
	switch month {
	case 1, 3, 5, 7, 8, 10, 12:
		days = 31
	case 4, 6, 9, 11:
		days = 30
	case 2:
		if year%4 == 0 && (year%100 != 0 || year%400 == 0) {
			days = 29
		} else {
			days = 28
		}
	default:
		return false
	}
	return day >= 1 && day <= days && hour < 24 && minute < 60 && second < 60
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
	for _, r := range s {
		if unicode.IsControl(r) {
			return true
		}
	}
	return false
}
