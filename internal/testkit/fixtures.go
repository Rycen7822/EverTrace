//go:build linux

package testkit

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"evertrace/internal/codec"

	"github.com/google/uuid"
	"github.com/ncruces/go-sqlite3"
)

// BoolPtr returns a pointer to b (convenience helper for Pi trust.json entries).
func BoolPtr(b bool) *bool { return &b }

// NewLowerUUIDv7 returns a valid lowercase hyphenated RFC-variant UUIDv7 string.
func NewLowerUUIDv7(t testing.TB) string {
	t.Helper()
	u, err := uuid.NewV7()
	if err != nil {
		t.Fatalf("testkit.NewLowerUUIDv7: %v", err)
	}
	return strings.ToLower(u.String())
}

// ============================================================================
// 1. Codex Fixture Generators
// ============================================================================

// CodexFixtureRoot holds an isolated Codex home directory and sessions root.
type CodexFixtureRoot struct {
	CodexHome   string
	SessionsDir string
}

// NewCodexFixtureRoot creates `<baseDir>/.codex/sessions` with 0700 permissions.
func NewCodexFixtureRoot(t testing.TB, baseDir string) *CodexFixtureRoot {
	t.Helper()
	codexHome := filepath.Join(baseDir, ".codex")
	sessionsDir := filepath.Join(codexHome, "sessions")
	Mkdir700(t, codexHome)
	Mkdir700(t, sessionsDir)
	return &CodexFixtureRoot{
		CodexHome:   codexHome,
		SessionsDir: sessionsDir,
	}
}

// CodexGitMeta represents `session_meta.payload.git` in a Codex rollout header.
type CodexGitMeta struct {
	CommitHash    string `json:"commit_hash,omitempty"`
	Branch        string `json:"branch,omitempty"`
	RepositoryURL string `json:"repository_url,omitempty"`
}

// CodexRecord is a single JSONL record appended after `session_meta`.
type CodexRecord struct {
	Raw string
}

// CodexUserMessage creates a valid `event_msg` `user_message` record.
func CodexUserMessage(ts time.Time, message string) CodexRecord {
	return marshalCodexRecord(map[string]any{
		"timestamp": ts.UTC().Format(time.RFC3339),
		"type":      "event_msg",
		"payload": map[string]any{
			"type":    "user_message",
			"message": message,
		},
	})
}

// CodexAgentMessage creates a valid `event_msg` `agent_message` record.
func CodexAgentMessage(ts time.Time, message string) CodexRecord {
	return marshalCodexRecord(map[string]any{
		"timestamp": ts.UTC().Format(time.RFC3339),
		"type":      "event_msg",
		"payload": map[string]any{
			"type":    "agent_message",
			"message": message,
		},
	})
}

// CodexItemCompletedUserMessage creates an `item_completed` UserMessage (lowercase "text").
func CodexItemCompletedUserMessage(ts time.Time, threadID, turnID, itemID, text string) CodexRecord {
	return marshalCodexRecord(map[string]any{
		"timestamp": ts.UTC().Format(time.RFC3339),
		"type":      "event_msg",
		"payload": map[string]any{
			"type":      "item_completed",
			"thread_id": threadID,
			"turn_id":   turnID,
			"item": map[string]any{
				"type": "UserMessage",
				"id":   itemID,
				"content": []map[string]any{
					{"type": "text", "text": text},
				},
			},
		},
	})
}

// CodexItemCompletedAgentMessage creates an `item_completed` AgentMessage (capital "Text").
func CodexItemCompletedAgentMessage(ts time.Time, threadID, turnID, itemID, text string) CodexRecord {
	return marshalCodexRecord(map[string]any{
		"timestamp": ts.UTC().Format(time.RFC3339),
		"type":      "event_msg",
		"payload": map[string]any{
			"type":      "item_completed",
			"thread_id": threadID,
			"turn_id":   turnID,
			"item": map[string]any{
				"type": "AgentMessage",
				"id":   itemID,
				"content": []map[string]any{
					{"type": "Text", "text": text},
				},
			},
		},
	})
}

// CodexCommandExecution creates an `item_completed` CommandExecution record.
func CodexCommandExecution(ts time.Time, threadID, turnID, itemID string, command []string, cwd string, exitCode int) CodexRecord {
	return marshalCodexRecord(map[string]any{
		"timestamp": ts.UTC().Format(time.RFC3339),
		"type":      "event_msg",
		"payload": map[string]any{
			"type":      "item_completed",
			"thread_id": threadID,
			"turn_id":   turnID,
			"item": map[string]any{
				"type":       "CommandExecution",
				"id":         itemID,
				"command":    command,
				"cwd":        cwd,
				"parsed_cmd": []any{},
				"source":     "agent",
				"status":     "completed",
				"exit_code":  exitCode,
			},
		},
	})
}

// CodexRawLine wraps an arbitrary raw JSONL line for negative/edge-case tests.
func CodexRawLine(raw string) CodexRecord { return CodexRecord{Raw: raw} }

func marshalCodexRecord(v any) CodexRecord {
	b, err := codec.MarshalCanonical(v)
	if err != nil {
		panic("testkit: marshal codex record: " + err.Error())
	}
	return CodexRecord{Raw: string(b)}
}

// CodexRolloutSpec describes a Codex rollout JSONL file to generate.
type CodexRolloutSpec struct {
	ThreadID       string
	RolloutID      string // optional distinct rollout UUID
	Timestamp      time.Time
	Cwd            string
	Originator     string
	ModelProvider  string
	Git            *CodexGitMeta
	GitNull        bool
	IsSubagent     bool
	ParentThreadID string
	AgentNickname  string
	AgentRole      string
	Records        []CodexRecord
}

// CodexRolloutResult describes the written Codex rollout transcript.
type CodexRolloutResult struct {
	AbsPath   string
	RelPath   string
	FileName  string
	ThreadID  string
	RolloutID string
}

// WriteRollout creates `<SessionsDir>/YYYY/MM/DD/rollout-<ts>-<uuid>[_<rollout>].jsonl`
// with a valid `session_meta` header line and all requested body records.
func (c *CodexFixtureRoot) WriteRollout(t testing.TB, spec CodexRolloutSpec) CodexRolloutResult {
	t.Helper()
	threadID := spec.ThreadID
	if threadID == "" {
		threadID = NewLowerUUIDv7(t)
	}
	rolloutID := spec.RolloutID
	ts := spec.Timestamp.UTC()
	if ts.IsZero() {
		ts = time.Date(2026, 10, 18, 12, 0, 0, 0, time.UTC)
	}

	tsPart := ts.Format("2006-01-02T15-04-05")
	var fileName string
	if rolloutID != "" && rolloutID != threadID {
		fileName = fmt.Sprintf("rollout-%s-%s_%s.jsonl", tsPart, threadID, rolloutID)
	} else {
		rolloutID = threadID
		fileName = fmt.Sprintf("rollout-%s-%s.jsonl", tsPart, threadID)
	}
	relDir := ts.Format("2006/01/02")
	relPath := relDir + "/" + fileName
	absPath := filepath.Join(c.SessionsDir, filepath.FromSlash(relPath))

	payload := map[string]any{
		"id":         threadID,
		"session_id": threadID,
	}
	if spec.Cwd != "" {
		payload["cwd"] = spec.Cwd
	}
	if spec.Originator != "" {
		payload["originator"] = spec.Originator
	}
	if spec.ModelProvider != "" {
		payload["model_provider"] = spec.ModelProvider
	}
	if spec.GitNull {
		payload["git"] = nil
	} else if spec.Git != nil {
		payload["git"] = spec.Git
	}
	if spec.IsSubagent {
		payload["thread_source"] = "subagent"
	}
	if spec.ParentThreadID != "" {
		payload["parent_thread_id"] = spec.ParentThreadID
	}
	if spec.AgentNickname != "" {
		payload["agent_nickname"] = spec.AgentNickname
	}
	if spec.AgentRole != "" {
		payload["agent_role"] = spec.AgentRole
	}

	headerRec := map[string]any{
		"timestamp": ts.Format(time.RFC3339),
		"type":      "session_meta",
		"payload":   payload,
	}
	headerBytes, err := codec.MarshalCanonical(headerRec)
	if err != nil {
		t.Fatalf("testkit.Codex.WriteRollout: marshal header: %v", err)
	}

	var buf bytes.Buffer
	buf.Write(headerBytes)
	buf.WriteByte('\n')
	for _, rec := range spec.Records {
		buf.WriteString(rec.Raw)
		buf.WriteByte('\n')
	}

	WriteFile600(t, absPath, buf.Bytes())
	return CodexRolloutResult{
		AbsPath:   absPath,
		RelPath:   relPath,
		FileName:  fileName,
		ThreadID:  threadID,
		RolloutID: rolloutID,
	}
}

// CodexSessionIndexEntry is one line in `<codex_home>/session_index.jsonl`.
type CodexSessionIndexEntry struct {
	ID         string `json:"id"`
	ThreadName string `json:"thread_name"`
}

// WriteSessionIndex writes `<codex_home>/session_index.jsonl` with mode 0600.
func (c *CodexFixtureRoot) WriteSessionIndex(t testing.TB, entries []CodexSessionIndexEntry) string {
	t.Helper()
	var buf bytes.Buffer
	for _, e := range entries {
		b, err := codec.MarshalCanonical(e)
		if err != nil {
			t.Fatalf("testkit.Codex.WriteSessionIndex: %v", err)
		}
		buf.Write(b)
		buf.WriteByte('\n')
	}
	p := filepath.Join(c.CodexHome, "session_index.jsonl")
	WriteFile600(t, p, buf.Bytes())
	return p
}

// CodexStateThreadRow represents a row in `<codex_home>/state_5.sqlite`'s `threads` table.
type CodexStateThreadRow struct {
	ID               string
	Name             string
	Title            string
	FirstUserMessage string
	AgentNickname    string
	AgentRole        string
	ThreadSource     string
	Source           string
}

// WriteStateDB creates `<codex_home>/state_5.sqlite` (WAL mode, 0600) populated
// with rows for Codex subagent/title enrichment tests.
func (c *CodexFixtureRoot) WriteStateDB(t testing.TB, rows []CodexStateThreadRow) string {
	t.Helper()
	dbPath := filepath.Join(c.CodexHome, "state_5.sqlite")
	_ = os.Remove(dbPath)
	_ = os.Remove(dbPath + "-wal")
	_ = os.Remove(dbPath + "-shm")

	f, err := os.OpenFile(dbPath, os.O_CREATE|os.O_EXCL|os.O_RDWR, 0o600)
	if err != nil {
		t.Fatalf("testkit.Codex.WriteStateDB create: %v", err)
	}
	_ = f.Close()

	conn, err := sqlite3.OpenFlags(dbPath, sqlite3.OPEN_READWRITE|sqlite3.OPEN_NOFOLLOW)
	if err != nil {
		t.Fatalf("testkit.Codex.WriteStateDB open: %v", err)
	}
	defer conn.Close()

	ddl := `PRAGMA journal_mode = WAL;
CREATE TABLE threads (
	id TEXT PRIMARY KEY,
	name TEXT NOT NULL DEFAULT '',
	title TEXT NOT NULL DEFAULT '',
	first_user_message TEXT NOT NULL DEFAULT '',
	agent_nickname TEXT NOT NULL DEFAULT '',
	agent_role TEXT NOT NULL DEFAULT '',
	thread_source TEXT NOT NULL DEFAULT '',
	source TEXT NOT NULL DEFAULT ''
);`
	if err := conn.Exec(ddl); err != nil {
		t.Fatalf("testkit.Codex.WriteStateDB schema: %v", err)
	}

	stmt, _, err := conn.Prepare(`INSERT INTO threads(id, name, title, first_user_message, agent_nickname, agent_role, thread_source, source) VALUES (?1,?2,?3,?4,?5,?6,?7,?8)`)
	if err != nil {
		t.Fatalf("testkit.Codex.WriteStateDB prepare: %v", err)
	}
	for _, r := range rows {
		_ = stmt.Reset()
		_ = stmt.BindText(1, r.ID)
		_ = stmt.BindText(2, r.Name)
		_ = stmt.BindText(3, r.Title)
		_ = stmt.BindText(4, r.FirstUserMessage)
		_ = stmt.BindText(5, r.AgentNickname)
		_ = stmt.BindText(6, r.AgentRole)
		_ = stmt.BindText(7, r.ThreadSource)
		_ = stmt.BindText(8, r.Source)
		if err := stmt.Exec(); err != nil {
			_ = stmt.Close()
			t.Fatalf("testkit.Codex.WriteStateDB insert %s: %v", r.ID, err)
		}
	}
	_ = stmt.Close()
	_, _, _ = conn.WALCheckpoint("main", sqlite3.CHECKPOINT_TRUNCATE)
	chmodSQLiteSidecars600(dbPath)
	return dbPath
}

// ============================================================================
// 2. Pi Fixture Generators
// ============================================================================

// PiFixtureRoot holds an isolated Pi agent directory and standard sessions root.
type PiFixtureRoot struct {
	AgentDir    string
	SessionsDir string
}

// NewPiFixtureRoot creates `<baseDir>/.pi/agent/sessions` with 0700 permissions.
func NewPiFixtureRoot(t testing.TB, baseDir string) *PiFixtureRoot {
	t.Helper()
	agentDir := filepath.Join(baseDir, ".pi", "agent")
	sessionsDir := filepath.Join(agentDir, "sessions")
	Mkdir700(t, agentDir)
	Mkdir700(t, sessionsDir)
	return &PiFixtureRoot{
		AgentDir:    agentDir,
		SessionsDir: sessionsDir,
	}
}

// PiRecord is one JSONL line following the Pi session header.
type PiRecord struct {
	Raw string
}

// PiUserMessage creates a Pi user message entry.
func PiUserMessage(entryID string, ts time.Time, text string) PiRecord {
	m := map[string]any{
		"type":      "message",
		"id":        entryID,
		"timestamp": ts.UTC().Format("2006-01-02T15:04:05.000Z"),
		"message": map[string]any{
			"role":      "user",
			"content":   text,
			"timestamp": ts.UTC().UnixMilli(),
		},
	}
	return marshalPiRecord(m)
}

// PiAssistantMessage creates a Pi assistant message entry.
func PiAssistantMessage(entryID string, ts time.Time, text string) PiRecord {
	m := map[string]any{
		"type":      "message",
		"id":        entryID,
		"timestamp": ts.UTC().Format("2006-01-02T15:04:05.000Z"),
		"message": map[string]any{
			"role":      "assistant",
			"content":   []map[string]any{{"type": "text", "text": text}},
			"timestamp": ts.UTC().UnixMilli(),
		},
	}
	return marshalPiRecord(m)
}

// PiSessionInfo creates a Pi `session_info` title rename entry.
func PiSessionInfo(entryID string, ts time.Time, name string) PiRecord {
	m := map[string]any{
		"type":      "session_info",
		"id":        entryID,
		"timestamp": ts.UTC().Format("2006-01-02T15:04:05.000Z"),
		"name":      name,
	}
	return marshalPiRecord(m)
}

// PiRawLine wraps an arbitrary raw JSONL line (e.g. corrupt line or base64 image).
func PiRawLine(raw string) PiRecord { return PiRecord{Raw: raw} }

func marshalPiRecord(v any) PiRecord {
	b, err := codec.MarshalCanonical(v)
	if err != nil {
		panic("testkit: marshal pi record: " + err.Error())
	}
	return PiRecord{Raw: string(b)}
}

// EncodePiCwdDir converts an absolute cwd like `/work/proj` into Pi's
// `--work-proj--` directory name.
func EncodePiCwdDir(cwd string) string {
	trimmed := strings.Trim(cwd, "/")
	if trimmed == "" {
		return "--root--"
	}
	var b strings.Builder
	b.WriteString("--")
	for _, r := range trimmed {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '_' || r == '.' {
			b.WriteRune(r)
		} else {
			b.WriteByte('-')
		}
	}
	b.WriteString("--")
	return b.String()
}

// PiSessionSpec describes a Pi JSONL session file to generate.
type PiSessionSpec struct {
	SessionID     string
	Version       uint32 // default 3; set OmitVersion=true for v1 omitted version
	OmitVersion   bool
	Timestamp     time.Time
	Cwd           string
	EncodedCwdDir string // optional override for standard layout `--<encoded>--`
	Flat          bool   // write directly into FlatDir (or SessionsDir) without `--encoded--` subdir
	FlatDir       string // custom flat directory (e.g. subagent root or `--session-dir`)
	ParentSession string // absolute path to parent session JSONL
	Records       []PiRecord
}

// PiSessionResult describes a written Pi session file.
type PiSessionResult struct {
	AbsPath   string
	RootDir   string
	RelPath   string
	FileName  string
	SessionID string
}

// WriteSession writes a valid Pi session JSONL file in standard or flat layout.
func (p *PiFixtureRoot) WriteSession(t testing.TB, spec PiSessionSpec) PiSessionResult {
	t.Helper()
	sid := spec.SessionID
	if sid == "" {
		sid = NewLowerUUIDv7(t)
	}
	ts := spec.Timestamp.UTC()
	if ts.IsZero() {
		ts = time.Date(2026, 10, 18, 12, 34, 56, 789_000_000, time.UTC)
	}
	cwd := spec.Cwd
	if cwd == "" {
		cwd = "/workspace/project"
	}

	fileName := fmt.Sprintf("%s_%s.jsonl", ts.Format("2006-01-02T15-04-05.000Z"), sid)
	// Replace '.' before milliseconds with '-' to match Pi's `YYYY-MM-DDTHH-MM-SS-mmmZ_<id>.jsonl`.
	fileName = strings.Replace(fileName, ".", "-", 1)

	var rootDir, relPath, absPath string
	if spec.Flat || spec.FlatDir != "" {
		rootDir = spec.FlatDir
		if rootDir == "" {
			rootDir = p.SessionsDir
		}
		Mkdir700(t, rootDir)
		relPath = fileName
		absPath = filepath.Join(rootDir, fileName)
	} else {
		rootDir = p.SessionsDir
		encDir := spec.EncodedCwdDir
		if encDir == "" {
			encDir = EncodePiCwdDir(cwd)
		}
		Mkdir700(t, filepath.Join(rootDir, encDir))
		relPath = encDir + "/" + fileName
		absPath = filepath.Join(rootDir, encDir, fileName)
	}

	hdr := map[string]any{
		"type":      "session",
		"id":        sid,
		"timestamp": ts.Format("2006-01-02T15:04:05.000Z"),
		"cwd":       cwd,
	}
	if !spec.OmitVersion {
		ver := spec.Version
		if ver == 0 {
			ver = 3
		}
		hdr["version"] = ver
	}
	if spec.ParentSession != "" {
		hdr["parentSession"] = spec.ParentSession
	}
	hdrBytes, err := codec.MarshalCanonical(hdr)
	if err != nil {
		t.Fatalf("testkit.Pi.WriteSession marshal header: %v", err)
	}

	var buf bytes.Buffer
	buf.Write(hdrBytes)
	buf.WriteByte('\n')
	for _, rec := range spec.Records {
		buf.WriteString(rec.Raw)
		buf.WriteByte('\n')
	}
	WriteFile600(t, absPath, buf.Bytes())

	return PiSessionResult{
		AbsPath:   absPath,
		RootDir:   rootDir,
		RelPath:   relPath,
		FileName:  fileName,
		SessionID: sid,
	}
}

// WriteForkSession writes a same-directory `/fork` child session (`is_subagent=false`).
func (p *PiFixtureRoot) WriteForkSession(t testing.TB, parent PiSessionResult, spec PiSessionSpec) PiSessionResult {
	t.Helper()
	spec.ParentSession = parent.AbsPath
	parentDir := filepath.Dir(parent.AbsPath)
	if filepath.Dir(parentDir) == p.SessionsDir {
		spec.Flat = false
		spec.FlatDir = ""
		spec.EncodedCwdDir = filepath.Base(parentDir)
	} else {
		spec.Flat = true
		spec.FlatDir = parentDir
	}
	return p.WriteSession(t, spec)
}

// WriteSubagentSession writes a cross-directory subagent session (`is_subagent=true`).
func (p *PiFixtureRoot) WriteSubagentSession(t testing.TB, parent PiSessionResult, subagentDir string, spec PiSessionSpec) PiSessionResult {
	t.Helper()
	if subagentDir == "" {
		subagentDir = filepath.Join(p.AgentDir, "subagent", "agents", "pi_1", "sessions")
	}
	spec.ParentSession = parent.AbsPath
	spec.Flat = true
	spec.FlatDir = subagentDir
	return p.WriteSession(t, spec)
}

// WriteTrustJSON writes `<agent_dir>/trust.json` (0600) mapping lexical absolute
// paths to `true`, `false`, or `null` (when pointer is nil).
func (p *PiFixtureRoot) WriteTrustJSON(t testing.TB, entries map[string]*bool) string {
	t.Helper()
	raw, err := json.MarshalIndent(entries, "", "  ")
	if err != nil {
		t.Fatalf("testkit.Pi.WriteTrustJSON: %v", err)
	}
	trustPath := filepath.Join(p.AgentDir, "trust.json")
	WriteFile600(t, trustPath, append(raw, '\n'))
	return trustPath
}

// ============================================================================
// 3. Antigravity (AGY) Fixture Generators
// ============================================================================

// AgyFixtureRoot holds an isolated AGY `.gemini/antigravity` directory tree.
type AgyFixtureRoot struct {
	GeminiDir       string
	AppDir          string
	BrainDir        string
	ConfigDir       string
	ProjectsDir     string
	SummariesDBPath string
}

// NewAgyFixtureRoot creates `<baseDir>/.gemini/{antigravity/brain,config/projects}`
// with 0700 permissions.
func NewAgyFixtureRoot(t testing.TB, baseDir string) *AgyFixtureRoot {
	t.Helper()
	geminiDir := filepath.Join(baseDir, ".gemini")
	appDir := filepath.Join(geminiDir, "antigravity")
	brainDir := filepath.Join(appDir, "brain")
	configDir := filepath.Join(geminiDir, "config")
	projectsDir := filepath.Join(configDir, "projects")
	for _, d := range []string{geminiDir, appDir, brainDir, configDir, projectsDir} {
		Mkdir700(t, d)
	}
	return &AgyFixtureRoot{
		GeminiDir:       geminiDir,
		AppDir:          appDir,
		BrainDir:        brainDir,
		ConfigDir:       configDir,
		ProjectsDir:     projectsDir,
		SummariesDBPath: filepath.Join(appDir, "conversation_summaries.db"),
	}
}

// AgyRecord is one JSONL line inside an AGY `transcript.jsonl` / `transcript_full.jsonl`.
type AgyRecord struct {
	Raw string
}

// AgyUserInput creates an AGY `USER_INPUT` transcript record.
func AgyUserInput(stepIndex int, ts time.Time, content string) AgyRecord {
	return marshalAgyRecord(map[string]any{
		"step_index": stepIndex,
		"type":       "USER_INPUT",
		"created_at": ts.UTC().Format(time.RFC3339),
		"content":    content,
	})
}

// AgyPlannerResponse creates an AGY `PLANNER_RESPONSE` transcript record.
func AgyPlannerResponse(stepIndex int, ts time.Time, response string) AgyRecord {
	return marshalAgyRecord(map[string]any{
		"step_index": stepIndex,
		"type":       "PLANNER_RESPONSE",
		"created_at": ts.UTC().Format(time.RFC3339),
		"response":   response,
	})
}

// AgyRawLine wraps an arbitrary raw JSONL line for edge-case tests.
func AgyRawLine(raw string) AgyRecord { return AgyRecord{Raw: raw} }

func marshalAgyRecord(v any) AgyRecord {
	b, err := codec.MarshalCanonical(v)
	if err != nil {
		panic("testkit: marshal agy record: " + err.Error())
	}
	return AgyRecord{Raw: string(b)}
}

// AgyTranscriptSpec describes an AGY brain `<uuid>` transcript pair to generate.
type AgyTranscriptSpec struct {
	ConversationID string
	CreatedAt      time.Time
	Records        []AgyRecord
	// FullRecords optionally populates `transcript_full.jsonl` with richer lines.
	// If nil and !SkipFull, mirrors Records.
	FullRecords []AgyRecord
	SkipFull    bool
}

// AgyTranscriptResult describes generated AGY transcript files.
type AgyTranscriptResult struct {
	ConversationID     string
	CompactPath        string
	FullPath           string
	RelPath            string
	WitnessFullRelPath string
}

// WriteTranscript creates `<BrainDir>/<uuid>/.system_generated/logs/transcript.jsonl`
// (and `transcript_full.jsonl` unless SkipFull is true) with 0700/0600 permissions.
func (a *AgyFixtureRoot) WriteTranscript(t testing.TB, spec AgyTranscriptSpec) AgyTranscriptResult {
	t.Helper()
	convID := spec.ConversationID
	if convID == "" {
		convID = NewLowerUUIDv7(t)
	}
	ts := spec.CreatedAt.UTC()
	if ts.IsZero() {
		ts = time.Date(2026, 12, 8, 9, 35, 26, 0, time.UTC)
	}
	records := spec.Records
	if len(records) == 0 {
		records = []AgyRecord{AgyUserInput(0, ts, "hello")}
	}

	logsDir := filepath.Join(a.BrainDir, convID, ".system_generated", "logs")
	Mkdir700(t, filepath.Join(a.BrainDir, convID))
	Mkdir700(t, filepath.Join(a.BrainDir, convID, ".system_generated"))
	Mkdir700(t, logsDir)

	compactPath := filepath.Join(logsDir, "transcript.jsonl")
	fullPath := filepath.Join(logsDir, "transcript_full.jsonl")
	WriteFile600(t, compactPath, encodeAgyRecords(records))

	if !spec.SkipFull {
		fullRecs := spec.FullRecords
		if fullRecs == nil {
			fullRecs = records
		}
		WriteFile600(t, fullPath, encodeAgyRecords(fullRecs))
	} else {
		fullPath = ""
	}

	return AgyTranscriptResult{
		ConversationID:     convID,
		CompactPath:        compactPath,
		FullPath:           fullPath,
		RelPath:            convID + "/.system_generated/logs/transcript.jsonl",
		WitnessFullRelPath: convID + "/.system_generated/logs/transcript_full.jsonl",
	}
}

func encodeAgyRecords(records []AgyRecord) []byte {
	var buf bytes.Buffer
	for _, r := range records {
		buf.WriteString(r.Raw)
		buf.WriteByte('\n')
	}
	return buf.Bytes()
}

// AgySummaryRow represents one row in AGY's `conversation_summaries.db`.
type AgySummaryRow struct {
	ConversationID       string
	WorkspaceURIs        []string
	ProjectID            string
	ParentConversationID string
	NestingDepth         int
	AgentName            string
	Title                string
	Preview              string
}

// WriteSummariesDB creates `<AppDir>/conversation_summaries.db` (WAL mode, 0600
// on DB and sidecars) matching `internal/adapter/agy/summaries.go`.
func (a *AgyFixtureRoot) WriteSummariesDB(t testing.TB, rows []AgySummaryRow, withOptionalCols bool) string {
	t.Helper()
	dbPath := a.SummariesDBPath
	_ = os.Remove(dbPath)
	_ = os.Remove(dbPath + "-wal")
	_ = os.Remove(dbPath + "-shm")

	f, err := os.OpenFile(dbPath, os.O_CREATE|os.O_EXCL|os.O_RDWR, 0o600)
	if err != nil {
		t.Fatalf("testkit.Agy.WriteSummariesDB create: %v", err)
	}
	_ = f.Close()

	conn, err := sqlite3.OpenFlags(dbPath, sqlite3.OPEN_READWRITE|sqlite3.OPEN_NOFOLLOW)
	if err != nil {
		t.Fatalf("testkit.Agy.WriteSummariesDB open: %v", err)
	}
	defer conn.Close()

	ddl := `PRAGMA journal_mode = WAL;
CREATE TABLE conversation_summaries (
	conversation_id TEXT PRIMARY KEY,
	workspace_uris TEXT NOT NULL,
	project_id TEXT NOT NULL DEFAULT '',
	parent_conversation_id TEXT NOT NULL DEFAULT '',
	nesting_depth INTEGER NOT NULL DEFAULT 0`
	if withOptionalCols {
		ddl += `,
	agent_name TEXT NOT NULL DEFAULT '',
	title TEXT NOT NULL DEFAULT '',
	preview TEXT NOT NULL DEFAULT ''`
	}
	ddl += `);`
	if err := conn.Exec(ddl); err != nil {
		t.Fatalf("testkit.Agy.WriteSummariesDB schema: %v", err)
	}

	var insertSQL string
	if withOptionalCols {
		insertSQL = `INSERT INTO conversation_summaries(conversation_id, workspace_uris, project_id, parent_conversation_id, nesting_depth, agent_name, title, preview) VALUES (?1,?2,?3,?4,?5,?6,?7,?8)`
	} else {
		insertSQL = `INSERT INTO conversation_summaries(conversation_id, workspace_uris, project_id, parent_conversation_id, nesting_depth) VALUES (?1,?2,?3,?4,?5)`
	}
	stmt, _, err := conn.Prepare(insertSQL)
	if err != nil {
		t.Fatalf("testkit.Agy.WriteSummariesDB prepare: %v", err)
	}
	for _, r := range rows {
		uris := r.WorkspaceURIs
		if uris == nil {
			uris = []string{}
		}
		uriJSON, err := json.Marshal(uris)
		if err != nil {
			_ = stmt.Close()
			t.Fatalf("testkit.Agy.WriteSummariesDB marshal uris: %v", err)
		}
		_ = stmt.Reset()
		_ = stmt.BindText(1, r.ConversationID)
		_ = stmt.BindText(2, string(uriJSON))
		_ = stmt.BindText(3, r.ProjectID)
		_ = stmt.BindText(4, r.ParentConversationID)
		_ = stmt.BindInt(5, r.NestingDepth)
		if withOptionalCols {
			_ = stmt.BindText(6, r.AgentName)
			_ = stmt.BindText(7, r.Title)
			_ = stmt.BindText(8, r.Preview)
		}
		if err := stmt.Exec(); err != nil {
			_ = stmt.Close()
			t.Fatalf("testkit.Agy.WriteSummariesDB insert %s: %v", r.ConversationID, err)
		}
	}
	_ = stmt.Close()
	_, _, _ = conn.WALCheckpoint("main", sqlite3.CHECKPOINT_TRUNCATE)
	chmodSQLiteSidecars600(dbPath)
	return dbPath
}

// WriteProjectJSON writes `<ConfigDir>/projects/<projectID>.json` mapping an AGY
// project ID to git folder URIs (e.g. `file:///work/repo`).
func (a *AgyFixtureRoot) WriteProjectJSON(t testing.TB, projectID string, folderURIs []string) string {
	t.Helper()
	resources := make([]map[string]any, 0, len(folderURIs))
	for _, uri := range folderURIs {
		resources = append(resources, map[string]any{
			"gitFolder": map[string]string{"folderUri": uri},
		})
	}
	doc := map[string]any{
		"id": projectID,
		"projectResources": map[string]any{
			"resources": resources,
		},
	}
	raw, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		t.Fatalf("testkit.Agy.WriteProjectJSON: %v", err)
	}
	p := filepath.Join(a.ProjectsDir, projectID+".json")
	WriteFile600(t, p, append(raw, '\n'))
	return p
}

func chmodSQLiteSidecars600(dbPath string) {
	_ = os.Chmod(dbPath, 0o600)
	for _, suf := range []string{"-wal", "-shm"} {
		if _, err := os.Lstat(dbPath + suf); err == nil {
			_ = os.Chmod(dbPath+suf, 0o600)
		}
	}
}
