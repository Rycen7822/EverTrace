//go:build linux

package testkit

import (
	"bytes"
	"encoding/json"
	"fmt"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"evertrace/core/codec"

	"github.com/google/uuid"
)

func BoolPtr(b bool) *bool { return &b }

func NewLowerUUIDv7(t testing.TB) string {
	t.Helper()
	u, err := uuid.NewV7()
	if err != nil {
		t.Fatalf("testkit.NewLowerUUIDv7: %v", err)
	}
	return strings.ToLower(u.String())
}

type CodexFixtureRoot struct {
	CodexHome   string
	SessionsDir string
}

func NewCodexFixtureRoot(t testing.TB, baseDir string) *CodexFixtureRoot {
	t.Helper()
	codexHome := filepath.Join(baseDir, ".codex")
	sessionsDir := filepath.Join(codexHome, "sessions")
	Mkdir700(t, codexHome)
	Mkdir700(t, sessionsDir)
	return &CodexFixtureRoot{CodexHome: codexHome, SessionsDir: sessionsDir}
}

type CodexGitMeta struct {
	CommitHash    string `json:"commit_hash,omitempty"`
	Branch        string `json:"branch,omitempty"`
	RepositoryURL string `json:"repository_url,omitempty"`
}

type CodexRecord struct {
	Raw string
}

func CodexUserMessage(ts time.Time, message string) CodexRecord {
	return marshalCodexRecord(map[string]any{
		"timestamp": ts.UTC().Format(time.RFC3339),
		"type":      "event_msg",
		"payload":   map[string]any{"type": "user_message", "message": message},
	})
}

func CodexAgentMessage(ts time.Time, message string) CodexRecord {
	return marshalCodexRecord(map[string]any{
		"timestamp": ts.UTC().Format(time.RFC3339),
		"type":      "event_msg",
		"payload":   map[string]any{"type": "agent_message", "message": message},
	})
}

func marshalCodexRecord(v any) CodexRecord {
	b, err := codec.MarshalCanonical(v)
	if err != nil {
		panic("testkit: marshal codex record: " + err.Error())
	}
	return CodexRecord{Raw: string(b)}
}

type CodexRolloutSpec struct {
	ThreadID       string
	RolloutID      string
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

type CodexRolloutResult struct {
	AbsPath   string
	RelPath   string
	FileName  string
	ThreadID  string
	RolloutID string
}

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
	relPath := ts.Format("2006/01/02") + "/" + fileName
	absPath := filepath.Join(c.SessionsDir, filepath.FromSlash(relPath))

	payload := map[string]any{"id": threadID, "session_id": threadID}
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

	headerBytes, err := codec.MarshalCanonical(map[string]any{
		"timestamp": ts.Format(time.RFC3339),
		"type":      "session_meta",
		"payload":   payload,
	})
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
		AbsPath: absPath, RelPath: relPath, FileName: fileName, ThreadID: threadID, RolloutID: rolloutID,
	}
}

type PiFixtureRoot struct {
	AgentDir    string
	SessionsDir string
}

func NewPiFixtureRoot(t testing.TB, baseDir string) *PiFixtureRoot {
	t.Helper()
	agentDir := filepath.Join(baseDir, ".pi", "agent")
	sessionsDir := filepath.Join(agentDir, "sessions")
	Mkdir700(t, agentDir)
	Mkdir700(t, sessionsDir)
	return &PiFixtureRoot{AgentDir: agentDir, SessionsDir: sessionsDir}
}

type PiRecord struct {
	Raw string
}

func PiUserMessage(entryID string, ts time.Time, text string) PiRecord {
	b, err := codec.MarshalCanonical(map[string]any{
		"type":      "message",
		"id":        entryID,
		"timestamp": ts.UTC().Format("2006-01-02T15:04:05.000Z"),
		"message":   map[string]any{"role": "user", "content": text, "timestamp": ts.UTC().UnixMilli()},
	})
	if err != nil {
		panic("testkit: marshal pi record: " + err.Error())
	}
	return PiRecord{Raw: string(b)}
}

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

type PiSessionSpec struct {
	SessionID     string
	Version       uint32
	OmitVersion   bool
	Timestamp     time.Time
	Cwd           string
	EncodedCwdDir string
	Flat          bool
	FlatDir       string
	ParentSession string
	Records       []PiRecord
}

type PiSessionResult struct {
	AbsPath   string
	RootDir   string
	RelPath   string
	FileName  string
	SessionID string
}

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

	fileName := strings.Replace(fmt.Sprintf("%s_%s.jsonl", ts.Format("2006-01-02T15-04-05.000Z"), sid), ".", "-", 1)

	var rootDir, relPath, absPath string
	if spec.Flat || spec.FlatDir != "" {
		rootDir = spec.FlatDir
		if rootDir == "" {
			rootDir = p.SessionsDir
		}
		Mkdir700(t, rootDir)
		relPath, absPath = fileName, filepath.Join(rootDir, fileName)
	} else {
		rootDir = p.SessionsDir
		encDir := spec.EncodedCwdDir
		if encDir == "" {
			encDir = EncodePiCwdDir(cwd)
		}
		Mkdir700(t, filepath.Join(rootDir, encDir))
		relPath, absPath = encDir+"/"+fileName, filepath.Join(rootDir, encDir, fileName)
	}

	hdr := map[string]any{
		"type": "session", "id": sid, "timestamp": ts.Format("2006-01-02T15:04:05.000Z"), "cwd": cwd,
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
		AbsPath: absPath, RootDir: rootDir, RelPath: relPath, FileName: fileName, SessionID: sid,
	}
}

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
