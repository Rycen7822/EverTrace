package codex

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"evertrace/internal/adapter"
	"evertrace/internal/security"

	"github.com/ncruces/go-sqlite3"
)

func TestRolloutPathAndUUIDGrammar(t *testing.T) {
	t.Parallel()

	id1 := "019d0000-0000-7000-8000-0000000000a1"
	id2 := "019d0000-0000-7000-8000-0000000000a2"

	// Basic single-UUID rollout name.
	thread, rollout, err := RolloutIDsFromName("rollout-2026-10-18T12-34-56-" + id1 + ".jsonl")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if thread != id1 || rollout != id1 {
		t.Fatalf("got (%q, %q), want (%q, %q)", thread, rollout, id1, id1)
	}
	if got := SourceInstanceID(thread, rollout); got != "session-rollout:"+id1+":"+id1 {
		t.Fatalf("unexpected source instance id: %q", got)
	}

	// Distinct rollout UUID suffix yields distinct source_instance_id.
	thread, rollout, err = RolloutIDsFromName("rollout-2024-02-29T23-59-59-" + id1 + "_" + id2 + ".jsonl")
	if err != nil {
		t.Fatalf("expected leap-day dual-uuid rollout to succeed, got %v", err)
	}
	if thread != id1 || rollout != id2 {
		t.Fatalf("got (%q, %q), want (%q, %q)", thread, rollout, id1, id2)
	}
	if got := SourceInstanceID(thread, rollout); got != "session-rollout:"+id1+":"+id2 {
		t.Fatalf("unexpected dual source instance id: %q", got)
	}

	// CanonicalizeTranscript valid path.
	a := New()
	defer a.Close()
	abs := "/home/tester/.codex/sessions/2026/08/30/rollout-2026-08-30T10-00-00-" + id1 + "_" + id2 + ".jsonl"
	loc, err := a.CanonicalizeTranscript(abs)
	if err != nil {
		t.Fatalf("CanonicalizeTranscript failed: %v", err)
	}
	if loc.RootDir != "/home/tester/.codex/sessions" ||
		loc.RelPath != "2026/08/30/rollout-2026-08-30T10-00-00-"+id1+"_"+id2+".jsonl" ||
		loc.WitnessRelPath != loc.RelPath ||
		loc.SessionID != id1 {
		t.Fatalf("unexpected locator: %+v", loc)
	}

	// Reject malformed names & paths.
	badNames := []string{
		"rollout-2025-02-29T00-00-00-" + id1 + ".jsonl",                  // non-leap year Feb 29
		"rollout-2026-13-01T00-00-00-" + id1 + ".jsonl",                  // month 13
		"rollout-2026-01-01T24-00-00-" + id1 + ".jsonl",                  // hour 24
		"rollout-2026-01-01T00-00-00-" + strings.ToUpper(id1) + ".jsonl", // uppercase UUID
		"rollout-2026-01-01T00-00-00-short-uuid.jsonl",                   // short UUID
		"rollout-2026-01-01T00-00-00-" + id1 + "_" + id2 + "_" + id1 + ".jsonl",
		"other-2026-01-01T00-00-00-" + id1 + ".jsonl",
		"rollout-2026-01-01T00-00-00-" + id1 + ".json",
	}
	for _, bn := range badNames {
		if _, _, err := RolloutIDsFromName(bn); err == nil {
			t.Fatalf("expected %q to be rejected", bn)
		}
	}

	badPaths := []string{
		"sessions/2026/08/30/rollout-2026-08-30T10-00-00-" + id1 + ".jsonl", // relative
		"/home/tester/.codex/not_sessions/2026/08/30/rollout-2026-08-30T10-00-00-" + id1 + ".jsonl",
		"/home/tester/.codex/sessions/26/08/30/rollout-2026-08-30T10-00-00-" + id1 + ".jsonl",
		"/home/tester/.codex/sessions/2026/8/30/rollout-2026-08-30T10-00-00-" + id1 + ".jsonl",
		"/home/tester/.codex/sessions/../sessions/2026/08/30/rollout-2026-08-30T10-00-00-" + id1 + ".jsonl",
	}
	for _, bp := range badPaths {
		if _, _, err := NativeSessionPath(bp); err == nil {
			t.Fatalf("expected path %q to be rejected", bp)
		}
	}
}

func TestParseSessionHeaderGitStatesAndForwardCompat(t *testing.T) {
	t.Parallel()

	id := "019d0000-0000-7000-8000-0000000000a1"
	name := "rollout-2026-10-18T00-00-00-" + id + ".jsonl"

	// Missing git + unknown forward-compatible fields ignored.
	hdr, err := ParseSessionHeader(name, []byte(`{
		"timestamp": "2026-10-18T00:00:00Z",
		"type": "session_meta",
		"payload": {
			"id": "`+id+`",
			"session_id": "`+id+`",
			"cwd": "/original-workspace",
			"runtime_workspace_roots": ["/not-an-authorized-root"],
			"undeclared_native_field": true
		}
	}`))
	if err != nil {
		t.Fatalf("ParseSessionHeader failed: %v", err)
	}
	if hdr.Payload.Git.State != SessionGitMissing {
		t.Fatalf("expected SessionGitMissing, got %v", hdr.Payload.Git.State)
	}
	if derefStr(hdr.Payload.Cwd) != "/original-workspace" || hdr.Payload.IsSubagent() {
		t.Fatalf("unexpected header payload: %+v", hdr.Payload)
	}

	// Explicit null git.
	hdrNull, err := ParseSessionHeader(name, []byte(`{
		"timestamp": "2026-10-18T00:00:00Z",
		"type": "session_meta",
		"payload": {"id": "`+id+`", "git": null}
	}`))
	if err != nil {
		t.Fatalf("ParseSessionHeader null git failed: %v", err)
	}
	if hdrNull.Payload.Git.State != SessionGitNull {
		t.Fatalf("expected SessionGitNull, got %v", hdrNull.Payload.Git.State)
	}

	// Present git object.
	hdrObj, err := ParseSessionHeader(name, []byte(`{
		"timestamp": "2026-10-18T00:00:00Z",
		"type": "session_meta",
		"payload": {
			"id": "`+id+`",
			"git": {"commit_hash": "deadbeef", "branch": "main", "repository_url": "https://example.test/r.git"}
		}
	}`))
	if err != nil {
		t.Fatalf("ParseSessionHeader object git failed: %v", err)
	}
	if hdrObj.Payload.Git.State != SessionGitPresent ||
		hdrObj.Payload.Git.CommitHash != "deadbeef" ||
		hdrObj.Payload.Git.Branch != "main" {
		t.Fatalf("unexpected git object: %+v", hdrObj.Payload.Git)
	}

	// Mismatched thread ID or invalid session_id rejected.
	if _, err := ParseSessionHeader(name, []byte(`{"timestamp":"2026-10-18T00:00:00Z","type":"session_meta","payload":{"id":"019d0000-0000-7000-8000-0000000000ff"}}`)); err == nil {
		t.Fatal("expected mismatched payload.id to fail")
	}
	if _, err := ParseSessionHeader(name, []byte(`{"timestamp":"2026-10-18T00:00:00Z","type":"session_meta","payload":{"id":"`+id+`","session_id":"NOT-A-UUID"}}`)); err == nil {
		t.Fatal("expected invalid session_id to fail")
	}
}

func TestWalkPageReadHeaderAndEnrichBatch(t *testing.T) {
	t.Parallel()

	tmp := t.TempDir()
	if err := os.Chmod(tmp, 0o700); err != nil {
		t.Fatal(err)
	}
	sessions := filepath.Join(tmp, "sessions")
	idMain := "019d0000-0000-7000-8000-0000000000b1"
	idSub := "019d0000-0000-7000-8000-0000000000b2"
	idDBSub := "019d0000-0000-7000-8000-0000000000b3"

	d1 := filepath.Join(sessions, "2026", "10", "18")
	d2 := filepath.Join(sessions, "2026", "10", "19")
	for _, d := range []string{d1, d2} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}

	writeRollout := func(dir, ts, id string, payload map[string]any) {
		b, err := json.Marshal(map[string]any{
			"timestamp": "2026-10-18T12:00:00Z",
			"type":      "session_meta",
			"payload":   payload,
		})
		if err != nil {
			t.Fatal(err)
		}
		p := filepath.Join(dir, fmt.Sprintf("rollout-%s-%s.jsonl", ts, id))
		if err := os.WriteFile(p, append(b, '\n'), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	writeRollout(d1, "2026-10-18T00-00-01", idMain, map[string]any{
		"id":         idMain,
		"session_id": idMain,
		"cwd":        "/work/repo",
		"git":        map[string]any{"commit_hash": "abc123", "branch": "dev"},
	})
	writeRollout(d1, "2026-10-18T00-00-02", idSub, map[string]any{
		"id":             idSub,
		"session_id":     idSub,
		"thread_source":  "subagent",
		"source":         map[string]any{"subagent": map[string]any{"thread_spawn": map[string]any{"parent_thread_id": idMain}}},
		"agent_nickname": "Turing",
		"agent_role":     "explorer",
	})
	writeRollout(d2, "2026-10-19T00-00-01", idDBSub, map[string]any{
		"id":         idDBSub,
		"session_id": idDBSub,
		"cwd":        "/work/repo",
	})

	// session_index.jsonl (later line wins).
	indexContent := fmt.Sprintf(
		"{\"id\":%q,\"thread_name\":\"Old Name\"}\n{\"id\":%q,\"thread_name\":\"Explicit Index Title\"}\n",
		idMain, idMain,
	)
	if err := os.WriteFile(filepath.Join(tmp, "session_index.jsonl"), []byte(indexContent), 0o600); err != nil {
		t.Fatal(err)
	}

	// state_5.sqlite with WAL mode + dynamic schema.
	dbPath := filepath.Join(tmp, "state_5.sqlite")
	conn, err := sqlite3.Open(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	if err := conn.Exec(`
		PRAGMA journal_mode = WAL;
		CREATE TABLE threads (
			id TEXT PRIMARY KEY,
			name TEXT,
			title TEXT NOT NULL DEFAULT '',
			first_user_message TEXT NOT NULL DEFAULT '',
			agent_nickname TEXT,
			agent_role TEXT,
			thread_source TEXT,
			source TEXT NOT NULL DEFAULT ''
		);
		INSERT INTO threads VALUES
			('` + idMain + `', 'DB Name', 'DB Title', 'First', NULL, NULL, 'user', 'cli'),
			('` + idSub + `', NULL, 'Investigate perf', 'Investigate perf', 'Turing', 'explorer', 'subagent', '{"subagent":{"thread_spawn":{}}}'),
			('` + idDBSub + `', NULL, '', 'Child task prompt', 'Ada', 'worker', '', '{"subagent":{}}');
	`); err != nil {
		_ = conn.Close()
		t.Fatal(err)
	}
	if err := os.Chmod(dbPath, 0o600); err != nil {
		_ = conn.Close()
		t.Fatal(err)
	}
	_ = conn.Close()

	a := New()
	defer a.Close()

	root, err := security.OpenExternalSource(sessions)
	if err != nil {
		t.Fatalf("OpenExternalSource failed: %v", err)
	}
	defer root.Close()

	// Paginated WalkPage (limit = 1 tests intra-day cursor, then day-completion cursor).
	p1, err := a.WalkPage(root, sessions, "", 1, adapter.WalkBudget{MaxEntries: 100})
	if err != nil || len(p1.Entries) != 1 || p1.Exhausted || strings.HasSuffix(p1.NextCursor, "/") {
		t.Fatalf("unexpected intra-day page1: %+v err=%v", p1, err)
	}
	p2, err := a.WalkPage(root, sessions, p1.NextCursor, 1, adapter.WalkBudget{MaxEntries: 100})
	if err != nil || len(p2.Entries) != 1 || p2.Exhausted || p2.NextCursor != "2026/10/18/" {
		t.Fatalf("unexpected day-end page2: %+v err=%v", p2, err)
	}
	p3, err := a.WalkPage(root, sessions, p2.NextCursor, 2, adapter.WalkBudget{MaxEntries: 100})
	if err != nil || len(p3.Entries) != 1 || !p3.Exhausted {
		t.Fatalf("unexpected final page3: %+v err=%v", p3, err)
	}

	// ReadHeader + EnrichBatch across all 3 candidates.
	allEntries := append(append(p1.Entries, p2.Entries...), p3.Entries...)
	var cands []adapter.SessionCandidate
	for _, e := range allEntries {
		c, err := a.ReadHeader(root, sessions, e.RelPath, e.FileID)
		if err != nil {
			t.Fatalf("ReadHeader(%q) failed: %v", e.RelPath, err)
		}
		cands = append(cands, c)
	}
	// Before EnrichBatch, idDBSub isn't marked subagent from header alone.
	if cands[2].IsSubagent {
		t.Fatal("expected idDBSub header alone not to be subagent")
	}
	a.EnrichBatch(context.Background(), sessions, cands)

	if cands[0].Title != "Explicit Index Title" || cands[0].IsSubagent || cands[0].GitCommitHash != "abc123" {
		t.Fatalf("unexpected enriched main candidate: %+v", cands[0])
	}
	if cands[1].Title != "Turing (explorer) · Investigate perf" || !cands[1].IsSubagent {
		t.Fatalf("unexpected enriched sub candidate: %+v", cands[1])
	}
	if cands[2].Title != "Ada (worker) · Child task prompt" || !cands[2].IsSubagent {
		t.Fatalf("unexpected enriched db-only subagent candidate: %+v", cands[2])
	}

	// Verify WAL/SHM stamp invalidation: mutate state_5.sqlite and re-enrich.
	conn2, err := sqlite3.Open(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	if err := conn2.Exec(`UPDATE threads SET title = 'Updated Perf Title' WHERE id = '` + idSub + `'`); err != nil {
		_ = conn2.Close()
		t.Fatal(err)
	}
	_ = conn2.Close()

	a.EnrichBatch(context.Background(), sessions, cands)
	if cands[1].Title != "Turing (explorer) · Updated Perf Title" {
		t.Fatalf("expected WAL/SHM stamp refresh to observe updated title, got %q", cands[1].Title)
	}
}

func TestEnrichStateDBDynamicColumnsAndSafetyGuards(t *testing.T) {
	t.Parallel()

	tmp := t.TempDir()
	if err := os.Chmod(tmp, 0o700); err != nil {
		t.Fatal(err)
	}
	sessions := filepath.Join(tmp, "sessions")
	if err := os.MkdirAll(sessions, 0o700); err != nil {
		t.Fatal(err)
	}
	id := "019d0000-0000-7000-8000-0000000000c1"

	// Minimal schema: only id and title columns exist (dynamic PRAGMA table_info must tolerate missing columns).
	dbPath := filepath.Join(tmp, "state_5.sqlite")
	conn, err := sqlite3.Open(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	if err := conn.Exec(`
		CREATE TABLE threads (id TEXT PRIMARY KEY, title TEXT);
		INSERT INTO threads VALUES ('` + id + `', 'Minimal Schema Title');
	`); err != nil {
		_ = conn.Close()
		t.Fatal(err)
	}
	_ = conn.Close()
	if err := os.Chmod(dbPath, 0o600); err != nil {
		t.Fatal(err)
	}

	// Oversized session_index.jsonl (> 4 MiB) must be ignored cleanly.
	big := make([]byte, MaxSessionIndexBytes+16)
	for i := range big {
		big[i] = ' '
	}
	if err := os.WriteFile(filepath.Join(tmp, "session_index.jsonl"), big, 0o600); err != nil {
		t.Fatal(err)
	}

	titles := FetchThreadTitles(context.Background(), sessions, []string{id})
	got, ok := titles[id]
	if !ok || got.Title != "Minimal Schema Title" || got.IsSubagent {
		t.Fatalf("unexpected dynamic-column title lookup: %+v ok=%v", got, ok)
	}

	// Symlinked session_index.jsonl must be skipped safely.
	target := filepath.Join(tmp, "real_index.jsonl")
	if err := os.WriteFile(target, []byte(`{"id":"`+id+`","thread_name":"Symlink Title"}`+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	_ = os.Remove(filepath.Join(tmp, "session_index.jsonl"))
	if err := os.Symlink(target, filepath.Join(tmp, "session_index.jsonl")); err != nil {
		t.Fatal(err)
	}
	titles = FetchThreadTitles(context.Background(), sessions, []string{id})
	if titles[id].Title != "Minimal Schema Title" {
		t.Fatalf("symlinked session_index.jsonl must not be trusted, got %q", titles[id].Title)
	}

	// Multi-batch (>200) lookup + secret redaction in EnrichBatch.
	db2, err := sqlite3.Open(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	ids := make([]string, 0, 205)
	cands := make([]adapter.SessionCandidate, 0, 205)
	for i := 0; i < 205; i++ {
		tid := fmt.Sprintf("019d0000-0000-7000-8000-%012x", i+1)
		ids = append(ids, tid)
		cands = append(cands, adapter.SessionCandidate{SessionID: tid})
		title := fmt.Sprintf("Batch %d api_key=supersecret12345", i)
		if err := db2.Exec(fmt.Sprintf("INSERT OR REPLACE INTO threads VALUES ('%s', '%s')", tid, title)); err != nil {
			_ = db2.Close()
			t.Fatal(err)
		}
	}
	_ = db2.Close()

	a := New()
	defer a.Close()
	a.EnrichBatch(context.Background(), sessions, cands)
	if !strings.Contains(cands[204].Title, "[REDACTED]") || strings.Contains(cands[204].Title, "supersecret12345") {
		t.Fatalf("expected EnrichBatch to redact secret in 205th title, got %q", cands[204].Title)
	}
}
