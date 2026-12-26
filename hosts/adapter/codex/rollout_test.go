package codex

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"evertrace/core/security"
	"evertrace/hosts/adapter"

	"github.com/ncruces/go-sqlite3"
)

func TestRolloutPathAndUUIDGrammar(t *testing.T) {
	t.Parallel()
	id1, id2 := "019d0000-0000-7000-8000-0000000000a1", "019d0000-0000-7000-8000-0000000000a2"

	for _, tc := range []struct{ file, wantT, wantR string }{
		{"rollout-2026-10-18T12-34-56-" + id1 + ".jsonl", id1, id1},
		{"rollout-2024-02-29T23-59-59-" + id1 + "_" + id2 + ".jsonl", id1, id2},
	} {
		tr, ro, err := RolloutIDsFromName(tc.file)
		if err != nil || tr != tc.wantT || ro != tc.wantR || SourceInstanceID(tr, ro) != "session-rollout:"+tc.wantT+":"+tc.wantR {
			t.Fatalf("RolloutIDsFromName(%s) = (%q, %q, %v)", tc.file, tr, ro, err)
		}
	}

	a := New()
	defer a.Close()
	rel := "2026/08/30/rollout-2026-08-30T10-00-00-" + id1 + "_" + id2 + ".jsonl"
	if loc, err := a.CanonicalizeTranscript("/home/tester/.codex/sessions/" + rel); err != nil ||
		loc.RootDir != "/home/tester/.codex/sessions" || loc.RelPath != rel || loc.WitnessRelPath != rel || loc.SessionID != id1 {
		t.Fatalf("CanonicalizeTranscript = (%+v, %v)", loc, err)
	}

	for _, bn := range []string{
		"rollout-2025-02-29T00-00-00-" + id1 + ".jsonl", "rollout-2026-13-01T00-00-00-" + id1 + ".jsonl",
		"rollout-2026-01-01T24-00-00-" + id1 + ".jsonl", "rollout-2026-01-01T00-00-00-" + strings.ToUpper(id1) + ".jsonl",
		"rollout-2026-01-01T00-00-00-short-uuid.jsonl", "rollout-2026-01-01T00-00-00-" + id1 + "_" + id2 + "_" + id1 + ".jsonl",
		"other-2026-01-01T00-00-00-" + id1 + ".jsonl", "rollout-2026-01-01T00-00-00-" + id1 + ".json",
	} {
		if _, _, err := RolloutIDsFromName(bn); err == nil {
			t.Fatalf("expected %q rejected", bn)
		}
	}
	for _, bp := range []string{
		"sessions/2026/08/30/rollout-2026-08-30T10-00-00-" + id1 + ".jsonl",
		"/home/tester/.codex/not_sessions/2026/08/30/rollout-2026-08-30T10-00-00-" + id1 + ".jsonl",
		"/home/tester/.codex/sessions/26/08/30/rollout-2026-08-30T10-00-00-" + id1 + ".jsonl",
		"/home/tester/.codex/sessions/2026/8/30/rollout-2026-08-30T10-00-00-" + id1 + ".jsonl",
		"/home/tester/.codex/sessions/../sessions/2026/08/30/rollout-2026-08-30T10-00-00-" + id1 + ".jsonl",
	} {
		if _, _, err := NativeSessionPath(bp); err == nil {
			t.Fatalf("expected path %q rejected", bp)
		}
	}
}

func TestParseSessionHeaderGitStatesAndForwardCompat(t *testing.T) {
	t.Parallel()
	id := "019d0000-0000-7000-8000-0000000000a1"
	name := "rollout-2026-10-18T00-00-00-" + id + ".jsonl"

	hdr, err := ParseSessionHeader(name, []byte(`{"timestamp":"2026-10-18T00:00:00Z","type":"session_meta","payload":{"id":"`+id+`","session_id":"`+id+`","cwd":"/original-workspace","runtime_workspace_roots":["/not-an-authorized-root"],"undeclared_native_field":true}}`))
	if err != nil || hdr.Payload.Git.State != SessionGitMissing || derefStr(hdr.Payload.Cwd) != "/original-workspace" || hdr.Payload.IsSubagent() {
		t.Fatalf("missing-git header = (%+v, %v)", hdr, err)
	}
	if hdrNull, err := ParseSessionHeader(name, []byte(`{"timestamp":"2026-10-18T00:00:00Z","type":"session_meta","payload":{"id":"`+id+`","git":null}}`)); err != nil || hdrNull.Payload.Git.State != SessionGitNull {
		t.Fatalf("null-git header = (%+v, %v)", hdrNull, err)
	}
	if hdrObj, err := ParseSessionHeader(name, []byte(`{"timestamp":"2026-10-18T00:00:00Z","type":"session_meta","payload":{"id":"`+id+`","git":{"commit_hash":"deadbeef","branch":"main","repository_url":"https://example.test/r.git"}}}`)); err != nil ||
		hdrObj.Payload.Git.State != SessionGitPresent || hdrObj.Payload.Git.CommitHash != "deadbeef" || hdrObj.Payload.Git.Branch != "main" {
		t.Fatalf("obj-git header = (%+v, %v)", hdrObj, err)
	}
	for _, bad := range []string{
		`{"timestamp":"2026-10-18T00:00:00Z","type":"session_meta","payload":{"id":"019d0000-0000-7000-8000-0000000000ff"}}`,
		`{"timestamp":"2026-10-18T00:00:00Z","type":"session_meta","payload":{"id":"` + id + `","session_id":"NOT-A-UUID"}}`,
	} {
		if _, err := ParseSessionHeader(name, []byte(bad)); err == nil {
			t.Fatalf("expected failure for %s", bad)
		}
	}
}

func execSQLite(t *testing.T, dbPath, sql string) {
	t.Helper()
	conn, err := sqlite3.Open(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if err := conn.Exec(sql); err != nil {
		t.Fatal(err)
	}
	_ = os.Chmod(dbPath, 0o600)
}

func TestWalkPageReadHeaderAndEnrichBatch(t *testing.T) {
	t.Parallel()
	tmp := t.TempDir()
	_ = os.Chmod(tmp, 0o700)
	sessions := filepath.Join(tmp, "sessions")
	idMain, idSub, idDBSub := "019d0000-0000-7000-8000-0000000000b1", "019d0000-0000-7000-8000-0000000000b2", "019d0000-0000-7000-8000-0000000000b3"

	d1, d2 := filepath.Join(sessions, "2026", "10", "18"), filepath.Join(sessions, "2026", "10", "19")
	_ = os.MkdirAll(d1, 0o755)
	_ = os.MkdirAll(d2, 0o755)
	writeRollout := func(dir, ts, id string, payload map[string]any) {
		b, _ := json.Marshal(map[string]any{"timestamp": "2026-10-18T12:00:00Z", "type": "session_meta", "payload": payload})
		if err := os.WriteFile(filepath.Join(dir, fmt.Sprintf("rollout-%s-%s.jsonl", ts, id)), append(b, '\n'), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	writeRollout(d1, "2026-10-18T00-00-01", idMain, map[string]any{"id": idMain, "session_id": idMain, "cwd": "/work/repo", "git": map[string]any{"commit_hash": "abc123", "branch": "dev"}})
	writeRollout(d1, "2026-10-18T00-00-02", idSub, map[string]any{"id": idSub, "session_id": idSub, "thread_source": "subagent", "source": map[string]any{"subagent": map[string]any{"thread_spawn": map[string]any{"parent_thread_id": idMain}}}, "agent_nickname": "Turing", "agent_role": "explorer"})
	writeRollout(d2, "2026-10-19T00-00-01", idDBSub, map[string]any{"id": idDBSub, "session_id": idDBSub, "cwd": "/work/repo"})

	_ = os.WriteFile(filepath.Join(tmp, "session_index.jsonl"), []byte(fmt.Sprintf("{\"id\":%q,\"thread_name\":\"Old Name\"}\n{\"id\":%q,\"thread_name\":\"Explicit Index Title\"}\n", idMain, idMain)), 0o600)
	dbPath := filepath.Join(tmp, "state_5.sqlite")
	execSQLite(t, dbPath, `PRAGMA journal_mode = WAL;
		CREATE TABLE threads (id TEXT PRIMARY KEY, name TEXT, title TEXT NOT NULL DEFAULT '', first_user_message TEXT NOT NULL DEFAULT '', agent_nickname TEXT, agent_role TEXT, thread_source TEXT, source TEXT NOT NULL DEFAULT '');
		INSERT INTO threads VALUES
			('`+idMain+`', 'DB Name', 'DB Title', 'First', NULL, NULL, 'user', 'cli'),
			('`+idSub+`', NULL, 'Investigate perf', 'Investigate perf', 'Turing', 'explorer', 'subagent', '{"subagent":{"thread_spawn":{}}}'),
			('`+idDBSub+`', NULL, '', 'Child task prompt', 'Ada', 'worker', '', '{"subagent":{}}');`)

	a := New()
	defer a.Close()
	root, err := security.OpenExternalSource(sessions)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()

	p1, err := a.WalkPage(root, sessions, "", 1, adapter.WalkBudget{MaxEntries: 100})
	if err != nil || len(p1.Entries) != 1 || p1.Exhausted || strings.HasSuffix(p1.NextCursor, "/") {
		t.Fatalf("page1 = (%+v, %v)", p1, err)
	}
	p2, err := a.WalkPage(root, sessions, p1.NextCursor, 1, adapter.WalkBudget{MaxEntries: 100})
	if err != nil || len(p2.Entries) != 1 || p2.Exhausted || p2.NextCursor != "2026/10/18/" {
		t.Fatalf("page2 = (%+v, %v)", p2, err)
	}
	p3, err := a.WalkPage(root, sessions, p2.NextCursor, 2, adapter.WalkBudget{MaxEntries: 100})
	if err != nil || len(p3.Entries) != 1 || !p3.Exhausted {
		t.Fatalf("page3 = (%+v, %v)", p3, err)
	}

	var cands []adapter.SessionCandidate
	for _, e := range append(append(p1.Entries, p2.Entries...), p3.Entries...) {
		c, err := a.ReadHeader(root, sessions, e.RelPath, e.FileID)
		if err != nil {
			t.Fatalf("ReadHeader(%q): %v", e.RelPath, err)
		}
		cands = append(cands, c)
	}
	if cands[2].IsSubagent {
		t.Fatal("expected idDBSub header alone not to be subagent")
	}
	a.EnrichBatch(context.Background(), sessions, cands)
	if cands[0].Title != "Explicit Index Title" || cands[0].IsSubagent || cands[0].GitCommitHash != "abc123" ||
		cands[1].Title != "Turing (explorer) · Investigate perf" || !cands[1].IsSubagent ||
		cands[2].Title != "Ada (worker) · Child task prompt" || !cands[2].IsSubagent {
		t.Fatalf("enriched candidates mismatch: %+v", cands)
	}

	execSQLite(t, dbPath, `UPDATE threads SET title = 'Updated Perf Title' WHERE id = '`+idSub+`'`)
	a.EnrichBatch(context.Background(), sessions, cands)
	if cands[1].Title != "Turing (explorer) · Updated Perf Title" {
		t.Fatalf("WAL/SHM stamp refresh failed: got %q", cands[1].Title)
	}
}

func TestEnrichStateDBDynamicColumnsAndSafetyGuards(t *testing.T) {
	t.Parallel()
	tmp := t.TempDir()
	_ = os.Chmod(tmp, 0o700)
	sessions := filepath.Join(tmp, "sessions")
	_ = os.MkdirAll(sessions, 0o700)
	id := "019d0000-0000-7000-8000-0000000000c1"
	dbPath := filepath.Join(tmp, "state_5.sqlite")
	execSQLite(t, dbPath, `CREATE TABLE threads (id TEXT PRIMARY KEY, title TEXT); INSERT INTO threads VALUES ('`+id+`', 'Minimal Schema Title');`)

	big := make([]byte, MaxSessionIndexBytes+16)
	for i := range big {
		big[i] = ' '
	}
	_ = os.WriteFile(filepath.Join(tmp, "session_index.jsonl"), big, 0o600)

	a := New()
	defer a.Close()
	if got, ok := a.fetchThreadTitles(context.Background(), sessions, []string{id})[id]; !ok || got.Title != "Minimal Schema Title" || got.IsSubagent {
		t.Fatalf("dynamic-column lookup = (%+v, %v)", got, ok)
	}

	target := filepath.Join(tmp, "real_index.jsonl")
	_ = os.WriteFile(target, []byte(`{"id":"`+id+`","thread_name":"Symlink Title"}`+"\n"), 0o600)
	_ = os.Remove(filepath.Join(tmp, "session_index.jsonl"))
	_ = os.Symlink(target, filepath.Join(tmp, "session_index.jsonl"))
	if titles := a.fetchThreadTitles(context.Background(), sessions, []string{id}); titles[id].Title != "Minimal Schema Title" {
		t.Fatalf("symlinked session_index.jsonl trusted: %q", titles[id].Title)
	}

	var sb strings.Builder
	cands := make([]adapter.SessionCandidate, 205)
	for i := range 205 {
		tid := fmt.Sprintf("019d0000-0000-7000-8000-%012x", i+1)
		cands[i] = adapter.SessionCandidate{SessionID: tid}
		fmt.Fprintf(&sb, "INSERT OR REPLACE INTO threads VALUES ('%s', 'Batch %d api_key=supersecret12345');\n", tid, i)
	}
	execSQLite(t, dbPath, sb.String())
	a.EnrichBatch(context.Background(), sessions, cands)
	if !strings.Contains(cands[204].Title, "[REDACTED]") || strings.Contains(cands[204].Title, "supersecret12345") {
		t.Fatalf("205th title not redacted: %q", cands[204].Title)
	}
}
