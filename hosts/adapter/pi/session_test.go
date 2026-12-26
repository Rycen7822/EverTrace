package pi_test

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"

	"evertrace/core/model"
	"evertrace/core/security"
	"evertrace/hosts/adapter"
	"evertrace/hosts/adapter/pi"
)

func mkdirMode0700(t *testing.T, path string) {
	t.Helper()
	if err := os.MkdirAll(path, 0o700); err != nil {
		t.Fatalf("mkdir %s: %v", path, err)
	}
	if err := os.Chmod(path, 0o700); err != nil {
		t.Fatalf("chmod %s: %v", path, err)
	}
}

func writeFile0600(t *testing.T, path string, data []byte) {
	t.Helper()
	mkdirMode0700(t, filepath.Dir(path))
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatalf("write %s: %v", path, err)
	}
	_ = os.Chmod(path, 0o600)
}

func makePrivateTempDir(t *testing.T) string {
	t.Helper()
	dir, err := os.MkdirTemp("", "et-pi-test-*")
	if err != nil {
		t.Fatalf("mkdirtemp: %v", err)
	}
	if err := os.Chmod(dir, 0o700); err != nil {
		_ = os.RemoveAll(dir)
		t.Fatalf("chmod temp dir: %v", err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	return dir
}

func openExtRoot(t *testing.T, path string) *security.ConfinedRoot {
	t.Helper()
	root, err := security.OpenExternalSource(path)
	if err != nil {
		t.Fatalf("OpenExternalSource(%s): %v", path, err)
	}
	t.Cleanup(func() { root.Close() })
	return root
}

func TestParseSessionPathAndCanonicalizeStandardAndFlat(t *testing.T) {
	a := pi.New()
	id := "019d0000-0000-7000-8000-0000000000a1"

	for _, tc := range []struct{ abs, root, rel string }{
		{"/home/u/.pi/agent/sessions/--home-u-proj--/2026-10-18T12-34-56-789Z_" + id + ".jsonl", "/home/u/.pi/agent/sessions", "--home-u-proj--/2026-10-18T12-34-56-789Z_" + id + ".jsonl"},
		{"/home/u/custom/pi-sessions/2026-10-18T12-34-56-789Z_" + id + ".jsonl", "/home/u/custom/pi-sessions", "2026-10-18T12-34-56-789Z_" + id + ".jsonl"},
	} {
		loc, err := a.CanonicalizeTranscript(tc.abs)
		if err != nil || loc.RootDir != tc.root || loc.RelPath != tc.rel || loc.WitnessRelPath != tc.rel || loc.SessionID != id {
			t.Fatalf("CanonicalizeTranscript(%s) = (%+v, %v)", tc.abs, loc, err)
		}
	}

	for _, good := range []string{
		"/home/u/.pi/agent/sessions/--proj--/2026-02-28T00-00-00-000Z_custom_id.v1-2.jsonl",
		"/home/u/.pi/agent/sessions/--proj--/2024-02-29T23-59-59-999Z_leap-ok.jsonl",
	} {
		if _, _, err := pi.ParseSessionPath(good); err != nil {
			t.Fatalf("expected valid path %s, got %v", good, err)
		}
	}
	for _, bad := range []string{
		"relative/sessions/--proj--/2026-10-18T12-34-56-789Z_a1.jsonl",
		"/2026-10-18T12-34-56-789Z_a1.jsonl",
		"/home/u/.pi/agent/sessions/--proj--/../2026-10-18T12-34-56-789Z_a1.jsonl",
		"/home/u/.pi/agent/sessions/./--proj--/2026-10-18T12-34-56-789Z_a1.jsonl",
		"/home/u/.pi/agent/sessions/----/2026-10-18T12-34-56-789Z_a1.jsonl",
		"/home/u/.pi/agent/sessions/--proj--/2026-02-29T00-00-00-000Z_a1.jsonl",
		"/home/u/.pi/agent/sessions/--proj--/2026-10-18T12-34-56-789Z_-bad.jsonl",
		"/home/u/.pi/agent/sessions/--proj--/2026-10-18T12-34-56-789Z_bad..jsonl",
		"/home/u/.pi/agent/sessions/--proj--/2026-10-18T12-34-56-789Z_bad$id.jsonl",
		"/home/u/.pi/agent/sessions/--proj--/2026-10-18T12-34-56-789Z_" + strings.Repeat("a", 129) + ".jsonl",
		"/home/u/.pi/agent/sessions/--proj--/2026-10-18T12-34-56-789Z_a1.jsonl/",
	} {
		if _, _, err := pi.ParseSessionPath(bad); err == nil {
			t.Errorf("expected rejection for %s", bad)
		}
	}
}

func TestParseSessionHeaderV1ToV3AndRejections(t *testing.T) {
	id := "019d0000-0000-7000-8000-0000000000b2"
	name := fmt.Sprintf("2026-10-18T12-34-56-789Z_%s.jsonl", id)

	v1Raw := fmt.Sprintf(`{"type":"session","id":%q,"timestamp":"2026-10-18T12:34:56.789Z","cwd":"/workspace/project"}`, id)
	if v1, err := pi.ParseSessionHeader(name, []byte(v1Raw)); err != nil || v1.Version != nil || v1.ParentSession != nil {
		t.Fatalf("v1 header = (%+v, %v)", v1, err)
	}
	v2Raw := fmt.Sprintf(`{"type":"session","version":2,"id":%q,"timestamp":"2026-10-18T12:34:56.789Z","cwd":"/workspace/project"}`, id)
	if v2, err := pi.ParseSessionHeader(name, []byte(v2Raw)); err != nil || v2.Version == nil || *v2.Version != 2 {
		t.Fatalf("v2 header = (%+v, %v)", v2, err)
	}
	v3Raw := fmt.Sprintf(`{"type":"session","version":3,"id":%q,"timestamp":"2026-10-18T12:34:56.789Z","cwd":"/workspace/project","parentSession":"/home/u/.pi/agent/sessions/--proj--/parent.jsonl","futureField":true}`, id)
	if v3, err := pi.ParseSessionHeader(name, []byte(v3Raw)); err != nil || v3.Version == nil || *v3.Version != 3 ||
		v3.ParentSession == nil || *v3.ParentSession != "/home/u/.pi/agent/sessions/--proj--/parent.jsonl" {
		t.Fatalf("v3 header = (%+v, %v)", v3, err)
	}

	for _, tc := range []struct {
		label string
		raw   []byte
	}{
		{"version0", []byte(fmt.Sprintf(`{"type":"session","version":0,"id":%q,"timestamp":"2026-10-18T12:34:56.789Z","cwd":"/workspace"}`, id))},
		{"version4", []byte(fmt.Sprintf(`{"type":"session","version":4,"id":%q,"timestamp":"2026-10-18T12:34:56.789Z","cwd":"/workspace"}`, id))},
		{"wrong_type", []byte(fmt.Sprintf(`{"type":"message","version":3,"id":%q,"timestamp":"2026-10-18T12:34:56.789Z","cwd":"/workspace"}`, id))},
		{"id_mismatch", []byte(`{"type":"session","version":3,"id":"019d0000-0000-7000-8000-0000000000c3","timestamp":"2026-10-18T12:34:56.789Z","cwd":"/workspace"}`)},
		{"relative_cwd", []byte(fmt.Sprintf(`{"type":"session","version":3,"id":%q,"timestamp":"2026-10-18T12:34:56.789Z","cwd":"relative/path"}`, id))},
		{"traversal_parent", []byte(fmt.Sprintf(`{"type":"session","version":3,"id":%q,"timestamp":"2026-10-18T12:34:56.789Z","cwd":"/workspace","parentSession":"/home/u/../escape.jsonl"}`, id))},
		{"empty_parent", []byte(fmt.Sprintf(`{"type":"session","version":3,"id":%q,"timestamp":"2026-10-18T12:34:56.789Z","cwd":"/workspace","parentSession":""}`, id))},
		{"invalid_utf8", append([]byte(v1Raw[:10]), 0xff, 0xfe)},
		{"oversize", bytes.Repeat([]byte(" "), pi.MaxRecordBytes+1)},
	} {
		if _, err := pi.ParseSessionHeader(name, tc.raw); err == nil {
			t.Errorf("expected error for %s", tc.label)
		}
	}
}

func TestBindingSameDirForkVsCrossDirSubagent(t *testing.T) {
	parent := "/home/tester/.pi/agent/sessions/--home-tester-proj--/2026-12-10T00-00-00-000Z_parent.jsonl"
	for _, tc := range []struct {
		root, rel, par string
		want           bool
	}{
		{"/home/tester/.pi/agent/subagent/agents/pi_1/sessions", "2026-12-10T01-00-00-000Z_child.jsonl", parent, true},
		{"/home/tester/.pi/agent/sessions", "--home-tester-proj--/2026-12-10T01-00-00-000Z_fork.jsonl", parent, false},
		{"/home/tester/.pi/agent/sessions", "--home-tester-other--/2026-12-10T01-00-00-000Z_child.jsonl", parent, true},
		{"/home/tester/.pi/agent/subagent/agents/pi_1/sessions", "2026-12-10T01-00-00-000Z_standalone.jsonl", "", false},
	} {
		if got := pi.ParentSessionIsSubagent(tc.root, tc.rel, tc.par); got != tc.want {
			t.Fatalf("ParentSessionIsSubagent(%s, %s) = %v, want %v", tc.root, tc.rel, got, tc.want)
		}
	}

	tmp := makePrivateTempDir(t)
	sessionsRoot := filepath.Join(tmp, "sessions")
	subagentRoot := filepath.Join(tmp, "subagent", "agents", "pi_1", "sessions")
	parentFile := filepath.Join(sessionsRoot, "--proj--", "2026-12-10T00-00-00-000Z_parent1.jsonl")
	forkRel, childRel := "--proj--/2026-12-10T01-00-00-000Z_fork1.jsonl", "2026-12-10T01-00-00-000Z_child1.jsonl"

	writeFile0600(t, parentFile, []byte(`{"type":"session","version":3,"id":"parent1","timestamp":"2026-12-10T00:00:00.000Z","cwd":"/work/proj"}`+"\n"))
	writeFile0600(t, filepath.Join(sessionsRoot, forkRel), []byte(fmt.Sprintf(
		`{"type":"session","version":3,"id":"fork1","timestamp":"2026-12-10T01:00:00.000Z","cwd":"/work/proj","parentSession":%q}`+"\n"+
			`{"type":"message","id":"m1","message":{"role":"user","content":"Continue refactoring"}}`+"\n", parentFile)))
	writeFile0600(t, filepath.Join(subagentRoot, childRel), []byte(fmt.Sprintf(
		`{"type":"session","version":3,"id":"child1","timestamp":"2026-12-10T01:00:00.000Z","cwd":"/work/proj","parentSession":%q}`+"\n"+
			`{"type":"message","id":"m1","message":{"role":"user","content":"Subagent task"}}`+"\n", parentFile)))

	a := pi.New()
	stdRoot, subRoot := openExtRoot(t, sessionsRoot), openExtRoot(t, subagentRoot)
	forkID, err := stdRoot.ProbeRegularFile(t.Context(), forkRel)
	if err != nil || forkID == nil {
		t.Fatalf("probe fork: (%v, %v)", forkID, err)
	}
	if cand, err := a.ReadHeader(stdRoot, sessionsRoot, forkRel, *forkID); err != nil || cand.IsSubagent || !cand.HasParentSession || cand.ParentSession != parentFile || cand.Title != "Continue refactoring" {
		t.Fatalf("fork ReadHeader = (%+v, %v)", cand, err)
	}
	childID, err := subRoot.ProbeRegularFile(t.Context(), childRel)
	if err != nil || childID == nil {
		t.Fatalf("probe child: (%v, %v)", childID, err)
	}
	if cand, err := a.ReadHeader(subRoot, subagentRoot, childRel, *childID); err != nil || !cand.IsSubagent || !cand.HasParentSession {
		t.Fatalf("child ReadHeader = (%+v, %v)", cand, err)
	}
}

func walkAll(t *testing.T, a *pi.Adapter, root *security.ConfinedRoot, rootDir string, limit int) ([]string, bool) {
	t.Helper()
	var got []string
	var sawUnavailable bool
	cursor := ""
	for range 30 {
		page, err := a.WalkPage(root, rootDir, cursor, limit, adapter.WalkBudget{MaxEntries: 100})
		if err != nil {
			t.Fatalf("WalkPage(limit=%d after=%q): %v", limit, cursor, err)
		}
		sawUnavailable = sawUnavailable || page.Unavailable
		for _, e := range page.Entries {
			got = append(got, e.RelPath)
		}
		if page.Exhausted {
			return got, sawUnavailable
		}
		if page.NextCursor == "" || page.NextCursor == cursor {
			t.Fatalf("limit=%d cursor failed to advance: prev=%q next=%q", limit, cursor, page.NextCursor)
		}
		cursor = page.NextCursor
	}
	t.Fatalf("WalkPage did not exhaust in 30 pages")
	return nil, false
}

func TestWalkPageStandardAndFlatWithPaginationAndBlobsSkip(t *testing.T) {
	tmp := makePrivateTempDir(t)
	a := pi.New()

	sessionsRoot := filepath.Join(tmp, "sessions")
	mkdirMode0700(t, filepath.Join(sessionsRoot, "1234-blobs"))
	mkdirMode0700(t, filepath.Join(sessionsRoot, "--alpha--", "abc-blobs"))
	want := []string{
		"--alpha--/2026-10-18T10-00-00-000Z_s1.jsonl",
		"--alpha--/2026-10-18T11-00-00-000Z_s2.jsonl",
		"--beta--/2026-10-18T12-00-00-000Z_s3.jsonl",
	}
	for _, rel := range want {
		writeFile0600(t, filepath.Join(sessionsRoot, rel), []byte("{}\n"))
	}
	writeFile0600(t, filepath.Join(sessionsRoot, "--alpha--", "stray.txt"), []byte("ignore\n"))

	discovered, sawUnavailable := walkAll(t, a, openExtRoot(t, sessionsRoot), sessionsRoot, 2)
	if !sawUnavailable || strings.Join(discovered, ",") != strings.Join(want, ",") {
		t.Fatalf("standard walk got (%v, unavail=%v), want (%v, true)", discovered, sawUnavailable, want)
	}

	flatDir := filepath.Join(tmp, "flat-sessions")
	fl1, fl2 := "2026-10-18T10-00-00-000Z_flat1.jsonl", "2026-10-18T11-00-00-000Z_flat2.jsonl"
	writeFile0600(t, filepath.Join(flatDir, fl1), []byte("{}\n"))
	writeFile0600(t, filepath.Join(flatDir, fl2), []byte("{}\n"))
	page, err := a.WalkPage(openExtRoot(t, flatDir), flatDir, "", 10, adapter.WalkBudget{MaxEntries: 50})
	if err != nil || !page.Exhausted || len(page.Entries) != 2 || page.Entries[0].RelPath != fl1 || page.Entries[1].RelPath != fl2 {
		t.Fatalf("flat WalkPage got (%+v, %v)", page, err)
	}
}

func TestWalkPageSiblingEncodedCwdCursorPagination(t *testing.T) {
	a := pi.New()

	t.Run("trailing_slash_cursor_does_not_skip_dash_sibling", func(t *testing.T) {
		sessionsRoot := filepath.Join(makePrivateTempDir(t), "sessions")
		f1, f2 := "--ws--/2026-10-18T10-00-00-000Z_sib1.jsonl", "--ws---/2026-10-18T10-00-00-000Z_sib2.jsonl"
		writeFile0600(t, filepath.Join(sessionsRoot, f1), []byte("{}\n"))
		writeFile0600(t, filepath.Join(sessionsRoot, f2), []byte("{}\n"))
		root := openExtRoot(t, sessionsRoot)

		p1, err := a.WalkPage(root, sessionsRoot, "", 1, adapter.WalkBudget{MaxEntries: 100})
		if err != nil || p1.Exhausted || p1.NextCursor != "--ws--/" || len(p1.Entries) != 1 || p1.Entries[0].RelPath != f1 {
			t.Fatalf("page 1: %+v err=%v", p1, err)
		}
		p2, err := a.WalkPage(root, sessionsRoot, p1.NextCursor, 1, adapter.WalkBudget{MaxEntries: 100})
		if err != nil || p2.Exhausted || p2.NextCursor != "--ws---/" || len(p2.Entries) != 1 || p2.Entries[0].RelPath != f2 {
			t.Fatalf("page 2: %+v err=%v", p2, err)
		}
		if p3, err := a.WalkPage(root, sessionsRoot, p2.NextCursor, 1, adapter.WalkBudget{MaxEntries: 100}); err != nil || !p3.Exhausted || len(p3.Entries) != 0 {
			t.Fatalf("page 3: %+v err=%v", p3, err)
		}
	})

	t.Run("prefix_siblings_below_slash_and_mid_dir_cursors", func(t *testing.T) {
		sessionsRoot := filepath.Join(makePrivateTempDir(t), "sessions")
		want := []string{
			"--ws--/2026-10-18T10-00-00-000Z_s1.jsonl", "--ws--/2026-10-18T11-00-00-000Z_s2.jsonl",
			"--ws-- sub--/2026-10-18T10-00-00-000Z_s3.jsonl", "--ws---/2026-10-18T10-00-00-000Z_s4.jsonl",
			"--ws---/2026-10-18T11-00-00-000Z_s5.jsonl", "--ws--.sub--/2026-10-18T10-00-00-000Z_s6.jsonl",
			"--ws--.sub--/2026-10-18T11-00-00-000Z_s7.jsonl", "--ws--a--/2026-10-18T10-00-00-000Z_s8.jsonl",
		}
		for _, rel := range want {
			writeFile0600(t, filepath.Join(sessionsRoot, rel), []byte("{}\n"))
		}
		root := openExtRoot(t, sessionsRoot)
		for _, limit := range []int{1, 2, 3, 10} {
			if got, _ := walkAll(t, a, root, sessionsRoot, limit); strings.Join(got, ",") != strings.Join(want, ",") {
				t.Fatalf("limit=%d got %v, want %v", limit, got, want)
			}
		}
		for _, tc := range []struct {
			cursor string
			want   []string
		}{{want[0], want[1:]}, {"--ws--/", want[2:]}} {
			page, err := a.WalkPage(root, sessionsRoot, tc.cursor, 10, adapter.WalkBudget{MaxEntries: 100})
			var got []string
			for _, e := range page.Entries {
				got = append(got, e.RelPath)
			}
			if err != nil || !page.Exhausted || strings.Join(got, ",") != strings.Join(tc.want, ",") {
				t.Fatalf("cursor=%q got (%v, exhausted=%v, err=%v), want %v", tc.cursor, got, page.Exhausted, err, tc.want)
			}
		}
	})

	t.Run("file_cursor_before_trailing_blobs_continues_to_dash_sibling", func(t *testing.T) {
		sessionsRoot := filepath.Join(makePrivateTempDir(t), "sessions")
		f1, f2 := "--ws--/2026-10-18T10-00-00-000Z_s1.jsonl", "--ws---/2026-10-18T10-00-00-000Z_s2.jsonl"
		writeFile0600(t, filepath.Join(sessionsRoot, f1), []byte("{}\n"))
		mkdirMode0700(t, filepath.Join(sessionsRoot, "--ws--", "z-blobs"))
		writeFile0600(t, filepath.Join(sessionsRoot, f2), []byte("{}\n"))
		root := openExtRoot(t, sessionsRoot)

		p1, err := a.WalkPage(root, sessionsRoot, "", 1, adapter.WalkBudget{MaxEntries: 100})
		if err != nil || p1.Exhausted || p1.NextCursor != f1 || len(p1.Entries) != 1 || p1.Entries[0].RelPath != f1 {
			t.Fatalf("page 1: %+v err=%v", p1, err)
		}
		if p2, err := a.WalkPage(root, sessionsRoot, p1.NextCursor, 1, adapter.WalkBudget{MaxEntries: 100}); err != nil || p2.Exhausted || p2.NextCursor != "--ws---/" || len(p2.Entries) != 1 || p2.Entries[0].RelPath != f2 {
			t.Fatalf("page 2: %+v err=%v", p2, err)
		}
	})

	t.Run("top_level_file_below_slash_after_dir_cursor", func(t *testing.T) {
		sessionsRoot := filepath.Join(makePrivateTempDir(t), "sessions")
		flat := "2026-10-18T11-00-00-000Z_flat1.jsonl"
		writeFile0600(t, filepath.Join(sessionsRoot, "--ws--/2026-10-18T10-00-00-000Z_s1.jsonl"), []byte("{}\n"))
		writeFile0600(t, filepath.Join(sessionsRoot, "--ws---stray.txt"), []byte("noise\n"))
		writeFile0600(t, filepath.Join(sessionsRoot, flat), []byte("{}\n"))
		p2, err := a.WalkPage(openExtRoot(t, sessionsRoot), sessionsRoot, "--ws--/", 10, adapter.WalkBudget{MaxEntries: 100})
		if err != nil || !p2.Exhausted || !p2.Unavailable || len(p2.Entries) != 1 || p2.Entries[0].RelPath != flat {
			t.Fatalf("got (%+v, %v), want Unavailable + %q", p2, err, flat)
		}
	})
}

func TestExtractEntryIDAndRecordSourceTimestamp(t *testing.T) {
	if id, ok := pi.ExtractEntryID([]byte(`{"type":"session","version":3,"id":"sess1","timestamp":"2026-10-18T12:34:56.789Z","cwd":"/work"}`)); ok || id != "" {
		t.Fatalf("session header yielded (%q, %v)", id, ok)
	}
	if id, ok := pi.ExtractEntryID([]byte(`{"type":"message","id":"a1b2c3d4","parentId":null}`)); !ok || id != "a1b2c3d4" {
		t.Fatalf("got (%q, %v)", id, ok)
	}
	if id, ok := pi.ExtractEntryID([]byte(`{"type":"message","id":"first","\u0069d":"second"}`)); !ok || id != "second" {
		t.Fatalf("escaped last-wins got (%q, %v)", id, ok)
	}
	for _, bad := range []string{`{"type":"message","id":""}`, `{"type":"message","id":"bad\nid"}`, `{"type":"message","id":"` + strings.Repeat("x", 129) + `"}`, `{"id":"missing_type"}`, `not-json`} {
		if id, ok := pi.ExtractEntryID([]byte(bad)); ok {
			t.Errorf("expected false for %s, got %q", bad, id)
		}
	}
}

func TestClassifyRecordMatrixAndSurfaceSanitization(t *testing.T) {
	a := pi.New()
	for _, tc := range []struct {
		name, line, entryID string
		role                model.ObservationRole
		src                 model.SourceRole
		surf, unsup, gap    bool
		reason              adapter.UnsupportedRecordReason
	}{
		{"session_header", `{"type":"session","id":"s1","timestamp":"2026-12-08T09:00:00Z","cwd":"/w"}`, "", model.ObservationRoleStateProbe, model.SourceRoleHost, false, false, false, ""},
		{"compaction", `{"type":"compaction","id":"c1"}`, "c1", model.ObservationRoleStateProbe, model.SourceRoleHost, false, false, false, ""},
		{"branch_summary_nonempty", `{"type":"branch_summary","id":"b1","summary":"Merged auth fix"}`, "b1", model.ObservationRoleOther, model.SourceRoleHost, true, false, false, ""},
		{"custom_message_empty", `{"type":"custom_message","id":"cm1","content":"   "}`, "cm1", model.ObservationRoleOther, model.SourceRoleHost, false, false, false, ""},
		{"user_message", `{"type":"message","id":"u1","message":{"role":"user","content":[{"type":"text","text":"Fix bug"}]}}`, "u1", model.ObservationRoleMessage, model.SourceRoleUser, true, false, false, ""},
		{"assistant_text_shuffled", `{"message":{"content":[{"text":"Done!","type":"text"},{"type":"toolCall","name":"bash"}],"role":"assistant"},"id":"a1","type":"message"}`, "a1", model.ObservationRoleMessage, model.SourceRoleAssistant, true, false, false, ""},
		{"assistant_toolcall_intent", `{"type":"message","id":"a2","message":{"role":"assistant","content":[{"type":"text","text":"  "},{"type":"toolCall","name":"bash"}]}}`, "a2", model.ObservationRoleIntent, model.SourceRoleAssistant, true, false, false, ""},
		{"assistant_thinking_only", `{"type":"message","id":"a3","message":{"role":"assistant","content":[{"type":"thinking","thinking":"hmm"}]}}`, "a3", model.ObservationRoleOther, model.SourceRoleAssistant, false, true, false, adapter.UnsupportedReasoning},
		{"tool_result", `{"type":"message","id":"t1","message":{"role":"toolResult","content":"ok"}}`, "t1", model.ObservationRoleResult, model.SourceRoleTool, true, false, false, ""},
		{"bash_execution_included", `{"type":"message","id":"be1","message":{"role":"bashExecution","excludeFromContext":false}}`, "be1", model.ObservationRoleResult, model.SourceRoleTool, true, false, false, ""},
		{"bash_execution_excluded", `{"type":"message","id":"be2","message":{"role":"bashExecution","excludeFromContext":true}}`, "be2", model.ObservationRoleResult, model.SourceRoleTool, false, false, false, ""},
		{"unknown_type", `{"type":"future_record_v9","id":"f1"}`, "f1", model.ObservationRoleOther, model.SourceRoleImported, false, true, false, adapter.UnsupportedUnknownRecordType},
		{"corrupt_json_gap", `{"type":"message","broken":`, "", model.ObservationRoleOther, model.SourceRoleImported, false, true, true, adapter.UnsupportedCorruptJSON},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := a.ClassifyRecord([]byte(tc.line))
			if err != nil || got.Role != tc.role || got.SourceRole != tc.src || got.SurfaceEligible != tc.surf ||
				got.Unsupported != tc.unsup || got.UnsupportedReason != tc.reason || got.CorruptGap != tc.gap || got.EntryID != tc.entryID {
				t.Fatalf("got (%+v, %v)", got, err)
			}
		})
	}

	if _, err := a.ClassifyRecord([]byte(`{"id":"no-type"}`)); !errors.Is(err, pi.ErrUnsupported) {
		t.Fatalf("missing type got %v, want ErrUnsupported", err)
	}
	raw := []byte(`{"type":"message","message":{"role":"assistant","thinkingSignature":"sig","content":[{"type":"thinking","thinking":"secret"},{"data":"AAAA","type":"image","mimeType":"image/png"},{"type":"text","text":"visible"}]}}`)
	if surf, changed := a.SanitizeForSurface(raw, model.MaxEvidenceSurfaceBytes); !changed || surf == nil ||
		bytes.Contains(surf, []byte("thinking")) || bytes.Contains(surf, []byte("AAAA")) || !bytes.Contains(surf, []byte("visible")) {
		t.Fatalf("SanitizeForSurface = (%v, %s)", changed, surf)
	}
	big := []byte(fmt.Sprintf(`{"type":"message","message":{"role":"assistant","content":[{"type":"text","text":%q}]}}`, strings.Repeat("x", 20*1024)))
	if drop, _ := a.SanitizeForSurface(big, model.MaxEvidenceSurfaceBytes); drop != nil {
		t.Fatalf("expected nil surface for >16 KiB Pi record, got %d bytes", len(drop))
	}
}

func TestBoundedTitleScanOn1GiBSparsePiJSONL(t *testing.T) {
	chunk := strings.Join([]string{
		`truncated-leading-fragment"}`, `{"type":"model_change","id":"m1"}`,
		`{"type":"message","message":{"role":"assistant","content":"ignored"}}`,
		`{"type":"message","message":{"role":"user","content":[{"type":"input_text","text":"First prompt"}]}}`,
		`{"type":"session_info","name":"Renamed Session"}`, `{"type":"truncated-tail`,
	}, "\n")
	if infoName, userText := pi.ParseTitleFromJSONLChunk([]byte(chunk)); infoName != "Renamed Session" || userText != "First prompt" {
		t.Fatalf("chunk title got (%q, %q)", infoName, userText)
	}

	sessionsRoot := filepath.Join(makePrivateTempDir(t), "sessions")
	mkdirMode0700(t, filepath.Join(sessionsRoot, "--huge-proj--"))
	rel := "--huge-proj--/2026-12-10T02-00-00-000Z_huge1gib.jsonl"
	f, err := os.OpenFile(filepath.Join(sessionsRoot, rel), os.O_CREATE|os.O_RDWR|os.O_TRUNC, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = f.WriteString(`{"type":"session","version":3,"id":"huge1gib","timestamp":"2026-12-10T02:00:00.000Z","cwd":"/work/huge-proj"}` + "\n" +
		`{"type":"message","id":"u1","message":{"role":"user","content":"Initial user prompt"}}` + "\n")
	const oneGiB int64 = 1 << 30
	if _, err := f.Seek(oneGiB, 0); err != nil {
		_ = f.Close()
		t.Fatal(err)
	}
	_, _ = f.WriteString("\n" + `{"type":"session_info","id":"si9","name":"Late Rename After 1 GiB api_key=SECRET12345678"}` + "\n")
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}

	root := openExtRoot(t, sessionsRoot)
	id, err := root.ProbeRegularFile(t.Context(), rel)
	if err != nil || id == nil || id.Size <= oneGiB {
		t.Fatalf("ProbeRegularFile = (%+v, %v)", id, err)
	}

	var beforeMem, afterMem runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&beforeMem)
	cand, err := pi.New().ReadHeader(root, sessionsRoot, rel, *id)
	runtime.ReadMemStats(&afterMem)
	if err != nil || afterMem.TotalAlloc-beforeMem.TotalAlloc > 8*1024*1024 ||
		cand.Title != "Late Rename After 1 GiB api_key=[REDACTED]" ||
		cand.SessionID != "huge1gib" || cand.SourceInstanceID != "session-pi:huge1gib" || cand.IsSubagent {
		t.Fatalf("1 GiB ReadHeader = (%+v, alloc=%d, err=%v)", cand, afterMem.TotalAlloc-beforeMem.TotalAlloc, err)
	}
}

func TestConcurrentSessionOperationsRace(t *testing.T) {
	sessionsRoot := filepath.Join(makePrivateTempDir(t), "sessions")
	rel := "--race--/2026-12-10T03-00-00-000Z_race1.jsonl"
	writeFile0600(t, filepath.Join(sessionsRoot, rel), []byte(
		`{"type":"session","version":3,"id":"race1","timestamp":"2026-12-10T03:00:00.000Z","cwd":"/work/race"}`+"\n"+
			`{"type":"message","id":"m1","message":{"role":"user","content":"Concurrent test"}}`+"\n",
	))
	root := openExtRoot(t, sessionsRoot)
	id, err := root.ProbeRegularFile(t.Context(), rel)
	if err != nil || id == nil {
		t.Fatal(err)
	}
	a := pi.New()
	sampleLine := []byte(`{"type":"message","id":"e42","timestamp":"2026-12-10T03:00:01.000Z","message":{"role":"assistant","content":[{"type":"text","text":"hello"}]}}`)

	var wg sync.WaitGroup
	for range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for range 25 {
				if cand, err := a.ReadHeader(root, sessionsRoot, rel, *id); err != nil || cand.Title != "Concurrent test" {
					t.Errorf("ReadHeader concurrent: %+v %v", cand, err)
					return
				}
				if rec, err := a.ClassifyRecord(sampleLine); err != nil || rec.EntryID != "e42" || rec.Role != model.ObservationRoleMessage {
					t.Errorf("ClassifyRecord concurrent: %+v %v", rec, err)
					return
				}
				if eid, ok := a.ExtractEntryID(sampleLine); !ok || eid != "e42" {
					t.Errorf("ExtractEntryID concurrent: %q %v", eid, ok)
					return
				}
			}
		}()
	}
	wg.Wait()
}

func BenchmarkReadHeaderLargePiJSONL(b *testing.B) {
	dir, err := os.MkdirTemp("", "et-pi-bench-*")
	if err != nil {
		b.Fatal(err)
	}
	defer os.RemoveAll(dir)
	_ = os.Chmod(dir, 0o700)
	sessionsRoot := filepath.Join(dir, "sessions")
	projDir := filepath.Join(sessionsRoot, "--bench--")
	if err := os.MkdirAll(projDir, 0o700); err != nil {
		b.Fatal(err)
	}
	_ = os.Chmod(sessionsRoot, 0o700)
	_ = os.Chmod(projDir, 0o700)

	rel := "--bench--/2026-12-10T04-00-00-000Z_bench64m.jsonl"
	f, err := os.OpenFile(filepath.Join(sessionsRoot, rel), os.O_CREATE|os.O_RDWR|os.O_TRUNC, 0o600)
	if err != nil {
		b.Fatal(err)
	}
	_, _ = f.WriteString(`{"type":"session","version":3,"id":"bench64m","timestamp":"2026-12-10T04:00:00.000Z","cwd":"/work/bench"}` + "\n" +
		`{"type":"message","id":"m0","message":{"role":"user","content":"Benchmark prompt"}}` + "\n")
	filler := `{"type":"message","id":"pad","message":{"role":"assistant","content":[{"type":"text","text":"` + strings.Repeat("a", 4000) + `"}]}}` + "\n"
	for written := 0; written < 64*1024*1024; written += len(filler) {
		if _, err := f.WriteString(filler); err != nil {
			_ = f.Close()
			b.Fatal(err)
		}
	}
	_, _ = f.WriteString(`{"type":"session_info","id":"tail1","name":"Bench Final Title"}` + "\n")
	if err := f.Close(); err != nil {
		b.Fatal(err)
	}

	root, err := security.OpenExternalSource(sessionsRoot)
	if err != nil {
		b.Fatal(err)
	}
	defer root.Close()
	id, err := root.ProbeRegularFile(b.Context(), rel)
	if err != nil || id == nil {
		b.Fatalf("probe: %v %v", id, err)
	}
	a := pi.New()
	b.ReportAllocs()
	b.ResetTimer()
	for b.Loop() {
		if cand, err := a.ReadHeader(root, sessionsRoot, rel, *id); err != nil || cand.Title != "Bench Final Title" {
			b.Fatalf("ReadHeader = (%+v, %v)", cand, err)
		}
	}
}

func BenchmarkClassifyAndExtractStreaming(b *testing.B) {
	payload, _ := json.Marshal(map[string]any{
		"type": "message", "id": "entry-019d", "timestamp": "2026-12-10T04:00:01.250Z",
		"message": map[string]any{
			"role": "assistant",
			"content": []map[string]any{
				{"type": "thinking", "thinking": strings.Repeat("reasoning ", 400)},
				{"type": "text", "text": "Implemented bounded streaming Pi adapter."},
				{"type": "toolCall", "name": "bash", "arguments": map[string]any{"command": "go test ./..."}},
			},
		},
	})
	a := pi.New()
	b.SetBytes(int64(len(payload)))
	b.ReportAllocs()
	b.ResetTimer()
	for b.Loop() {
		if rec, err := a.ClassifyRecord(payload); err != nil || rec.EntryID != "entry-019d" {
			b.Fatalf("classify: %+v %v", rec, err)
		}
		if eid, ok := a.ExtractEntryID(payload); !ok || eid != "entry-019d" {
			b.Fatalf("extract: %q %v", eid, ok)
		}
	}
}
