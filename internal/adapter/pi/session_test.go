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

	"evertrace/internal/adapter"
	"evertrace/internal/adapter/pi"
	"evertrace/internal/model"
	"evertrace/internal/security"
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
	if err := os.Chmod(path, 0o600); err != nil {
		t.Fatalf("chmod %s: %v", path, err)
	}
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

func TestParseSessionPathAndCanonicalizeStandardAndFlat(t *testing.T) {
	a := pi.New()
	id := "019d0000-0000-7000-8000-0000000000a1"

	stdPath := fmt.Sprintf("/home/u/.pi/agent/sessions/--home-u-proj--/2026-10-18T12-34-56-789Z_%s.jsonl", id)
	loc, err := a.CanonicalizeTranscript(stdPath)
	if err != nil {
		t.Fatalf("CanonicalizeTranscript standard: %v", err)
	}
	wantRel := fmt.Sprintf("--home-u-proj--/2026-10-18T12-34-56-789Z_%s.jsonl", id)
	if loc.RootDir != "/home/u/.pi/agent/sessions" || loc.RelPath != wantRel || loc.WitnessRelPath != wantRel || loc.SessionID != id {
		t.Fatalf("unexpected standard locator: %+v", loc)
	}

	flatPath := fmt.Sprintf("/home/u/custom/pi-sessions/2026-10-18T12-34-56-789Z_%s.jsonl", id)
	flatLoc, err := a.CanonicalizeTranscript(flatPath)
	if err != nil {
		t.Fatalf("CanonicalizeTranscript flat: %v", err)
	}
	wantFlatRel := fmt.Sprintf("2026-10-18T12-34-56-789Z_%s.jsonl", id)
	if flatLoc.RootDir != "/home/u/custom/pi-sessions" || flatLoc.RelPath != wantFlatRel || flatLoc.SessionID != id {
		t.Fatalf("unexpected flat locator: %+v", flatLoc)
	}

	// Custom ID charset and valid leap-year date (2024-02-29).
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

	// v1 (omitted version -> defaults to 1).
	v1Raw := fmt.Sprintf(`{"type":"session","id":%q,"timestamp":"2026-10-18T12:34:56.789Z","cwd":"/workspace/project"}`, id)
	v1, err := pi.ParseSessionHeader(name, []byte(v1Raw))
	if err != nil {
		t.Fatalf("v1 header failed: %v", err)
	}
	if v1.EffectiveVersion() != 1 || v1.ParentSession != nil {
		t.Fatalf("unexpected v1 header: %+v", v1)
	}

	// v2 header.
	v2Raw := fmt.Sprintf(`{"type":"session","version":2,"id":%q,"timestamp":"2026-10-18T12:34:56.789Z","cwd":"/workspace/project"}`, id)
	v2, err := pi.ParseSessionHeader(name, []byte(v2Raw))
	if err != nil || v2.EffectiveVersion() != 2 {
		t.Fatalf("v2 header failed: %+v err=%v", v2, err)
	}

	// v3 header with parentSession and unknown forward-compatible field.
	v3Raw := fmt.Sprintf(`{"type":"session","version":3,"id":%q,"timestamp":"2026-10-18T12:34:56.789Z","cwd":"/workspace/project","parentSession":"/home/u/.pi/agent/sessions/--proj--/parent.jsonl","futureField":true}`, id)
	v3, err := pi.ParseSessionHeader(name, []byte(v3Raw))
	if err != nil || v3.EffectiveVersion() != 3 || v3.ParentSession == nil || *v3.ParentSession != "/home/u/.pi/agent/sessions/--proj--/parent.jsonl" {
		t.Fatalf("v3 header failed: %+v err=%v", v3, err)
	}

	badHeaders := []struct {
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
	}
	for _, tc := range badHeaders {
		if _, err := pi.ParseSessionHeader(name, tc.raw); err == nil {
			t.Errorf("expected error for %s", tc.label)
		}
	}
}

func TestBindingDecisionD3SameDirForkVsCrossDirSubagent(t *testing.T) {
	parent := "/home/tester/.pi/agent/sessions/--home-tester-proj--/2026-12-10T00-00-00-000Z_parent.jsonl"

	// Cross-dir parentSession -> subagent (is_subagent = true).
	if !pi.ParentSessionIsSubagent(
		"/home/tester/.pi/agent/subagent/agents/pi_1/sessions",
		"2026-12-10T01-00-00-000Z_child.jsonl",
		parent,
	) {
		t.Fatal("cross-dir parentSession MUST be classified as subagent")
	}

	// Same-dir parentSession -> user /fork (is_subagent = false).
	if pi.ParentSessionIsSubagent(
		"/home/tester/.pi/agent/sessions",
		"--home-tester-proj--/2026-12-10T01-00-00-000Z_fork.jsonl",
		parent,
	) {
		t.Fatal("same-dir parentSession (/fork) MUST NOT be classified as subagent")
	}

	// Different encoded cwd dir under same sessions root -> cross-dir subagent.
	if !pi.ParentSessionIsSubagent(
		"/home/tester/.pi/agent/sessions",
		"--home-tester-other--/2026-12-10T01-00-00-000Z_child.jsonl",
		parent,
	) {
		t.Fatal("different --encoded_cwd-- dir MUST be classified as subagent")
	}

	// Standalone without parentSession -> not subagent.
	if pi.ParentSessionIsSubagent(
		"/home/tester/.pi/agent/subagent/agents/pi_1/sessions",
		"2026-12-10T01-00-00-000Z_standalone.jsonl",
		"",
	) {
		t.Fatal("standalone session without parentSession must not be subagent")
	}

	// End-to-end ReadHeader verification for both /fork and cross-dir subagent.
	tmp := makePrivateTempDir(t)
	sessionsRoot := filepath.Join(tmp, "sessions")
	projDir := filepath.Join(sessionsRoot, "--proj--")
	subagentRoot := filepath.Join(tmp, "subagent", "agents", "pi_1", "sessions")
	mkdirMode0700(t, projDir)
	mkdirMode0700(t, subagentRoot)

	parentFile := filepath.Join(projDir, "2026-12-10T00-00-00-000Z_parent1.jsonl")
	forkRel := "--proj--/2026-12-10T01-00-00-000Z_fork1.jsonl"
	forkFile := filepath.Join(sessionsRoot, forkRel)
	childRel := "2026-12-10T01-00-00-000Z_child1.jsonl"
	childFile := filepath.Join(subagentRoot, childRel)

	writeFile0600(t, parentFile, []byte(
		`{"type":"session","version":3,"id":"parent1","timestamp":"2026-12-10T00:00:00.000Z","cwd":"/work/proj"}`+"\n",
	))
	writeFile0600(t, forkFile, []byte(fmt.Sprintf(
		`{"type":"session","version":3,"id":"fork1","timestamp":"2026-12-10T01:00:00.000Z","cwd":"/work/proj","parentSession":%q}`+"\n"+
			`{"type":"message","id":"m1","message":{"role":"user","content":"Continue refactoring"}}`+"\n",
		parentFile,
	)))
	writeFile0600(t, childFile, []byte(fmt.Sprintf(
		`{"type":"session","version":3,"id":"child1","timestamp":"2026-12-10T01:00:00.000Z","cwd":"/work/proj","parentSession":%q}`+"\n"+
			`{"type":"message","id":"m1","message":{"role":"user","content":"Subagent task"}}`+"\n",
		parentFile,
	)))

	a := pi.New()
	stdRoot, err := security.OpenExternalSource(sessionsRoot)
	if err != nil {
		t.Fatalf("OpenExternalSource sessionsRoot: %v", err)
	}
	defer stdRoot.Close()

	forkID, err := stdRoot.ProbeRegularFile(t.Context(), forkRel)
	if err != nil || forkID == nil {
		t.Fatalf("probe fork: %v %v", forkID, err)
	}
	forkCand, err := a.ReadHeader(stdRoot, sessionsRoot, forkRel, *forkID)
	if err != nil {
		t.Fatalf("ReadHeader fork: %v", err)
	}
	if forkCand.IsSubagent {
		t.Fatalf("same-dir /fork got IsSubagent=true, want false: %+v", forkCand)
	}
	if !forkCand.HasParentSession || forkCand.ParentSession != parentFile || forkCand.Title != "Continue refactoring" {
		t.Fatalf("unexpected fork candidate: %+v", forkCand)
	}

	subRoot, err := security.OpenExternalSource(subagentRoot)
	if err != nil {
		t.Fatalf("OpenExternalSource subagentRoot: %v", err)
	}
	defer subRoot.Close()

	childID, err := subRoot.ProbeRegularFile(t.Context(), childRel)
	if err != nil || childID == nil {
		t.Fatalf("probe child: %v %v", childID, err)
	}
	childCand, err := a.ReadHeader(subRoot, subagentRoot, childRel, *childID)
	if err != nil {
		t.Fatalf("ReadHeader child: %v", err)
	}
	if !childCand.IsSubagent || !childCand.HasParentSession {
		t.Fatalf("cross-dir subagent got IsSubagent=%v HasParentSession=%v, want true/true", childCand.IsSubagent, childCand.HasParentSession)
	}
}

func TestWalkPageStandardAndFlatWithPaginationAndBlobsSkip(t *testing.T) {
	tmp := makePrivateTempDir(t)
	a := pi.New()

	// Standard layout with multiple --encoded_cwd-- dirs, *-blobs dirs, and non-session noise file.
	sessionsRoot := filepath.Join(tmp, "sessions")
	mkdirMode0700(t, filepath.Join(sessionsRoot, "1234-blobs"))
	mkdirMode0700(t, filepath.Join(sessionsRoot, "--alpha--", "abc-blobs"))
	mkdirMode0700(t, filepath.Join(sessionsRoot, "--beta--"))

	f1 := "--alpha--/2026-10-18T10-00-00-000Z_s1.jsonl"
	f2 := "--alpha--/2026-10-18T11-00-00-000Z_s2.jsonl"
	f3 := "--beta--/2026-10-18T12-00-00-000Z_s3.jsonl"
	writeFile0600(t, filepath.Join(sessionsRoot, f1), []byte("{}\n"))
	writeFile0600(t, filepath.Join(sessionsRoot, f2), []byte("{}\n"))
	writeFile0600(t, filepath.Join(sessionsRoot, "--alpha--", "stray.txt"), []byte("ignore\n"))
	writeFile0600(t, filepath.Join(sessionsRoot, f3), []byte("{}\n"))

	root, err := security.OpenExternalSource(sessionsRoot)
	if err != nil {
		t.Fatalf("OpenExternalSource: %v", err)
	}
	defer root.Close()

	var discovered []string
	var sawUnavailable bool
	cursor := ""
	for {
		page, err := a.WalkPage(root, sessionsRoot, cursor, 2, adapter.WalkBudget{MaxEntries: 100})
		if err != nil {
			t.Fatalf("WalkPage(after=%q): %v", cursor, err)
		}
		if page.Unavailable {
			sawUnavailable = true
		}
		for _, e := range page.Entries {
			discovered = append(discovered, e.RelPath)
		}
		if page.Exhausted {
			break
		}
		cursor = page.NextCursor
	}
	if !sawUnavailable {
		t.Fatal("expected Unavailable=true for stray.txt")
	}
	want := []string{f1, f2, f3}
	if strings.Join(discovered, ",") != strings.Join(want, ",") {
		t.Fatalf("standard walk got %v, want %v", discovered, want)
	}

	// Flat --session-dir layout.
	flatDir := filepath.Join(tmp, "flat-sessions")
	mkdirMode0700(t, flatDir)
	fl1 := "2026-10-18T10-00-00-000Z_flat1.jsonl"
	fl2 := "2026-10-18T11-00-00-000Z_flat2.jsonl"
	writeFile0600(t, filepath.Join(flatDir, fl1), []byte("{}\n"))
	writeFile0600(t, filepath.Join(flatDir, fl2), []byte("{}\n"))

	flatRoot, err := security.OpenExternalSource(flatDir)
	if err != nil {
		t.Fatalf("OpenExternalSource flat: %v", err)
	}
	defer flatRoot.Close()

	page, err := a.WalkPage(flatRoot, flatDir, "", 10, adapter.WalkBudget{MaxEntries: 50})
	if err != nil || !page.Exhausted || len(page.Entries) != 2 {
		t.Fatalf("flat WalkPage got %+v err=%v", page, err)
	}
	if page.Entries[0].RelPath != fl1 || page.Entries[1].RelPath != fl2 {
		t.Fatalf("flat WalkPage order = %+v", page.Entries)
	}
}

func TestWalkPageSiblingEncodedCwdCursorPagination(t *testing.T) {
	a := pi.New()

	t.Run("trailing_slash_cursor_does_not_skip_dash_sibling", func(t *testing.T) {
		tmp := makePrivateTempDir(t)
		sessionsRoot := filepath.Join(tmp, "sessions")
		f1 := "--ws--/2026-10-18T10-00-00-000Z_sib1.jsonl"
		f2 := "--ws---/2026-10-18T10-00-00-000Z_sib2.jsonl"
		writeFile0600(t, filepath.Join(sessionsRoot, f1), []byte("{}\n"))
		writeFile0600(t, filepath.Join(sessionsRoot, f2), []byte("{}\n"))

		root, err := security.OpenExternalSource(sessionsRoot)
		if err != nil {
			t.Fatalf("OpenExternalSource: %v", err)
		}
		defer root.Close()

		p1, err := a.WalkPage(root, sessionsRoot, "", 1, adapter.WalkBudget{MaxEntries: 100})
		if err != nil {
			t.Fatalf("page 1: %v", err)
		}
		if p1.Exhausted || p1.NextCursor != "--ws--/" || len(p1.Entries) != 1 || p1.Entries[0].RelPath != f1 {
			t.Fatalf("unexpected page 1: %+v", p1)
		}

		p2, err := a.WalkPage(root, sessionsRoot, p1.NextCursor, 1, adapter.WalkBudget{MaxEntries: 100})
		if err != nil {
			t.Fatalf("page 2: %v", err)
		}
		if p2.Exhausted || p2.NextCursor != "--ws---/" || len(p2.Entries) != 1 || p2.Entries[0].RelPath != f2 {
			t.Fatalf("unexpected page 2 (sibling --ws--- skipped?): %+v", p2)
		}

		p3, err := a.WalkPage(root, sessionsRoot, p2.NextCursor, 1, adapter.WalkBudget{MaxEntries: 100})
		if err != nil {
			t.Fatalf("page 3: %v", err)
		}
		if !p3.Exhausted || len(p3.Entries) != 0 {
			t.Fatalf("unexpected page 3: %+v", p3)
		}
	})

	t.Run("prefix_siblings_below_slash_and_mid_dir_cursors", func(t *testing.T) {
		tmp := makePrivateTempDir(t)
		sessionsRoot := filepath.Join(tmp, "sessions")

		// Lexicographical directory order:
		//   "--ws--" < "--ws-- sub--" (' '=32) < "--ws---" ('-'=45) < "--ws--.sub--" ('.'=46) < "--ws--a--" ('a'=97)
		// Note that ' ', '-', and '.' are all ASCII < '/' (47).
		want := []string{
			"--ws--/2026-10-18T10-00-00-000Z_s1.jsonl",
			"--ws--/2026-10-18T11-00-00-000Z_s2.jsonl",
			"--ws-- sub--/2026-10-18T10-00-00-000Z_s3.jsonl",
			"--ws---/2026-10-18T10-00-00-000Z_s4.jsonl",
			"--ws---/2026-10-18T11-00-00-000Z_s5.jsonl",
			"--ws--.sub--/2026-10-18T10-00-00-000Z_s6.jsonl",
			"--ws--.sub--/2026-10-18T11-00-00-000Z_s7.jsonl",
			"--ws--a--/2026-10-18T10-00-00-000Z_s8.jsonl",
		}
		for _, rel := range want {
			writeFile0600(t, filepath.Join(sessionsRoot, rel), []byte("{}\n"))
		}

		root, err := security.OpenExternalSource(sessionsRoot)
		if err != nil {
			t.Fatalf("OpenExternalSource: %v", err)
		}
		defer root.Close()

		for _, limit := range []int{1, 2, 3, 10} {
			var got []string
			cursor := ""
			for pages := 0; pages < 20; pages++ {
				page, err := a.WalkPage(root, sessionsRoot, cursor, limit, adapter.WalkBudget{MaxEntries: 100})
				if err != nil {
					t.Fatalf("limit=%d after=%q: %v", limit, cursor, err)
				}
				for _, e := range page.Entries {
					got = append(got, e.RelPath)
				}
				if page.Exhausted {
					break
				}
				if page.NextCursor == "" || page.NextCursor == cursor {
					t.Fatalf("limit=%d cursor failed to advance: prev=%q next=%q", limit, cursor, page.NextCursor)
				}
				cursor = page.NextCursor
			}
			if strings.Join(got, ",") != strings.Join(want, ",") {
				t.Fatalf("limit=%d got %v, want %v", limit, got, want)
			}
		}

		// Mid-directory cursor inside --ws-- must resume at s2 and continue into all < '/' siblings.
		midPage, err := a.WalkPage(root, sessionsRoot, want[0], 10, adapter.WalkBudget{MaxEntries: 100})
		if err != nil {
			t.Fatalf("mid-dir cursor WalkPage: %v", err)
		}
		var midGot []string
		for _, e := range midPage.Entries {
			midGot = append(midGot, e.RelPath)
		}
		if !midPage.Exhausted || strings.Join(midGot, ",") != strings.Join(want[1:], ",") {
			t.Fatalf("mid-dir cursor got (%v, exhausted=%v), want (%v, true)", midGot, midPage.Exhausted, want[1:])
		}

		// Directory-completion cursor "--ws--/" must skip all of --ws-- and visit all later siblings.
		dirPage, err := a.WalkPage(root, sessionsRoot, "--ws--/", 10, adapter.WalkBudget{MaxEntries: 100})
		if err != nil {
			t.Fatalf("dir cursor WalkPage: %v", err)
		}
		var dirGot []string
		for _, e := range dirPage.Entries {
			dirGot = append(dirGot, e.RelPath)
		}
		if !dirPage.Exhausted || strings.Join(dirGot, ",") != strings.Join(want[2:], ",") {
			t.Fatalf("dir cursor got (%v, exhausted=%v), want (%v, true)", dirGot, dirPage.Exhausted, want[2:])
		}
	})

	t.Run("file_cursor_before_trailing_blobs_continues_to_dash_sibling", func(t *testing.T) {
		tmp := makePrivateTempDir(t)
		sessionsRoot := filepath.Join(tmp, "sessions")
		f1 := "--ws--/2026-10-18T10-00-00-000Z_s1.jsonl"
		f2 := "--ws---/2026-10-18T10-00-00-000Z_s2.jsonl"
		writeFile0600(t, filepath.Join(sessionsRoot, f1), []byte("{}\n"))
		mkdirMode0700(t, filepath.Join(sessionsRoot, "--ws--", "z-blobs"))
		writeFile0600(t, filepath.Join(sessionsRoot, f2), []byte("{}\n"))

		root, err := security.OpenExternalSource(sessionsRoot)
		if err != nil {
			t.Fatalf("OpenExternalSource: %v", err)
		}
		defer root.Close()

		p1, err := a.WalkPage(root, sessionsRoot, "", 1, adapter.WalkBudget{MaxEntries: 100})
		if err != nil {
			t.Fatalf("page 1: %v", err)
		}
		if p1.Exhausted || p1.NextCursor != f1 || len(p1.Entries) != 1 || p1.Entries[0].RelPath != f1 {
			t.Fatalf("unexpected page 1: %+v", p1)
		}

		p2, err := a.WalkPage(root, sessionsRoot, p1.NextCursor, 1, adapter.WalkBudget{MaxEntries: 100})
		if err != nil {
			t.Fatalf("page 2: %v", err)
		}
		if p2.Exhausted || p2.NextCursor != "--ws---/" || len(p2.Entries) != 1 || p2.Entries[0].RelPath != f2 {
			t.Fatalf("unexpected page 2: %+v", p2)
		}
	})

	t.Run("top_level_file_below_slash_after_dir_cursor", func(t *testing.T) {
		tmp := makePrivateTempDir(t)
		sessionsRoot := filepath.Join(tmp, "sessions")
		f1 := "--ws--/2026-10-18T10-00-00-000Z_s1.jsonl"
		flat := "2026-10-18T11-00-00-000Z_flat1.jsonl"
		writeFile0600(t, filepath.Join(sessionsRoot, f1), []byte("{}\n"))
		writeFile0600(t, filepath.Join(sessionsRoot, "--ws---stray.txt"), []byte("noise\n"))
		writeFile0600(t, filepath.Join(sessionsRoot, flat), []byte("{}\n"))

		root, err := security.OpenExternalSource(sessionsRoot)
		if err != nil {
			t.Fatalf("OpenExternalSource: %v", err)
		}
		defer root.Close()

		p2, err := a.WalkPage(root, sessionsRoot, "--ws--/", 10, adapter.WalkBudget{MaxEntries: 100})
		if err != nil {
			t.Fatalf("WalkPage after --ws--/: %v", err)
		}
		if !p2.Exhausted || !p2.Unavailable || len(p2.Entries) != 1 || p2.Entries[0].RelPath != flat {
			t.Fatalf("expected Unavailable=true and flat entry %q, got %+v", flat, p2)
		}
	})
}

func TestExtractEntryIDAndRecordSourceTimestamp(t *testing.T) {
	header := []byte(`{"type":"session","version":3,"id":"sess1","timestamp":"2026-10-18T12:34:56.789Z","cwd":"/work"}`)
	if id, ok := pi.ExtractEntryID(header); ok || id != "" {
		t.Fatalf("session header must not yield entry ID, got (%q, %v)", id, ok)
	}
	if id, ok := pi.ExtractEntryID([]byte(`{"type":"message","id":"a1b2c3d4","parentId":null}`)); !ok || id != "a1b2c3d4" {
		t.Fatalf("expected a1b2c3d4, got (%q, %v)", id, ok)
	}
	// Escaped key + duplicate key last-value-wins.
	if id, ok := pi.ExtractEntryID([]byte(`{"type":"message","id":"first","\u0069d":"second"}`)); !ok || id != "second" {
		t.Fatalf("expected last-wins escaped key 'second', got (%q, %v)", id, ok)
	}
	for _, bad := range [][]byte{
		[]byte(`{"type":"message","id":""}`),
		[]byte(`{"type":"message","id":"bad\nid"}`),
		[]byte(`{"type":"message","id":"` + strings.Repeat("x", 129) + `"}`),
		[]byte(`{"id":"missing_type"}`),
		[]byte(`not-json`),
	} {
		if id, ok := pi.ExtractEntryID(bad); ok {
			t.Errorf("expected false for %s, got %q", bad, id)
		}
	}

	// RecordSourceTimestamp: RFC3339 wins over message.timestamp.
	rfc := []byte(`{"type":"message","id":"m1","timestamp":"2026-12-08T09:00:00.250Z","message":{"role":"assistant","timestamp":1700000000000}}`)
	ts, ok := pi.RecordSourceTimestamp(rfc)
	if !ok || ts.TimestampUs != 1_796_720_400_250_000 {
		t.Fatalf("rfc timestamp got (%+v, %v)", ts, ok)
	}

	// Fallback to message.timestamp (epoch ms) on invalid or non-string top-level timestamp.
	for _, line := range [][]byte{
		[]byte(`{"type":"message","id":"m2","timestamp":"not-a-timestamp","message":{"role":"user","timestamp":1700000000123,"content":[{"type":"text","text":"hi"}]}}`),
		[]byte(`{"type":"message","timestamp":123,"message":{"timestamp":1700000000123}}`),
	} {
		got, ok := pi.RecordSourceTimestamp(line)
		if !ok || got.TimestampUs != 1_700_000_000_123_000 || got.Provenance.PrecisionUs != 1000 {
			t.Fatalf("fallback timestamp for %s got (%+v, %v)", line, got, ok)
		}
	}

	for _, bad := range [][]byte{
		[]byte(`{"type":"message","message":{"timestamp":-1}}`),
		[]byte(`{"type":"message","message":"invalid"}`),
		[]byte(`{"type":"message","timestamp":"2026-12-08T09:00:00Z","message":{bad`),
	} {
		if got, ok := pi.RecordSourceTimestamp(bad); ok {
			t.Errorf("expected no timestamp for %s, got %+v", bad, got)
		}
	}
}

func TestClassifyRecordMatrixAndSurfaceSanitization(t *testing.T) {
	a := pi.New()

	cases := []struct {
		name        string
		line        string
		wantRole    model.ObservationRole
		wantSrc     model.SourceRole
		wantSurf    bool
		wantUnsup   bool
		wantReason  adapter.UnsupportedRecordReason
		wantGap     bool
		wantEntryID string
	}{
		{
			name:     "session_header",
			line:     `{"type":"session","id":"s1","timestamp":"2026-12-08T09:00:00Z","cwd":"/w"}`,
			wantRole: model.ObservationRoleStateProbe, wantSrc: model.SourceRoleHost,
		},
		{
			name:     "compaction",
			line:     `{"type":"compaction","id":"c1"}`,
			wantRole: model.ObservationRoleStateProbe, wantSrc: model.SourceRoleHost, wantEntryID: "c1",
		},
		{
			name:     "branch_summary_nonempty",
			line:     `{"type":"branch_summary","id":"b1","summary":"Merged auth fix"}`,
			wantRole: model.ObservationRoleOther, wantSrc: model.SourceRoleHost, wantSurf: true, wantEntryID: "b1",
		},
		{
			name:     "custom_message_empty",
			line:     `{"type":"custom_message","id":"cm1","content":"   "}`,
			wantRole: model.ObservationRoleOther, wantSrc: model.SourceRoleHost, wantSurf: false, wantEntryID: "cm1",
		},
		{
			name:     "user_message",
			line:     `{"type":"message","id":"u1","message":{"role":"user","content":[{"type":"text","text":"Fix bug"}]}}`,
			wantRole: model.ObservationRoleMessage, wantSrc: model.SourceRoleUser, wantSurf: true, wantEntryID: "u1",
		},
		{
			name:     "assistant_text_shuffled_keys",
			line:     `{"message":{"content":[{"text":"Done!","type":"text"},{"type":"toolCall","name":"bash"}],"role":"assistant"},"id":"a1","type":"message"}`,
			wantRole: model.ObservationRoleMessage, wantSrc: model.SourceRoleAssistant, wantSurf: true, wantEntryID: "a1",
		},
		{
			name:     "assistant_toolcall_intent",
			line:     `{"type":"message","id":"a2","message":{"role":"assistant","content":[{"type":"text","text":"  "},{"type":"toolCall","name":"bash"}]}}`,
			wantRole: model.ObservationRoleIntent, wantSrc: model.SourceRoleAssistant, wantSurf: true, wantEntryID: "a2",
		},
		{
			name:     "assistant_thinking_only",
			line:     `{"type":"message","id":"a3","message":{"role":"assistant","content":[{"type":"thinking","thinking":"hmm"}]}}`,
			wantRole: model.ObservationRoleOther, wantSrc: model.SourceRoleAssistant, wantUnsup: true, wantReason: adapter.UnsupportedReasoning, wantEntryID: "a3",
		},
		{
			name:     "tool_result",
			line:     `{"type":"message","id":"t1","message":{"role":"toolResult","content":"ok"}}`,
			wantRole: model.ObservationRoleResult, wantSrc: model.SourceRoleTool, wantSurf: true, wantEntryID: "t1",
		},
		{
			name:     "bash_execution_included",
			line:     `{"type":"message","id":"be1","message":{"role":"bashExecution","excludeFromContext":false}}`,
			wantRole: model.ObservationRoleResult, wantSrc: model.SourceRoleTool, wantSurf: true, wantEntryID: "be1",
		},
		{
			name:     "bash_execution_excluded",
			line:     `{"type":"message","id":"be2","message":{"role":"bashExecution","excludeFromContext":true}}`,
			wantRole: model.ObservationRoleResult, wantSrc: model.SourceRoleTool, wantSurf: false, wantEntryID: "be2",
		},
		{
			name:     "unknown_type",
			line:     `{"type":"future_record_v9","id":"f1"}`,
			wantRole: model.ObservationRoleOther, wantSrc: model.SourceRoleImported, wantUnsup: true, wantReason: adapter.UnsupportedUnknownRecordType, wantEntryID: "f1",
		},
		{
			name:     "corrupt_json_gap",
			line:     `{"type":"message","broken":`,
			wantRole: model.ObservationRoleOther, wantSrc: model.SourceRoleImported, wantUnsup: true, wantReason: adapter.UnsupportedCorruptJSON, wantGap: true,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := a.ClassifyRecord([]byte(tc.line))
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if got.Role != tc.wantRole || got.SourceRole != tc.wantSrc || got.SurfaceEligible != tc.wantSurf ||
				got.Unsupported != tc.wantUnsup || got.UnsupportedReason != tc.wantReason ||
				got.CorruptGap != tc.wantGap || got.EntryID != tc.wantEntryID {
				t.Fatalf("got %+v, want role=%s src=%s surf=%v unsup=%v(%s) gap=%v id=%q",
					got, tc.wantRole, tc.wantSrc, tc.wantSurf, tc.wantUnsup, tc.wantReason, tc.wantGap, tc.wantEntryID)
			}
		})
	}

	// Valid JSON object missing "type" returns ErrUnsupported.
	if _, err := a.ClassifyRecord([]byte(`{"id":"no-type"}`)); !errors.Is(err, pi.ErrUnsupported) {
		t.Fatalf("missing type got err=%v, want ErrUnsupported", err)
	}

	// Surface sanitization: strips thinking, signature, and image.data regardless of key order.
	raw := []byte(`{"type":"message","message":{"role":"assistant","thinkingSignature":"sig","content":[{"type":"thinking","thinking":"secret"},{"data":"AAAA","type":"image","mimeType":"image/png"},{"type":"text","text":"visible"}]}}`)
	surf, changed := a.SanitizeForSurface(raw, model.MaxEvidenceSurfaceBytes)
	if !changed || surf == nil {
		t.Fatalf("expected sanitized surface, got changed=%v surf=%q", changed, surf)
	}
	if bytes.Contains(surf, []byte("thinking")) || bytes.Contains(surf, []byte("AAAA")) || !bytes.Contains(surf, []byte("visible")) {
		t.Fatalf("unexpected sanitized surface: %s", surf)
	}
	// Oversized sanitized Pi surface (>16 KiB) is dropped (nil), never compacted.
	big := []byte(fmt.Sprintf(`{"type":"message","message":{"role":"assistant","content":[{"type":"text","text":%q}]}}`, strings.Repeat("x", 20*1024)))
	if drop, _ := a.SanitizeForSurface(big, model.MaxEvidenceSurfaceBytes); drop != nil {
		t.Fatalf("expected nil surface for >16 KiB Pi record, got %d bytes", len(drop))
	}
}

func TestBoundedTitleScanOn1GiBSparsePiJSONL(t *testing.T) {
	// Also test chunk parser directly with truncated head/tail lines.
	chunk := strings.Join([]string{
		`truncated-leading-fragment"}`,
		`{"type":"model_change","id":"m1"}`,
		`{"type":"message","message":{"role":"assistant","content":"ignored"}}`,
		`{"type":"message","message":{"role":"user","content":[{"type":"input_text","text":"First prompt"}]}}`,
		`{"type":"session_info","name":"Renamed Session"}`,
		`{"type":"truncated-tail`,
	}, "\n")
	infoName, userText := pi.ParseTitleFromJSONLChunk([]byte(chunk))
	if infoName != "Renamed Session" || userText != "First prompt" {
		t.Fatalf("chunk title got (%q, %q)", infoName, userText)
	}

	// Create a genuine 1 GiB + 4 KiB sparse Pi JSONL file on disk (uses ~12 KiB disk blocks!).
	tmp := makePrivateTempDir(t)
	sessionsRoot := filepath.Join(tmp, "sessions")
	projDir := filepath.Join(sessionsRoot, "--huge-proj--")
	mkdirMode0700(t, projDir)

	rel := "--huge-proj--/2026-12-10T02-00-00-000Z_huge1gib.jsonl"
	fullPath := filepath.Join(sessionsRoot, rel)

	f, err := os.OpenFile(fullPath, os.O_CREATE|os.O_RDWR|os.O_TRUNC, 0o600)
	if err != nil {
		t.Fatalf("create sparse file: %v", err)
	}
	header := `{"type":"session","version":3,"id":"huge1gib","timestamp":"2026-12-10T02:00:00.000Z","cwd":"/work/huge-proj"}` + "\n"
	userLine := `{"type":"message","id":"u1","message":{"role":"user","content":"Initial user prompt"}}` + "\n"
	if _, err := f.WriteString(header + userLine); err != nil {
		_ = f.Close()
		t.Fatalf("write head: %v", err)
	}
	const oneGiB int64 = 1 << 30
	tailLine := `{"type":"session_info","id":"si9","name":"Late Rename After 1 GiB api_key=SECRET12345678"}` + "\n"
	if _, err := f.Seek(oneGiB, 0); err != nil {
		_ = f.Close()
		t.Fatalf("seek 1 GiB: %v", err)
	}
	if _, err := f.WriteString("\n" + tailLine); err != nil {
		_ = f.Close()
		t.Fatalf("write tail: %v", err)
	}
	if err := f.Close(); err != nil {
		t.Fatalf("close sparse file: %v", err)
	}

	root, err := security.OpenExternalSource(sessionsRoot)
	if err != nil {
		t.Fatalf("OpenExternalSource: %v", err)
	}
	defer root.Close()

	id, err := root.ProbeRegularFile(t.Context(), rel)
	if err != nil || id == nil {
		t.Fatalf("ProbeRegularFile: %v %v", id, err)
	}
	if id.Size <= oneGiB {
		t.Fatalf("expected > 1 GiB file size, got %d", id.Size)
	}

	var beforeMem, afterMem runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&beforeMem)

	a := pi.New()
	cand, err := a.ReadHeader(root, sessionsRoot, rel, *id)
	if err != nil {
		t.Fatalf("ReadHeader on 1 GiB sparse JSONL: %v", err)
	}

	runtime.ReadMemStats(&afterMem)
	allocDelta := afterMem.TotalAlloc - beforeMem.TotalAlloc
	if allocDelta > 8*1024*1024 {
		t.Fatalf("ReadHeader allocated %d bytes on 1 GiB JSONL; must stay strictly bounded!", allocDelta)
	}
	// Secret inside late tail session_info name must be redacted too!
	wantTitle := "Late Rename After 1 GiB api_key=[REDACTED]"
	if cand.Title != wantTitle {
		t.Fatalf("1 GiB title = %q, want %q", cand.Title, wantTitle)
	}
	if cand.SessionID != "huge1gib" || cand.SourceInstanceID != "session-pi:huge1gib" || cand.IsSubagent {
		t.Fatalf("unexpected candidate metadata: %+v", cand)
	}
}

func TestConcurrentSessionOperationsRace(t *testing.T) {
	tmp := makePrivateTempDir(t)
	sessionsRoot := filepath.Join(tmp, "sessions")
	mkdirMode0700(t, filepath.Join(sessionsRoot, "--race--"))
	rel := "--race--/2026-12-10T03-00-00-000Z_race1.jsonl"
	writeFile0600(t, filepath.Join(sessionsRoot, rel), []byte(
		`{"type":"session","version":3,"id":"race1","timestamp":"2026-12-10T03:00:00.000Z","cwd":"/work/race"}`+"\n"+
			`{"type":"message","id":"m1","message":{"role":"user","content":"Concurrent test"}}`+"\n",
	))

	root, err := security.OpenExternalSource(sessionsRoot)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()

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
				cand, err := a.ReadHeader(root, sessionsRoot, rel, *id)
				if err != nil || cand.Title != "Concurrent test" {
					t.Errorf("ReadHeader concurrent: %+v %v", cand, err)
					return
				}
				rec, err := a.ClassifyRecord(sampleLine)
				if err != nil || rec.EntryID != "e42" || rec.Role != model.ObservationRoleMessage {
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

// BenchmarkReadHeaderLargePiJSONL verifies bounded O(1) header + head/tail
// title scanning on a 64 MiB synthetic Pi JSONL file.
func BenchmarkReadHeaderLargePiJSONL(b *testing.B) {
	dir, err := os.MkdirTemp("", "et-pi-bench-*")
	if err != nil {
		b.Fatal(err)
	}
	defer os.RemoveAll(dir)
	if err := os.Chmod(dir, 0o700); err != nil {
		b.Fatal(err)
	}
	sessionsRoot := filepath.Join(dir, "sessions")
	projDir := filepath.Join(sessionsRoot, "--bench--")
	if err := os.MkdirAll(projDir, 0o700); err != nil {
		b.Fatal(err)
	}
	_ = os.Chmod(sessionsRoot, 0o700)
	_ = os.Chmod(projDir, 0o700)

	rel := "--bench--/2026-12-10T04-00-00-000Z_bench64m.jsonl"
	fullPath := filepath.Join(sessionsRoot, rel)
	f, err := os.OpenFile(fullPath, os.O_CREATE|os.O_RDWR|os.O_TRUNC, 0o600)
	if err != nil {
		b.Fatal(err)
	}
	_, _ = f.WriteString(`{"type":"session","version":3,"id":"bench64m","timestamp":"2026-12-10T04:00:00.000Z","cwd":"/work/bench"}` + "\n")
	_, _ = f.WriteString(`{"type":"message","id":"m0","message":{"role":"user","content":"Benchmark prompt"}}` + "\n")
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
		cand, err := a.ReadHeader(root, sessionsRoot, rel, *id)
		if err != nil {
			b.Fatal(err)
		}
		if cand.Title != "Bench Final Title" {
			b.Fatalf("unexpected title: %q", cand.Title)
		}
	}
}

// BenchmarkClassifyAndExtractStreaming measures zero-DOM per-line throughput
// over a stream of synthetic Pi JSONL records (including large thinking/text payloads).
func BenchmarkClassifyAndExtractStreaming(b *testing.B) {
	payload, _ := json.Marshal(map[string]any{
		"type":      "message",
		"id":        "entry-019d",
		"timestamp": "2026-12-10T04:00:01.250Z",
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
		rec, err := a.ClassifyRecord(payload)
		if err != nil || rec.EntryID != "entry-019d" {
			b.Fatalf("classify: %+v %v", rec, err)
		}
		if eid, ok := a.ExtractEntryID(payload); !ok || eid != "entry-019d" {
			b.Fatalf("extract: %q %v", eid, ok)
		}
	}
}
