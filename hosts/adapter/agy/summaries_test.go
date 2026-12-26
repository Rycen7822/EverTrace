package agy

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"testing"

	"evertrace/hosts/adapter"

	"github.com/ncruces/go-sqlite3"
)

func openSummaryWriter(t *testing.T, dbPath string, withOptionalCols bool) *sqlite3.Conn {
	t.Helper()
	f, err := os.OpenFile(dbPath, os.O_CREATE|os.O_EXCL|os.O_RDWR, 0o600)
	if err != nil {
		t.Fatalf("create summary db: %v", err)
	}
	_ = f.Close()
	conn, err := sqlite3.OpenFlags(dbPath, sqlite3.OPEN_READWRITE|sqlite3.OPEN_NOFOLLOW)
	if err != nil {
		t.Fatalf("open summary writer: %v", err)
	}
	ddl := `PRAGMA journal_mode = WAL;
		CREATE TABLE conversation_summaries (
			conversation_id text PRIMARY KEY,
			workspace_uris text NOT NULL,
			project_id text NOT NULL DEFAULT '',
			parent_conversation_id text NOT NULL DEFAULT '',
			nesting_depth integer NOT NULL DEFAULT 0`
	if withOptionalCols {
		ddl += `,
			agent_name text NOT NULL DEFAULT '',
			title text NOT NULL DEFAULT '',
			preview text NOT NULL DEFAULT ''`
	}
	ddl += `);`
	if err := conn.Exec(ddl); err != nil {
		conn.Close()
		t.Fatalf("create schema: %v", err)
	}
	chmodSidecars600(dbPath)
	return conn
}

func chmodSidecars600(dbPath string) {
	_ = os.Chmod(dbPath, 0o600)
	for _, suf := range []string{"-wal", "-shm"} {
		if _, err := os.Lstat(dbPath + suf); err == nil {
			_ = os.Chmod(dbPath+suf, 0o600)
		}
	}
}

func makeUUID(n int) string {
	return fmt.Sprintf("%08x-2578-4c43-856c-b2f85c301c23", n)
}

func TestSummaryPoolEnrichmentAncestorChaseAndEphemeralFallback(t *testing.T) {
	base := t.TempDir()
	mkdir700(t, base)
	gemini := filepath.Join(base, ".gemini")
	app := filepath.Join(gemini, "antigravity")
	brain := filepath.Join(app, "brain")
	cfg := filepath.Join(gemini, "config")
	projects := filepath.Join(cfg, "projects")
	for _, d := range []string{gemini, app, brain, cfg, projects} {
		mkdir700(t, d)
	}

	dbPath := filepath.Join(app, "conversation_summaries.db")
	w := openSummaryWriter(t, dbPath, true)
	defer w.Close()

	insertRow := func(id, ws, proj, parent string, depth int, agent, title, preview string) {
		stmt, _, err := w.Prepare(`INSERT INTO conversation_summaries(
			conversation_id, workspace_uris, project_id, parent_conversation_id, nesting_depth, agent_name, title, preview
		) VALUES (?1,?2,?3,?4,?5,?6,?7,?8)`)
		if err != nil {
			t.Fatalf("prepare insert: %v", err)
		}
		defer stmt.Close()
		_ = stmt.BindText(1, id)
		_ = stmt.BindText(2, ws)
		_ = stmt.BindText(3, proj)
		_ = stmt.BindText(4, parent)
		_ = stmt.BindInt(5, depth)
		_ = stmt.BindText(6, agent)
		_ = stmt.BindText(7, title)
		_ = stmt.BindText(8, preview)
		if err := stmt.Exec(); err != nil {
			t.Fatalf("exec insert %s: %v", id, err)
		}
	}

	rootID := makeUUID(0)
	insertRow(rootID, `["file:///work/evertrace"]`, "proj-1", "", 0, "", "Root Architecture", "preview root")
	prev := rootID
	for hop := 1; hop <= 16; hop++ {
		cid := makeUUID(hop)
		title := ""
		agent := ""
		if hop == 16 {
			agent = "deep-worker"
		}
		insertRow(cid, `["file:///home/u/.gemini/antigravity/worktrees/root/wt1"]`, "proj-1", prev, hop, agent, title, "")
		prev = cid
	}
	cycA, cycB := makeUUID(100), makeUUID(101)
	insertRow(cycA, `[]`, "", cycB, 1, "cyc-agent", "Cycle A", "")
	insertRow(cycB, `[]`, "", cycA, 1, "", "Cycle B", "")

	depthOnlyID := makeUUID(200)
	insertRow(depthOnlyID, `["file:///home/u/.gemini/antigravity-ide/worktrees/tmp/wt2"]`, "missing-proj", "", 2, "solo-sub", "", "Fallback preview")
	chmodSidecars600(dbPath)

	write600(t, filepath.Join(projects, "proj-1.json"), []byte(`{
		"id":"proj-1",
		"projectResources":{"resources":[{"gitFolder":{"folderUri":"file:///work/evertrace"}}]}
	}`))

	a := New()
	defer a.Close()

	deepID := makeUUID(16)
	m, err := a.summaries.FetchForBrainRoot(context.Background(), brain, []string{deepID, cycA, depthOnlyID, "not-a-uuid"})
	if err != nil {
		t.Fatalf("FetchForBrainRoot: %v", err)
	}
	if len(m) != 3 {
		t.Fatalf("expected 3 summaries, got %d", len(m))
	}

	deep := m[deepID]
	if !deep.HasParentSession() {
		t.Fatal("expected deep child HasParentSession == true")
	}
	if deep.ResolvedTitle != "Root Architecture · deep-worker" {
		t.Fatalf("16-hop ancestor title = %q, want %q", deep.ResolvedTitle, "Root Architecture · deep-worker")
	}
	wsPaths := ResolveSummaryWorkspacePathsCached(deep, cfg, nil)
	if len(wsPaths) != 1 || wsPaths[0] != "/work/evertrace" {
		t.Fatalf("expected project fallback /work/evertrace, got %v", wsPaths)
	}

	if m[cycA].ResolvedTitle != "Cycle B · cyc-agent" {
		t.Fatalf("unexpected cycle title: %q", m[cycA].ResolvedTitle)
	}

	depthOnly := m[depthOnlyID]
	if !depthOnly.HasParentSession() || depthOnly.ResolvedTitle != "solo-sub" {
		t.Fatalf("unexpected depth-only subagent: %+v", depthOnly)
	}
	ephemeralFallback := ResolveSummaryWorkspacePathsCached(depthOnly, cfg, nil)
	if len(ephemeralFallback) != 1 || ephemeralFallback[0] != "/home/u/.gemini/antigravity-ide/worktrees/tmp/wt2" {
		t.Fatalf("expected final ephemeral fallback, got %v", ephemeralFallback)
	}

	if _, err := ResolveProjectFolderURIs(cfg, "../escape"); !errors.Is(err, ErrSummaryInvalidProjectID) {
		t.Fatalf("expected ErrSummaryInvalidProjectID, got %v", err)
	}

	batch := []adapter.SessionCandidate{
		{SessionID: rootID},
		{SessionID: deepID},
	}
	a.EnrichBatch(context.Background(), brain, batch)
	if batch[0].IsSubagent || batch[0].Title != "Root Architecture" || batch[0].WorkspaceHint != "/work/evertrace" {
		t.Fatalf("unexpected enriched root: %+v", batch[0])
	}
	if !batch[1].IsSubagent || !batch[1].HasParentSession || batch[1].Title != "Root Architecture · deep-worker" || batch[1].WorkspaceHint != "/work/evertrace" {
		t.Fatalf("unexpected enriched deep child: %+v", batch[1])
	}
}

func TestSummaryPoolWALInvalidationDynamicColumnsUnsafePathsAndRace(t *testing.T) {
	base := t.TempDir()
	mkdir700(t, base)
	app := filepath.Join(base, "antigravity")
	brain := filepath.Join(app, "brain")
	mkdir700(t, app)
	mkdir700(t, brain)

	pool := NewSummaryPool(4)
	defer pool.Close()

	absent, err := pool.FetchForBrainRoot(context.Background(), brain, []string{testConvA})
	if err != nil || absent != nil {
		t.Fatalf("expected (nil, nil) on absent DB, got (%v, %v)", absent, err)
	}

	dbPath := filepath.Join(app, "conversation_summaries.db")
	w := openSummaryWriter(t, dbPath, false)
	defer w.Close()

	insertOld := func(id, parent string, depth int) {
		stmt, _, err := w.Prepare(`INSERT INTO conversation_summaries VALUES (?1,?2,?3,?4,?5)`)
		if err != nil {
			t.Fatalf("prepare: %v", err)
		}
		defer stmt.Close()
		_ = stmt.BindText(1, id)
		_ = stmt.BindText(2, `["file:///work/r"]`)
		_ = stmt.BindText(3, "")
		_ = stmt.BindText(4, parent)
		_ = stmt.BindInt(5, depth)
		if err := stmt.Exec(); err != nil {
			t.Fatalf("exec: %v", err)
		}
	}

	insertOld(testConvA, "", 0)
	if _, _, err := w.WALCheckpoint("main", sqlite3.CHECKPOINT_TRUNCATE); err != nil {
		t.Fatalf("checkpoint: %v", err)
	}
	chmodSidecars600(dbPath)

	m0, err := pool.FetchForBrainRoot(context.Background(), brain, []string{testConvA, testConvB})
	if err != nil || len(m0) != 1 || m0[testConvA].HasParentSession() {
		t.Fatalf("m0 unexpected: %+v err=%v", m0, err)
	}

	insertOld(testConvB, testConvA, 1)
	chmodSidecars600(dbPath)
	m1, err := pool.FetchForBrainRoot(context.Background(), brain, []string{testConvA, testConvB})
	if err != nil || len(m1) != 2 || !m1[testConvB].HasParentSession() {
		t.Fatalf("m1 unexpected: %+v err=%v", m1, err)
	}

	if _, _, err := w.WALCheckpoint("main", sqlite3.CHECKPOINT_TRUNCATE); err != nil {
		t.Fatalf("checkpoint 2: %v", err)
	}
	insertOld(testConvC, testConvA, 2)
	chmodSidecars600(dbPath)
	m2, err := pool.FetchForBrainRoot(context.Background(), brain, []string{testConvA, testConvB, testConvC})
	if err != nil || len(m2) != 3 || !m2[testConvC].HasParentSession() {
		t.Fatalf("m2 unexpected: %+v err=%v", m2, err)
	}

	_ = os.Chmod(dbPath, 0o620)
	if _, err := pool.FetchForBrainRoot(context.Background(), brain, []string{testConvA}); !errors.Is(err, ErrSummaryUnsafePath) {
		t.Fatalf("expected ErrSummaryUnsafePath on 0620 DB, got %v", err)
	}
	_ = os.Chmod(dbPath, 0o600)
	if m, err := pool.FetchForBrainRoot(context.Background(), brain, []string{testConvA}); err != nil || len(m) != 1 {
		t.Fatalf("expected recovery after chmod 0600, got %+v err=%v", m, err)
	}

	walPath := dbPath + "-wal"
	_ = os.Chmod(walPath, 0o620)
	if _, err := pool.FetchForBrainRoot(context.Background(), brain, []string{testConvA}); !errors.Is(err, ErrSummaryUnsafePath) {
		t.Fatalf("expected ErrSummaryUnsafePath on 0620 -wal, got %v", err)
	}
	_ = os.Chmod(walPath, 0o600)

	walBak := filepath.Join(app, "wal.bak")
	if err := os.Rename(walPath, walBak); err != nil {
		t.Fatalf("rename wal: %v", err)
	}
	if err := os.Symlink(walBak, walPath); err != nil {
		t.Fatalf("symlink wal: %v", err)
	}
	if _, err := pool.FetchForBrainRoot(context.Background(), brain, []string{testConvA}); !errors.Is(err, ErrSummaryUnsafePath) {
		t.Fatalf("expected ErrSummaryUnsafePath on symlink -wal, got %v", err)
	}
	_ = os.Remove(walPath)
	_ = os.Rename(walBak, walPath)

	linkDB := filepath.Join(app, "linked.db")
	if err := os.Symlink(dbPath, linkDB); err != nil {
		t.Fatalf("symlink db: %v", err)
	}
	if _, err := pool.Fetch(context.Background(), linkDB, []string{testConvA}); !errors.Is(err, ErrSummaryUnsafePath) {
		t.Fatalf("expected ErrSummaryUnsafePath on symlink DB, got %v", err)
	}

	var wg sync.WaitGroup
	for g := range 6 {
		wg.Add(1)
		go func(worker int) {
			defer wg.Done()
			for i := 0; i < 10; i++ {
				res, err := pool.FetchForBrainRoot(context.Background(), brain, []string{testConvA, testConvB, testConvC})
				if err != nil {
					t.Errorf("worker %d iter %d err=%v", worker, i, err)
					return
				}
				if len(res) < 3 {
					t.Errorf("worker %d iter %d len=%d", worker, i, len(res))
					return
				}
			}
		}(g)
	}
	wg.Wait()

	_ = w.Close()
	_ = os.Remove(dbPath)
	_ = os.Remove(dbPath + "-wal")
	_ = os.Remove(dbPath + "-shm")
	afterDel, err := pool.FetchForBrainRoot(context.Background(), brain, []string{testConvA})
	if err != nil || afterDel != nil {
		t.Fatalf("expected (nil, nil) after DB deletion, got (%v, %v)", afterDel, err)
	}
}

func TestSummaryBatchChunkingOver200And16HopBound(t *testing.T) {
	base := t.TempDir()
	mkdir700(t, base)
	app := filepath.Join(base, "antigravity")
	brain := filepath.Join(app, "brain")
	mkdir700(t, app)
	mkdir700(t, brain)

	dbPath := filepath.Join(app, "conversation_summaries.db")
	w := openSummaryWriter(t, dbPath, true)
	defer w.Close()

	ids := make([]string, 0, 205)
	if err := w.Exec(`BEGIN`); err != nil {
		t.Fatalf("begin: %v", err)
	}
	stmt, _, err := w.Prepare(`INSERT INTO conversation_summaries(
		conversation_id, workspace_uris, project_id, parent_conversation_id, nesting_depth, agent_name, title, preview
	) VALUES (?1,'[]','',?2,?3,?4,?5,'')`)
	if err != nil {
		t.Fatalf("prepare: %v", err)
	}
	for i := 0; i < 205; i++ {
		id := makeUUID(i + 1000)
		ids = append(ids, id)
		parent := ""
		depth := 0
		agent := ""
		title := fmt.Sprintf("conv-%d", i)
		if i >= 1 && i <= 17 {
			parent = makeUUID(i + 999)
			depth = i
			title = ""
			if i == 17 {
				agent = "too-deep"
			}
		}
		_ = stmt.Reset()
		_ = stmt.BindText(1, id)
		_ = stmt.BindText(2, parent)
		_ = stmt.BindInt(3, depth)
		_ = stmt.BindText(4, agent)
		_ = stmt.BindText(5, title)
		if err := stmt.Exec(); err != nil {
			t.Fatalf("insert %d: %v", i, err)
		}
	}
	_ = stmt.Close()
	if err := w.Exec(`COMMIT`); err != nil {
		t.Fatalf("commit: %v", err)
	}
	chmodSidecars600(dbPath)

	pool := NewSummaryPool(4)
	defer pool.Close()

	res, err := pool.FetchForBrainRoot(context.Background(), brain, ids)
	if err != nil {
		t.Fatalf("FetchForBrainRoot 205: %v", err)
	}
	if len(res) != 205 {
		t.Fatalf("expected 205 rows across >200 batch chunking, got %d", len(res))
	}
	if res[makeUUID(1016)].ResolvedTitle != "conv-0" {
		t.Fatalf("hop 16 title = %q, want conv-0", res[makeUUID(1016)].ResolvedTitle)
	}
	if res[makeUUID(1017)].ResolvedTitle != "too-deep" {
		t.Fatalf("hop 17 title = %q, want too-deep (bounded at 16 hops)", res[makeUUID(1017)].ResolvedTitle)
	}
}
