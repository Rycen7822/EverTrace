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
	t.Cleanup(func() { _ = conn.Close() })
	ddl := `PRAGMA journal_mode = WAL;
		CREATE TABLE conversation_summaries (
			conversation_id text PRIMARY KEY, workspace_uris text NOT NULL,
			project_id text NOT NULL DEFAULT '', parent_conversation_id text NOT NULL DEFAULT '',
			nesting_depth integer NOT NULL DEFAULT 0`
	if withOptionalCols {
		ddl += `, agent_name text NOT NULL DEFAULT '', title text NOT NULL DEFAULT '', preview text NOT NULL DEFAULT ''`
	}
	if err := conn.Exec(ddl + `);`); err != nil {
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

func makeUUID(n int) string { return fmt.Sprintf("%08x-2578-4c43-856c-b2f85c301c23", n) }

func insertSummary(t *testing.T, w *sqlite3.Conn, id, ws, proj, parent string, depth int, agent, title, preview string) {
	t.Helper()
	stmt, _, err := w.Prepare(`INSERT INTO conversation_summaries(
		conversation_id, workspace_uris, project_id, parent_conversation_id, nesting_depth, agent_name, title, preview
	) VALUES (?1,?2,?3,?4,?5,?6,?7,?8)`)
	if err != nil {
		t.Fatalf("prepare: %v", err)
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

func TestSummaryPoolEnrichmentAncestorChaseAndEphemeralFallback(t *testing.T) {
	base := t.TempDir()
	mkdir700(t, base)
	gemini := filepath.Join(base, ".gemini")
	app, brain, cfg, projects := filepath.Join(gemini, "antigravity"), filepath.Join(gemini, "antigravity", "brain"), filepath.Join(gemini, "config"), filepath.Join(gemini, "config", "projects")
	for _, d := range []string{gemini, app, brain, cfg, projects} {
		mkdir700(t, d)
	}

	dbPath := filepath.Join(app, "conversation_summaries.db")
	w := openSummaryWriter(t, dbPath, true)
	rootID := makeUUID(0)
	insertSummary(t, w, rootID, `["file:///work/evertrace"]`, "proj-1", "", 0, "", "Root Architecture", "preview root")
	prev := rootID
	for hop := 1; hop <= 16; hop++ {
		cid, agent := makeUUID(hop), ""
		if hop == 16 {
			agent = "deep-worker"
		}
		insertSummary(t, w, cid, `["file:///home/u/.gemini/antigravity/worktrees/root/wt1"]`, "proj-1", prev, hop, agent, "", "")
		prev = cid
	}
	cycA, cycB, depthOnlyID := makeUUID(100), makeUUID(101), makeUUID(200)
	insertSummary(t, w, cycA, `[]`, "", cycB, 1, "cyc-agent", "Cycle A", "")
	insertSummary(t, w, cycB, `[]`, "", cycA, 1, "", "Cycle B", "")
	insertSummary(t, w, depthOnlyID, `["file:///home/u/.gemini/antigravity-ide/worktrees/tmp/wt2"]`, "missing-proj", "", 2, "solo-sub", "", "Fallback preview")
	chmodSidecars600(dbPath)
	write600(t, filepath.Join(projects, "proj-1.json"), []byte(`{"id":"proj-1","projectResources":{"resources":[{"gitFolder":{"folderUri":"file:///work/evertrace"}}]}}`))

	a := New()
	defer a.Close()
	deepID := makeUUID(16)
	m, err := a.summaries.FetchForBrainRoot(context.Background(), brain, []string{deepID, cycA, depthOnlyID, "not-a-uuid"})
	if err != nil || len(m) != 3 {
		t.Fatalf("FetchForBrainRoot = (len=%d, err=%v)", len(m), err)
	}
	deep := m[deepID]
	if !deep.HasParentSession() || deep.ResolvedTitle != "Root Architecture · deep-worker" {
		t.Fatalf("unexpected deep summary: %+v", deep)
	}
	if ws := ResolveSummaryWorkspacePathsCached(deep, cfg, nil); len(ws) != 1 || ws[0] != "/work/evertrace" {
		t.Fatalf("project fallback = %v", ws)
	}
	if m[cycA].ResolvedTitle != "Cycle B · cyc-agent" {
		t.Fatalf("cycle title = %q", m[cycA].ResolvedTitle)
	}
	depthOnly := m[depthOnlyID]
	if !depthOnly.HasParentSession() || depthOnly.ResolvedTitle != "solo-sub" {
		t.Fatalf("depth-only = %+v", depthOnly)
	}
	if ef := ResolveSummaryWorkspacePathsCached(depthOnly, cfg, nil); len(ef) != 1 || ef[0] != "/home/u/.gemini/antigravity-ide/worktrees/tmp/wt2" {
		t.Fatalf("ephemeral fallback = %v", ef)
	}
	if _, err := ResolveProjectFolderURIs(cfg, "../escape"); !errors.Is(err, ErrSummaryInvalidProjectID) {
		t.Fatalf("invalid project id got %v, want ErrSummaryInvalidProjectID", err)
	}

	batch := []adapter.SessionCandidate{{SessionID: rootID}, {SessionID: deepID}}
	a.EnrichBatch(context.Background(), brain, batch)
	if batch[0].IsSubagent || batch[0].Title != "Root Architecture" || batch[0].WorkspaceHint != "/work/evertrace" ||
		!batch[1].IsSubagent || !batch[1].HasParentSession || batch[1].Title != "Root Architecture · deep-worker" || batch[1].WorkspaceHint != "/work/evertrace" {
		t.Fatalf("EnrichBatch mismatch: %+v", batch)
	}
}

func TestSummaryPoolWALInvalidationDynamicColumnsUnsafePathsAndRace(t *testing.T) {
	base := t.TempDir()
	mkdir700(t, base)
	app := filepath.Join(base, "antigravity")
	brain := filepath.Join(app, "brain")
	mkdir700(t, brain)

	pool := NewSummaryPool(4)
	defer pool.Close()
	if absent, err := pool.FetchForBrainRoot(context.Background(), brain, []string{testConvA}); err != nil || absent != nil {
		t.Fatalf("absent DB = (%v, %v)", absent, err)
	}

	dbPath := filepath.Join(app, "conversation_summaries.db")
	w := openSummaryWriter(t, dbPath, false)
	insertOld := func(id, parent string, depth int) {
		stmt, _, err := w.Prepare(`INSERT INTO conversation_summaries VALUES (?1,'["file:///work/r"]','',?2,?3)`)
		if err != nil {
			t.Fatal(err)
		}
		defer stmt.Close()
		_ = stmt.BindText(1, id)
		_ = stmt.BindText(2, parent)
		_ = stmt.BindInt(3, depth)
		if err := stmt.Exec(); err != nil {
			t.Fatal(err)
		}
	}

	insertOld(testConvA, "", 0)
	if _, _, err := w.WALCheckpoint("main", sqlite3.CHECKPOINT_TRUNCATE); err != nil {
		t.Fatal(err)
	}
	chmodSidecars600(dbPath)
	if m0, err := pool.FetchForBrainRoot(context.Background(), brain, []string{testConvA, testConvB}); err != nil || len(m0) != 1 || m0[testConvA].HasParentSession() {
		t.Fatalf("m0 = (%+v, %v)", m0, err)
	}

	insertOld(testConvB, testConvA, 1)
	chmodSidecars600(dbPath)
	if m1, err := pool.FetchForBrainRoot(context.Background(), brain, []string{testConvA, testConvB}); err != nil || len(m1) != 2 || !m1[testConvB].HasParentSession() {
		t.Fatalf("m1 = (%+v, %v)", m1, err)
	}

	if _, _, err := w.WALCheckpoint("main", sqlite3.CHECKPOINT_TRUNCATE); err != nil {
		t.Fatal(err)
	}
	insertOld(testConvC, testConvA, 2)
	chmodSidecars600(dbPath)
	if m2, err := pool.FetchForBrainRoot(context.Background(), brain, []string{testConvA, testConvB, testConvC}); err != nil || len(m2) != 3 || !m2[testConvC].HasParentSession() {
		t.Fatalf("m2 = (%+v, %v)", m2, err)
	}

	for _, target := range []string{dbPath, dbPath + "-wal"} {
		_ = os.Chmod(target, 0o620)
		if _, err := pool.FetchForBrainRoot(context.Background(), brain, []string{testConvA}); !errors.Is(err, ErrSummaryUnsafePath) {
			t.Fatalf("0620 %s got %v, want ErrSummaryUnsafePath", target, err)
		}
		_ = os.Chmod(target, 0o600)
	}
	if m, err := pool.FetchForBrainRoot(context.Background(), brain, []string{testConvA}); err != nil || len(m) != 1 {
		t.Fatalf("recovery after chmod 0600 = (%+v, %v)", m, err)
	}

	walPath, walBak := dbPath+"-wal", filepath.Join(app, "wal.bak")
	if err := os.Rename(walPath, walBak); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(walBak, walPath); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.FetchForBrainRoot(context.Background(), brain, []string{testConvA}); !errors.Is(err, ErrSummaryUnsafePath) {
		t.Fatalf("symlink -wal got %v, want ErrSummaryUnsafePath", err)
	}
	_ = os.Remove(walPath)
	_ = os.Rename(walBak, walPath)

	linkDB := filepath.Join(app, "linked.db")
	if err := os.Symlink(dbPath, linkDB); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Fetch(context.Background(), linkDB, []string{testConvA}); !errors.Is(err, ErrSummaryUnsafePath) {
		t.Fatalf("symlink DB got %v, want ErrSummaryUnsafePath", err)
	}

	var wg sync.WaitGroup
	for g := range 6 {
		wg.Add(1)
		go func(worker int) {
			defer wg.Done()
			for i := range 10 {
				if res, err := pool.FetchForBrainRoot(context.Background(), brain, []string{testConvA, testConvB, testConvC}); err != nil || len(res) < 3 {
					t.Errorf("worker %d iter %d: len=%d err=%v", worker, i, len(res), err)
					return
				}
			}
		}(g)
	}
	wg.Wait()

	_ = w.Close()
	for _, p := range []string{dbPath, dbPath + "-wal", dbPath + "-shm"} {
		_ = os.Remove(p)
	}
	if afterDel, err := pool.FetchForBrainRoot(context.Background(), brain, []string{testConvA}); err != nil || afterDel != nil {
		t.Fatalf("after DB deletion = (%v, %v)", afterDel, err)
	}
}

func TestSummaryBatchChunkingOver200And16HopBound(t *testing.T) {
	base := t.TempDir()
	mkdir700(t, base)
	app := filepath.Join(base, "antigravity")
	brain := filepath.Join(app, "brain")
	mkdir700(t, brain)

	dbPath := filepath.Join(app, "conversation_summaries.db")
	w := openSummaryWriter(t, dbPath, true)
	ids := make([]string, 0, 205)
	_ = w.Exec(`BEGIN`)
	for i := range 205 {
		id := makeUUID(i + 1000)
		ids = append(ids, id)
		parent, depth, agent, title := "", 0, "", fmt.Sprintf("conv-%d", i)
		if i >= 1 && i <= 17 {
			parent, depth, title = makeUUID(i+999), i, ""
			if i == 17 {
				agent = "too-deep"
			}
		}
		insertSummary(t, w, id, `[]`, "", parent, depth, agent, title, "")
	}
	_ = w.Exec(`COMMIT`)
	chmodSidecars600(dbPath)

	pool := NewSummaryPool(4)
	defer pool.Close()
	res, err := pool.FetchForBrainRoot(context.Background(), brain, ids)
	if err != nil || len(res) != 205 || res[makeUUID(1016)].ResolvedTitle != "conv-0" || res[makeUUID(1017)].ResolvedTitle != "too-deep" {
		t.Fatalf("205-row/16-hop check failed: len=%d err=%v hop16=%q hop17=%q", len(res), err, res[makeUUID(1016)].ResolvedTitle, res[makeUUID(1017)].ResolvedTitle)
	}
}
