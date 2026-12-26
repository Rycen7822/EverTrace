//go:build linux

package ingest_and_import_test

import (
	"bufio"
	"context"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"

	"evertrace/internal/adapter"
	"evertrace/internal/adapter/agy"
	"evertrace/internal/importer"
	"evertrace/internal/repo"
	"evertrace/internal/security"
	"evertrace/internal/store"
	"evertrace/internal/testkit"
)

func TestAGYStepIndexRewindAndClosedProspectiveOriginNoAutoRequeue(t *testing.T) {
	repo.ResetTrustCaches()
	h := newImportHarness(t)
	ctx := context.Background()

	ws := h.env.Root + "/agy-ws"
	testkit.Mkdir700(t, ws)
	t0 := h.clock.Now()

	// Append-only transcript where step_index REWINDS (0 -> 1 -> 2 -> 1 -> 2),
	// plus <ADDITIONAL_METADATA>, thinking, media, and CHECKPOINT noise (T-27).
	tx := h.agyFx.WriteTranscript(t, testkit.AgyTranscriptSpec{
		CreatedAt: t0,
		Records: []testkit.AgyRecord{
			testkit.AgyUserInput(0, t0, "<ADDITIONAL_METADATA>meta</ADDITIONAL_METADATA>\n<USER_REQUEST>Initial prompt</USER_REQUEST>"),
			testkit.AgyRawLine(`{"step_index":1,"type":"CHECKPOINT","created_at":"2026-10-18T12:00:01Z"}`),
			testkit.AgyRawLine(`{"step_index":2,"type":"PLANNER_RESPONSE","created_at":"2026-10-18T12:00:02Z","thinking":"hidden thoughts","content":"First answer"}`),
			// Step index rewind: 2 -> 1! Must NOT collide on identity!
			testkit.AgyUserInput(1, t0.Add(3*time.Second), "Follow-up after rewind"),
			testkit.AgyRawLine(`{"step_index":2,"type":"PLANNER_RESPONSE","created_at":"2026-10-18T12:00:04Z","content":"Second answer after rewind"}`),
		},
	})

	obsRes, err := h.catalog.ObserveSource(ctx, importer.ObserveSourceReq{
		HostKind:       adapter.HostAgy,
		SessionID:      tx.ConversationID,
		TranscriptPath: tx.CompactPath,
		Cwd:            ws,
	})
	if err != nil || obsRes.Status != importer.ObserveTracked {
		t.Fatalf("ObserveSource AGY rewind: (%+v, %v)", obsRes, err)
	}
	if _, err := h.worker.ProcessQueuedOnce(ctx, 4); err != nil {
		t.Fatalf("ProcessQueuedOnce AGY rewind: %v", err)
	}

	var sawFirst, sawRewindUser, sawRewindAnswer, sawHiddenThinking bool
	if err := h.st.WithReadTx(ctx, func(rx *store.ReadTx) error {
		s, err := rx.GetSession(obsRes.SourceKey, false)
		if err != nil {
			return err
		}
		if s.BodyState != importer.BodyStateImported {
			t.Fatalf("AGY rewind body_state=%q want imported", s.BodyState)
		}
		recs, _, err := rx.ListSourceArchiveRecords(store.SourceArchiveRecordsQuery{
			SourceInstanceID: *s.SourceInstanceID,
			SourceRevision:   s.SourceRevision,
			Limit:            32,
		})
		if err != nil {
			return err
		}
		for _, r := range recs {
			if r.SurfaceText == nil {
				continue
			}
			txt := *r.SurfaceText
			if strings.Contains(txt, "Initial prompt") {
				sawFirst = true
			}
			if strings.Contains(txt, "Follow-up after rewind") {
				sawRewindUser = true
			}
			if strings.Contains(txt, "Second answer after rewind") {
				sawRewindAnswer = true
			}
			if strings.Contains(txt, "hidden thoughts") || strings.Contains(txt, "ADDITIONAL_METADATA") {
				sawHiddenThinking = true
			}
		}
		return nil
	}); err != nil {
		t.Fatalf("verify AGY rewind records: %v", err)
	}
	if !sawFirst || !sawRewindUser || !sawRewindAnswer || sawHiddenThinking {
		t.Fatalf("AGY rewind/sanitize assertions failed: first=%v rewindUser=%v rewindAns=%v leaked=%v",
			sawFirst, sawRewindUser, sawRewindAnswer, sawHiddenThinking)
	}

	// Closing prospective_origin prevents automatic re-queueing when the transcript grows (T-28).
	if err := h.st.WithWriteTx(ctx, func(txw *store.Tx) error {
		s, err := txw.GetSession(obsRes.SourceKey, false)
		if err != nil {
			return err
		}
		m := decodeMeta(s.MetadataJSON)
		if m.ProspectiveOrigin == nil {
			m.ProspectiveOrigin = &importer.ProspectiveOrigin{}
		}
		m.ProspectiveOrigin.Closed = true
		s.ProspectiveOriginClosed = boolPtr(true)
		approved := importer.AccessDecisionApproved
		s.AccessDecision = &approved
		s.MetadataJSON = mustJSON(t, m)
		return txw.UpsertSession(*s)
	}); err != nil {
		t.Fatalf("close AGY prospective_origin: %v", err)
	}

	// Append a new line to transcript.jsonl -> Refresh MUST NOT auto-requeue!
	f, err := os.OpenFile(tx.CompactPath, os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		t.Fatalf("open append: %v", err)
	}
	_, _ = f.WriteString(testkit.AgyUserInput(3, t0.Add(10*time.Second), "late post-close append").Raw + "\n")
	_ = f.Close()

	if _, err := h.catalog.Refresh(ctx); err != nil {
		t.Fatalf("Refresh after closed AGY append: %v", err)
	}
	if err := h.st.WithReadTx(ctx, func(rx *store.ReadTx) error {
		s, err := rx.GetSession(obsRes.SourceKey, false)
		if err != nil {
			return err
		}
		if s.BodyState == importer.BodyStateQueued {
			t.Fatalf("closed prospective_origin AGY session must NOT auto-requeue on growth")
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}

func TestAGYOver16MiBNewlineLessAppendAnd16HopAncestorTitles(t *testing.T) {
	t.Parallel()
	env := testkit.NewEnv(t)
	agyFx := testkit.NewAgyFixtureRoot(t, env.HomeDir)

	// 1. >16 MiB (17 MiB) newline-less live append streams in bounded memory without premature queue!
	tx := agyFx.WriteTranscript(t, testkit.AgyTranscriptSpec{
		SkipFull: true,
		Records:  []testkit.AgyRecord{testkit.AgyUserInput(0, time.Date(2026, 10, 18, 12, 0, 0, 0, time.UTC), "line zero")},
	})
	fi0, err := os.Stat(tx.CompactPath)
	if err != nil {
		t.Fatalf("stat initial: %v", err)
	}
	initialSize := fi0.Size()

	// Append 17 MiB without trailing '\n'.
	f, err := os.OpenFile(tx.CompactPath, os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		t.Fatalf("open append: %v", err)
	}
	bw := bufio.NewWriterSize(f, 256*1024)
	_, _ = bw.WriteString(`{"step_index":1,"type":"PLANNER_RESPONSE","media":"`)
	chunk := strings.Repeat("M", 64*1024)
	for range 272 { // 17 MiB
		_, _ = bw.WriteString(chunk)
	}
	if err := bw.Flush(); err != nil {
		_ = f.Close()
		t.Fatalf("flush 17 MiB: %v", err)
	}
	_ = f.Close()

	// StreamTranscriptFile handles >16 MiB partial tail cleanly with IncompleteEOF=true.
	var normalCnt, incompleteCnt int
	var incompleteEnd int64
	if err := agy.StreamTranscriptFile(tx.CompactPath, agy.StreamOptions{BuildSurface: true}, func(rec agy.StreamedRecord) error {
		if rec.IncompleteEOF {
			incompleteCnt++
			incompleteEnd = rec.EndOffset
			return nil
		}
		normalCnt++
		return nil
	}); err != nil {
		t.Fatalf("StreamTranscriptFile >16 MiB: %v", err)
	}
	if normalCnt != 1 || incompleteCnt != 1 || incompleteEnd <= 16*1024*1024 {
		t.Fatalf("unexpected stream counts: normal=%d incomplete=%d end=%d", normalCnt, incompleteCnt, incompleteEnd)
	}

	// HasCompleteAppendedRecord returns false (does not prematurely queue!) until '\n' arrives.
	root, err := security.OpenExternalSource(agyFx.BrainDir)
	if err != nil {
		t.Fatalf("OpenExternalSource: %v", err)
	}
	defer root.Close()
	idBeforeNL, err := root.ProbeRegularFile(context.Background(), tx.RelPath)
	if err != nil || idBeforeNL == nil {
		t.Fatalf("ProbeRegularFile: %v", err)
	}
	sessStub := store.Session{SourceKey: "agy:" + tx.ConversationID, SourceInstanceID: strPtr("si:" + tx.ConversationID)}
	wmStub := &store.SourceWatermark{SourceSequence: initialSize}
	probeCache := importer.NewNewlineProbeCache(16)
	hasComplete, err := importer.HasCompleteAppendedRecord(
		context.Background(), root, tx.RelPath, *idBeforeNL, sessStub,
		importer.SessionMetadataBlob{}, wmStub, 0, probeCache, time.Now(),
	)
	if err != nil || hasComplete {
		t.Fatalf(">16 MiB newline-less append must NOT report complete record before '\\n': (%v, %v)", hasComplete, err)
	}

	// Once closing `"}` + `\n` lands, HasCompleteAppendedRecord returns true!
	f2, err := os.OpenFile(tx.CompactPath, os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		t.Fatalf("open append nl: %v", err)
	}
	_, _ = f2.WriteString("\"}\n")
	_ = f2.Close()

	idAfterNL, err := root.ProbeRegularFile(context.Background(), tx.RelPath)
	if err != nil || idAfterNL == nil {
		t.Fatalf("ProbeRegularFile after nl: %v", err)
	}
	hasComplete2, err := importer.HasCompleteAppendedRecord(
		context.Background(), root, tx.RelPath, *idAfterNL, sessStub,
		importer.SessionMetadataBlob{}, wmStub, 0, probeCache, time.Now(),
	)
	if err != nil || !hasComplete2 {
		t.Fatalf("expected complete record once '\\n' arrives: (%v, %v)", hasComplete2, err)
	}

	// 2. 16-hop ancestor title resolution & >200 batch chunking via conversation_summaries.db (T-27).
	makeUUID := func(n int) string {
		return fmt.Sprintf("01950000-0000-7000-8000-%012d", n)
	}
	rows := make([]testkit.AgySummaryRow, 0, 205)
	ids := make([]string, 0, 205)
	for i := 0; i < 205; i++ {
		id := makeUUID(i + 1)
		ids = append(ids, id)
		row := testkit.AgySummaryRow{
			ConversationID: id,
			Title:          fmt.Sprintf("conv-%d", i),
		}
		// Chain 0 <- 1 <- ... <- 17: hop 16 resolves to "conv-0", hop 17 stops at 16 hops and uses agent_name!
		if i >= 1 && i <= 17 {
			row.ParentConversationID = makeUUID(i)
			row.NestingDepth = i
			row.Title = ""
			if i == 17 {
				row.AgentName = "hop-17-fallback"
			}
		}
		rows = append(rows, row)
	}
	agyFx.WriteSummariesDB(t, rows, true)

	pool := agy.NewSummaryPool(4)
	defer pool.Close()
	fetched, err := pool.FetchForBrainRoot(context.Background(), agyFx.BrainDir, ids)
	if err != nil {
		t.Fatalf("FetchForBrainRoot(205): %v", err)
	}
	if len(fetched) != 205 {
		t.Fatalf("expected 205 summaries across >200 chunking, got %d", len(fetched))
	}
	if fetched[makeUUID(17)].ResolvedTitle != "conv-0" {
		t.Fatalf("16-hop ancestor title = %q, want conv-0", fetched[makeUUID(17)].ResolvedTitle)
	}
	if fetched[makeUUID(18)].ResolvedTitle != "hop-17-fallback" {
		t.Fatalf("17-hop title must stop at 16 hops and fall back to agent_name: got %q", fetched[makeUUID(18)].ResolvedTitle)
	}
}

func mustJSON(t *testing.T, v any) string {
	t.Helper()
	b, err := agyMarshalJSON(v)
	if err != nil {
		t.Fatalf("marshal json: %v", err)
	}
	return string(b)
}

func agyMarshalJSON(v any) ([]byte, error) {
	// Keep JSON deterministic via standard encoding helper.
	type marshaler interface{ MarshalJSON() ([]byte, error) }
	if m, ok := v.(marshaler); ok {
		return m.MarshalJSON()
	}
	return encodeJSONBytes(v)
}
