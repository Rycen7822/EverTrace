package ingest

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"evertrace/core/model"
	"evertrace/core/security"
	"evertrace/storage/store"
)

func openTestIngestEnv(t *testing.T) (*store.Store, *Service, string) {
	t.Helper()
	base := t.TempDir()
	if err := os.Chmod(base, 0o700); err != nil {
		t.Fatalf("chmod temp dir: %v", err)
	}
	dataDir := filepath.Join(base, "data")
	if err := os.MkdirAll(dataDir, 0o700); err != nil {
		t.Fatalf("mkdir dataDir: %v", err)
	}
	key, err := security.NewDeviceKeyStore(filepath.Join(dataDir, "keys")).LoadOrCreate()
	if err != nil {
		t.Fatalf("LoadOrCreateDeviceKey: %v", err)
	}
	st, err := store.Open(dataDir)
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })
	fixedNow := time.Date(2026, 5, 1, 12, 0, 0, 0, time.UTC)
	return st, NewService(st, key, WithClock(func() time.Time { return fixedNow })), dataDir
}

func commitOneTx(ctx context.Context, st *store.Store, svc *Service, batch ExternalBatch) (WatermarkAdvance, error) {
	var adv WatermarkAdvance
	err := st.WithWriteTx(ctx, func(tx *store.Tx) error {
		var err error
		adv, err = svc.CommitExternalBatch(ctx, tx, batch)
		return err
	})
	return adv, err
}

func commitExternalChunkedForTest(ctx context.Context, st *store.Store, svc *Service, batch ExternalBatch) (WatermarkAdvance, error) {
	var total WatermarkAdvance
	for start := 0; start < len(batch.Records); start += MaxBatchRows {
		chunk := batch
		chunk.Records = batch.Records[start:min(start+MaxBatchRows, len(batch.Records))]
		if start > 0 {
			chunk.RevisionMode = "append"
		}
		adv, err := commitOneTx(ctx, st, svc, chunk)
		if err != nil {
			return total, err
		}
		total.Watermark = adv.Watermark
		total.InsertedRecords += adv.InsertedRecords
		total.SkippedExisting += adv.SkippedExisting
		total.InsertedSearchDocs += adv.InsertedSearchDocs
		total.LastSequence = adv.LastSequence
	}
	return total, nil
}

func codexMsgRec(sess string, role model.SourceRole, raw []byte, start, end int64) ExternalRecord {
	return ExternalRecord{
		SourceSessionRef: sess, SourceKind: model.EvidenceSourceCodexSessionJSONL, SourceFormat: "codex_rollout_jsonl_v1",
		ObservationRole: model.ObservationRoleMessage, SourceRole: role, RawBytes: raw, ByteStart: start, ByteEnd: end, SurfaceEligible: true,
	}
}

func TestCommitExternalBatchZeroCASAndPrefixDigestChain(t *testing.T) {
	st, svc, dataDir := openTestIngestEnv(t)
	ctx := context.Background()

	const sessID = "11111111-1111-1111-1111-111111111111"
	const secret = "sk_live_secret_9876543210"
	line1 := []byte(`{"type":"user_message","text":"configure api_key=` + secret + ` now"}`)
	line2 := []byte(`{"type":"agent_message","text":"done configuring safely"}`)
	rec1 := codexMsgRec(sessID, model.SourceRoleUser, line1, 0, int64(len(line1)+1))
	rec2 := codexMsgRec(sessID, model.SourceRoleAssistant, line2, rec1.ByteEnd, rec1.ByteEnd+int64(len(line2)+1))

	batch1 := ExternalBatch{
		SourceInstanceID: "session-rollout:" + sessID + ":" + sessID,
		SourceRevision:   strings.Repeat("a", 64),
		RevisionMode:     "append",
		Records:          []ExternalRecord{rec1},
	}
	adv1, err := commitOneTx(ctx, st, svc, batch1)
	if err != nil || adv1.InsertedRecords != 1 || adv1.InsertedSearchDocs != 1 || adv1.LastSequence != rec1.ByteEnd {
		t.Fatalf("batch1 = (%+v, %v)", adv1, err)
	}
	for _, forbidden := range []string{"cas", "spool"} {
		if _, err := os.Stat(filepath.Join(dataDir, forbidden)); !os.IsNotExist(err) {
			t.Fatalf("ExternalIndexed MUST NOT create %s directory on disk", forbidden)
		}
	}

	batch2 := batch1
	batch2.Records = []ExternalRecord{rec1, rec2}
	adv2, err := commitOneTx(ctx, st, svc, batch2)
	if err != nil || adv2.SkippedExisting != 1 || adv2.InsertedRecords != 1 || adv2.LastSequence != rec2.ByteEnd {
		t.Fatalf("batch2 = (%+v, %v)", adv2, err)
	}

	tampered := batch1
	tRec := rec1
	tRec.RawBytes = []byte(`{"type":"user_message","text":"tampered"}`)
	tampered.Records = []ExternalRecord{tRec}
	if _, err := commitOneTx(ctx, st, svc, tampered); !errors.Is(err, ErrStoreCorrupt) {
		t.Fatalf("expected ErrStoreCorrupt on replay cas_ref mismatch, got %v", err)
	}

	if err := st.WithReadTx(ctx, func(rx *store.ReadTx) error {
		recs, _, err := rx.ListSourceArchiveRecords(store.SourceArchiveRecordsQuery{
			SourceInstanceID: batch1.SourceInstanceID, SourceRevision: batch1.SourceRevision, Limit: 10,
		})
		if err != nil {
			return err
		}
		if len(recs) != 2 {
			t.Fatalf("expected 2 source_records, got %d", len(recs))
		}
		for _, r := range recs {
			if r.ArchiveMode != ArchiveModeExternalIndexed ||
				strings.Contains(r.ReceiptJSON, secret) || strings.Contains(r.ObservationJSON, secret) ||
				(r.SurfaceText != nil && strings.Contains(*r.SurfaceText, secret)) {
				t.Fatalf("bad archive record or leaked secret: mode=%q", r.ArchiveMode)
			}
		}
		if recs[0].SurfaceText == nil || !strings.Contains(*recs[0].SurfaceText, security.RedactionToken) {
			t.Fatalf("expected [REDACTED] in surface_text, got %v", recs[0].SurfaceText)
		}
		if mq, ok := store.BuildMatchQuery(secret); ok {
			if hits, err := store.QueryFTSWithTieBreak(rx, `search_fts MATCH ?`, []any{mq}, 10); err != nil || len(hits) != 0 {
				t.Fatalf("raw secret matched FTS5: len=%d err=%v", len(hits), err)
			}
		}
		mq2, ok := store.BuildMatchQuery("configuring safely")
		if !ok {
			t.Fatal("BuildMatchQuery returned false")
		}
		if hits2, err := store.QueryFTSWithTieBreak(rx, `search_fts MATCH ?`, []any{mq2}, 10); err != nil || len(hits2) != 1 {
			t.Fatalf("expected 1 FTS5 hit for safe text, got len=%d err=%v", len(hits2), err)
		}
		return nil
	}); err != nil {
		t.Fatalf("read verification failed: %v", err)
	}

	gapBatch := ExternalBatch{
		SourceInstanceID: batch1.SourceInstanceID, SourceRevision: batch1.SourceRevision,
		Records: []ExternalRecord{{SourceSessionRef: sessID, RawBytes: []byte(`{"x":1}`), ByteStart: adv2.LastSequence + 10, ByteEnd: adv2.LastSequence + 20}},
	}
	if _, err := commitOneTx(ctx, st, svc, gapBatch); !errors.Is(err, ErrInvalidRecord) {
		t.Fatalf("expected ErrInvalidRecord on non-contiguous gap, got %v", err)
	}
}

func TestCommitExternalBatchMax200RowsGuardAndChunkedConcurrentReaders(t *testing.T) {
	st, svc, _ := openTestIngestEnv(t)
	ctx := context.Background()

	over := make([]ExternalRecord, MaxBatchRows+1)
	var pos int64
	for i := range over {
		raw := []byte(fmt.Sprintf(`{"idx":%d}`, i))
		over[i] = ExternalRecord{SourceSessionRef: "sess-201", RawBytes: raw, ByteStart: pos, ByteEnd: pos + int64(len(raw)+1)}
		pos += int64(len(raw) + 1)
	}
	if _, err := commitOneTx(ctx, st, svc, ExternalBatch{SourceInstanceID: "session-pi:sess-201", SourceRevision: strings.Repeat("b", 64), Records: over}); !errors.Is(err, ErrBatchTooLarge) {
		t.Fatalf("expected ErrBatchTooLarge for 201 rows/tx, got %v", err)
	}

	records := make([]ExternalRecord, 450)
	pos = 0
	for i := range records {
		raw := []byte(fmt.Sprintf(`{"type":"msg","idx":%d,"text":"row number %d"}`, i, i))
		records[i] = ExternalRecord{
			SourceSessionRef: "sess-450", SourceKind: model.EvidenceSourcePiSessionJSONL,
			ObservationRole: model.ObservationRoleMessage, SourceRole: model.SourceRoleUser,
			RawBytes: raw, ByteStart: pos, ByteEnd: pos + int64(len(raw)+1), SurfaceEligible: true,
		}
		pos += int64(len(raw) + 1)
	}

	stopReaders := make(chan struct{})
	var wg sync.WaitGroup
	for range 3 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				select {
				case <-stopReaders:
					return
				default:
					_ = st.WithReadTx(ctx, func(rx *store.ReadTx) error {
						mq, _ := store.BuildMatchQuery("row number")
						_, err := store.QueryFTSWithTieBreak(rx, `search_fts MATCH ?`, []any{mq}, 5)
						return err
					})
				}
			}
		}()
	}

	adv, err := commitExternalChunkedForTest(ctx, st, svc, ExternalBatch{
		SourceInstanceID: "session-pi:sess-450", SourceRevision: strings.Repeat("c", 64), Records: records,
	})
	close(stopReaders)
	wg.Wait()
	if err != nil || adv.InsertedRecords != 450 || adv.LastSequence != pos {
		t.Fatalf("commitExternalChunked 450 rows = (%+v, %v), want seq=%d", adv, err, pos)
	}
}

func TestPurgedRepositoryBlocksLateIngest(t *testing.T) {
	st, svc, _ := openTestIngestEnv(t)
	ctx := context.Background()
	repoID := model.NewRepositoryID().String()

	if err := st.WithWriteTx(ctx, func(tx *store.Tx) error {
		return tx.UpsertRepository(store.Repository{
			RepositoryID: repoID, RepositoryRevision: 1, ObjectFormat: "sha1",
			CommonDirDev: 1, CommonDirIno: 2, CurrentPath: "/tmp/repo-purge",
			RecordedAtUS: time.Now().UnixMicro(), PayloadJSON: "{}",
		})
	}); err != nil {
		t.Fatalf("seed purge fixture: %v", err)
	}

	raw := []byte(`{"type":"user_message","text":"repo scoped message"}`)
	if _, err := commitExternalChunkedForTest(ctx, st, svc, ExternalBatch{
		SourceInstanceID: "session-codex:repo-purge", SourceRevision: strings.Repeat("e", 64), RepositoryID: &repoID,
		Records: []ExternalRecord{codexMsgRec("sess-rp", model.SourceRoleUser, raw, 0, int64(len(raw)+1))},
	}); err != nil {
		t.Fatalf("commit repo record: %v", err)
	}

	purgeRes, err := st.PurgeRepository(ctx, store.PurgeRepositoryRequest{RepositoryID: repoID, RepositoryRevision: 1, PurgeJobID: "req-purge-repo-1"})
	if err != nil || purgeRes.Stage != "purged" || purgeRes.DeletionGeneration != 1 {
		t.Fatalf("PurgeRepository = (%+v, %v)", purgeRes, err)
	}

	raw2 := []byte(`{"type":"user_message","text":"late in-flight capture"}`)
	_, err = commitExternalChunkedForTest(ctx, st, svc, ExternalBatch{
		SourceInstanceID: "session-codex:repo-purge-late", SourceRevision: strings.Repeat("f", 64), RepositoryID: &repoID,
		Records: []ExternalRecord{{SourceSessionRef: "sess-rp-late", RawBytes: raw2, ByteStart: 0, ByteEnd: int64(len(raw2) + 1)}},
	})
	if !IsPurgeError(err) || !errors.Is(err, ErrSourcePurged) {
		t.Fatalf("expected ErrSourcePurged for late capture on purged repo, got %v", err)
	}
}

func TestWatermarkStateCoversAndFence(t *testing.T) {
	var nilState *watermarkState
	if nilState.Covers(0, 10) {
		t.Fatal("nil watermarkState must not cover any range")
	}

	inst, rev, fence := "session-codex:covers-test", strings.Repeat("a", 64), int64(100)
	st, err := newWatermarkState(nil, inst, rev, nil, "append", &fence, 1)
	if err != nil {
		t.Fatalf("newWatermarkState: %v", err)
	}
	if _, err := st.Advance(100, 200); err != nil {
		t.Fatalf("Advance [100,200): %v", err)
	}
	if !st.Covers(100, 200) || st.Covers(50, 150) || st.Covers(0, 50) || st.Covers(150, 201) || st.Covers(50, 50) || st.Covers(-1, 10) {
		t.Fatal("unexpected fenced Covers result")
	}
	if _, err := st.Advance(0, 100); err != nil {
		t.Fatalf("Advance [0,100): %v", err)
	}
	if !st.Covers(0, 100) || st.Covers(99, 101) {
		t.Fatal("unexpected full-prefix Covers result")
	}

	unfenced, err := newWatermarkState(nil, inst, rev, nil, "append", nil, 1)
	if err != nil {
		t.Fatalf("newWatermarkState unfenced: %v", err)
	}
	if _, err := unfenced.Advance(0, 100); err != nil {
		t.Fatalf("Advance unfenced: %v", err)
	}
	if !unfenced.Covers(0, 100) || !unfenced.Covers(25, 75) || unfenced.Covers(50, 101) || unfenced.Covers(80, 20) {
		t.Fatal("unexpected unfenced Covers result")
	}
}

func TestCommitExternalBatchFenceStraddlingRejectedAsInvalidRecord(t *testing.T) {
	st, svc, _ := openTestIngestEnv(t)
	ctx := context.Background()
	inst, rev, fence := "session-codex:fence-straddle-test", strings.Repeat("b", 64), int64(100)

	postFenceRec := codexMsgRec("sess-fence", model.SourceRoleUser, []byte(`{"type":"user_message","text":"post-fence record"}`), 100, 200)
	preFenceRec := codexMsgRec("sess-fence", model.SourceRoleUser, []byte(`{"type":"user_message","text":"pre-fence record"}`), 0, 100)
	straddleRec := codexMsgRec("sess-fence", model.SourceRoleUser, []byte(`{"type":"user_message","text":"straddling record"}`), 50, 150)

	commit := func(recs ...ExternalRecord) (WatermarkAdvance, error) {
		return commitOneTx(ctx, st, svc, ExternalBatch{
			SourceInstanceID: inst, SourceRevision: rev, RevisionMode: "append", OriginFence: &fence, Records: recs,
		})
	}

	adv, err := commit(postFenceRec)
	if err != nil || adv.InsertedRecords != 1 || adv.LastSequence != 200 ||
		adv.Watermark.EarlierFenceByte == nil || *adv.Watermark.EarlierFenceByte != 100 ||
		adv.Watermark.EarlierThroughByte == nil || *adv.Watermark.EarlierThroughByte != 0 {
		t.Fatalf("post-fence = (%+v, %v)", adv, err)
	}
	if _, err := commit(straddleRec); !errors.Is(err, ErrInvalidRecord) || errors.Is(err, ErrStoreCorrupt) {
		t.Fatalf("straddle prefixEnd=0: got %v, want ErrInvalidRecord", err)
	}
	if adv, err := commit(postFenceRec); err != nil || adv.SkippedExisting != 1 || adv.InsertedRecords != 0 {
		t.Fatalf("post-fence replay = (%+v, %v)", adv, err)
	}
	if adv, err := commit(preFenceRec); err != nil || adv.InsertedRecords != 1 || adv.Watermark.EarlierThroughByte == nil || *adv.Watermark.EarlierThroughByte != 100 {
		t.Fatalf("pre-fence = (%+v, %v)", adv, err)
	}
	if _, err := commit(straddleRec); !errors.Is(err, ErrInvalidRecord) || errors.Is(err, ErrStoreCorrupt) {
		t.Fatalf("straddle prefixEnd=100: got %v, want ErrInvalidRecord", err)
	}
	if adv, err := commit(preFenceRec); err != nil || adv.SkippedExisting != 1 || adv.InsertedRecords != 0 {
		t.Fatalf("pre-fence replay = (%+v, %v)", adv, err)
	}
}
