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

func openTestIngestEnv(t *testing.T) (*store.Store, *security.DeviceKey, *Service, string) {
	t.Helper()
	base := t.TempDir()
	if err := os.Chmod(base, 0o700); err != nil {
		t.Fatalf("chmod temp dir: %v", err)
	}
	dataDir := filepath.Join(base, "data")
	if err := os.MkdirAll(dataDir, 0o700); err != nil {
		t.Fatalf("mkdir dataDir: %v", err)
	}
	keysDir := filepath.Join(dataDir, "keys")
	key, err := security.NewDeviceKeyStore(keysDir).LoadOrCreate()
	if err != nil {
		t.Fatalf("LoadOrCreateDeviceKey: %v", err)
	}
	st, err := store.Open(dataDir)
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })

	fixedNow := time.Date(2026, 5, 1, 12, 0, 0, 0, time.UTC)
	svc := NewService(st, key, WithClock(func() time.Time { return fixedNow }))
	return st, key, svc, dataDir
}

func commitExternalChunkedForTest(
	ctx context.Context,
	st *store.Store,
	svc *Service,
	batch ExternalBatch,
) (WatermarkAdvance, error) {
	var total WatermarkAdvance
	for start := 0; start < len(batch.Records); start += MaxBatchRows {
		end := min(start+MaxBatchRows, len(batch.Records))
		chunk := batch
		chunk.Records = batch.Records[start:end]
		if start > 0 {
			chunk.RevisionMode = "append"
		}
		var adv WatermarkAdvance
		if err := st.WithWriteTx(ctx, func(tx *store.Tx) error {
			var err error
			adv, err = svc.CommitExternalBatch(ctx, tx, chunk)
			return err
		}); err != nil {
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

func TestCommitExternalBatchZeroCASAndPrefixDigestChain(t *testing.T) {
	st, _, svc, dataDir := openTestIngestEnv(t)
	ctx := context.Background()

	secret := "sk_live_secret_9876543210"
	line1 := []byte(`{"type":"user_message","text":"configure api_key=` + secret + ` now"}`)
	line2 := []byte(`{"type":"agent_message","text":"done configuring safely"}`)

	batch1 := ExternalBatch{
		SourceInstanceID: "session-rollout:11111111-1111-1111-1111-111111111111:11111111-1111-1111-1111-111111111111",
		SourceRevision:   strings.Repeat("a", 64),
		RevisionMode:     "append",
		Records: []ExternalRecord{
			{
				SourceSessionRef: "11111111-1111-1111-1111-111111111111",
				SourceKind:       model.EvidenceSourceCodexSessionJSONL,
				SourceFormat:     "codex_rollout_jsonl_v1",
				ObservationRole:  model.ObservationRoleMessage,
				SourceRole:       model.SourceRoleUser,
				RawBytes:         line1,
				ByteStart:        0,
				ByteEnd:          int64(len(line1) + 1),
				SurfaceEligible:  true,
			},
		},
	}

	var adv1 WatermarkAdvance
	if err := st.WithWriteTx(ctx, func(tx *store.Tx) error {
		var err error
		adv1, err = svc.CommitExternalBatch(ctx, tx, batch1)
		return err
	}); err != nil {
		t.Fatalf("batch1 commit failed: %v", err)
	}
	if adv1.InsertedRecords != 1 || adv1.InsertedSearchDocs != 1 {
		t.Fatalf("unexpected adv1 counts: %+v", adv1)
	}
	if adv1.LastSequence != int64(len(line1)+1) {
		t.Fatalf("unexpected adv1 sequence: %d", adv1.LastSequence)
	}

	for _, forbidden := range []string{"cas", "spool"} {
		if _, err := os.Stat(filepath.Join(dataDir, forbidden)); !os.IsNotExist(err) {
			t.Fatalf("ExternalIndexed MUST NOT create %s directory on disk", forbidden)
		}
	}

	batch2 := ExternalBatch{
		SourceInstanceID: batch1.SourceInstanceID,
		SourceRevision:   batch1.SourceRevision,
		RevisionMode:     "append",
		Records: []ExternalRecord{
			batch1.Records[0],
			{
				SourceSessionRef: "11111111-1111-1111-1111-111111111111",
				SourceKind:       model.EvidenceSourceCodexSessionJSONL,
				SourceFormat:     "codex_rollout_jsonl_v1",
				ObservationRole:  model.ObservationRoleMessage,
				SourceRole:       model.SourceRoleAssistant,
				RawBytes:         line2,
				ByteStart:        int64(len(line1) + 1),
				ByteEnd:          int64(len(line1) + 1 + len(line2) + 1),
				SurfaceEligible:  true,
			},
		},
	}

	var adv2 WatermarkAdvance
	if err := st.WithWriteTx(ctx, func(tx *store.Tx) error {
		var err error
		adv2, err = svc.CommitExternalBatch(ctx, tx, batch2)
		return err
	}); err != nil {
		t.Fatalf("batch2 commit failed: %v", err)
	}
	if adv2.SkippedExisting != 1 || adv2.InsertedRecords != 1 {
		t.Fatalf("expected 1 skipped + 1 inserted, got %+v", adv2)
	}
	if adv2.LastSequence != int64(len(line1)+1+len(line2)+1) {
		t.Fatalf("unexpected last sequence: %d", adv2.LastSequence)
	}

	// Tampered replay must fail with ErrStoreCorrupt (cas_ref mismatch).
	tampered := batch1
	tampered.Records = []ExternalRecord{batch1.Records[0]}
	tampered.Records[0].RawBytes = []byte(`{"type":"user_message","text":"tampered"}`)
	if err := st.WithWriteTx(ctx, func(tx *store.Tx) error {
		_, err := svc.CommitExternalBatch(ctx, tx, tampered)
		return err
	}); !errors.Is(err, ErrStoreCorrupt) {
		t.Fatalf("expected ErrStoreCorrupt on replay cas_ref mismatch, got %v", err)
	}

	if err := st.WithReadTx(ctx, func(rx *store.ReadTx) error {
		recs, _, err := rx.ListSourceArchiveRecords(store.SourceArchiveRecordsQuery{
			SourceInstanceID: batch1.SourceInstanceID,
			SourceRevision:   batch1.SourceRevision,
			Limit:            10,
		})
		if err != nil {
			return err
		}
		if len(recs) != 2 {
			t.Fatalf("expected 2 source_records, got %d", len(recs))
		}
		for _, r := range recs {
			if r.ArchiveMode != ArchiveModeExternalIndexed {
				t.Fatalf("expected archive_mode=external_indexed, got %q", r.ArchiveMode)
			}
			if strings.Contains(r.ReceiptJSON, secret) || strings.Contains(r.ObservationJSON, secret) ||
				(r.SurfaceText != nil && strings.Contains(*r.SurfaceText, secret)) {
				t.Fatalf("unredacted secret leaked into source_records!")
			}
		}
		if recs[0].SurfaceText == nil || !strings.Contains(*recs[0].SurfaceText, security.RedactionToken) {
			t.Fatalf("expected [REDACTED] in surface_text, got %v", recs[0].SurfaceText)
		}
		if mq, ok := store.BuildMatchQuery(secret); ok {
			hits, err := store.QueryFTSWithTieBreak(rx, `search_fts MATCH ?`, []any{mq}, 10)
			if err != nil {
				return err
			}
			if len(hits) != 0 {
				t.Fatalf("raw secret matched FTS5 search: %d hits", len(hits))
			}
		}
		mq2, ok := store.BuildMatchQuery("configuring safely")
		if !ok {
			t.Fatal("BuildMatchQuery returned false")
		}
		hits2, err := store.QueryFTSWithTieBreak(rx, `search_fts MATCH ?`, []any{mq2}, 10)
		if err != nil {
			return err
		}
		if len(hits2) != 1 {
			t.Fatalf("expected 1 FTS5 hit for safe text, got %d", len(hits2))
		}
		return nil
	}); err != nil {
		t.Fatalf("read verification failed: %v", err)
	}

	gapBatch := ExternalBatch{
		SourceInstanceID: batch1.SourceInstanceID,
		SourceRevision:   batch1.SourceRevision,
		Records: []ExternalRecord{
			{
				SourceSessionRef: "11111111-1111-1111-1111-111111111111",
				RawBytes:         []byte(`{"x":1}`),
				ByteStart:        adv2.LastSequence + 10,
				ByteEnd:          adv2.LastSequence + 20,
			},
		},
	}
	if err := st.WithWriteTx(ctx, func(tx *store.Tx) error {
		_, err := svc.CommitExternalBatch(ctx, tx, gapBatch)
		return err
	}); !errors.Is(err, ErrInvalidRecord) {
		t.Fatalf("expected ErrInvalidRecord on non-contiguous gap, got %v", err)
	}
}

func TestCommitExternalBatchMax200RowsGuardAndChunkedConcurrentReaders(t *testing.T) {
	st, _, svc, _ := openTestIngestEnv(t)
	ctx := context.Background()

	over := make([]ExternalRecord, MaxBatchRows+1)
	var pos int64
	for i := range over {
		raw := []byte(fmt.Sprintf(`{"idx":%d}`, i))
		over[i] = ExternalRecord{
			SourceSessionRef: "sess-201",
			RawBytes:         raw,
			ByteStart:        pos,
			ByteEnd:          pos + int64(len(raw)+1),
		}
		pos += int64(len(raw) + 1)
	}
	err := st.WithWriteTx(ctx, func(tx *store.Tx) error {
		_, err := svc.CommitExternalBatch(ctx, tx, ExternalBatch{
			SourceInstanceID: "session-pi:sess-201",
			SourceRevision:   strings.Repeat("b", 64),
			Records:          over,
		})
		return err
	})
	if !errors.Is(err, ErrBatchTooLarge) {
		t.Fatalf("expected ErrBatchTooLarge for 201 rows/tx, got %v", err)
	}

	records := make([]ExternalRecord, 450)
	pos = 0
	for i := range records {
		raw := []byte(fmt.Sprintf(`{"type":"msg","idx":%d,"text":"row number %d"}`, i, i))
		records[i] = ExternalRecord{
			SourceSessionRef: "sess-450",
			SourceKind:       model.EvidenceSourcePiSessionJSONL,
			ObservationRole:  model.ObservationRoleMessage,
			SourceRole:       model.SourceRoleUser,
			RawBytes:         raw,
			ByteStart:        pos,
			ByteEnd:          pos + int64(len(raw)+1),
			SurfaceEligible:  true,
		}
		pos += int64(len(raw) + 1)
	}

	stopReaders := make(chan struct{})
	var wg sync.WaitGroup
	for r := 0; r < 3; r++ {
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
		SourceInstanceID: "session-pi:sess-450",
		SourceRevision:   strings.Repeat("c", 64),
		Records:          records,
	})
	close(stopReaders)
	wg.Wait()

	if err != nil {
		t.Fatalf("commitExternalChunked 450 rows failed: %v", err)
	}
	if adv.InsertedRecords != 450 || adv.LastSequence != pos {
		t.Fatalf("unexpected chunked advance: %+v (want seq=%d)", adv, pos)
	}
}

func TestPurgedRepositoryBlocksLateIngest(t *testing.T) {
	st, _, svc, _ := openTestIngestEnv(t)
	ctx := context.Background()

	repoID := model.NewRepositoryID().String()
	nowUS := time.Now().UnixMicro()

	if err := st.WithWriteTx(ctx, func(tx *store.Tx) error {
		return tx.UpsertRepository(store.Repository{
			RepositoryID:       repoID,
			RepositoryRevision: 1,
			ObjectFormat:       "sha1",
			CommonDirDev:       1,
			CommonDirIno:       2,
			CurrentPath:        "/tmp/repo-purge",
			RecordedAtUS:       nowUS,
			PayloadJSON:        "{}",
		})
	}); err != nil {
		t.Fatalf("seed purge fixture: %v", err)
	}

	raw := []byte(`{"type":"user_message","text":"repo scoped message"}`)
	if _, err := commitExternalChunkedForTest(ctx, st, svc, ExternalBatch{
		SourceInstanceID: "session-codex:repo-purge",
		SourceRevision:   strings.Repeat("e", 64),
		RepositoryID:     &repoID,
		Records: []ExternalRecord{
			{
				SourceSessionRef: "sess-rp",
				ObservationRole:  model.ObservationRoleMessage,
				SourceRole:       model.SourceRoleUser,
				RawBytes:         raw,
				ByteStart:        0,
				ByteEnd:          int64(len(raw) + 1),
				SurfaceEligible:  true,
			},
		},
	}); err != nil {
		t.Fatalf("commit repo record: %v", err)
	}

	purgeRes, err := st.PurgeRepository(ctx, store.PurgeRepositoryRequest{
		RepositoryID:       repoID,
		RepositoryRevision: 1,
		PurgeJobID:         "req-purge-repo-1",
	})
	if err != nil {
		t.Fatalf("PurgeRepository failed: %v", err)
	}
	if purgeRes.Stage != "purged" || purgeRes.DeletionGeneration != 1 {
		t.Fatalf("unexpected PurgeRepository result: %+v", purgeRes)
	}

	raw2 := []byte(`{"type":"user_message","text":"late in-flight capture"}`)
	_, err = commitExternalChunkedForTest(ctx, st, svc, ExternalBatch{
		SourceInstanceID: "session-codex:repo-purge-late",
		SourceRevision:   strings.Repeat("f", 64),
		RepositoryID:     &repoID,
		Records: []ExternalRecord{
			{
				SourceSessionRef: "sess-rp-late",
				RawBytes:         raw2,
				ByteStart:        0,
				ByteEnd:          int64(len(raw2) + 1),
			},
		},
	})
	if !IsPurgeError(err) || !errors.Is(err, ErrSourcePurged) {
		t.Fatalf("expected ErrSourcePurged for late capture on purged repo, got %v", err)
	}
}

func TestWatermarkStateCoversAndFence(t *testing.T) {
	var nilState *watermarkState
	if nilState.Covers(0, 10) {
		t.Fatalf("nil watermarkState must not cover any range")
	}

	inst := "session-codex:covers-test"
	rev := strings.Repeat("a", 64)
	fence := int64(100)
	st, err := newWatermarkState(nil, inst, rev, nil, "append", &fence, 1)
	if err != nil {
		t.Fatalf("newWatermarkState: %v", err)
	}
	if _, err := st.Advance(100, 200); err != nil {
		t.Fatalf("Advance [100,200): %v", err)
	}
	if !st.Covers(100, 200) || st.Covers(50, 150) || st.Covers(0, 50) || st.Covers(150, 201) || st.Covers(50, 50) || st.Covers(-1, 10) {
		t.Fatalf("unexpected fenced Covers result")
	}
	if _, err := st.Advance(0, 100); err != nil {
		t.Fatalf("Advance [0,100): %v", err)
	}
	if !st.Covers(0, 100) || st.Covers(99, 101) {
		t.Fatalf("unexpected full-prefix Covers result")
	}

	unfenced, err := newWatermarkState(nil, inst, rev, nil, "append", nil, 1)
	if err != nil {
		t.Fatalf("newWatermarkState unfenced: %v", err)
	}
	if _, err := unfenced.Advance(0, 100); err != nil {
		t.Fatalf("Advance unfenced: %v", err)
	}
	if !unfenced.Covers(0, 100) || !unfenced.Covers(25, 75) || unfenced.Covers(50, 101) || unfenced.Covers(80, 20) {
		t.Fatalf("unexpected unfenced Covers result")
	}
}

func TestCommitExternalBatchFenceStraddlingRejectedAsInvalidRecord(t *testing.T) {
	st, _, svc, _ := openTestIngestEnv(t)
	ctx := context.Background()

	inst := "session-codex:fence-straddle-test"
	rev := strings.Repeat("b", 64)
	fence := int64(100)

	postFenceRec := ExternalRecord{
		SourceSessionRef: "sess-fence",
		SourceKind:       model.EvidenceSourceCodexSessionJSONL,
		ObservationRole:  model.ObservationRoleMessage,
		SourceRole:       model.SourceRoleUser,
		RawBytes:         []byte(`{"type":"user_message","text":"post-fence record"}`),
		ByteStart:        100,
		ByteEnd:          200,
		SurfaceEligible:  true,
	}
	preFenceRec := ExternalRecord{
		SourceSessionRef: "sess-fence",
		SourceKind:       model.EvidenceSourceCodexSessionJSONL,
		ObservationRole:  model.ObservationRoleMessage,
		SourceRole:       model.SourceRoleUser,
		RawBytes:         []byte(`{"type":"user_message","text":"pre-fence record"}`),
		ByteStart:        0,
		ByteEnd:          100,
		SurfaceEligible:  true,
	}
	straddleRec := ExternalRecord{
		SourceSessionRef: "sess-fence",
		SourceKind:       model.EvidenceSourceCodexSessionJSONL,
		ObservationRole:  model.ObservationRoleMessage,
		SourceRole:       model.SourceRoleUser,
		RawBytes:         []byte(`{"type":"user_message","text":"straddling record"}`),
		ByteStart:        50,
		ByteEnd:          150,
		SurfaceEligible:  true,
	}

	commit := func(recs ...ExternalRecord) (WatermarkAdvance, error) {
		var adv WatermarkAdvance
		err := st.WithWriteTx(ctx, func(tx *store.Tx) error {
			var err error
			adv, err = svc.CommitExternalBatch(ctx, tx, ExternalBatch{
				SourceInstanceID: inst,
				SourceRevision:   rev,
				RevisionMode:     "append",
				OriginFence:      &fence,
				Records:          recs,
			})
			return err
		})
		return adv, err
	}

	adv, err := commit(postFenceRec)
	if err != nil {
		t.Fatalf("commit post-fence [100,200): %v", err)
	}
	if adv.InsertedRecords != 1 || adv.LastSequence != 200 {
		t.Fatalf("unexpected post-fence advance: %+v", adv)
	}
	if adv.Watermark.EarlierFenceByte == nil || *adv.Watermark.EarlierFenceByte != 100 ||
		adv.Watermark.EarlierThroughByte == nil || *adv.Watermark.EarlierThroughByte != 0 {
		t.Fatalf("unexpected fenced watermark: %+v", adv.Watermark)
	}

	_, err = commit(straddleRec)
	if !errors.Is(err, ErrInvalidRecord) || errors.Is(err, ErrStoreCorrupt) {
		t.Fatalf("straddling [50,150) with prefixEnd=0: got err=%v, want ErrInvalidRecord (not ErrStoreCorrupt)", err)
	}

	adv, err = commit(postFenceRec)
	if err != nil {
		t.Fatalf("replay post-fence [100,200): %v", err)
	}
	if adv.SkippedExisting != 1 || adv.InsertedRecords != 0 {
		t.Fatalf("unexpected post-fence replay advance: %+v", adv)
	}

	adv, err = commit(preFenceRec)
	if err != nil {
		t.Fatalf("commit pre-fence [0,100): %v", err)
	}
	if adv.InsertedRecords != 1 || adv.Watermark.EarlierThroughByte == nil || *adv.Watermark.EarlierThroughByte != 100 {
		t.Fatalf("unexpected pre-fence advance: %+v", adv)
	}

	_, err = commit(straddleRec)
	if !errors.Is(err, ErrInvalidRecord) || errors.Is(err, ErrStoreCorrupt) {
		t.Fatalf("straddling [50,150) with prefixEnd=100: got err=%v, want ErrInvalidRecord (not ErrStoreCorrupt)", err)
	}

	adv, err = commit(preFenceRec)
	if err != nil {
		t.Fatalf("replay pre-fence [0,100): %v", err)
	}
	if adv.SkippedExisting != 1 || adv.InsertedRecords != 0 {
		t.Fatalf("unexpected pre-fence replay advance: %+v", adv)
	}
}
