package ingest

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"evertrace/internal/model"
	"evertrace/internal/security"
	"evertrace/internal/store"
)

func openTestIngestEnv(t *testing.T) (*store.Store, *security.DeviceKey, *Service, string) {
	t.Helper()
	// Use short private dir to stay well under socket/path limits.
	base := t.TempDir()
	if err := os.Chmod(base, 0o700); err != nil {
		t.Fatalf("chmod temp dir: %v", err)
	}
	dataDir := filepath.Join(base, "data")
	if err := os.MkdirAll(dataDir, 0o700); err != nil {
		t.Fatalf("mkdir dataDir: %v", err)
	}
	keysDir := filepath.Join(dataDir, "keys")
	key, err := security.LoadOrCreateDeviceKey(keysDir)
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
	if adv1.Watermark.ConfirmedPrefixDigest == nil || len(*adv1.Watermark.ConfirmedPrefixDigest) != 64 {
		t.Fatalf("expected 64-hex confirmed_prefix_digest, got %v", adv1.Watermark.ConfirmedPrefixDigest)
	}

	// Zero filesystem CAS/Spool invariant: neither cas/ nor spool/ should be created!
	for _, forbidden := range []string{"cas", "spool"} {
		if _, err := os.Stat(filepath.Join(dataDir, forbidden)); !os.IsNotExist(err) {
			t.Fatalf("ExternalIndexed MUST NOT create %s directory on disk", forbidden)
		}
	}

	// Commit batch2 continuing the chain, plus verify idempotent replay of batch1 record.
	batch2 := ExternalBatch{
		SourceInstanceID: batch1.SourceInstanceID,
		SourceRevision:   batch1.SourceRevision,
		RevisionMode:     "append",
		Records: []ExternalRecord{
			batch1.Records[0], // replay already-covered range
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

	// Verify exact ETC1 chain digest independently.
	prot1 := security.Protect(line1, nil)
	prot2 := security.Protect(line2, nil)
	d1, err := ConfirmedPrefixDigest(batch1.SourceInstanceID, batch1.SourceRevision, 0, int64(len(line1)+1), nil, CasDigestForProtectedBytes(prot1.Protected))
	if err != nil {
		t.Fatalf("ConfirmedPrefixDigest 1: %v", err)
	}
	d2, err := ConfirmedPrefixDigest(batch1.SourceInstanceID, batch1.SourceRevision, int64(len(line1)+1), int64(len(line1)+1+len(line2)+1), &d1, CasDigestForProtectedBytes(prot2.Protected))
	if err != nil {
		t.Fatalf("ConfirmedPrefixDigest 2: %v", err)
	}
	if *adv1.Watermark.ConfirmedPrefixDigest != d1 || *adv2.Watermark.ConfirmedPrefixDigest != d2 {
		t.Fatalf("prefix digest mismatch: got (%s, %s), want (%s, %s)",
			*adv1.Watermark.ConfirmedPrefixDigest, *adv2.Watermark.ConfirmedPrefixDigest, d1, d2)
	}

	// Verify zero unredacted secrets in SQLite source_records and search_docs.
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
		// FTS search must find redacted content and NEVER match raw secret.
		hits, err := rx.SearchFTS(store.FTSSearchRequest{Query: secret, Limit: 10})
		if err != nil {
			return err
		}
		if len(hits) != 0 {
			t.Fatalf("raw secret matched FTS5 search: %d hits", len(hits))
		}
		hits2, err := rx.SearchFTS(store.FTSSearchRequest{Query: "configuring safely", Limit: 10})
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

	// Non-contiguous byte gap must fail closed with ErrInvalidRecord.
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
	err = st.WithWriteTx(ctx, func(tx *store.Tx) error {
		_, err := svc.CommitExternalBatch(ctx, tx, gapBatch)
		return err
	})
	if !errors.Is(err, ErrInvalidRecord) {
		t.Fatalf("expected ErrInvalidRecord on non-contiguous gap, got %v", err)
	}
}

func TestCommitExternalBatchMax200RowsGuardAndChunkedConcurrentReaders(t *testing.T) {
	st, _, svc, _ := openTestIngestEnv(t)
	ctx := context.Background()

	// Single tx with 201 rows MUST be rejected (binding Step 0 finding #451).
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

	// Chunked 450 rows commits across 3 transactions (200 + 200 + 50) concurrently with readers.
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
						_, err := rx.SearchFTS(store.FTSSearchRequest{Query: "row number", Limit: 5})
						return err
					})
				}
			}
		}()
	}

	adv, err := svc.CommitExternalChunked(ctx, ExternalBatch{
		SourceInstanceID: "session-pi:sess-450",
		SourceRevision:   strings.Repeat("c", 64),
		Records:          records,
	})
	close(stopReaders)
	wg.Wait()

	if err != nil {
		t.Fatalf("CommitExternalChunked 450 rows failed: %v", err)
	}
	if adv.InsertedRecords != 450 || adv.LastSequence != pos {
		t.Fatalf("unexpected chunked advance: %+v (want seq=%d)", adv, pos)
	}
}

func TestToolCallResultPairingWorkBindings(t *testing.T) {
	st, _, svc, _ := openTestIngestEnv(t)
	ctx := context.Background()

	inst := "session-codex:pair-test"
	rev := strings.Repeat("d", 64)

	// 1. Intent alone -> provisional
	callBytes := []byte(`{"type":"response_item","payload":{"type":"function_call","call_id":"call_42","name":"read_file"}}`)
	if _, err := svc.CommitExternalChunked(ctx, ExternalBatch{
		SourceInstanceID: inst,
		SourceRevision:   rev,
		Records: []ExternalRecord{
			{
				SourceSessionRef: "sess-pair",
				ObservationRole:  model.ObservationRoleIntent,
				SourceRole:       model.SourceRoleAssistant,
				RawBytes:         callBytes,
				ByteStart:        0,
				ByteEnd:          int64(len(callBytes) + 1),
				ToolCallID:       "call_42",
				ToolName:         "read_file",
				ToolNamespace:    "sess-pair",
			},
		},
	}); err != nil {
		t.Fatalf("commit intent: %v", err)
	}

	checkBinding := func(wantState string, wantGen int64, wantIntents, wantResults int) {
		t.Helper()
		if err := st.WithReadTx(ctx, func(rx *store.ReadTx) error {
			wb, err := loadCurrentWorkBinding(rx.Conn(), workBindingKindOperation, "toolcall:sess-pair:call_42")
			if err != nil {
				return err
			}
			if wb == nil {
				t.Fatalf("expected work_binding row")
			}
			if wb.ResolutionState != wantState || wb.Generation != wantGen {
				t.Fatalf("work_binding got state=%q gen=%d, want state=%q gen=%d", wb.ResolutionState, wb.Generation, wantState, wantGen)
			}
			var p toolBindingPayload
			if err := json.Unmarshal([]byte(wb.PayloadJSON), &p); err != nil {
				return err
			}
			if len(p.IntentObsIDs) != wantIntents || len(p.ResultObsIDs) != wantResults {
				t.Fatalf("payload intents=%d results=%d, want %d/%d", len(p.IntentObsIDs), len(p.ResultObsIDs), wantIntents, wantResults)
			}
			return nil
		}); err != nil {
			t.Fatalf("checkBinding: %v", err)
		}
	}
	checkBinding("provisional", 1, 1, 0)

	// 2. Matching Result -> paired (gen 2)
	outBytes := []byte(`{"type":"response_item","payload":{"type":"function_call_output","call_id":"call_42","output":"ok"}}`)
	start2 := int64(len(callBytes) + 1)
	if _, err := svc.CommitExternalChunked(ctx, ExternalBatch{
		SourceInstanceID: inst,
		SourceRevision:   rev,
		Records: []ExternalRecord{
			{
				SourceSessionRef: "sess-pair",
				ObservationRole:  model.ObservationRoleResult,
				SourceRole:       model.SourceRoleTool,
				RawBytes:         outBytes,
				ByteStart:        start2,
				ByteEnd:          start2 + int64(len(outBytes)+1),
				ToolCallID:       "call_42",
				ToolNamespace:    "sess-pair",
			},
		},
	}); err != nil {
		t.Fatalf("commit result: %v", err)
	}
	checkBinding("paired", 2, 1, 1)

	// 3. Conflicting second Result -> conflicted (gen 3)
	outBytes2 := []byte(`{"type":"response_item","payload":{"type":"function_call_output","call_id":"call_42","output":"dup"}}`)
	start3 := start2 + int64(len(outBytes)+1)
	if _, err := svc.CommitExternalChunked(ctx, ExternalBatch{
		SourceInstanceID: inst,
		SourceRevision:   rev,
		Records: []ExternalRecord{
			{
				SourceSessionRef: "sess-pair",
				ObservationRole:  model.ObservationRoleResult,
				SourceRole:       model.SourceRoleTool,
				RawBytes:         outBytes2,
				ByteStart:        start3,
				ByteEnd:          start3 + int64(len(outBytes2)+1),
				ToolCallID:       "call_42",
				ToolNamespace:    "sess-pair",
			},
		},
	}); err != nil {
		t.Fatalf("commit duplicate result: %v", err)
	}
	checkBinding("conflicted", 3, 1, 2)
}

func TestSingleTxHardPurgeObjectAndRepositoryBlocksLateIngest(t *testing.T) {
	st, _, svc, _ := openTestIngestEnv(t)
	ctx := context.Background()

	repoID := model.NewRepositoryID().String()
	atomID := model.NewAtomID()
	revID := model.NewRevisionID().String()
	nowUS := time.Now().UnixMicro()

	// Seed a repository, an atom, and a source record in that repository.
	if err := st.WithWriteTx(ctx, func(tx *store.Tx) error {
		if err := tx.UpsertRepository(store.Repository{
			RepositoryID:       repoID,
			RepositoryRevision: 1,
			ObjectFormat:       "sha1",
			CommonDirDev:       1,
			CommonDirIno:       2,
			CurrentPath:        "/tmp/repo-purge",
			RecordedAtUS:       nowUS,
			PayloadJSON:        "{}",
		}); err != nil {
			return err
		}
		if err := tx.UpsertAtom(store.Atom{
			RevisionID:      revID,
			AtomID:          atomID.String(),
			IsCurrent:       true,
			Kind:            "fact",
			ScopeKind:       "repository",
			RepositoryID:    &repoID,
			LifecycleStatus: "active",
			EpistemicStatus: "observed",
			Authority:       "user_explicit",
			Subject:         "deploy",
			Predicate:       "uses",
			Text:            "canary_purge_atom_token",
			CreatedAtUS:     nowUS,
			OccurredAtUS:    nowUS,
			IngestedAtUS:    nowUS,
			PayloadJSON:     "{}",
		}); err != nil {
			return err
		}
		objKind := "atom_revision"
		srcRef := atomID.String()
		_, err := tx.UpsertSearchDoc(store.SearchDoc{
			DocID:                revID,
			RowVariant:           "object",
			SourceRef:            &srcRef,
			ObjectKind:           &objKind,
			InstructionAuthority: "none",
			RepositoryID:         &repoID,
			Text:                 "canary_purge_atom_token",
		})
		return err
	}); err != nil {
		t.Fatalf("seed purge fixture: %v", err)
	}

	// Optimistic deletion generation mismatch must fail with ErrConflict.
	badGen := int64(99)
	guards, err := model.DeriveObjectDeletionGuards(
		model.ObjectDeletionTarget{Kind: model.ProposalTargetAtom, AtomID: atomID},
		"fact",
		[]string{"canary_purge_atom_token"},
		repoID,
		[]string{},
	)
	if err != nil {
		t.Fatalf("DeriveObjectDeletionGuards: %v", err)
	}
	if _, err := svc.PurgeObject(ctx, ObjectForgetReq{
		ForgetObjectRequest: store.ForgetObjectRequest{
			TargetKind: "atom",
			TargetID:   atomID.String(),
			Guards:     guards,
		},
		ExpectedDeletionGeneration: &badGen,
		RequestID:                  "req-forget-bad",
	}); !errors.Is(err, ErrConflict) {
		t.Fatalf("expected ErrConflict on wrong deletion generation, got %v", err)
	}

	// Valid PurgeObject succeeds atomically & replays idempotently.
	zeroGen := int64(0)
	res, err := svc.PurgeObject(ctx, ObjectForgetReq{
		ForgetObjectRequest: store.ForgetObjectRequest{
			TargetKind: "atom",
			TargetID:   atomID.String(),
			Guards:     guards,
		},
		ExpectedDeletionGeneration: &zeroGen,
		RequestID:                  "req-forget-1",
	})
	if err != nil {
		t.Fatalf("PurgeObject failed: %v", err)
	}
	if res.DeletionGeneration != 1 || res.DeletedSearchDocs != 1 {
		t.Fatalf("unexpected PurgeObject result: %+v", res)
	}

	// Commit a record in repoID, then PurgeRepository atomically.
	raw := []byte(`{"type":"user_message","text":"repo scoped message"}`)
	if _, err := svc.CommitExternalChunked(ctx, ExternalBatch{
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

	purgeRes, err := svc.PurgeRepository(ctx, RepoScopePurgeReq{
		PurgeRepositoryRequest: store.PurgeRepositoryRequest{
			RepositoryID:       repoID,
			RepositoryRevision: 1,
		},
		ExpectedPurgeGeneration: &zeroGen,
		RequestID:               "req-purge-repo-1",
	})
	if err != nil {
		t.Fatalf("PurgeRepository failed: %v", err)
	}
	if purgeRes.Stage != "purged" || purgeRes.DeletionGeneration != 1 {
		t.Fatalf("unexpected PurgeRepository result: %+v", purgeRes)
	}

	// Late in-flight capture into the purged repository MUST be rejected fail-closed!
	raw2 := []byte(`{"type":"user_message","text":"late in-flight capture"}`)
	_, err = svc.CommitExternalChunked(ctx, ExternalBatch{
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
	if !errors.Is(err, ErrSourcePurged) {
		t.Fatalf("expected ErrSourcePurged for late capture on purged repo, got %v", err)
	}
}

func TestReadExternalIndexedProtectedBytesGracefulDegrade(t *testing.T) {
	_, key, _, dataDir := openTestIngestEnv(t)
	ctx := context.Background()

	rootDir := filepath.Join(filepath.Dir(dataDir), "sessions")
	if err := os.MkdirAll(rootDir, 0o700); err != nil {
		t.Fatalf("mkdir sessions: %v", err)
	}
	rel := "sample.jsonl"
	abs := filepath.Join(rootDir, rel)
	rawLine := []byte(`{"msg":"token=supersecret_token_99999"}` + "\n")
	if err := os.WriteFile(abs, rawLine, 0o600); err != nil {
		t.Fatalf("write sample: %v", err)
	}

	root, err := security.OpenExternalSource(rootDir)
	if err != nil {
		t.Fatalf("OpenExternalSource: %v", err)
	}
	defer root.Close()

	prot := security.Protect(rawLine[:len(rawLine)-1], key)
	expectedCAS := CasDigestForProtectedBytes(prot.Protected)

	got, err := ReadExternalIndexedProtectedBytes(ctx, root, rel, 0, int64(len(rawLine)), expectedCAS, 4096, key)
	if err != nil {
		t.Fatalf("ReadExternalIndexedProtectedBytes: %v", err)
	}
	if strings.Contains(string(got), "supersecret_token_99999") || !strings.Contains(string(got), security.RedactionToken) {
		t.Fatalf("expected redacted bytes, got %q", string(got))
	}

	// Delete external transcript -> graceful degradation (ErrExternalSourceUnavailable).
	if err := os.Remove(abs); err != nil {
		t.Fatalf("remove sample: %v", err)
	}
	if _, err := ReadExternalIndexedProtectedBytes(ctx, root, rel, 0, int64(len(rawLine)), expectedCAS, 4096, key); !errors.Is(err, ErrExternalSourceUnavailable) {
		t.Fatalf("expected ErrExternalSourceUnavailable after file removal, got %v", err)
	}
}
