package governance

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"evertrace/internal/ipc"
	"evertrace/internal/model"
	"evertrace/internal/store"
)

type opsMemCASReader struct {
	blobs map[string][]byte
}

func (m *opsMemCASReader) ReadProtectedSource(_ context.Context, rec store.SourceRecord, _ uint64) ([]byte, error) {
	b, ok := m.blobs[rec.CasRef]
	if !ok {
		return nil, os.ErrNotExist
	}
	return b, nil
}

func TestExport64ItemsAndWebPathRedaction(t *testing.T) {
	env := newOpsTestEnv(t)
	ctx := context.Background()

	// 0 selections -> failed (export_budget_exceeded or invalid selection).
	emptyWeb, err := env.svc.ExportForWeb(ctx, nil)
	if err != nil {
		t.Fatalf("ExportForWeb(nil): %v", err)
	}
	if emptyWeb.Result.Status != ipc.HumanExportFailed {
		t.Fatalf("expected failed status for empty selection, got %+v", emptyWeb.Result)
	}
	if emptyWeb.Result.Path != nil {
		t.Fatalf("expected nil Path on failed Web export, got %q", *emptyWeb.Result.Path)
	}

	// Seed 65 atoms.
	selections := make([]ipc.HumanExportSelection, 65)
	for i := 0; i < 65; i++ {
		atomID := opsMustAtomID(t)
		revID := opsMustRevisionID(t)
		opsSeedAtom(t, env.store, atomID, revID, "global", nil, "user_explicit",
			fmt.Sprintf("subject-%02d", i+1),
			fmt.Sprintf("body content for item %02d", i+1),
			"", env.nowUS())
		selections[i] = ipc.HumanExportSelection{ObjectRef: atomID.String()}
	}

	// 65 selections -> export_budget_exceeded!
	overWeb, err := env.svc.ExportForWeb(ctx, selections)
	if err != nil {
		t.Fatalf("ExportForWeb(65): %v", err)
	}
	if overWeb.Result.Status != ipc.HumanExportFailed || overWeb.Result.Reason == nil || *overWeb.Result.Reason != "export_budget_exceeded" {
		t.Fatalf("expected failed(export_budget_exceeded) for 65 items, got %+v", overWeb.Result)
	}
	if overWeb.Result.Path != nil {
		t.Fatalf("Web export must redact Path even on failure")
	}

	// Exact 64 selections via Web MUST publish AND redact Path == nil!
	webRes, err := env.svc.ExportForWeb(ctx, selections[:64])
	if err != nil {
		t.Fatalf("ExportForWeb(64): %v", err)
	}
	if webRes.Result.Status != ipc.HumanExportPublished {
		t.Fatalf("expected published for 64 selections, got %+v", webRes.Result)
	}
	if webRes.Result.Path != nil {
		t.Fatalf("SECURITY VIOLATION: Web export leaked local path: %q", *webRes.Result.Path)
	}
	if webRes.Result.ExportID == nil || !ValidExportID(*webRes.Result.ExportID) {
		t.Fatalf("invalid export_id: %v", webRes.Result.ExportID)
	}
	if webRes.Result.ObjectCount != 64 {
		t.Fatalf("expected ObjectCount=64, got %d", webRes.Result.ObjectCount)
	}
	// Exactly 64 object files (`01-object.md`..`64-object.md`).
	if len(webRes.Files) != 64 || webRes.Files[0].FileName != "01-object.md" || webRes.Files[63].FileName != "64-object.md" {
		t.Fatalf("expected 64 sorted object files 01..64-object.md, got len=%d", len(webRes.Files))
	}

	// Verify 0700 directory & 0600 file permissions on disk.
	expDir := filepath.Join(env.dataDir, "exports", *webRes.Result.ExportID)
	dirInfo, err := os.Stat(expDir)
	if err != nil {
		t.Fatalf("stat export dir: %v", err)
	}
	if dirInfo.Mode().Perm() != 0o700 {
		t.Fatalf("expected export dir 0700, got %o", dirInfo.Mode().Perm())
	}
	fInfo, err := os.Stat(filepath.Join(expDir, "01-object.md"))
	if err != nil {
		t.Fatalf("stat 01-object.md: %v", err)
	}
	if fInfo.Mode().Perm() != 0o600 {
		t.Fatalf("expected 01-object.md 0600, got %o", fInfo.Mode().Perm())
	}

	// Verify Export(..., redactPath=true) also guarantees Path == nil,
	// whereas CLI export (redactPath=false) retains local path.
	directWeb := env.svc.Export(ctx, selections[:2], true)
	if directWeb.Status != ipc.HumanExportPublished || directWeb.Path != nil {
		t.Fatalf("expected direct Web export published with Path==nil, got %+v", directWeb)
	}
	cliRes := env.svc.Export(ctx, selections[:2], false)
	if cliRes.Status != ipc.HumanExportPublished {
		t.Fatalf("expected CLI export published, got %+v", cliRes)
	}
	if cliRes.Path == nil || *cliRes.Path == "" {
		t.Fatal("expected CLI export to retain local path")
	}
	if cliRes.ExportID == nil || filepath.Base(*cliRes.Path) != *cliRes.ExportID {
		t.Fatalf("CLI path %q does not match export_id %v", *cliRes.Path, cliRes.ExportID)
	}
}

func TestExportSourceRecordUTF8AndBinaryAndAccessChecks(t *testing.T) {
	utf8Payload := []byte("hello protected utf8 transcript line\n")
	binPayload := []byte{0xff, 0xfe, 0x00, 0x01, 0x80, 0x99, 0xaa}
	casReader := &opsMemCASReader{
		blobs: map[string][]byte{
			"blake3:utf8blob": utf8Payload,
			"blake3:binblob":  binPayload,
		},
	}

	env := newOpsTestEnv(t, func(o *OpsServiceOptions) {
		o.CASReader = casReader
	})
	ctx := context.Background()

	repoOK := opsMustRepoID(t)
	repoDisabled := opsMustRepoID(t)
	opsSeedRepo(t, env.store, repoOK, "/workspace/ok", 1, false, false, env.nowUS())
	opsSeedRepo(t, env.store, repoDisabled, "/workspace/disabled", 1, true, false, env.nowUS())

	obsUTF8 := "obs:" + opsMustUUIDv7(t)
	recUTF8 := "rec:" + opsMustUUIDv7(t)
	obsBin := "obs:" + opsMustUUIDv7(t)
	recBin := "rec:" + opsMustUUIDv7(t)
	repoOKStr := repoOK.String()

	if err := env.store.WithWriteTx(ctx, func(tx *store.Tx) error {
		if err := tx.UpsertSourceRecord(store.SourceRecord{
			SourceObservationID: obsUTF8, SourceReceiptID: recUTF8,
			SourceInstanceID: "si:1", SourceRevision: "rev:1", SourceRecordIdentity: "rid:1",
			SourceSessionRef: "sess:1", SourceKind: "codex_session", ObservationRole: "user",
			ArchiveMode: "exact", SourceSequence: 1, CasRef: "blake3:utf8blob",
			ProtectedLength: int64(len(utf8Payload)), OriginalLength: int64(len(utf8Payload)),
			EventTimeUS: env.nowUS(), RecordedAtUS: env.nowUS(), RepositoryID: &repoOKStr,
			ReceiptJSON: `{"ok":true}`, ObservationJSON: `{"role":"user"}`,
		}); err != nil {
			return err
		}
		return tx.UpsertSourceRecord(store.SourceRecord{
			SourceObservationID: obsBin, SourceReceiptID: recBin,
			SourceInstanceID: "si:1", SourceRevision: "rev:1", SourceRecordIdentity: "rid:2",
			SourceSessionRef: "sess:1", SourceKind: "codex_session", ObservationRole: "assistant",
			ArchiveMode: "exact", SourceSequence: 2, CasRef: "blake3:binblob",
			ProtectedLength: int64(len(binPayload)), OriginalLength: int64(len(binPayload)),
			EventTimeUS: env.nowUS(), RecordedAtUS: env.nowUS(), RepositoryID: &repoOKStr,
			ReceiptJSON: `{"ok":true}`, ObservationJSON: `{"role":"assistant"}`,
		})
	}); err != nil {
		t.Fatalf("seed source records: %v", err)
	}

	res, err := env.svc.ExportForWeb(ctx, []ipc.HumanExportSelection{
		{ObjectRef: obsUTF8},
		{ObjectRef: obsBin},
	})
	if err != nil {
		t.Fatalf("ExportForWeb source records: %v", err)
	}
	if res.Result.Status != ipc.HumanExportPublished || res.Result.Path != nil {
		t.Fatalf("expected published Web export with nil Path, got %+v", res.Result)
	}
	exportID := *res.Result.ExportID

	// Verify UTF-8 text is inlined in 01-object.md and binary payload is in 02-protected.bin.
	f1 := "01-object.md"
	md1, err := env.svc.ReadExportDownload(ctx, exportID, &f1, 0, ExportStreamChunkBytes)
	if err != nil {
		t.Fatalf("read 01-object.md: %v", err)
	}
	if !strings.Contains(string(md1.Data), "hello protected utf8 transcript line") {
		t.Fatalf("expected inline UTF-8 protected text in 01-object.md, got:\n%s", string(md1.Data))
	}

	fBin := "02-protected.bin"
	binFile, err := env.svc.ReadExportDownload(ctx, exportID, &fBin, 0, ExportStreamChunkBytes)
	if err != nil {
		t.Fatalf("read 02-protected.bin: %v", err)
	}
	if !bytes.Equal(binFile.Data, binPayload) {
		t.Fatalf("binary attachment mismatch: got %x want %x", binFile.Data, binPayload)
	}

	// Atom in disabled repo MUST be denied!
	disabledAtomID := opsMustAtomID(t)
	opsSeedAtom(t, env.store, disabledAtomID, opsMustRevisionID(t), "repository", &repoDisabled, "user_explicit", "secret-repo", "should not export", "", env.nowUS())
	deniedRes, err := env.svc.ExportForWeb(ctx, []ipc.HumanExportSelection{{ObjectRef: disabledAtomID.String()}})
	if err != nil {
		t.Fatalf("ExportForWeb disabled repo: %v", err)
	}
	if deniedRes.Result.Status != ipc.HumanExportDenied {
		t.Fatalf("expected HumanExportDenied for disabled repo, got %+v", deniedRes.Result)
	}

	// Expected revision mismatch MUST conflict!
	okAtomID := opsMustAtomID(t)
	okRev := opsMustRevisionID(t)
	opsSeedAtom(t, env.store, okAtomID, okRev, "repository", &repoOK, "user_explicit", "s", "t", "", env.nowUS())
	wrongRev := opsMustRevisionID(t).String()
	conflictRes, err := env.svc.ExportForWeb(ctx, []ipc.HumanExportSelection{
		{ObjectRef: okAtomID.String(), ExpectedRevisionRef: &wrongRev},
	})
	if err != nil {
		t.Fatalf("ExportForWeb conflict: %v", err)
	}
	if conflictRes.Result.Status != ipc.HumanExportConflict {
		t.Fatalf("expected HumanExportConflict on expected_revision mismatch, got %+v", conflictRes.Result)
	}
}

func TestExportStreaming64KiBChunk0PreflightAndMidStreamSessionAbort(t *testing.T) {
	env := newOpsTestEnv(t)
	ctx := context.Background()

	// Seed a >150 KiB atom payload so exported markdown spans >= 3 64 KiB chunks.
	bigText := strings.Repeat("EverTrace-Streaming-Line-0123456789ABCDEF ", 4000) // ~168 KiB
	atomID := opsMustAtomID(t)
	opsSeedAtom(t, env.store, atomID, opsMustRevisionID(t), "global", nil, "user_explicit", "big-export", bigText, "", env.nowUS())

	res, err := env.svc.ExportForWeb(ctx, []ipc.HumanExportSelection{{ObjectRef: atomID.String()}})
	if err != nil || res.Result.Status != ipc.HumanExportPublished {
		t.Fatalf("ExportForWeb big atom: (%+v, %v)", res, err)
	}
	exportID := *res.Result.ExportID

	// Chunk-0 preflight rejects invalid IDs, traversal filenames, and missing files BEFORE returning a stream.
	_, err = env.svc.OpenExportDownloadStream(ctx, "../escape", "01-object.md", nil)
	opsAssertDomainErr(t, err, model.ErrorInvalidInput)

	_, err = env.svc.OpenExportDownloadStream(ctx, exportID, "../01-object.md", nil)
	opsAssertDomainErr(t, err, model.ErrorInvalidInput)

	_, err = env.svc.OpenExportDownloadStream(ctx, exportID, "64-object.md", nil)
	opsAssertDomainErr(t, err, model.ErrorNotFound)

	// Full multi-chunk lock-free streaming matches exact file bytes on disk.
	diskBytes, err := os.ReadFile(filepath.Join(env.dataDir, "exports", exportID, "01-object.md"))
	if err != nil {
		t.Fatalf("ReadFile exported 01-object.md: %v", err)
	}
	if len(diskBytes) < 2*ExportStreamChunkBytes {
		t.Fatalf("expected >= 128 KiB exported markdown, got %d bytes", len(diskBytes))
	}

	stream, err := env.svc.OpenExportDownloadStream(ctx, exportID, "01-object.md", func() bool { return true })
	if err != nil {
		t.Fatalf("OpenExportDownloadStream: %v", err)
	}
	if stream.MediaType() != "text/markdown; charset=utf-8" || stream.TotalBytes() != uint64(len(diskBytes)) {
		t.Fatalf("unexpected stream metadata: type=%q total=%d want=%d", stream.MediaType(), stream.TotalBytes(), len(diskBytes))
	}

	var assembled bytes.Buffer
	chunks := 0
	for {
		c, done, err := stream.NextChunk(ctx)
		if err != nil {
			t.Fatalf("NextChunk(%d): %v", chunks, err)
		}
		if len(c) > 0 {
			assembled.Write(c)
			chunks++
		}
		if done {
			break
		}
	}
	if chunks < 3 {
		t.Fatalf("expected >= 3 chunks of 64 KiB, got %d", chunks)
	}
	if !bytes.Equal(assembled.Bytes(), diskBytes) {
		t.Fatalf("streamed bytes (%d) != disk bytes (%d)", assembled.Len(), len(diskBytes))
	}

	// Mid-stream session revocation aborts NextChunk with ErrorUntrusted!
	active := true
	stream2, err := env.svc.OpenExportDownloadStream(ctx, exportID, "01-object.md", func() bool { return active })
	if err != nil {
		t.Fatalf("OpenExportDownloadStream #2: %v", err)
	}
	// Chunk 0 (preflighted) succeeds.
	c0, done, err := stream2.NextChunk(ctx)
	if err != nil || done || len(c0) == 0 {
		t.Fatalf("expected non-final chunk 0, got len=%d done=%v err=%v", len(c0), done, err)
	}
	// Revoke session before chunk 1 -> NextChunk MUST fail immediately with ErrorUntrusted!
	active = false
	_, _, err = stream2.NextChunk(ctx)
	opsAssertDomainErr(t, err, model.ErrorUntrusted)
}

func TestExportConfinedSymlinkRejection(t *testing.T) {
	env := newOpsTestEnv(t)
	ctx := context.Background()

	atomID := opsMustAtomID(t)
	opsSeedAtom(t, env.store, atomID, opsMustRevisionID(t), "global", nil, "user_explicit", "symlink-test", "body", "", env.nowUS())

	// Replace <data_dir>/exports with a symlink pointing outside data_dir.
	outside := filepath.Join(t.TempDir(), "outside-exports")
	if err := os.MkdirAll(outside, 0o700); err != nil {
		t.Fatalf("mkdir outside: %v", err)
	}
	if err := os.Symlink(outside, filepath.Join(env.dataDir, "exports")); err != nil {
		t.Fatalf("symlink exports: %v", err)
	}

	res, err := env.svc.ExportForWeb(ctx, []ipc.HumanExportSelection{{ObjectRef: atomID.String()}})
	if err != nil {
		t.Fatalf("ExportForWeb symlinked exports: %v", err)
	}
	if res.Result.Status != ipc.HumanExportFailed {
		t.Fatalf("SECURITY VIOLATION: expected confined export to reject symlinked exports dir, got %+v", res.Result)
	}
}
