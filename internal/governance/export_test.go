package governance

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"evertrace/internal/codec"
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

func expTestProcPayload(
	t *testing.T,
	procID model.ProcedureID,
	revID model.RevisionID,
	parentRev *model.RevisionID,
	scope model.Scope,
	supportRevs []model.RevisionID,
	evRefs []string,
	nowUS int64,
) string {
	t.Helper()
	gen := uint32(1)
	if parentRev != nil {
		gen = 2
	}
	pr := model.ProcedureRevision{
		ProcedureID:        procID,
		RevisionID:         revID,
		ParentRevisionID:   parentRev,
		RevisionGeneration: gen,
		Draft: model.ProcedureDraft{
			Scope:              scope,
			Title:              "Global Runbook",
			Summary:            "Runbook summary",
			Kind:               model.ProcedureKindWorkflow,
			When:               model.ProcedureWhen{Stage: "verify"},
			ConditionIRVersion: 1,
			ApplicabilityExpr:  model.ConstraintEq(model.FieldRevisionActive, model.BoolValue(true)),
			AvoidExpr:          model.ConstraintEq(model.FieldRevisionActive, model.BoolValue(false)),
			CompletionExpr:     model.ConstraintEq(model.FieldRevisionActive, model.BoolValue(false)),
			Actions:            model.ProcedureActions{Stages: []string{"step 1"}},
			Done: model.ProcedureDone{
				Success: []string{"done"},
				Abort:   []string{"abort"},
				Verify:  []string{"verify"},
			},
			EvidenceRefs:        evRefs,
			SupportRevisionRefs: supportRevs,
		},
		SourceWatermark: 1,
		CreatedAtUS:     nowUS,
	}
	raw, err := codec.MarshalCanonical(pr)
	if err != nil {
		t.Fatalf("MarshalCanonical procedure: %v", err)
	}
	return string(raw)
}

func expTestProposalPayload(
	t *testing.T,
	propID model.RevisionProposalID,
	propRev model.RevisionID,
	targetKind model.ProposalTargetKind,
	op model.ProposalOperation,
	payload model.ProposalPayload,
	evRefs []string,
	nowUS int64,
) string {
	t.Helper()
	p := model.RevisionProposal{
		ProposalID:         propID,
		ProposalRevisionID: propRev,
		TargetKind:         targetKind,
		Operation:          op,
		Payload:            payload,
		EvidenceRefs:       evRefs,
		SourceCohortRefs:   evRefs,
		Eligibility:        model.EligibilityManualRequired,
		Status:             model.ProposalStatusPending,
		CreatedBy:          model.ProposalCreatedByAgent,
		CreatedAtUS:        nowUS,
	}
	if err := p.Seal(); err != nil {
		t.Fatalf("Seal proposal: %v", err)
	}
	raw, err := codec.MarshalCanonical(p)
	if err != nil {
		t.Fatalf("MarshalCanonical proposal: %v", err)
	}
	return string(raw)
}

func expTestAtomDraft(
	scope model.Scope,
	obsID model.SourceObservationID,
	supports []model.RevisionID,
	nowUS int64,
) *model.AtomDraft {
	return &model.AtomDraft{
		Kind:            model.AtomKindFact,
		EpistemicStatus: model.EpistemicUnverified,
		Value: model.AtomValue{
			Text:      "global derived fact",
			Subject:   "deploy",
			Predicate: "uses",
		},
		Scope:                 scope,
		ApplicabilityExpr:     model.ApplicabilityAlways(),
		ValidityInterval:      model.ValidityInterval{ValidFromUS: nowUS},
		Provenance:            []model.AtomProvenance{model.ProvenanceAgentClaimed},
		SourceObservationRefs: []model.SourceObservationID{obsID},
		EvidenceRefs:          []string{obsID.String()},
		SupportsRevisionRefs:  supports,
	}
}

func expAssertStatus(
	t *testing.T,
	svc *OpsService,
	objectRef string,
	want ipc.HumanExportStatus,
	label string,
) {
	t.Helper()
	res := svc.Export(context.Background(), []ipc.HumanExportSelection{{ObjectRef: objectRef}}, true)
	if res.Status != want {
		t.Fatalf("%s: status=%q reason=%v want=%q", label, res.Status, expOptStr(res.Reason), want)
	}
	if res.Path != nil {
		t.Fatalf("%s: Web redacted export leaked Path=%q", label, *res.Path)
	}
}

func TestExportGlobalProcedureNestedSupportGates(t *testing.T) {
	ctx := context.Background()
	obsR1 := model.SourceObservationIDFromDigest([32]byte{0x11})
	obsR2 := model.SourceObservationIDFromDigest([32]byte{0x22})

	type mutateMode struct {
		name   string
		mutate func(t *testing.T, env *opsTestEnv, repoR1 model.RepositoryID, aR1 model.AtomID, aR1Rev model.RevisionID)
	}
	cases := []mutateMode{
		{
			name: "disabled_repo",
			mutate: func(t *testing.T, env *opsTestEnv, repoR1 model.RepositoryID, _ model.AtomID, _ model.RevisionID) {
				opsSeedRepo(t, env.store, repoR1, "/workspace/r1", 2, true, false, env.nowUS())
			},
		},
		{
			name: "trust_revoked_repo",
			mutate: func(t *testing.T, env *opsTestEnv, repoR1 model.RepositoryID, _ model.AtomID, _ model.RevisionID) {
				opsSeedRepo(t, env.store, repoR1, "/workspace/r1", 2, false, true, env.nowUS())
			},
		},
		{
			name: "forgotten_support_atom",
			mutate: func(t *testing.T, env *opsTestEnv, _ model.RepositoryID, aR1 model.AtomID, aR1Rev model.RevisionID) {
				guards, err := model.DeriveObjectDeletionGuards(
					model.ObjectDeletionTarget{Kind: model.ProposalTargetAtom, AtomID: aR1},
					"fact", []string{"r1-secret"}, "repo", []string{},
				)
				if err != nil {
					t.Fatalf("DeriveObjectDeletionGuards: %v", err)
				}
				if _, err := env.store.ForgetObject(ctx, store.ForgetObjectRequest{
					TargetKind:       "atom",
					TargetID:         aR1.String(),
					Guards:           guards,
					ExactRevisionIDs: []string{aR1Rev.String()},
					RecordedAtUS:     env.nowUS(),
				}); err != nil {
					t.Fatalf("ForgetObject: %v", err)
				}
			},
		},
		{
			name: "purged_repo",
			mutate: func(t *testing.T, env *opsTestEnv, repoR1 model.RepositoryID, _ model.AtomID, _ model.RevisionID) {
				if _, err := env.store.PurgeRepository(ctx, store.PurgeRepositoryRequest{
					RepositoryID:       repoR1.String(),
					RepositoryRevision: 1,
					RecordedAtUS:       env.nowUS(),
				}); err != nil {
					t.Fatalf("PurgeRepository: %v", err)
				}
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			env := newOpsTestEnv(t)
			nowUS := env.nowUS()
			repoR1 := opsMustRepoID(t)
			repoR2 := opsMustRepoID(t)
			opsSeedRepo(t, env.store, repoR1, "/workspace/r1", 1, false, false, nowUS)
			opsSeedRepo(t, env.store, repoR2, "/workspace/r2", 1, false, false, nowUS)

			aR1 := opsMustAtomID(t)
			aR1Rev := opsMustRevisionID(t)
			opsSeedAtom(t, env.store, aR1, aR1Rev, "repository", &repoR1, "user_explicit", "r1", "secret", "", nowUS)

			aR2 := opsMustAtomID(t)
			aR2Rev := opsMustRevisionID(t)
			opsSeedAtom(t, env.store, aR2, aR2Rev, "repository", &repoR2, "user_explicit", "r2", "clean", "", nowUS)

			// Global Procedure supported by R1 atom via nested draft.support_revision_refs.
			gProcR1 := opsMustProcID(t)
			gProcR1Rev := opsMustRevisionID(t)
			gProcR1JSON := expTestProcPayload(
				t, gProcR1, gProcR1Rev, nil, model.GlobalScope(),
				[]model.RevisionID{aR1Rev}, []string{obsR1.String()}, nowUS,
			)
			opsSeedProcedure(t, env.store, gProcR1, gProcR1Rev, "global", nil,
				"active_probationary", "Global R1 Proc", "depends on R1", gProcR1JSON, nowUS)

			// Clean Global Procedure supported by R2 atom.
			gProcR2 := opsMustProcID(t)
			gProcR2Rev := opsMustRevisionID(t)
			gProcR2JSON := expTestProcPayload(
				t, gProcR2, gProcR2Rev, nil, model.GlobalScope(),
				[]model.RevisionID{aR2Rev}, []string{obsR2.String()}, nowUS,
			)
			opsSeedProcedure(t, env.store, gProcR2, gProcR2Rev, "global", nil,
				"active_probationary", "Global R2 Proc", "depends on R2", gProcR2JSON, nowUS)

			// Global Atoms supported by R1 vs R2 via supports_revision_refs.
			gAtomR1 := opsMustAtomID(t)
			gAtomR1Rev := opsMustRevisionID(t)
			gAtomR1JSON := fmt.Sprintf(
				`{"atom_id":%q,"revision_id":%q,"scope":{"kind":"global"},"supports_revision_refs":[%q]}`,
				gAtomR1.String(), gAtomR1Rev.String(), aR1Rev.String(),
			)
			opsSeedAtom(t, env.store, gAtomR1, gAtomR1Rev, "global", nil,
				"user_explicit", "g-r1", "depends on R1", gAtomR1JSON, nowUS)

			gAtomR2 := opsMustAtomID(t)
			gAtomR2Rev := opsMustRevisionID(t)
			gAtomR2JSON := fmt.Sprintf(
				`{"atom_id":%q,"revision_id":%q,"scope":{"kind":"global"},"supports_revision_refs":[%q]}`,
				gAtomR2.String(), gAtomR2Rev.String(), aR2Rev.String(),
			)
			opsSeedAtom(t, env.store, gAtomR2, gAtomR2Rev, "global", nil,
				"user_explicit", "g-r2", "depends on R2", gAtomR2JSON, nowUS)

			// Baseline: all export cleanly while R1 and R2 are active.
			expAssertStatus(t, env.svc, gProcR1.String(), ipc.HumanExportPublished, "baseline gProcR1")
			expAssertStatus(t, env.svc, gProcR2.String(), ipc.HumanExportPublished, "baseline gProcR2")
			expAssertStatus(t, env.svc, gAtomR1.String(), ipc.HumanExportPublished, "baseline gAtomR1")
			expAssertStatus(t, env.svc, gAtomR2.String(), ipc.HumanExportPublished, "baseline gAtomR2")

			tc.mutate(t, env, repoR1, aR1, aR1Rev)

			// After R1 is disabled/revoked/forgotten/purged: R1-dependent globals MUST be Denied;
			// clean R2 & R2-dependent globals STILL Publish!
			expAssertStatus(t, env.svc, gProcR1.String(), ipc.HumanExportDenied, tc.name+" gProcR1")
			expAssertStatus(t, env.svc, gAtomR1.String(), ipc.HumanExportDenied, tc.name+" gAtomR1")
			expAssertStatus(t, env.svc, gProcR2.String(), ipc.HumanExportPublished, tc.name+" gProcR2")
			expAssertStatus(t, env.svc, gAtomR2.String(), ipc.HumanExportPublished, tc.name+" gAtomR2")
			expAssertStatus(t, env.svc, aR2.String(), ipc.HumanExportPublished, tc.name+" aR2")
		})
	}
}

func TestExportGlobalProposalNestedDependencyGates(t *testing.T) {
	env := newOpsTestEnv(t)
	ctx := context.Background()
	nowUS := env.nowUS()

	repoR1 := opsMustRepoID(t)
	repoR2 := opsMustRepoID(t)
	opsSeedRepo(t, env.store, repoR1, "/workspace/r1", 1, false, false, nowUS)
	opsSeedRepo(t, env.store, repoR2, "/workspace/r2", 1, false, false, nowUS)

	aR1 := opsMustAtomID(t)
	aR1Rev := opsMustRevisionID(t)
	opsSeedAtom(t, env.store, aR1, aR1Rev, "repository", &repoR1, "user_explicit", "r1", "secret", "", nowUS)

	aR2 := opsMustAtomID(t)
	aR2Rev := opsMustRevisionID(t)
	opsSeedAtom(t, env.store, aR2, aR2Rev, "repository", &repoR2, "user_explicit", "r2", "clean", "", nowUS)

	obs1 := model.SourceObservationIDFromDigest([32]byte{0x31})
	obs2 := model.SourceObservationIDFromDigest([32]byte{0x32})

	gPropAtomR1 := model.NewRevisionProposalID()
	gPropAtomR1Rev := opsMustRevisionID(t)
	gPropAtomR1JSON := expTestProposalPayload(
		t, gPropAtomR1, gPropAtomR1Rev,
		model.ProposalTargetAtom, model.ProposalOpCreate,
		model.ProposalPayload{
			Kind: model.ProposalTargetAtom,
			Atom: &model.AtomProposalPayload{
				Operation: model.ProposalOpCreate,
				Draft:     expTestAtomDraft(model.GlobalScope(), obs1, []model.RevisionID{aR1Rev}, nowUS),
			},
		},
		[]string{obs1.String()}, nowUS,
	)

	gPropProcR1 := model.NewRevisionProposalID()
	gPropProcR1Rev := opsMustRevisionID(t)
	gPropProcR1JSON := expTestProposalPayload(
		t, gPropProcR1, gPropProcR1Rev,
		model.ProposalTargetProcedure, model.ProposalOpCreate,
		model.ProposalPayload{
			Kind: model.ProposalTargetProcedure,
			Procedure: &model.ProcedureProposalPayload{
				Operation: model.ProposalOpCreate,
				Draft: &model.ProcedureDraft{
					Scope:              model.GlobalScope(),
					Title:              "Global Proc Prop",
					Summary:            "depends on R1",
					Kind:               model.ProcedureKindWorkflow,
					When:               model.ProcedureWhen{Stage: "verify"},
					ConditionIRVersion: 1,
					ApplicabilityExpr:  model.ConstraintEq(model.FieldRevisionActive, model.BoolValue(true)),
					AvoidExpr:          model.ConstraintEq(model.FieldRevisionActive, model.BoolValue(false)),
					CompletionExpr:     model.ConstraintEq(model.FieldRevisionActive, model.BoolValue(false)),
					Actions:            model.ProcedureActions{Stages: []string{"step 1"}},
					Done: model.ProcedureDone{
						Success: []string{"ok"},
						Abort:   []string{"abort"},
						Verify:  []string{"verify"},
					},
					EvidenceRefs:        []string{obs1.String()},
					SupportRevisionRefs: []model.RevisionID{aR1Rev},
				},
			},
		},
		[]string{obs1.String()}, nowUS,
	)

	gPropAtomR2 := model.NewRevisionProposalID()
	gPropAtomR2Rev := opsMustRevisionID(t)
	gPropAtomR2JSON := expTestProposalPayload(
		t, gPropAtomR2, gPropAtomR2Rev,
		model.ProposalTargetAtom, model.ProposalOpCreate,
		model.ProposalPayload{
			Kind: model.ProposalTargetAtom,
			Atom: &model.AtomProposalPayload{
				Operation: model.ProposalOpCreate,
				Draft:     expTestAtomDraft(model.GlobalScope(), obs2, []model.RevisionID{aR2Rev}, nowUS),
			},
		},
		[]string{obs2.String()}, nowUS,
	)

	if err := env.store.WithWriteTx(ctx, func(tx *store.Tx) error {
		for _, p := range []store.Proposal{
			{
				ProposalRevisionID: gPropAtomR1Rev.String(), ProposalID: gPropAtomR1.String(),
				IsCurrent: true, TargetKind: "atom", Operation: "create", Status: "pending",
				CreatedBy: "agent", ScopeKind: opsPtr("global"),
				CreatedAtUS: nowUS, OccurredAtUS: nowUS, IngestedAtUS: nowUS, PayloadJSON: gPropAtomR1JSON,
			},
			{
				ProposalRevisionID: gPropProcR1Rev.String(), ProposalID: gPropProcR1.String(),
				IsCurrent: true, TargetKind: "procedure", Operation: "create", Status: "pending",
				CreatedBy: "agent", ScopeKind: opsPtr("global"),
				CreatedAtUS: nowUS, OccurredAtUS: nowUS, IngestedAtUS: nowUS, PayloadJSON: gPropProcR1JSON,
			},
			{
				ProposalRevisionID: gPropAtomR2Rev.String(), ProposalID: gPropAtomR2.String(),
				IsCurrent: true, TargetKind: "atom", Operation: "create", Status: "pending",
				CreatedBy: "agent", ScopeKind: opsPtr("global"),
				CreatedAtUS: nowUS, OccurredAtUS: nowUS, IngestedAtUS: nowUS, PayloadJSON: gPropAtomR2JSON,
			},
		} {
			if err := tx.UpsertProposal(p); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		t.Fatalf("seed proposals: %v", err)
	}

	// Baseline: all 3 global proposals publish.
	expAssertStatus(t, env.svc, gPropAtomR1.String(), ipc.HumanExportPublished, "baseline gPropAtomR1")
	expAssertStatus(t, env.svc, gPropProcR1.String(), ipc.HumanExportPublished, "baseline gPropProcR1")
	expAssertStatus(t, env.svc, gPropAtomR2.String(), ipc.HumanExportPublished, "baseline gPropAtomR2")

	// Disable R1 -> R1-backed global proposals MUST be Denied; R2-backed global proposal still Publishes!
	opsSeedRepo(t, env.store, repoR1, "/workspace/r1", 2, true, false, env.nowUS())
	expAssertStatus(t, env.svc, gPropAtomR1.String(), ipc.HumanExportDenied, "disabled gPropAtomR1")
	expAssertStatus(t, env.svc, gPropProcR1.String(), ipc.HumanExportDenied, "disabled gPropProcR1")
	expAssertStatus(t, env.svc, gPropAtomR2.String(), ipc.HumanExportPublished, "disabled gPropAtomR2")

	// Re-enable R1, then trust-revoke R1 -> STILL Denied!
	opsSeedRepo(t, env.store, repoR1, "/workspace/r1", 3, false, true, env.nowUS())
	expAssertStatus(t, env.svc, gPropAtomR1.String(), ipc.HumanExportDenied, "revoked gPropAtomR1")
	expAssertStatus(t, env.svc, gPropProcR1.String(), ipc.HumanExportDenied, "revoked gPropProcR1")
	expAssertStatus(t, env.svc, gPropAtomR2.String(), ipc.HumanExportPublished, "revoked gPropAtomR2")
}

func TestExportSemanticDigestWorkEpisodeAndTaskClosures(t *testing.T) {
	env := newOpsTestEnv(t)
	ctx := context.Background()
	nowUS := env.nowUS()

	repoR1 := opsMustRepoID(t)
	repoR2 := opsMustRepoID(t)
	opsSeedRepo(t, env.store, repoR1, "/workspace/r1", 1, false, false, nowUS)
	opsSeedRepo(t, env.store, repoR2, "/workspace/r2", 1, false, false, nowUS)
	repoR1Str := repoR1.String()
	repoR2Str := repoR2.String()

	obsR1 := model.SourceObservationIDFromDigest([32]byte{0x51})
	srcR1 := model.SourceReceiptIDFromDigest([32]byte{0x51})
	obsR2 := model.SourceObservationIDFromDigest([32]byte{0x52})
	srcR2 := model.SourceReceiptIDFromDigest([32]byte{0x52})

	taskR1 := model.NewTaskID()
	taskR1Rev := opsMustRevisionID(t)
	wsR1 := model.NewWorkstreamID()
	wsR1Rev := opsMustRevisionID(t)
	epR1 := model.NewWorkEpisodeID()
	epR1Rev := opsMustRevisionID(t)

	taskR2 := model.NewTaskID()
	taskR2Rev := opsMustRevisionID(t)
	wsR2 := model.NewWorkstreamID()
	wsR2Rev := opsMustRevisionID(t)
	epR2 := model.NewWorkEpisodeID()
	epR2Rev := opsMustRevisionID(t)

	digR1 := model.NewSemanticDigestID()
	digR2 := model.NewSemanticDigestID()

	if err := env.store.WithWriteTx(ctx, func(tx *store.Tx) error {
		if err := tx.UpsertSourceRecord(store.SourceRecord{
			SourceObservationID: obsR1.String(), SourceReceiptID: srcR1.String(),
			SourceInstanceID: "si:r1", SourceRevision: "rev:1", SourceRecordIdentity: "rid:r1",
			SourceSessionRef: "sess:r1", SourceKind: "codex_session", ObservationRole: "user",
			ArchiveMode: "exact", SourceSequence: 1, CasRef: "blake3:r1",
			EventTimeUS: nowUS, RecordedAtUS: nowUS, RepositoryID: &repoR1Str,
			ReceiptJSON: `{}`, ObservationJSON: `{}`,
		}); err != nil {
			return err
		}
		if err := tx.UpsertSourceRecord(store.SourceRecord{
			SourceObservationID: obsR2.String(), SourceReceiptID: srcR2.String(),
			SourceInstanceID: "si:r2", SourceRevision: "rev:1", SourceRecordIdentity: "rid:r2",
			SourceSessionRef: "sess:r2", SourceKind: "codex_session", ObservationRole: "user",
			ArchiveMode: "exact", SourceSequence: 1, CasRef: "blake3:r2",
			EventTimeUS: nowUS, RecordedAtUS: nowUS, RepositoryID: &repoR2Str,
			ReceiptJSON: `{}`, ObservationJSON: `{}`,
		}); err != nil {
			return err
		}
		for _, tk := range []store.Task{
			{
				RevisionID: taskR1Rev.String(), TaskID: taskR1.String(), IsCurrent: true,
				Lifecycle: "active", CanonicalGoal: "R1 task",
				CreatedAtUS: nowUS, OccurredAtUS: nowUS, IngestedAtUS: nowUS, PayloadJSON: `{}`,
			},
			{
				RevisionID: taskR2Rev.String(), TaskID: taskR2.String(), IsCurrent: true,
				Lifecycle: "active", CanonicalGoal: "R2 task",
				CreatedAtUS: nowUS, OccurredAtUS: nowUS, IngestedAtUS: nowUS, PayloadJSON: `{}`,
			},
		} {
			if err := tx.UpsertTask(tk); err != nil {
				return err
			}
		}
		for _, ws := range []store.Workstream{
			{
				RevisionID: wsR1Rev.String(), WorkstreamID: wsR1.String(), IsCurrent: true,
				TaskID: taskR1.String(), RepositoryID: &repoR1Str, Status: "active", PayloadJSON: `{}`,
			},
			{
				RevisionID: wsR2Rev.String(), WorkstreamID: wsR2.String(), IsCurrent: true,
				TaskID: taskR2.String(), RepositoryID: &repoR2Str, Status: "active", PayloadJSON: `{}`,
			},
		} {
			if err := tx.UpsertWorkstream(ws); err != nil {
				return err
			}
		}
		// WorkEpisode with repository_id = NULL, linked to R1 ONLY via workstream_id + task_id!
		if err := tx.UpsertWorkEpisode(store.WorkEpisode{
			RevisionID: epR1Rev.String(), EpisodeID: epR1.String(), IsCurrent: true,
			TaskID: taskR1.String(), WorkstreamID: wsR1.String(), RepositoryID: nil,
			LifecycleStatus: "open", BoundaryStatus: "provisional",
			SourceWatermark: 1, SemanticWatermark: 1,
			OccurredAtUS: nowUS, IngestedAtUS: nowUS, PayloadJSON: `{}`,
		}); err != nil {
			return err
		}
		if err := tx.UpsertWorkEpisode(store.WorkEpisode{
			RevisionID: epR2Rev.String(), EpisodeID: epR2.String(), IsCurrent: true,
			TaskID: taskR2.String(), WorkstreamID: wsR2.String(), RepositoryID: nil,
			LifecycleStatus: "open", BoundaryStatus: "provisional",
			SourceWatermark: 1, SemanticWatermark: 1,
			OccurredAtUS: nowUS, IngestedAtUS: nowUS, PayloadJSON: `{}`,
		}); err != nil {
			return err
		}
		// SemanticDigest with repository_id = NULL, referencing R1 source_observation via selected_direct_refs!
		if err := tx.UpsertSemanticDigest(store.SemanticDigest{
			SemanticDigestID: digR1.String(), Status: "deterministic_only",
			TriggerKind: "source_messages", FromWatermark: 0, ToWatermark: 1,
			CreatedAtUS: nowUS, OccurredAtUS: nowUS, IngestedAtUS: nowUS,
			PayloadJSON: fmt.Sprintf(`{"semantic_digest_id":%q,"selected_direct_refs":[%q]}`,
				digR1.String(), obsR1.String()),
		}); err != nil {
			return err
		}
		return tx.UpsertSemanticDigest(store.SemanticDigest{
			SemanticDigestID: digR2.String(), Status: "deterministic_only",
			TriggerKind: "source_messages", FromWatermark: 0, ToWatermark: 1,
			CreatedAtUS: nowUS, OccurredAtUS: nowUS, IngestedAtUS: nowUS,
			PayloadJSON: fmt.Sprintf(`{"semantic_digest_id":%q,"selected_direct_refs":[%q]}`,
				digR2.String(), obsR2.String()),
		})
	}); err != nil {
		t.Fatalf("seed digest/episode/task fixtures: %v", err)
	}

	// Baseline: all publish while both repos are active.
	expAssertStatus(t, env.svc, digR1.String(), ipc.HumanExportPublished, "baseline digR1")
	expAssertStatus(t, env.svc, epR1.String(), ipc.HumanExportPublished, "baseline epR1")
	expAssertStatus(t, env.svc, taskR1.String(), ipc.HumanExportPublished, "baseline taskR1")
	expAssertStatus(t, env.svc, digR2.String(), ipc.HumanExportPublished, "baseline digR2")
	expAssertStatus(t, env.svc, epR2.String(), ipc.HumanExportPublished, "baseline epR2")
	expAssertStatus(t, env.svc, taskR2.String(), ipc.HumanExportPublished, "baseline taskR2")

	// Disable R1 -> digR1 (selected_direct_refs->obsR1), epR1 (workstream_id->wsR1), and taskR1 (workstream->R1)
	// MUST all be Denied, while clean R2 equivalents still Publish!
	opsSeedRepo(t, env.store, repoR1, "/workspace/r1", 2, true, false, env.nowUS())
	expAssertStatus(t, env.svc, digR1.String(), ipc.HumanExportDenied, "disabled digR1")
	expAssertStatus(t, env.svc, epR1.String(), ipc.HumanExportDenied, "disabled epR1")
	expAssertStatus(t, env.svc, taskR1.String(), ipc.HumanExportDenied, "disabled taskR1")
	expAssertStatus(t, env.svc, digR2.String(), ipc.HumanExportPublished, "disabled digR2")
	expAssertStatus(t, env.svc, epR2.String(), ipc.HumanExportPublished, "disabled epR2")
	expAssertStatus(t, env.svc, taskR2.String(), ipc.HumanExportPublished, "disabled taskR2")

	// Purge R1 (physically deleting obsR1, wsR1, epR1, taskR1) -> digR1 MUST STILL be Denied while R2 publishes!
	if _, err := env.store.PurgeRepository(ctx, store.PurgeRepositoryRequest{
		RepositoryID:       repoR1.String(),
		RepositoryRevision: 2,
		RecordedAtUS:       env.nowUS(),
	}); err != nil {
		t.Fatalf("PurgeRepository(R1): %v", err)
	}
	expAssertStatus(t, env.svc, digR1.String(), ipc.HumanExportDenied, "purged digR1")
	expAssertStatus(t, env.svc, digR2.String(), ipc.HumanExportPublished, "purged digR2")
	expAssertStatus(t, env.svc, epR2.String(), ipc.HumanExportPublished, "purged epR2")
	expAssertStatus(t, env.svc, taskR2.String(), ipc.HumanExportPublished, "purged taskR2")
}

func TestExportCoreMembershipAndProcedureRepairGates(t *testing.T) {
	env := newOpsTestEnv(t)
	ctx := context.Background()
	nowUS := env.nowUS()

	repoR1 := opsMustRepoID(t)
	repoR2 := opsMustRepoID(t)
	opsSeedRepo(t, env.store, repoR1, "/workspace/r1", 1, false, false, nowUS)
	opsSeedRepo(t, env.store, repoR2, "/workspace/r2", 1, false, false, nowUS)

	aR1 := opsMustAtomID(t)
	aR1Rev := opsMustRevisionID(t)
	opsSeedAtom(t, env.store, aR1, aR1Rev, "repository", &repoR1, "user_explicit", "r1", "secret", "", nowUS)

	aR2 := opsMustAtomID(t)
	aR2Rev := opsMustRevisionID(t)
	opsSeedAtom(t, env.store, aR2, aR2Rev, "repository", &repoR2, "user_explicit", "r2", "clean", "", nowUS)

	obs1 := model.SourceObservationIDFromDigest([32]byte{0x61})
	obs2 := model.SourceObservationIDFromDigest([32]byte{0x62})

	// Procedure merge proposal referencing R1 procedure via payload.procedure.merged_revision_refs.
	pR1 := opsMustProcID(t)
	pR1Rev := opsMustRevisionID(t)
	opsSeedProcedure(t, env.store, pR1, pR1Rev, "repository", &repoR1,
		"active_probationary", "R1 Proc", "local R1",
		expTestProcPayload(t, pR1, pR1Rev, nil, model.RepositoryScope(repoR1), nil, []string{obs1.String()}, nowUS), nowUS)

	pR2 := opsMustProcID(t)
	pR2Rev := opsMustRevisionID(t)
	opsSeedProcedure(t, env.store, pR2, pR2Rev, "repository", &repoR2,
		"active_probationary", "R2 Proc", "local R2",
		expTestProcPayload(t, pR2, pR2Rev, nil, model.RepositoryScope(repoR2), nil, []string{obs2.String()}, nowUS), nowUS)

	mergeRevs := []model.RevisionID{pR1Rev, pR2Rev}
	if mergeRevs[0] > mergeRevs[1] {
		mergeRevs[0], mergeRevs[1] = mergeRevs[1], mergeRevs[0]
	}
	mergePropID := model.NewRevisionProposalID()
	mergePropRev := opsMustRevisionID(t)
	mergeTarget := model.ProposalTargetID{Kind: model.ProposalTargetProcedure, ProcedureID: pR2}
	mergeProp := model.RevisionProposal{
		ProposalID:         mergePropID,
		ProposalRevisionID: mergePropRev,
		TargetKind:         model.ProposalTargetProcedure,
		TargetID:           &mergeTarget,
		BaseRevisionID:     &pR2Rev,
		Operation:          model.ProposalOpMerge,
		Payload: model.ProposalPayload{
			Kind: model.ProposalTargetProcedure,
			Procedure: &model.ProcedureProposalPayload{
				Operation: model.ProposalOpMerge,
				Draft: &model.ProcedureDraft{
					Scope:               model.GlobalScope(),
					Title:               "Merged Global",
					Summary:             "merged",
					Kind:                model.ProcedureKindWorkflow,
					When:                model.ProcedureWhen{Stage: "verify"},
					ConditionIRVersion:  1,
					ApplicabilityExpr:   model.ConstraintEq(model.FieldRevisionActive, model.BoolValue(true)),
					AvoidExpr:           model.ConstraintEq(model.FieldRevisionActive, model.BoolValue(false)),
					CompletionExpr:      model.ConstraintEq(model.FieldRevisionActive, model.BoolValue(false)),
					Actions:             model.ProcedureActions{Stages: []string{"step 1"}},
					Done:                model.ProcedureDone{Success: []string{"ok"}, Abort: []string{"no"}, Verify: []string{"check"}},
					EvidenceRefs:        []string{obs2.String()},
					SupportRevisionRefs: []model.RevisionID{aR2Rev},
				},
				MergedRevisionRefs: mergeRevs,
			},
		},
		EvidenceRefs:     []string{obs2.String()},
		SourceCohortRefs: []string{obs2.String()},
		Eligibility:      model.EligibilityManualRequired,
		Status:           model.ProposalStatusPending,
		CreatedBy:        model.ProposalCreatedByAgent,
		CreatedAtUS:      nowUS,
	}
	if err := mergeProp.Seal(); err != nil {
		t.Fatalf("Seal mergeProp: %v", err)
	}
	mergePropRaw, err := codec.MarshalCanonical(mergeProp)
	if err != nil {
		t.Fatalf("MarshalCanonical mergeProp: %v", err)
	}

	// CoreMembership proposal referencing R1 atom via payload.core_membership.atom_revision_id.
	cmPropID := model.NewRevisionProposalID()
	cmPropRev := opsMustRevisionID(t)
	cmPropJSON := expTestProposalPayload(
		t, cmPropID, cmPropRev,
		model.ProposalTargetCoreMembership, model.ProposalOpCreate,
		model.ProposalPayload{
			Kind: model.ProposalTargetCoreMembership,
			CoreMembership: &model.CoreMembershipProposalPayload{
				Action:         model.CoreActionCreate,
				AtomRevisionID: aR1Rev,
				ScopeIdentity:  model.GlobalCoreScope(),
			},
		},
		[]string{obs1.String()}, nowUS,
	)

	// Repaired Global Procedure: v1 depended on aR1Rev, v2 replaced support with clean aR2Rev.
	repProc := opsMustProcID(t)
	repProcV1 := opsMustRevisionID(t)
	repProcV2 := opsMustRevisionID(t)
	repV1JSON := expTestProcPayload(
		t, repProc, repProcV1, nil, model.GlobalScope(),
		[]model.RevisionID{aR1Rev}, []string{obs1.String()}, nowUS,
	)
	repV2JSON := expTestProcPayload(
		t, repProc, repProcV2, &repProcV1, model.GlobalScope(),
		[]model.RevisionID{aR2Rev}, []string{obs2.String()}, nowUS+1,
	)

	if err := env.store.WithWriteTx(ctx, func(tx *store.Tx) error {
		if err := tx.UpsertProposal(store.Proposal{
			ProposalRevisionID: mergePropRev.String(), ProposalID: mergePropID.String(),
			IsCurrent: true, TargetKind: "procedure", TargetID: opsPtr(pR2.String()),
			BaseRevisionID: opsPtr(pR2Rev.String()), Operation: "merge", Status: "pending",
			CreatedBy: "agent", ScopeKind: opsPtr("global"),
			CreatedAtUS: nowUS, OccurredAtUS: nowUS, IngestedAtUS: nowUS, PayloadJSON: string(mergePropRaw),
		}); err != nil {
			return err
		}
		if err := tx.UpsertProposal(store.Proposal{
			ProposalRevisionID: cmPropRev.String(), ProposalID: cmPropID.String(),
			IsCurrent: true, TargetKind: "core_membership", Operation: "create", Status: "pending",
			CreatedBy: "agent", ScopeKind: opsPtr("global"),
			CreatedAtUS: nowUS, OccurredAtUS: nowUS, IngestedAtUS: nowUS, PayloadJSON: cmPropJSON,
		}); err != nil {
			return err
		}
		if err := tx.UpsertProcedure(store.Procedure{
			RevisionID: repProcV1.String(), ProcedureID: repProc.String(), IsCurrent: false,
			ScopeKind: "global", PublicationState: "superseded", SupportState: opsPtr("insufficient"),
			Title: "Repaired Proc", Summary: "old", CreatedAtUS: nowUS, OccurredAtUS: nowUS,
			IngestedAtUS: nowUS, PayloadJSON: repV1JSON,
		}); err != nil {
			return err
		}
		return tx.UpsertProcedure(store.Procedure{
			RevisionID: repProcV2.String(), ProcedureID: repProc.String(), IsCurrent: true,
			ScopeKind: "global", PublicationState: "active_probationary", SupportState: opsPtr("valid"),
			Title: "Repaired Proc", Summary: "repaired with R2", CreatedAtUS: nowUS + 1,
			OccurredAtUS: nowUS + 1, IngestedAtUS: nowUS + 1, PayloadJSON: repV2JSON,
		})
	}); err != nil {
		t.Fatalf("seed core/merge/repair fixtures: %v", err)
	}

	// Disable R1 -> mergeProp (merged_revision_refs->pR1Rev) and cmProp (atom_revision_id->aR1Rev) MUST be Denied,
	// while WebSupportRepair successor repProc (v2 supported cleanly by aR2Rev) still Publishes!
	opsSeedRepo(t, env.store, repoR1, "/workspace/r1", 2, true, false, env.nowUS())
	expAssertStatus(t, env.svc, mergePropID.String(), ipc.HumanExportDenied, "disabled mergeProp")
	expAssertStatus(t, env.svc, cmPropID.String(), ipc.HumanExportDenied, "disabled cmProp")
	expAssertStatus(t, env.svc, repProc.String(), ipc.HumanExportPublished, "repaired proc v2")
}

type expTaskLinkedFixture struct {
	taskID    model.TaskID
	atomID    model.AtomID
	atomRev   model.RevisionID
	procID    model.ProcedureID
	procSupID model.ProcedureID
	propID    model.RevisionProposalID
	digestID  model.SemanticDigestID
}

func expSeedTaskLinkedObjects(
	t *testing.T,
	env *opsTestEnv,
	taskPayloadJSON string,
	obsSeed byte,
	linkFn func(tx *store.Tx, taskID model.TaskID, nowUS int64) error,
) expTaskLinkedFixture {
	t.Helper()
	ctx := context.Background()
	nowUS := env.nowUS()

	fx := expTaskLinkedFixture{
		taskID:    model.NewTaskID(),
		atomID:    opsMustAtomID(t),
		atomRev:   opsMustRevisionID(t),
		procID:    opsMustProcID(t),
		procSupID: opsMustProcID(t),
		propID:    model.NewRevisionProposalID(),
		digestID:  model.NewSemanticDigestID(),
	}
	taskRev := opsMustRevisionID(t)
	taskStr := fx.taskID.String()
	obsID := model.SourceObservationIDFromDigest([32]byte{obsSeed})

	procRev := opsMustRevisionID(t)
	procJSON := expTestProcPayload(
		t, fx.procID, procRev, nil, model.TaskScope(fx.taskID),
		nil, []string{obsID.String()}, nowUS,
	)
	procSupRev := opsMustRevisionID(t)
	procSupJSON := expTestProcPayload(
		t, fx.procSupID, procSupRev, nil, model.GlobalScope(),
		[]model.RevisionID{fx.atomRev}, []string{obsID.String()}, nowUS,
	)

	propRev := opsMustRevisionID(t)
	propJSON := expTestProposalPayload(
		t, fx.propID, propRev,
		model.ProposalTargetAtom, model.ProposalOpCreate,
		model.ProposalPayload{
			Kind: model.ProposalTargetAtom,
			Atom: &model.AtomProposalPayload{
				Operation: model.ProposalOpCreate,
				Draft:     expTestAtomDraft(model.TaskScope(fx.taskID), obsID, nil, nowUS),
			},
		},
		[]string{obsID.String()}, nowUS,
	)

	if err := env.store.WithWriteTx(ctx, func(tx *store.Tx) error {
		if err := tx.UpsertTask(store.Task{
			RevisionID: taskRev.String(), TaskID: taskStr, IsCurrent: true,
			Lifecycle: "active", CanonicalGoal: "task closure goal",
			CreatedAtUS: nowUS, OccurredAtUS: nowUS, IngestedAtUS: nowUS,
			PayloadJSON: taskPayloadJSON,
		}); err != nil {
			return err
		}
		if linkFn != nil {
			if err := linkFn(tx, fx.taskID, nowUS); err != nil {
				return err
			}
		}
		// Atom with repository_id = NULL, linked solely via task_id.
		if err := tx.UpsertAtom(store.Atom{
			RevisionID: fx.atomRev.String(), AtomID: fx.atomID.String(), IsCurrent: true,
			Kind: "fact", ScopeKind: "task", RepositoryID: nil, TaskID: &taskStr,
			LifecycleStatus: "active", EpistemicStatus: "confirmed", Authority: "user_explicit",
			Subject: "task-secret", Predicate: "states", Text: "linked only via task",
			CreatedAtUS: nowUS, OccurredAtUS: nowUS, IngestedAtUS: nowUS,
			PayloadJSON: fmt.Sprintf(`{"atom_id":%q,"revision_id":%q,"scope":{"kind":"task","task_id":%q}}`,
				fx.atomID.String(), fx.atomRev.String(), taskStr),
		}); err != nil {
			return err
		}
		// Procedure directly scoped to task_id in draft.scope + global procedure supported by task atom.
		if err := tx.UpsertProcedure(store.Procedure{
			RevisionID: procRev.String(), ProcedureID: fx.procID.String(), IsCurrent: true,
			ScopeKind: "global", RepositoryID: nil, PublicationState: "active_probationary",
			Title: "Task Scoped Proc", Summary: "linked via draft.scope.task_id",
			CreatedAtUS: nowUS, OccurredAtUS: nowUS, IngestedAtUS: nowUS, PayloadJSON: procJSON,
		}); err != nil {
			return err
		}
		if err := tx.UpsertProcedure(store.Procedure{
			RevisionID: procSupRev.String(), ProcedureID: fx.procSupID.String(), IsCurrent: true,
			ScopeKind: "global", RepositoryID: nil, PublicationState: "active_probationary",
			Title: "Task Atom Backed Proc", Summary: "linked via support_revision_refs",
			CreatedAtUS: nowUS, OccurredAtUS: nowUS, IngestedAtUS: nowUS, PayloadJSON: procSupJSON,
		}); err != nil {
			return err
		}
		// Proposal with repository_id = NULL, linked via task_id.
		if err := tx.UpsertProposal(store.Proposal{
			ProposalRevisionID: propRev.String(), ProposalID: fx.propID.String(), IsCurrent: true,
			TargetKind: "atom", Operation: "create", Status: "pending", CreatedBy: "agent",
			ScopeKind: opsPtr("task"), RepositoryID: nil, TaskID: &taskStr,
			CreatedAtUS: nowUS, OccurredAtUS: nowUS, IngestedAtUS: nowUS, PayloadJSON: propJSON,
		}); err != nil {
			return err
		}
		// SemanticDigest with repository_id = NULL, linked via task_id.
		return tx.UpsertSemanticDigest(store.SemanticDigest{
			SemanticDigestID: fx.digestID.String(), Status: "deterministic_only",
			TriggerKind: "source_messages", FromWatermark: 0, ToWatermark: 1,
			RepositoryID: nil, TaskID: &taskStr,
			CreatedAtUS: nowUS, OccurredAtUS: nowUS, IngestedAtUS: nowUS,
			PayloadJSON: fmt.Sprintf(`{"semantic_digest_id":%q,"task_id":%q}`,
				fx.digestID.String(), taskStr),
		})
	}); err != nil {
		t.Fatalf("seed task-linked objects: %v", err)
	}
	return fx
}

func expAssertTaskFixtureStatus(
	t *testing.T,
	svc *OpsService,
	fx expTaskLinkedFixture,
	want ipc.HumanExportStatus,
	prefix string,
) {
	t.Helper()
	expAssertStatus(t, svc, fx.taskID.String(), want, prefix+"/task")
	expAssertStatus(t, svc, fx.atomID.String(), want, prefix+"/atom")
	expAssertStatus(t, svc, fx.procID.String(), want, prefix+"/procedure-scope")
	expAssertStatus(t, svc, fx.procSupID.String(), want, prefix+"/procedure-support")
	expAssertStatus(t, svc, fx.propID.String(), want, prefix+"/proposal")
	expAssertStatus(t, svc, fx.digestID.String(), want, prefix+"/digest")
}

func TestExportFullTaskRepositoryClosureAccessGates(t *testing.T) {
	type vectorSpec struct {
		name               string
		taskPayload        func(repoID model.RepositoryID, wtID model.WorktreeID) string
		linkFn             func(repoID model.RepositoryID, wtID model.WorktreeID) func(*store.Tx, model.TaskID, int64) error
		skipFullPurgeCheck bool
	}

	vectors := []vectorSpec{
		{
			name:        "work_bindings_repo",
			taskPayload: func(model.RepositoryID, model.WorktreeID) string { return `{}` },
			linkFn: func(repoID model.RepositoryID, _ model.WorktreeID) func(*store.Tx, model.TaskID, int64) error {
				return func(tx *store.Tx, taskID model.TaskID, nowUS int64) error {
					rStr := repoID.String()
					tStr := taskID.String()
					wbID := "wb:" + opsMustUUIDv7(t)
					return tx.UpsertWorkBinding(store.WorkBinding{
						RecordID: wbID, RecordKind: "work_binding", ObjectID: wbID,
						RevisionID: opsMustRevisionID(t).String(), Generation: 1, IsCurrent: true,
						PrimaryTaskID: &tStr, RepositoryID: &rStr,
						ResolutionState: "resolved", RecordedAtUS: nowUS, PayloadJSON: `{}`,
					})
				}
			},
		},
		{
			name:               "work_bindings_worktree",
			skipFullPurgeCheck: true,
			taskPayload:        func(model.RepositoryID, model.WorktreeID) string { return `{}` },
			linkFn: func(_ model.RepositoryID, wtID model.WorktreeID) func(*store.Tx, model.TaskID, int64) error {
				return func(tx *store.Tx, taskID model.TaskID, nowUS int64) error {
					wStr := wtID.String()
					tStr := taskID.String()
					wbID := "wb:" + opsMustUUIDv7(t)
					return tx.UpsertWorkBinding(store.WorkBinding{
						RecordID: wbID, RecordKind: "work_binding", ObjectID: wbID,
						RevisionID: opsMustRevisionID(t).String(), Generation: 1, IsCurrent: true,
						PrimaryTaskID: &tStr, RepositoryID: nil, WorktreeID: &wStr,
						ResolutionState: "resolved", RecordedAtUS: nowUS, PayloadJSON: `{}`,
					})
				}
			},
		},
		{
			name:        "work_attempts_repo",
			taskPayload: func(model.RepositoryID, model.WorktreeID) string { return `{}` },
			linkFn: func(repoID model.RepositoryID, _ model.WorktreeID) func(*store.Tx, model.TaskID, int64) error {
				return func(tx *store.Tx, taskID model.TaskID, _ int64) error {
					rStr := repoID.String()
					return tx.UpsertWorkAttempt(store.WorkAttempt{
						RevisionID: opsMustRevisionID(t).String(), AttemptID: model.NewAttemptID().String(),
						IsCurrent: true, TaskID: taskID.String(), WorkstreamID: model.NewWorkstreamID().String(),
						RepositoryID: &rStr, LifecycleStatus: "active", PayloadJSON: `{}`,
					})
				}
			},
		},
		{
			name:        "work_attempts_worktree",
			taskPayload: func(model.RepositoryID, model.WorktreeID) string { return `{}` },
			linkFn: func(_ model.RepositoryID, wtID model.WorktreeID) func(*store.Tx, model.TaskID, int64) error {
				return func(tx *store.Tx, taskID model.TaskID, _ int64) error {
					wStr := wtID.String()
					return tx.UpsertWorkAttempt(store.WorkAttempt{
						RevisionID: opsMustRevisionID(t).String(), AttemptID: model.NewAttemptID().String(),
						IsCurrent: true, TaskID: taskID.String(), WorkstreamID: model.NewWorkstreamID().String(),
						RepositoryID: nil, WorktreeID: &wStr, LifecycleStatus: "active", PayloadJSON: `{}`,
					})
				}
			},
		},
		{
			name: "scope_memberships_repo_instance_id",
			taskPayload: func(repoID model.RepositoryID, _ model.WorktreeID) string {
				return fmt.Sprintf(`{"scope_memberships":[{"repository_instance_id":%q}]}`, repoID.String())
			},
		},
		{
			name: "scope_memberships_repo_id",
			taskPayload: func(repoID model.RepositoryID, _ model.WorktreeID) string {
				return fmt.Sprintf(`{"scope_memberships":[{"repository_id":%q}]}`, repoID.String())
			},
		},
		{
			name: "scope_memberships_worktree_instance_id",
			taskPayload: func(_ model.RepositoryID, wtID model.WorktreeID) string {
				return fmt.Sprintf(`{"scope_memberships":[{"worktree_instance_id":%q}]}`, wtID.String())
			},
		},
		{
			name: "scope_memberships_worktree_id",
			taskPayload: func(_ model.RepositoryID, wtID model.WorktreeID) string {
				return fmt.Sprintf(`{"scope_memberships":[{"worktree_id":%q}]}`, wtID.String())
			},
		},
		{
			name: "scope_memberships_worktree_instance_ids",
			taskPayload: func(_ model.RepositoryID, wtID model.WorktreeID) string {
				return fmt.Sprintf(`{"scope_memberships":[{"worktree_instance_ids":[%q]}]}`, wtID.String())
			},
		},
		{
			name: "task_direct_repo_and_worktree_fields",
			taskPayload: func(_ model.RepositoryID, wtID model.WorktreeID) string {
				return fmt.Sprintf(`{"worktree_id":%q}`, wtID.String())
			},
		},
	}

	for idx, vec := range vectors {
		t.Run(vec.name, func(t *testing.T) {
			env := newOpsTestEnv(t)
			ctx := context.Background()
			nowUS := env.nowUS()

			repoR1 := opsMustRepoID(t)
			repoR2 := opsMustRepoID(t)
			opsSeedRepo(t, env.store, repoR1, "/workspace/r1", 1, false, false, nowUS)
			opsSeedRepo(t, env.store, repoR2, "/workspace/r2", 1, false, false, nowUS)

			wtR1 := opsMustWorktreeID(t)
			wtR2 := opsMustWorktreeID(t)
			opsSeedWorktree(t, env.store, wtR1, repoR1, "active", "/workspace/r1", 1, nowUS)
			opsSeedWorktree(t, env.store, wtR2, repoR2, "active", "/workspace/r2", 1, nowUS)

			var linkR1, linkR2 func(*store.Tx, model.TaskID, int64) error
			if vec.linkFn != nil {
				linkR1 = vec.linkFn(repoR1, wtR1)
				linkR2 = vec.linkFn(repoR2, wtR2)
			}
			fxR1 := expSeedTaskLinkedObjects(t, env, vec.taskPayload(repoR1, wtR1), byte(0x70+idx), linkR1)
			fxR2 := expSeedTaskLinkedObjects(t, env, vec.taskPayload(repoR2, wtR2), byte(0x90+idx), linkR2)

			// Baseline: both active repos publish cleanly.
			expAssertTaskFixtureStatus(t, env.svc, fxR1, ipc.HumanExportPublished, "baseline-R1")
			expAssertTaskFixtureStatus(t, env.svc, fxR2, ipc.HumanExportPublished, "baseline-R2")

			// Gate 1: user_disabled on R1 denies all R1 task-closure objects; R2 still publishes.
			opsSeedRepo(t, env.store, repoR1, "/workspace/r1", 2, true, false, env.nowUS())
			expAssertTaskFixtureStatus(t, env.svc, fxR1, ipc.HumanExportDenied, "disabled-R1")
			expAssertTaskFixtureStatus(t, env.svc, fxR2, ipc.HumanExportPublished, "disabled-R2")

			// Gate 2: trust_revoked on R1 denies all R1 task-closure objects; R2 still publishes.
			opsSeedRepo(t, env.store, repoR1, "/workspace/r1", 3, false, true, env.nowUS())
			expAssertTaskFixtureStatus(t, env.svc, fxR1, ipc.HumanExportDenied, "revoked-R1")
			expAssertTaskFixtureStatus(t, env.svc, fxR2, ipc.HumanExportPublished, "revoked-R2")

			// Gate 3a: scope_purges tombstone (with rows still present) denies all R1 objects.
			opsSeedRepo(t, env.store, repoR1, "/workspace/r1", 4, false, false, env.nowUS())
			if err := env.store.WithWriteTx(ctx, func(tx *store.Tx) error {
				stmt, _, err := tx.Conn().Prepare(`
					INSERT INTO scope_purges (
						repository_id, repository_revision, stage, confirmation_frontier,
						deletion_generation, next_ordinal, purge_job_id,
						recorded_at_us, updated_seq, payload_json
					) VALUES (?, 4, 'purged', 1, 1, 0, 'job:test-purge', ?, 1, '{}')
				`)
				if err != nil {
					return err
				}
				defer stmt.Close()
				stmt.BindText(1, repoR1.String())
				stmt.BindInt64(2, env.nowUS())
				return stmt.Exec()
			}); err != nil {
				t.Fatalf("insert scope_purges: %v", err)
			}
			expAssertTaskFixtureStatus(t, env.svc, fxR1, ipc.HumanExportDenied, "scope-purge-tombstone-R1")
			expAssertTaskFixtureStatus(t, env.svc, fxR2, ipc.HumanExportPublished, "scope-purge-tombstone-R2")

			// Gate 3b: unresolved worktree fail-closed after worktrees row deletion under scope_purges.
			if err := env.store.WithWriteTx(ctx, func(tx *store.Tx) error {
				stmt, _, err := tx.Conn().Prepare(`DELETE FROM worktrees WHERE worktree_id = ?`)
				if err != nil {
					return err
				}
				defer stmt.Close()
				stmt.BindText(1, wtR1.String())
				return stmt.Exec()
			}); err != nil {
				t.Fatalf("delete wtR1: %v", err)
			}
			expAssertTaskFixtureStatus(t, env.svc, fxR1, ipc.HumanExportDenied, "unresolved-wt-purge-R1")
			expAssertTaskFixtureStatus(t, env.svc, fxR2, ipc.HumanExportPublished, "unresolved-wt-purge-R2")

			// Gate 3c: full PurgeRepository(R1) denies surviving global procedures and never publishes R1 objects.
			if !vec.skipFullPurgeCheck {
				if _, err := env.store.PurgeRepository(ctx, store.PurgeRepositoryRequest{
					RepositoryID:       repoR1.String(),
					RepositoryRevision: 4,
					RecordedAtUS:       env.nowUS(),
				}); err != nil {
					t.Fatalf("PurgeRepository(R1): %v", err)
				}
				expAssertStatus(t, env.svc, fxR1.procID.String(), ipc.HumanExportDenied, "full-purge-R1/proc-scope")
				expAssertStatus(t, env.svc, fxR1.procSupID.String(), ipc.HumanExportDenied, "full-purge-R1/proc-sup")
				for _, ref := range []string{
					fxR1.taskID.String(), fxR1.atomID.String(),
					fxR1.propID.String(), fxR1.digestID.String(),
				} {
					res := env.svc.Export(ctx, []ipc.HumanExportSelection{{ObjectRef: ref}}, true)
					if res.Status != ipc.HumanExportDenied && res.Status != ipc.HumanExportConflict {
						t.Fatalf("full-purge-R1(%s): got status=%q want denied or conflict", ref, res.Status)
					}
				}
				expAssertTaskFixtureStatus(t, env.svc, fxR2, ipc.HumanExportPublished, "full-purge-R2")
			}
		})
	}
}

func TestExportMultiRepoTaskMixedActiveAndRestrictedDenied(t *testing.T) {
	env := newOpsTestEnv(t)
	nowUS := env.nowUS()

	repoBlocked := opsMustRepoID(t)
	repoActive := opsMustRepoID(t)
	opsSeedRepo(t, env.store, repoBlocked, "/workspace/blocked", 1, false, false, nowUS)
	opsSeedRepo(t, env.store, repoActive, "/workspace/active", 1, false, false, nowUS)
	wtBlocked := opsMustWorktreeID(t)
	opsSeedWorktree(t, env.store, wtBlocked, repoBlocked, "active", "/workspace/blocked", 1, nowUS)

	// Task belongs to active repo via workstreams AND blocked repo via work_bindings worktree + scope_memberships.
	fx := expSeedTaskLinkedObjects(
		t, env,
		fmt.Sprintf(`{"scope_memberships":[{"worktree_instance_ids":[%q]}]}`, wtBlocked.String()),
		0xb1,
		func(tx *store.Tx, taskID model.TaskID, ts int64) error {
			actStr := repoActive.String()
			tStr := taskID.String()
			wStr := wtBlocked.String()
			if err := tx.UpsertWorkstream(store.Workstream{
				RevisionID: opsMustRevisionID(t).String(), WorkstreamID: model.NewWorkstreamID().String(),
				IsCurrent: true, TaskID: tStr, RepositoryID: &actStr, Status: "active", PayloadJSON: `{}`,
			}); err != nil {
				return err
			}
			wbID := "wb:" + opsMustUUIDv7(t)
			return tx.UpsertWorkBinding(store.WorkBinding{
				RecordID: wbID, RecordKind: "work_binding", ObjectID: wbID,
				RevisionID: opsMustRevisionID(t).String(), Generation: 1, IsCurrent: true,
				PrimaryTaskID: &tStr, RepositoryID: nil, WorktreeID: &wStr,
				ResolutionState: "resolved", RecordedAtUS: ts, PayloadJSON: `{}`,
			})
		},
	)

	expAssertTaskFixtureStatus(t, env.svc, fx, ipc.HumanExportPublished, "mixed-baseline")

	opsSeedRepo(t, env.store, repoBlocked, "/workspace/blocked", 2, true, false, env.nowUS())
	expAssertTaskFixtureStatus(t, env.svc, fx, ipc.HumanExportDenied, "mixed-disabled")

	opsSeedRepo(t, env.store, repoBlocked, "/workspace/blocked", 3, false, true, env.nowUS())
	expAssertTaskFixtureStatus(t, env.svc, fx, ipc.HumanExportDenied, "mixed-revoked")

	if _, err := env.store.PurgeRepository(context.Background(), store.PurgeRepositoryRequest{
		RepositoryID:       repoBlocked.String(),
		RepositoryRevision: 3,
		RecordedAtUS:       env.nowUS(),
	}); err != nil {
		t.Fatalf("PurgeRepository(repoBlocked): %v", err)
	}
	expAssertTaskFixtureStatus(t, env.svc, fx, ipc.HumanExportDenied, "mixed-purged")
}
