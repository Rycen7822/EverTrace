package store

import (
	"context"
	"errors"
	"os"
	"strings"
	"testing"

	"evertrace/storage/vector"
)

func TestForgetObjectSharedSourceAndGlobalCascades(t *testing.T) {
	vecIdx := vector.NewIndex()
	defer vecIdx.Close()
	s := openTestStore(t, WithVectorIndex(vecIdx))

	hashShared := strings.Repeat("a", 64)
	hashOnlyA1 := strings.Repeat("b", 64)

	mustWriteTx(t, s, func(tx *Tx) error {
		if err := seedSourceRec(tx, "obs:shared", "src:shared", "si:1", "sess:1", 1, nil, nil, nil, &hashShared); err != nil {
			return err
		}
		if err := seedSourceRec(tx, "obs:only-a1", "src:only-a1", "si:1", "sess:1", 2, nil, nil, nil, &hashOnlyA1); err != nil {
			return err
		}
		if err := seedAtom(tx, "arev:a1-1", "atom:a1", "global", nil, nil, "secret forget me"); err != nil {
			return err
		}
		if err := seedAtom(tx, "arev:a2-1", "atom:a2", "global", nil, nil, "surviving atom"); err != nil {
			return err
		}
		for _, rel := range []Relation{
			{RelationKind: "atom_from_source_observation", SourceID: "arev:a1-1", TargetID: "obs:shared"},
			{RelationKind: "atom_from_source_observation", SourceID: "arev:a1-1", TargetID: "obs:only-a1"},
			{RelationKind: "atom_from_source_observation", SourceID: "arev:a2-1", TargetID: "obs:shared"},
		} {
			if err := tx.UpsertRelation(rel); err != nil {
				return err
			}
		}
		if err := seedObjDoc(tx, "arev:a1-1", "arev:a1-1", "atom:a1", "atom_revision", nil, nil, nil, "secret forget me"); err != nil {
			return err
		}
		if err := seedObjDoc(tx, "arev:a2-1", "arev:a2-1", "atom:a2", "atom_revision", nil, nil, nil, "surviving atom"); err != nil {
			return err
		}
		if err := tx.UpsertVectors("m1", 4, []vector.UpsertEntry{
			{DocID: "arev:a1-1", ContentHash: "h1", ObjectKind: "atom_revision", Embedding: []float32{1, 0, 0, 0}},
			{DocID: "arev:a2-1", ContentHash: "h2", ObjectKind: "atom_revision", Embedding: []float32{0, 1, 0, 0}},
		}, 1000); err != nil {
			return err
		}
		if err := seedProcedure(tx, "prev:global-1", "proc:global-1", "global", nil, "active_stable", "Global Proc"); err != nil {
			return err
		}
		if err := tx.UpsertSupportContract(SupportContract{
			SupportContractRevisionID: "sc:global-1", SuccessorRef: "prev:global-1",
			DependencyGeneration: 1, ValidationState: strPtr("valid"),
			ContractJSON: `{"supporting_atom_revisions":["arev:a1-1"]}`,
		}); err != nil {
			return err
		}
		return tx.UpsertRelation(Relation{RelationKind: "support_contract_supports_revision", SourceID: "sc:global-1", TargetID: "arev:a1-1"})
	})

	// Verify GOV-B1 shared read helpers match ForgetObject execution.
	mustReadTx(t, s, func(rx *ReadTx) error {
		supImp, err := AnalyzeForgetSuppressionImpact(rx, "atom:a1", []string{"atom:a1", "arev:a1-1"}, []string{hashShared, hashOnlyA1})
		if err != nil || len(supImp.SharedHashes) != 1 || len(supImp.ExclusiveHashes) != 1 || supImp.ExclusiveHashes[0] != hashOnlyA1 {
			t.Fatalf("AnalyzeForgetSuppressionImpact mismatch: %+v err=%v", supImp, err)
		}
		downImp, err := FindDownstreamSupportImpact(rx, []string{"atom:a1", "arev:a1-1"})
		if err != nil || len(downImp.ContractIDs) != 1 || len(downImp.ProcedureIDs) != 1 {
			t.Fatalf("FindDownstreamSupportImpact mismatch: %+v err=%v", downImp, err)
		}
		return nil
	})

	res, err := s.ForgetObject(context.Background(), ForgetObjectRequest{
		TargetKind: "atom", TargetID: "atom:a1", Guards: testGuards(1), RecordedAtUS: 5000,
	})
	if err != nil {
		t.Fatalf("ForgetObject: %v", err)
	}
	if res.DeletionGeneration != 1 || res.SharedSourceCount != 1 || len(res.SuppressedRefHashes) != 1 || res.SuppressedRefHashes[0] != hashOnlyA1 {
		t.Fatalf("unexpected forget suppression result: %+v", res)
	}
	if len(res.CascadedContracts) != 1 || res.CascadedContracts[0] != "sc:global-1" ||
		len(res.CascadedProcedures) != 1 || res.CascadedProcedures[0] != "proc:global-1" {
		t.Fatalf("unexpected forget cascade: %+v", res)
	}

	mustReadTx(t, s, func(rx *ReadTx) error {
		if _, err := rx.GetCurrentAtom("atom:a1"); !errors.Is(err, ErrNotFound) {
			t.Fatalf("forgotten atom:a1 still exists: %v", err)
		}
		if _, err := rx.GetCurrentAtom("atom:a2"); err != nil {
			t.Fatalf("surviving atom:a2 unexpectedly deleted: %v", err)
		}
		assertSQLCount(t, rx, 0, `SELECT COUNT(*) FROM search_vectors WHERE doc_id = 'arev:a1-1'`)
		docsCnt, ftsCnt, ok, err := rx.CheckFTSParity()
		if err != nil || !ok || docsCnt != 1 || ftsCnt != 1 {
			t.Fatalf("post-forget FTS parity mismatch: docs=%d fts=%d ok=%v err=%v", docsCnt, ftsCnt, ok, err)
		}
		sc, err := rx.GetSupportContract("sc:global-1")
		if err != nil || sc.ValidationState == nil || *sc.ValidationState != "revalidation_pending" || sc.DependencyGeneration != 2 {
			t.Fatalf("unexpected cascaded support_contract: %+v err=%v", sc, err)
		}
		proc, err := rx.GetCurrentProcedure("proc:global-1")
		if err != nil || proc.PublicationState != "review_hold" {
			t.Fatalf("unexpected cascaded procedure: %+v err=%v", proc, err)
		}
		adm, err := ClassifyDeletionAdmission(rx, "atom", "atom:a1", testGuards(1), nil)
		if err != nil || adm.Kind != DeletionAdmitBlockedDeleted {
			t.Fatalf("ClassifyDeletionAdmission expected blocked_deleted, got %+v err=%v", adm, err)
		}
		return nil
	})
}

func TestCreateAndVerifyBackupVacuumInto(t *testing.T) {
	s := openTestStore(t)
	mustWriteTx(t, s, func(tx *Tx) error {
		_, err := tx.UpsertSearchDoc(SearchDoc{
			DocID: "doc:bak-1", RowVariant: "object", InstructionAuthority: "none", Text: "backup test 中文记忆",
		})
		return err
	})

	res, err := s.CreateBackup(context.Background(), BackupOptions{JobID: "bk-001"})
	if err != nil {
		t.Fatalf("CreateBackup: %v", err)
	}
	if res.JobID != "bk-001" || res.SizeBytes <= 0 || res.SeqCounter != 1 {
		t.Fatalf("unexpected BackupResult: %+v", res)
	}
	if _, err := VerifyBackup(res.BackupDir); err != nil {
		t.Fatalf("VerifyBackup clean backup: %v", err)
	}
	// Duplicate job ID rejected.
	if _, err := s.CreateBackup(context.Background(), BackupOptions{JobID: "bk-001"}); !errors.Is(err, ErrConflict) {
		t.Fatalf("expected ErrConflict on duplicate job_id, got %v", err)
	}
	// Corrupting the SQLite header/B-tree page fails VerifyBackup.
	raw, err := os.ReadFile(res.DBPath)
	if err != nil {
		t.Fatal(err)
	}
	tampered := append([]byte(nil), raw...)
	tampered[100] ^= 0xff
	tampered[101] ^= 0xff
	tampered[102] ^= 0xff
	tampered[103] ^= 0xff
	if err := os.WriteFile(res.DBPath, tampered, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := VerifyBackup(res.BackupDir); !errors.Is(err, ErrBackupCorrupt) {
		t.Fatalf("expected ErrBackupCorrupt after tampering, got %v", err)
	}
	if err := os.WriteFile(res.DBPath, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := VerifyBackup(res.BackupDir); err != nil {
		t.Fatalf("VerifyBackup after restoring bytes: %v", err)
	}
}

func TestForgetProcedureAndCoreMembership(t *testing.T) {
	s := openTestStore(t)
	mustWriteTx(t, s, func(tx *Tx) error {
		if err := seedProcedure(tx, "prev:p1", "proc:p1", "repository", nil, "active_probationary", "T"); err != nil {
			return err
		}
		if err := tx.UpsertProcedureStateEvent(ProcedureStateEvent{
			StateEventID: "pse:1", ProcedureRevisionID: "prev:p1", ToState: "active_probationary",
			Reason: "init", IsCurrent: true, CreatedAtUS: 100, PayloadJSON: `{}`,
		}); err != nil {
			return err
		}
		if err := seedObjDoc(tx, "prev:p1", "prev:p1", "proc:p1", "procedure_revision", nil, nil, nil, "procedure to forget"); err != nil {
			return err
		}
		if err := tx.UpsertCoreMembership(CoreMembership{
			MembershipRevisionID: "cmrev:1", CoreMembershipID: "coremem:1", IsCurrent: true,
			ScopeKind: "global", AtomRevisionID: "arev:x", SupportContractRef: "sc:x",
			Active: true, OccurredAtUS: 100, IngestedAtUS: 100, PayloadJSON: `{}`,
		}); err != nil {
			return err
		}
		return seedObjDoc(tx, "cmrev:1", "cmrev:1", "coremem:1", "core_membership", nil, nil, nil, "core membership to forget")
	})

	if _, err := s.ForgetObject(context.Background(), ForgetObjectRequest{
		TargetKind: "procedure", TargetID: "proc:p1", Guards: testGuards(3), RecordedAtUS: 500,
	}); err != nil {
		t.Fatalf("ForgetObject procedure: %v", err)
	}
	if _, err := s.ForgetObject(context.Background(), ForgetObjectRequest{
		TargetKind: "core_membership", TargetID: "coremem:1", Guards: testGuards(4), RecordedAtUS: 501,
	}); err != nil {
		t.Fatalf("ForgetObject core_membership: %v", err)
	}

	mustReadTx(t, s, func(rx *ReadTx) error {
		assertSQLCount(t, rx, 0, `SELECT COUNT(*) FROM procedures`)
		assertSQLCount(t, rx, 0, `SELECT COUNT(*) FROM core_memberships`)
		assertSQLCount(t, rx, 0, `SELECT COUNT(*) FROM search_docs`)
		docs, fts, ok, err := rx.CheckFTSParity()
		if err != nil || !ok || docs != 0 || fts != 0 {
			t.Fatalf("FTS parity mismatch: docs=%d fts=%d ok=%v err=%v", docs, fts, ok, err)
		}
		return nil
	})
}
