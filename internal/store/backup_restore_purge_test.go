package store

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"evertrace/internal/codec"
	"evertrace/internal/model"
	"evertrace/internal/vector"
	"github.com/ncruces/go-sqlite3"
)

func testGuards(seed byte) model.ObjectDeletionGuards {
	h := strings.Repeat(string([]byte{'0' + seed}), 64)
	return model.ObjectDeletionGuards{
		SemanticKindHash:          h,
		CanonicalPayloadHash:      h,
		ScopeIdentityHash:         h,
		SourceDerivationGuardHash: h,
	}
}

func TestForgetObjectSharedSourceAndGlobalCascades(t *testing.T) {
	vecIdx := vector.NewIndex()
	defer vecIdx.Close()
	s := openTestStore(t, WithVectorIndex(vecIdx))

	hashShared := strings.Repeat("a", 64)
	hashOnlyA1 := strings.Repeat("b", 64)

	if err := s.WithWriteTx(context.Background(), func(tx *Tx) error {
		// Source records: one shared by A1 & A2, one exclusive to A1.
		for _, sr := range []SourceRecord{
			{SourceObservationID: "obs:shared", SourceReceiptID: "src:shared", SourceInstanceID: "si:1", SourceRevision: "r1", SourceRecordIdentity: "k1", SourceSessionRef: "sess:1", SourceKind: "codex", ObservationRole: "message", ArchiveMode: "external_indexed", SourceSequence: 1, CasRef: "cas:1", EventTimeUS: 100, RecordedAtUS: 100, SuppressionRefHash: &hashShared, ReceiptJSON: `{}`, ObservationJSON: `{}`},
			{SourceObservationID: "obs:only-a1", SourceReceiptID: "src:only-a1", SourceInstanceID: "si:1", SourceRevision: "r1", SourceRecordIdentity: "k2", SourceSessionRef: "sess:1", SourceKind: "codex", ObservationRole: "message", ArchiveMode: "external_indexed", SourceSequence: 2, CasRef: "cas:2", EventTimeUS: 101, RecordedAtUS: 101, SuppressionRefHash: &hashOnlyA1, ReceiptJSON: `{}`, ObservationJSON: `{}`},
		} {
			if err := tx.UpsertSourceRecord(sr); err != nil {
				return err
			}
		}

		// Atoms A1 (to forget) and A2 (surviving, shares obs:shared).
		if err := tx.UpsertAtom(Atom{RevisionID: "arev:a1-1", AtomID: "atom:a1", IsCurrent: true, Kind: "fact", ScopeKind: "global", LifecycleStatus: "active", EpistemicStatus: "supported", Authority: "user_explicit", Subject: "s", Predicate: "p", Text: "secret forget me", CreatedAtUS: 100, OccurredAtUS: 100, IngestedAtUS: 100, PayloadJSON: `{}`}); err != nil {
			return err
		}
		if err := tx.UpsertAtom(Atom{RevisionID: "arev:a2-1", AtomID: "atom:a2", IsCurrent: true, Kind: "fact", ScopeKind: "global", LifecycleStatus: "active", EpistemicStatus: "supported", Authority: "user_explicit", Subject: "s", Predicate: "p", Text: "surviving atom", CreatedAtUS: 101, OccurredAtUS: 101, IngestedAtUS: 101, PayloadJSON: `{}`}); err != nil {
			return err
		}
		// Relations linking atoms to source observations.
		for _, rel := range []Relation{
			{RelationKind: "atom_from_source_observation", SourceID: "arev:a1-1", TargetID: "obs:shared"},
			{RelationKind: "atom_from_source_observation", SourceID: "arev:a1-1", TargetID: "obs:only-a1"},
			{RelationKind: "atom_from_source_observation", SourceID: "arev:a2-1", TargetID: "obs:shared"},
		} {
			if err := tx.UpsertRelation(rel); err != nil {
				return err
			}
		}

		// Search docs + vectors for A1 & A2.
		if _, err := tx.UpsertSearchDoc(SearchDoc{DocID: "arev:a1-1", RowVariant: "object", SourceRef: strPtr("atom:a1"), ObjectKind: strPtr("atom_revision"), Currentness: strPtr("current"), Lifecycle: strPtr("active"), InstructionAuthority: "none", Text: "secret forget me"}); err != nil {
			return err
		}
		if _, err := tx.UpsertSearchDoc(SearchDoc{DocID: "arev:a2-1", RowVariant: "object", SourceRef: strPtr("atom:a2"), ObjectKind: strPtr("atom_revision"), Currentness: strPtr("current"), Lifecycle: strPtr("active"), InstructionAuthority: "none", Text: "surviving atom"}); err != nil {
			return err
		}
		if err := tx.UpsertVectors("m1", 4, []vector.UpsertEntry{
			{DocID: "arev:a1-1", ContentHash: "h1", ObjectKind: "atom_revision", Embedding: []float32{1, 0, 0, 0}},
			{DocID: "arev:a2-1", ContentHash: "h2", ObjectKind: "atom_revision", Embedding: []float32{0, 1, 0, 0}},
		}, 1000); err != nil {
			return err
		}

		// Surviving active Global Procedure backed by a Global support_contract that depends on arev:a1-1.
		if err := tx.UpsertProcedure(Procedure{RevisionID: "prev:global-1", ProcedureID: "proc:global-1", IsCurrent: true, ScopeKind: "global", PublicationState: "active_stable", SupportState: strPtr("valid"), Title: "Global Proc", Summary: "S", CreatedAtUS: 100, OccurredAtUS: 100, IngestedAtUS: 100, PayloadJSON: `{}`}); err != nil {
			return err
		}
		if err := tx.UpsertSupportContract(SupportContract{
			SupportContractRevisionID: "sc:global-1",
			SuccessorRef:              "prev:global-1",
			DependencyGeneration:      1,
			ValidationState:           strPtr("valid"),
			ContractJSON:              `{"supporting_atom_revisions":["arev:a1-1"]}`,
		}); err != nil {
			return err
		}
		if err := tx.UpsertRelation(Relation{RelationKind: "support_contract_supports_revision", SourceID: "sc:global-1", TargetID: "arev:a1-1"}); err != nil {
			return err
		}
		return nil
	}); err != nil {
		t.Fatalf("seed forget test: %v", err)
	}

	// Execute hard forget of atom:a1.
	res, err := s.ForgetObject(context.Background(), ForgetObjectRequest{
		TargetKind:   "atom",
		TargetID:     "atom:a1",
		Guards:       testGuards(1),
		RecordedAtUS: 5000,
	})
	if err != nil {
		t.Fatalf("ForgetObject: %v", err)
	}
	if res.DeletionGeneration != 1 || res.SharedSourceCount != 1 || len(res.SuppressedRefHashes) != 1 || res.SuppressedRefHashes[0] != hashOnlyA1 {
		t.Fatalf("unexpected forget suppression result: %+v", res)
	}
	if len(res.CascadedContracts) != 1 || res.CascadedContracts[0] != "sc:global-1" {
		t.Fatalf("expected support_contract sc:global-1 cascaded, got %+v", res.CascadedContracts)
	}
	if len(res.CascadedProcedures) != 1 || res.CascadedProcedures[0] != "proc:global-1" {
		t.Fatalf("expected global procedure proc:global-1 placed in review_hold, got %+v", res.CascadedProcedures)
	}

	if err := s.WithReadTx(context.Background(), func(rx *ReadTx) error {
		if _, err := rx.GetCurrentAtom("atom:a1"); !errors.Is(err, ErrNotFound) {
			t.Fatalf("forgotten atom:a1 still exists: %v", err)
		}
		if _, err := rx.GetCurrentAtom("atom:a2"); err != nil {
			t.Fatalf("surviving atom:a2 unexpectedly deleted: %v", err)
		}
		// search_vectors cascaded via ON DELETE CASCADE!
		vecCnt, err := querySingleInt64(rx.Conn(), `SELECT COUNT(*) FROM search_vectors WHERE doc_id = 'arev:a1-1'`)
		if err != nil || vecCnt != 0 {
			t.Fatalf("forgotten atom vector leaked: cnt=%d err=%v", vecCnt, err)
		}
		// FTS parity intact.
		docsCnt, ftsCnt, ok, err := rx.CheckFTSParity()
		if err != nil || !ok || docsCnt != 1 || ftsCnt != 1 {
			t.Fatalf("post-forget FTS parity mismatch: docs=%d fts=%d ok=%v err=%v", docsCnt, ftsCnt, ok, err)
		}
		// Support contract transitioned to revalidation_pending & dep_gen bumped.
		sc, err := rx.GetSupportContract("sc:global-1")
		if err != nil || sc.ValidationState == nil || *sc.ValidationState != "revalidation_pending" || sc.DependencyGeneration != 2 {
			t.Fatalf("unexpected cascaded support_contract: %+v err=%v", sc, err)
		}
		// Global procedure transitioned to review_hold with resume_state recorded.
		proc, err := rx.GetCurrentProcedure("proc:global-1")
		if err != nil || proc.PublicationState != "review_hold" {
			t.Fatalf("unexpected cascaded procedure: %+v err=%v", proc, err)
		}
		return nil
	}); err != nil {
		t.Fatalf("verify forget cascades: %v", err)
	}
}

func TestBackupQuiesceImmutableVerifyAndWALBusyNonFatal(t *testing.T) {
	s := openTestStore(t)

	// Seed DB + runtime snapshot + excluded keys/ and fake .sock.
	if err := s.WithWriteTx(context.Background(), func(tx *Tx) error {
		_, err := tx.UpsertSearchDoc(SearchDoc{
			DocID: "doc:bak-1", RowVariant: "object", InstructionAuthority: "none", Text: "backup test 中文记忆",
		})
		return err
	}); err != nil {
		t.Fatal(err)
	}
	for _, d := range []string{"runtime", "keys"} {
		if err := os.MkdirAll(filepath.Join(s.DataDir(), d), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	liveSnapshot := []byte("LIVE_SNAPSHOT_WITH_ACTIVE_RECALL_CUES")
	sanitizedSnapshot := []byte("SANITIZED_SNAPSHOT_ZERO_RECALL_CUES")
	snapPath := filepath.Join(s.DataDir(), RuntimeSnapshotRelPath)
	if err := os.WriteFile(snapPath, liveSnapshot, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(s.DataDir(), "keys", "active.key"), []byte("secret-key"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(s.DataDir(), "runtime", "evertraced-v1.sock"), []byte("sock"), 0o600); err != nil {
		t.Fatal(err)
	}

	// 1. External RO connection holding an open read snapshot causes WAL checkpoint busy=1:
	//    QuiesceForBackup MUST return ErrBackupWALBusy (non-fatal!), leave zero staging dirs,
	//    and keep the writer 100% healthy!
	extRO, err := sqlite3.OpenFlags(s.DBPath(), sqlite3.OPEN_READONLY|sqlite3.OPEN_NOFOLLOW)
	if err != nil {
		t.Fatalf("open ext RO: %v", err)
	}
	if err := extRO.Exec(`BEGIN; SELECT COUNT(*) FROM store_meta;`); err != nil {
		extRO.Close()
		t.Fatalf("ext RO begin: %v", err)
	}
	// Write a fresh WAL frame while extRO holds old snapshot so TRUNCATE sees busy=1.
	if err := s.WithWriteTx(context.Background(), func(tx *Tx) error {
		_, err := tx.UpsertSearchDoc(SearchDoc{
			DocID: "doc:bak-2", RowVariant: "object", InstructionAuthority: "none", Text: "wal frame held busy",
		})
		return err
	}); err != nil {
		extRO.Close()
		t.Fatalf("write WAL frame: %v", err)
	}

	if _, err := s.QuiesceForBackup(context.Background(), BackupOptions{JobID: "busy-attempt"}); !errors.Is(err, ErrBackupWALBusy) {
		extRO.Close()
		t.Fatalf("expected ErrBackupWALBusy when external RO holds WAL, got %v", err)
	}
	if _, err := os.Lstat(filepath.Join(s.DataDir(), "backups", ".staging-busy-attempt")); !errors.Is(err, os.ErrNotExist) {
		extRO.Close()
		t.Fatalf("expected zero staging dir on WAL busy")
	}
	// Writer MUST remain completely healthy!
	if err := s.WithWriteTx(context.Background(), func(tx *Tx) error {
		_, err := tx.UpsertSearchDoc(SearchDoc{
			DocID: "doc:bak-3", RowVariant: "object", InstructionAuthority: "none", Text: "writer still healthy",
		})
		return err
	}); err != nil {
		extRO.Close()
		t.Fatalf("writer unhealthy after non-fatal ErrBackupWALBusy: %v", err)
	}
	_ = extRO.Close()

	// 2. Insufficient disk space preflight rejected cleanly.
	tinyAvail := uint64(1024)
	if _, err := s.QuiesceForBackup(context.Background(), BackupOptions{
		JobID:                  "enospc-attempt",
		AvailableSpaceOverride: &tinyAvail,
	}); !errors.Is(err, ErrInsufficientSpace) {
		t.Fatalf("expected ErrInsufficientSpace, got %v", err)
	}

	// 3. Source TOCTOU mutation during backup copy fails cleanly and cleans staging dir.
	if _, err := s.QuiesceForBackup(context.Background(), BackupOptions{
		JobID: "toctou-attempt",
		BeforeCopyFileHook: func(relPath string) {
			if relPath == RuntimeSnapshotRelPath {
				_ = os.WriteFile(snapPath, append(append([]byte(nil), liveSnapshot...), '!'), 0o600)
			}
		},
	}); !errors.Is(err, ErrConflict) {
		t.Fatalf("expected ErrConflict on TOCTOU mutation, got %v", err)
	}
	// Restore original live snapshot.
	if err := os.WriteFile(snapPath, liveSnapshot, 0o600); err != nil {
		t.Fatal(err)
	}

	// 4. Clean quiesced backup with runtime snapshot sanitization & ?immutable=1 verification!
	res, err := s.QuiesceForBackup(context.Background(), BackupOptions{
		JobID: "clean-b1",
		SanitizeRuntimeSnapshot: func(in []byte) ([]byte, error) {
			if !bytes.Equal(in, liveSnapshot) {
				t.Errorf("unexpected snapshot input: %q", in)
			}
			return sanitizedSnapshot, nil
		},
		ValidateRuntimeSnapshot: func(in []byte) error {
			if !bytes.Equal(in, sanitizedSnapshot) {
				return errors.New("expected sanitized snapshot")
			}
			return nil
		},
	})
	if err != nil {
		t.Fatalf("QuiesceForBackup clean-b1: %v", err)
	}

	// Live snapshot untouched; backup snapshot sanitized; excluded files absent; zero -wal/-shm sidecars!
	gotLive, _ := os.ReadFile(snapPath)
	if !bytes.Equal(gotLive, liveSnapshot) {
		t.Fatalf("live runtime snapshot was mutated during backup")
	}
	gotBakSnap, err := os.ReadFile(filepath.Join(res.BackupDir, RuntimeSnapshotRelPath))
	if err != nil || !bytes.Equal(gotBakSnap, sanitizedSnapshot) {
		t.Fatalf("backup snapshot not sanitized: %q err=%v", gotBakSnap, err)
	}
	for _, forbidden := range []string{
		filepath.Join(res.BackupDir, "keys"),
		filepath.Join(res.BackupDir, "backups"),
		filepath.Join(res.BackupDir, "runtime", "evertraced-v1.sock"),
		filepath.Join(res.BackupDir, "store", "evertrace.sqlite-wal"),
		filepath.Join(res.BackupDir, "store", "evertrace.sqlite-shm"),
	} {
		if _, err := os.Lstat(forbidden); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("forbidden path %s present in backup", forbidden)
		}
	}

	// VerifyBackup re-run with ?immutable=1 leaves zero -wal/-shm sidecars.
	if _, err := VerifyBackup(res.BackupDir, VerifyBackupOptions{}); err != nil {
		t.Fatalf("VerifyBackup: %v", err)
	}
	for _, suffix := range []string{"-wal", "-shm"} {
		if _, err := os.Lstat(filepath.Join(res.BackupDir, "store", "evertrace.sqlite"+suffix)); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("VerifyBackup created sidecar %s", suffix)
		}
	}

	// 5. Tampering backup triggers ErrBackupCorrupt across every tamper class.
	// 5a: extra file
	extraFile := filepath.Join(res.BackupDir, "extra.txt")
	if err := os.WriteFile(extraFile, []byte("rogue"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := VerifyBackup(res.BackupDir, VerifyBackupOptions{}); !errors.Is(err, ErrBackupCorrupt) {
		t.Fatalf("expected ErrBackupCorrupt on extra file, got %v", err)
	}
	_ = os.Remove(extraFile)

	// 5b: symlink inside backup dir
	symFile := filepath.Join(res.BackupDir, "bad-link")
	if err := os.Symlink(snapPath, symFile); err != nil {
		t.Fatal(err)
	}
	if _, err := VerifyBackup(res.BackupDir, VerifyBackupOptions{}); !errors.Is(err, ErrBackupCorrupt) {
		t.Fatalf("expected ErrBackupCorrupt on symlink in backup, got %v", err)
	}
	_ = os.Remove(symFile)

	// 5c: injected -wal sidecar
	fakeWAL := filepath.Join(res.BackupDir, "store", "evertrace.sqlite-wal")
	if err := os.WriteFile(fakeWAL, []byte("wal"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := VerifyBackup(res.BackupDir, VerifyBackupOptions{}); !errors.Is(err, ErrBackupCorrupt) {
		t.Fatalf("expected ErrBackupCorrupt on injected -wal sidecar, got %v", err)
	}
	_ = os.Remove(fakeWAL)

	// 5d: SHA-256 byte tamper on backed-up runtime snapshot
	bakSnapPath := filepath.Join(res.BackupDir, RuntimeSnapshotRelPath)
	tampered := append(append([]byte(nil), sanitizedSnapshot[:len(sanitizedSnapshot)-1]...), 'X')
	if err := os.WriteFile(bakSnapPath, tampered, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := VerifyBackup(res.BackupDir, VerifyBackupOptions{}); !errors.Is(err, ErrBackupCorrupt) {
		t.Fatalf("expected ErrBackupCorrupt on SHA-256 mismatch, got %v", err)
	}
	_ = os.WriteFile(bakSnapPath, sanitizedSnapshot, 0o600)
	if _, err := VerifyBackup(res.BackupDir, VerifyBackupOptions{}); err != nil {
		t.Fatalf("expected clean backup to verify after restoring byte: %v", err)
	}
}

func TestForgetProcedureAndCoreMembership(t *testing.T) {
	s := openTestStore(t)

	if err := s.WithWriteTx(context.Background(), func(tx *Tx) error {
		if err := tx.UpsertProcedure(Procedure{RevisionID: "prev:p1", ProcedureID: "proc:p1", IsCurrent: true, ScopeKind: "repository", PublicationState: "active_probationary", Title: "T", Summary: "S", CreatedAtUS: 100, OccurredAtUS: 100, IngestedAtUS: 100, PayloadJSON: `{}`}); err != nil {
			return err
		}
		if err := tx.UpsertProcedureStateEvent(ProcedureStateEvent{StateEventID: "pse:1", ProcedureRevisionID: "prev:p1", ToState: "active_probationary", Reason: "init", IsCurrent: true, CreatedAtUS: 100, PayloadJSON: `{}`}); err != nil {
			return err
		}
		if err := tx.UpsertProcedureUsage(ProcedureUsage{UsageRevisionID: "pu:1", ProcedureUsageID: "puse:1", ProcedureRevisionID: "prev:p1", IsCurrent: true, TaskID: "task:1", WorkstreamID: "ws:1", OutcomeSupported: "true", PayloadJSON: `{}`}); err != nil {
			return err
		}
		if err := tx.UpsertProcedureNegativeEvidence(ProcedureNegativeEvidence{NegativeEvidenceID: "pneg:1", ProcedureRevisionID: "prev:p1", TaskID: "task:1", Level: "suspected", ReviewStatus: "pending", PayloadJSON: `{}`}); err != nil {
			return err
		}
		if _, err := tx.UpsertSearchDoc(SearchDoc{DocID: "prev:p1", RowVariant: "object", SourceRef: strPtr("proc:p1"), ObjectKind: strPtr("procedure_revision"), Currentness: strPtr("current"), Lifecycle: strPtr("active"), InstructionAuthority: "none", Text: "procedure to forget"}); err != nil {
			return err
		}
		if err := tx.UpsertCoreMembership(CoreMembership{MembershipRevisionID: "cmrev:1", CoreMembershipID: "coremem:1", IsCurrent: true, ScopeKind: "global", AtomRevisionID: "arev:x", SupportContractRef: "sc:x", Active: true, OccurredAtUS: 100, IngestedAtUS: 100, PayloadJSON: `{}`}); err != nil {
			return err
		}
		_, err := tx.UpsertSearchDoc(SearchDoc{DocID: "cmrev:1", RowVariant: "object", SourceRef: strPtr("coremem:1"), ObjectKind: strPtr("core_membership"), Currentness: strPtr("current"), Lifecycle: strPtr("active"), InstructionAuthority: "none", Text: "core membership to forget"})
		return err
	}); err != nil {
		t.Fatal(err)
	}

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

	if err := s.WithReadTx(context.Background(), func(rx *ReadTx) error {
		for _, q := range []string{
			`SELECT COUNT(*) FROM procedures`,
			`SELECT COUNT(*) FROM procedure_state_events`,
			`SELECT COUNT(*) FROM procedure_usages`,
			`SELECT COUNT(*) FROM procedure_negative_evidence`,
			`SELECT COUNT(*) FROM core_memberships`,
			`SELECT COUNT(*) FROM search_docs`,
		} {
			cnt, err := querySingleInt64(rx.Conn(), q)
			if err != nil || cnt != 0 {
				t.Fatalf("query %q expected 0 after forget, got %d err=%v", q, cnt, err)
			}
		}
		docs, fts, ok, err := rx.CheckFTSParity()
		if err != nil || !ok || docs != 0 || fts != 0 {
			t.Fatalf("FTS parity mismatch: docs=%d fts=%d ok=%v err=%v", docs, fts, ok, err)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}

func TestOfflineRestoreImportsLiveTombstonesNoResurrection(t *testing.T) {
	parent := t.TempDir()
	dataDir := filepath.Join(parent, "data")
	nestedCfgPath := filepath.Join(dataDir, "config.toml")
	backupCfgSource := filepath.Join(parent, "backup-config.toml")
	if err := os.WriteFile(backupCfgSource, []byte("config_version = 1\n# restored\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	vecIdx := vector.NewIndex()
	defer vecIdx.Close()
	s, err := Open(dataDir, WithVectorIndex(vecIdx))
	if err != nil {
		t.Fatalf("Open: %v", err)
	}

	// Create live keys/ and nested config.toml.
	if err := os.MkdirAll(filepath.Join(dataDir, "keys"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dataDir, "keys", "active.key"), []byte("live-device-key"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(nestedCfgPath, []byte("config_version = 1\n# original\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	repoR1 := "repo:01950000-0000-7000-8000-000000000011"
	repoR2 := "repo:01950000-0000-7000-8000-000000000022"
	hashOnlyA1 := strings.Repeat("c", 64)
	var cfgHash [32]byte
	cfgHash[0] = 0xAA

	// Seed A1, A2, R1 (full closure), R2, leased job (attempt=3), recall_needs (claimed_for_boundary & emitted).
	if err := s.WithWriteTx(context.Background(), func(tx *Tx) error {
		for _, rid := range []string{repoR1, repoR2} {
			if err := tx.UpsertRepository(Repository{RepositoryID: rid, RepositoryRevision: 1, ObjectFormat: "sha1", CommonDirDev: 1, CommonDirIno: 1, CurrentPath: "/r/" + rid, RecordedAtUS: 100, PayloadJSON: `{}`}); err != nil {
				return err
			}
		}
		if err := tx.UpsertWorktree(Worktree{WorktreeID: "wt:r1", WorktreeRevision: 1, IsCurrent: true, RepositoryID: repoR1, Kind: "main", Lifecycle: "active", RecordedAtUS: 100, PayloadJSON: `{}`}); err != nil {
			return err
		}
		if err := tx.UpsertSession(Session{SourceKey: "sk:r1", SessionID: "sess:r1", Revision: 1, SourcePath: "/s/r1", SourceFormat: "codex", SourceRevision: "r1", SourceFingerprint: "fp", MetadataState: "ready", BodyState: "imported", WorkspaceResolutionKind: "resolved", ResolvedRepositoryID: &repoR1, MetadataJSON: `{}`}); err != nil {
			return err
		}
		if err := tx.UpsertAtom(Atom{RevisionID: "arev:a1", AtomID: "atom:a1", IsCurrent: true, Kind: "fact", ScopeKind: "global", LifecycleStatus: "active", EpistemicStatus: "supported", Authority: "user_explicit", Subject: "s", Predicate: "p", Text: "atom A1 to forget", CreatedAtUS: 100, OccurredAtUS: 100, IngestedAtUS: 100, PayloadJSON: `{}`}); err != nil {
			return err
		}
		if err := tx.UpsertAtom(Atom{RevisionID: "arev:a2", AtomID: "atom:a2", IsCurrent: true, Kind: "fact", ScopeKind: "repository", RepositoryID: &repoR2, LifecycleStatus: "active", EpistemicStatus: "supported", Authority: "user_explicit", Subject: "s", Predicate: "p", Text: "atom A2 survivor", CreatedAtUS: 100, OccurredAtUS: 100, IngestedAtUS: 100, PayloadJSON: `{}`}); err != nil {
			return err
		}
		if err := tx.UpsertAtom(Atom{RevisionID: "arev:r1-atom", AtomID: "atom:r1-atom", IsCurrent: true, Kind: "fact", ScopeKind: "repository", RepositoryID: &repoR1, LifecycleStatus: "active", EpistemicStatus: "supported", Authority: "user_explicit", Subject: "s", Predicate: "p", Text: "atom in repo R1", CreatedAtUS: 100, OccurredAtUS: 100, IngestedAtUS: 100, PayloadJSON: `{}`}); err != nil {
			return err
		}

		// Search docs + vectors for A1, A2, and R1's atom.
		for _, sd := range []SearchDoc{
			{DocID: "arev:a1", RowVariant: "object", SourceRef: strPtr("atom:a1"), ObjectKind: strPtr("atom_revision"), Currentness: strPtr("current"), Lifecycle: strPtr("active"), InstructionAuthority: "none", SuppressionRefHash: &hashOnlyA1, Text: "atom A1 to forget"},
			{DocID: "arev:a2", RowVariant: "object", SourceRef: strPtr("atom:a2"), ObjectKind: strPtr("atom_revision"), Currentness: strPtr("current"), Lifecycle: strPtr("active"), InstructionAuthority: "none", RepositoryID: &repoR2, Text: "atom A2 survivor"},
			{DocID: "arev:r1-atom", RowVariant: "object", SourceRef: strPtr("atom:r1-atom"), ObjectKind: strPtr("atom_revision"), Currentness: strPtr("current"), Lifecycle: strPtr("active"), InstructionAuthority: "none", RepositoryID: &repoR1, Text: "atom in repo R1"},
		} {
			if _, err := tx.UpsertSearchDoc(sd); err != nil {
				return err
			}
		}
		if err := tx.UpsertVectors("m1", 4, []vector.UpsertEntry{
			{DocID: "arev:a1", ContentHash: "h1", ObjectKind: "atom_revision", Embedding: []float32{1, 0, 0, 0}},
			{DocID: "arev:a2", ContentHash: "h2", ObjectKind: "atom_revision", RepoID: repoR2, Embedding: []float32{0, 1, 0, 0}},
			{DocID: "arev:r1-atom", ContentHash: "h3", ObjectKind: "atom_revision", RepoID: repoR1, Embedding: []float32{0, 0, 1, 0}},
		}, 1000); err != nil {
			return err
		}

		// Leased job with attempt=3 and backoff_until_us=12345.
		leaseUntil := int64(99999)
		backoffUntil := int64(12345)
		if err := tx.UpsertJob(Job{
			JobID: "job:leased-1", IdempotencyKey: "idem:r2", Kind: "semantic_synthesis_v1",
			TargetRevision: "arev:a2", TargetWatermark: 1, TargetGeneration: 1, AlgorithmRevision: "v1",
			Priority: 0, State: "leased", Attempt: 3, LeaseUntilUS: &leaseUntil, BackoffUntilUS: &backoffUntil,
			ConfigHash: cfgHash, BudgetJSON: `{}`, OccurredAtUS: 100,
		}); err != nil {
			return err
		}

		// Recall needs: N1 (claimed_for_boundary -> presentation_unknown), N2 (emitted -> stays emitted).
		if err := tx.UpsertRecallNeed(RecallNeed{
			RecallNeedID: "need:claimed", RevisionID: "nrev:1", SessionID: "s1", ExecutionLaneID: "lane:1",
			TaskID: "task:1", WorkstreamID: "ws:1", EpisodeRevisionID: "ep:1", RepositoryID: &repoR2,
			ObligationState: "active", DeliveryState: "claimed_for_boundary", AgentResponse: "retrieval_claimed", PayloadJSON: `{}`,
		}); err != nil {
			return err
		}
		if err := tx.UpsertRecallNeed(RecallNeed{
			RecallNeedID: "need:emitted", RevisionID: "nrev:2", SessionID: "s1", ExecutionLaneID: "lane:1",
			TaskID: "task:1", WorkstreamID: "ws:1", EpisodeRevisionID: "ep:1", RepositoryID: &repoR2,
			ObligationState: "active", DeliveryState: "emitted", AgentResponse: "retrieval_returned", PayloadJSON: `{}`,
		}); err != nil {
			return err
		}
		return nil
	}); err != nil {
		t.Fatalf("seed pre-backup state: %v", err)
	}

	// Step 1: Create Backup B1 BEFORE forgetting A1 and purging R1.
	b1Res, err := s.QuiesceForBackup(context.Background(), BackupOptions{JobID: "b1"})
	if err != nil {
		t.Fatalf("QuiesceForBackup b1: %v", err)
	}
	// Copy backup B1 outside dataDir (standard offline restore workflow, since dataDir is swapped!).
	extBackupB1 := filepath.Join(parent, "external-backup-b1")
	if err := copyOptionalPrivateSubtree(b1Res.BackupDir, extBackupB1); err != nil {
		t.Fatalf("copy backup outside dataDir: %v", err)
	}

	// Step 2: Hard-forget Atom A1 and Scope-Purge Repo R1 AFTER Backup B1!
	if _, err := s.ForgetObject(context.Background(), ForgetObjectRequest{
		TargetKind:   "atom",
		TargetID:     "atom:a1",
		Guards:       testGuards(2),
		RecordedAtUS: 2000,
	}); err != nil {
		t.Fatalf("ForgetObject A1: %v", err)
	}
	if _, err := s.PurgeRepository(context.Background(), PurgeRepositoryRequest{
		RepositoryID: repoR1,
		RecordedAtUS: 2001,
	}); err != nil {
		t.Fatalf("PurgeRepository R1: %v", err)
	}

	// Close live writer so offline restore can acquire SiblingWriterLock.
	if err := s.Close(); err != nil {
		t.Fatalf("close store before restore: %v", err)
	}

	// Step 3: Verify simulated config-swap failure rolls back cleanly without corrupting active data_dir!
	if _, err := RestoreOffline(context.Background(), RestoreOfflineOptions{
		DataDir:          dataDir,
		BackupDir:        extBackupB1,
		JobID:            "fail-cfg-swap",
		ConfigPath:       nestedCfgPath,
		BackupConfigPath: backupCfgSource,
		BeforeConfigSwapHook: func() error {
			return errors.New("simulated config swap failure")
		},
	}); !errors.Is(err, ErrRestoreFailed) {
		t.Fatalf("expected ErrRestoreFailed on simulated config failure, got %v", err)
	}
	// Original nested config must still be intact after rollback!
	gotOrigCfg, err := os.ReadFile(nestedCfgPath)
	if err != nil || !strings.Contains(string(gotOrigCfg), "# original") {
		t.Fatalf("rollback failed to preserve original nested config: %q err=%v", gotOrigCfg, err)
	}

	// Step 4: Execute real offline restore of B1!
	restoreRes, err := RestoreOffline(context.Background(), RestoreOfflineOptions{
		DataDir:          dataDir,
		BackupDir:        extBackupB1,
		JobID:            "restore-b1",
		ConfigPath:       nestedCfgPath,
		BackupConfigPath: backupCfgSource,
	})
	if err != nil {
		t.Fatalf("RestoreOffline: %v", err)
	}
	if restoreRes.ImportedObjectDeletions != 1 || restoreRes.ImportedScopePurges != 1 ||
		restoreRes.ResetLeasedJobs != 1 || restoreRes.DowngradedRecallBoundaries != 1 {
		t.Fatalf("unexpected RestoreResult stats: %+v", restoreRes)
	}

	// Rollback directory MUST be permanently preserved!
	if fi, err := os.Lstat(restoreRes.RollbackDir); err != nil || !fi.IsDir() {
		t.Fatalf("expected preserved rollback dir %q: %v", restoreRes.RollbackDir, err)
	}
	// Live keys/ preserved & nested config.toml swapped!
	if k, err := os.ReadFile(filepath.Join(dataDir, "keys", "active.key")); err != nil || string(k) != "live-device-key" {
		t.Fatalf("live keys/ not preserved: %q err=%v", k, err)
	}
	if cfg, err := os.ReadFile(nestedCfgPath); err != nil || !strings.Contains(string(cfg), "# restored") {
		t.Fatalf("nested config not swapped: %q err=%v", cfg, err)
	}

	// Step 5: Reopen restored store and verify A1 & R1 NEVER resurrected!
	sRestored, err := Open(dataDir)
	if err != nil {
		t.Fatalf("reopen restored store: %v", err)
	}
	defer sRestored.Close()

	if err := sRestored.WithReadTx(context.Background(), func(rx *ReadTx) error {
		// A1 must be GONE from atoms, search_docs, search_fts, search_vectors; tombstone & suppression_hash intact!
		if _, err := rx.GetCurrentAtom("atom:a1"); !errors.Is(err, ErrNotFound) {
			t.Fatalf("RESURRECTION BUG: forgotten atom:a1 resurrected after restore! err=%v", err)
		}
		if _, err := rx.GetSearchDoc("arev:a1"); !errors.Is(err, ErrNotFound) {
			t.Fatalf("RESURRECTION BUG: forgotten atom:a1 search_doc resurrected!")
		}
		a1Vecs, err := querySingleInt64(rx.Conn(), `SELECT COUNT(*) FROM search_vectors WHERE doc_id = 'arev:a1'`)
		if err != nil || a1Vecs != 0 {
			t.Fatalf("RESURRECTION BUG: forgotten atom:a1 vector resurrected: %d", a1Vecs)
		}

		// R1 must be GONE from repositories, worktrees, sessions, atoms, search_docs, search_vectors; scope_purges tombstone intact!
		if _, err := rx.GetRepository(repoR1); !errors.Is(err, ErrNotFound) {
			t.Fatalf("RESURRECTION BUG: purged repo R1 resurrected! err=%v", err)
		}
		if _, err := rx.GetCurrentWorktree("wt:r1"); !errors.Is(err, ErrNotFound) {
			t.Fatalf("RESURRECTION BUG: purged repo R1 worktree resurrected!")
		}
		if _, err := rx.GetCurrentAtom("atom:r1-atom"); !errors.Is(err, ErrNotFound) {
			t.Fatalf("RESURRECTION BUG: purged repo R1 atom resurrected!")
		}
		r1Vecs, err := querySingleInt64(rx.Conn(), `SELECT COUNT(*) FROM search_vectors WHERE doc_id = 'arev:r1-atom'`)
		if err != nil || r1Vecs != 0 {
			t.Fatalf("RESURRECTION BUG: purged repo R1 vector resurrected: %d", r1Vecs)
		}
		purged, err := rx.IsRepositoryPurged(repoR1)
		if err != nil || !purged {
			t.Fatalf("scope_purges tombstone for R1 missing after restore")
		}
		dels, err := rx.ListObjectDeletions()
		if err != nil || len(dels) != 1 || dels[0].TargetID != "atom:a1" || dels[0].Phase != "purged" {
			t.Fatalf("object_deletions tombstone for A1 missing after restore: %+v err=%v", dels, err)
		}
		supps, err := rx.ListSuppressionHashes()
		if err != nil || len(supps) != 1 || supps[0].RefHash != hashOnlyA1 {
			t.Fatalf("suppression_hashes for A1 missing after restore: %+v err=%v", supps, err)
		}

		// Survivors A2 & R2 MUST be intact with FTS parity and vector intact!
		if _, err := rx.GetCurrentAtom("atom:a2"); err != nil {
			t.Fatalf("surviving atom:a2 missing after restore: %v", err)
		}
		if _, err := rx.GetRepository(repoR2); err != nil {
			t.Fatalf("surviving repo R2 missing after restore: %v", err)
		}
		a2Vecs, err := querySingleInt64(rx.Conn(), `SELECT COUNT(*) FROM search_vectors WHERE doc_id = 'arev:a2'`)
		if err != nil || a2Vecs != 1 {
			t.Fatalf("surviving atom:a2 vector missing after restore: cnt=%d err=%v", a2Vecs, err)
		}
		docsCnt, ftsCnt, ok, err := rx.CheckFTSParity()
		if err != nil || !ok || docsCnt != 1 || ftsCnt != 1 {
			t.Fatalf("restored FTS parity mismatch: docs=%d fts=%d ok=%v err=%v", docsCnt, ftsCnt, ok, err)
		}

		// Leased job reset to queued while preserving attempt=3 and backoff_until_us=12345!
		j, err := rx.GetJob("job:leased-1")
		if err != nil || j.State != "queued" || j.LeaseUntilUS != nil || j.Attempt != 3 || j.BackoffUntilUS == nil || *j.BackoffUntilUS != 12345 {
			t.Fatalf("leased job normalization mismatch after restore: %+v err=%v", j, err)
		}

		// Recall needs: ClaimedForBoundary -> PresentationUnknown; Emitted preserved!
		n1, err := rx.GetRecallNeed("need:claimed")
		if err != nil || n1.DeliveryState != "presentation_unknown" || n1.AgentResponse != "retrieval_unknown" ||
			!strings.Contains(n1.PayloadJSON, `"delivery_state":"presentation_unknown"`) ||
			!strings.Contains(n1.PayloadJSON, `"agent_response":"retrieval_unknown"`) {
			t.Fatalf("claimed recall need not downgraded in SQL + payload_json: %+v err=%v", n1, err)
		}
		n2, err := rx.GetRecallNeed("need:emitted")
		if err != nil || n2.DeliveryState != "emitted" || n2.AgentResponse != "retrieval_returned" {
			t.Fatalf("emitted recall need unexpectedly modified: %+v err=%v", n2, err)
		}
		return nil
	}); err != nil {
		t.Fatalf("post-restore assertions failed: %v", err)
	}
}

func TestBackupExcludesAtomicDotTempFilesAndVerifyRejectsManifestEntry(t *testing.T) {
	ctx := context.Background()
	parent := t.TempDir()
	dataDir := filepath.Join(parent, "data")

	s, err := Open(dataDir)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}

	if err := s.WithWriteTx(ctx, func(tx *Tx) error {
		_, err := tx.UpsertSearchDoc(SearchDoc{
			DocID:                "doc:dot-tmp-1",
			RowVariant:           "object",
			InstructionAuthority: "none",
			Text:                 "dot-temp exclusion test",
		})
		return err
	}); err != nil {
		t.Fatalf("seed doc: %v", err)
	}

	runtimeDir := filepath.Join(dataDir, "runtime")
	if err := os.MkdirAll(runtimeDir, 0o700); err != nil {
		t.Fatalf("mkdir runtime: %v", err)
	}

	liveSnap := []byte(`{"recall_cues":[{"session_id":"live-cue"}]}`)
	sanitizedSnap := []byte(`{"recall_cues":[]}`)
	if err := os.WriteFile(filepath.Join(dataDir, RuntimeSnapshotRelPath), liveSnap, 0o600); err != nil {
		t.Fatalf("write live snapshot: %v", err)
	}
	quotaRel := "runtime/interactive_llm_daily_usage.json"
	quotaBody := []byte(`{"date":"2026-12-26","used":3}`)
	if err := os.WriteFile(filepath.Join(dataDir, filepath.FromSlash(quotaRel)), quotaBody, 0o600); err != nil {
		t.Fatalf("write live quota file: %v", err)
	}

	orphanSnapTmpRel := "runtime/.runtime-snapshot-99999-0.tmp"
	orphanQuotaTmpRel := "runtime/.interactive_llm_daily_usage.json.01968abe-0000-7000-8000-000000000001.tmp"
	orphanCfgTmpRel := ".config-restore-01968abe-0000-7000-8000-000000000002.tmp"
	orphanFiles := map[string][]byte{
		orphanSnapTmpRel:  []byte(`{"recall_cues":[{"session_id":"unsanitized-orphan-leak"}]}`),
		orphanQuotaTmpRel: []byte(`{"date":"2026-12-26","used":7}`),
		orphanCfgTmpRel:   []byte("config_version = 1\n# orphan staging\n"),
	}
	for rel, content := range orphanFiles {
		p := filepath.Join(dataDir, filepath.FromSlash(rel))
		if err := os.WriteFile(p, content, 0o600); err != nil {
			t.Fatalf("write orphan %s: %v", rel, err)
		}
	}

	// Exercise concurrent creation and unlinking of atomic dot-temp files in
	// runtime/ while QuiesceForBackup scans and copies dataDir.
	var stopChurn atomic.Bool
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		for i := 0; !stopChurn.Load(); i++ {
			p := filepath.Join(runtimeDir, fmt.Sprintf(".runtime-snapshot-churn-%d.tmp", i%4))
			_ = os.WriteFile(p, []byte(`{"recall_cues":[{"session_id":"churn"}]}`), 0o600)
			_ = os.Remove(p)
		}
	}()

	res, err := s.QuiesceForBackup(ctx, BackupOptions{
		JobID: "bk-dot-tmp-1",
		SanitizeRuntimeSnapshot: func([]byte) ([]byte, error) {
			return sanitizedSnap, nil
		},
		ValidateRuntimeSnapshot: func(raw []byte) error {
			if !bytes.Equal(raw, sanitizedSnap) {
				return errors.New("expected sanitized snapshot bytes")
			}
			return nil
		},
	})
	stopChurn.Store(true)
	wg.Wait()
	if err != nil {
		t.Fatalf("QuiesceForBackup with orphan & churning dot-temp files: %v", err)
	}

	// Manifest must NOT contain any .*.tmp path, and none may exist in backup dir.
	sawRuntimeSnap := false
	sawQuotaFile := false
	for _, entry := range res.Manifest.Files {
		if entry.RelPath == RuntimeSnapshotRelPath {
			sawRuntimeSnap = true
		}
		if entry.RelPath == quotaRel {
			sawQuotaFile = true
		}
		if strings.HasSuffix(entry.RelPath, ".tmp") {
			t.Fatalf("backup manifest unexpectedly archived temp file %q", entry.RelPath)
		}
	}
	if !sawRuntimeSnap {
		t.Fatalf("backup manifest missing %s", RuntimeSnapshotRelPath)
	}
	if !sawQuotaFile {
		t.Fatalf("backup manifest missing %s", quotaRel)
	}
	for rel := range orphanFiles {
		if _, err := os.Lstat(filepath.Join(res.BackupDir, filepath.FromSlash(rel))); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("orphan temp file %q unexpectedly copied into backup dir (err=%v)", rel, err)
		}
	}

	// RestoreOffline must not materialize any orphan dot-temp files in dataDir/runtime/.
	extBackup := filepath.Join(parent, "ext-bk-dot-tmp-1")
	if err := copyOptionalPrivateSubtree(res.BackupDir, extBackup); err != nil {
		t.Fatalf("copy backup outside dataDir: %v", err)
	}
	if err := s.Close(); err != nil {
		t.Fatalf("close src store: %v", err)
	}

	targetDir := filepath.Join(parent, "restored")
	targetStore, err := Open(targetDir)
	if err != nil {
		t.Fatalf("Open target: %v", err)
	}
	if err := targetStore.Close(); err != nil {
		t.Fatalf("close target: %v", err)
	}
	if _, err := RestoreOffline(ctx, RestoreOfflineOptions{
		DataDir:   targetDir,
		BackupDir: extBackup,
		JobID:     "restore-dot-tmp-1",
	}); err != nil {
		t.Fatalf("RestoreOffline: %v", err)
	}
	for rel := range orphanFiles {
		if _, err := os.Lstat(filepath.Join(targetDir, filepath.FromSlash(rel))); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("restored dataDir unexpectedly contains orphan temp file %q (err=%v)", rel, err)
		}
	}
	restoredSnap, err := os.ReadFile(filepath.Join(targetDir, RuntimeSnapshotRelPath))
	if err != nil || !bytes.Equal(restoredSnap, sanitizedSnap) {
		t.Fatalf("restored runtime snapshot = %q (err=%v), want sanitized %q", restoredSnap, err, sanitizedSnap)
	}

	// VerifyBackup must reject a tampered manifest containing runtime/.runtime-snapshot-1-0.tmp
	// even when the file exists on disk with matching size and SHA-256.
	tamperedDir := filepath.Join(parent, "tampered-manifest-dot-tmp")
	if err := copyOptionalPrivateSubtree(extBackup, tamperedDir); err != nil {
		t.Fatalf("copy backup for tamper test: %v", err)
	}
	tamperedRel := "runtime/.runtime-snapshot-1-0.tmp"
	tamperedBody := []byte(`{"recall_cues":[{"session_id":"tampered-leak"}]}`)
	if err := os.WriteFile(filepath.Join(tamperedDir, filepath.FromSlash(tamperedRel)), tamperedBody, 0o600); err != nil {
		t.Fatalf("write tampered dot-tmp file: %v", err)
	}
	manifestPath := filepath.Join(tamperedDir, BackupManifestFileName)
	rawManifest, err := os.ReadFile(manifestPath)
	if err != nil {
		t.Fatalf("read manifest: %v", err)
	}
	var tamperedManifest BackupManifest
	if err := codec.UnmarshalStrict(rawManifest, &tamperedManifest); err != nil {
		t.Fatalf("unmarshal manifest: %v", err)
	}
	sum := sha256.Sum256(tamperedBody)
	tamperedManifest.Files = append(tamperedManifest.Files, BackupFileEntry{
		RelPath: tamperedRel,
		Size:    int64(len(tamperedBody)),
		SHA256:  hex.EncodeToString(sum[:]),
	})
	rewritten, err := codec.MarshalCanonical(tamperedManifest)
	if err != nil {
		t.Fatalf("marshal tampered manifest: %v", err)
	}
	if err := os.WriteFile(manifestPath, rewritten, 0o600); err != nil {
		t.Fatalf("write tampered manifest: %v", err)
	}
	if _, err := VerifyBackup(tamperedDir, VerifyBackupOptions{}); !errors.Is(err, ErrBackupCorrupt) {
		t.Fatalf("VerifyBackup(tampered manifest with %s) = %v, want ErrBackupCorrupt", tamperedRel, err)
	}

	// VerifyBackup must also reject an unlisted stray dot-temp file dropped in backup dir.
	strayDir := filepath.Join(parent, "stray-dot-tmp")
	if err := copyOptionalPrivateSubtree(extBackup, strayDir); err != nil {
		t.Fatalf("copy backup for stray test: %v", err)
	}
	if err := os.WriteFile(filepath.Join(strayDir, filepath.FromSlash(tamperedRel)), tamperedBody, 0o600); err != nil {
		t.Fatalf("write stray dot-tmp file: %v", err)
	}
	if _, err := VerifyBackup(strayDir, VerifyBackupOptions{}); !errors.Is(err, ErrBackupCorrupt) {
		t.Fatalf("VerifyBackup(stray %s) = %v, want ErrBackupCorrupt", tamperedRel, err)
	}
}
