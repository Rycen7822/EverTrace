//go:build linux

package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"evertrace/internal/codec"
	"evertrace/internal/config"
	"evertrace/internal/ipc"
	"evertrace/internal/migrate"
	"evertrace/internal/model"
	"evertrace/internal/store"

	"github.com/ncruces/go-sqlite3"
	"github.com/ncruces/go-sqlite3/ext/fts5"
)

func shortTempDir(t *testing.T) string {
	t.Helper()
	dir, err := os.MkdirTemp("/tmp", "et-cmdcli-*")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(dir, 0o700); err != nil {
		_ = os.RemoveAll(dir)
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	return dir
}

func writeValidConfig(t *testing.T, dir, dataDir string) string {
	t.Helper()
	cfg := config.DefaultConfig()
	cfg.Runtime.DataDir = dataDir
	cfg.Llm.Enabled = false
	cfg.Llm.DailyCallBudget = 4294967295 // u32::MAX production parity
	eff, err := config.NewEffectiveConfig(cfg)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := eff.ToTOML()
	if err != nil {
		t.Fatal(err)
	}
	cfgPath := filepath.Join(dir, "config.toml")
	if err := os.WriteFile(cfgPath, []byte(raw), 0o600); err != nil {
		t.Fatal(err)
	}
	return cfgPath
}

func sha256File(t *testing.T, path string) string {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

func wrapLegacyEnvelope(kind string, val any) string {
	b, err := codec.MarshalCanonical(struct {
		Kind  string `json:"kind"`
		Value any    `json:"value"`
	}{Kind: kind, Value: val})
	if err != nil {
		panic(err)
	}
	return string(b)
}

// buildSyntheticLegacyV8Fixture creates a realistic Rust v8 EVSJ legacy data
// directory with 0x02 raw-dictionary zstd payloads, an active atom, a pending
// proposal, a rejected proposal (requiring Go v2 ETC1 suppression_key recompute),
// a repository/worktree, dormant scenario/wiki_page rows to skip, and keys/active.key.
func buildSyntheticLegacyV8Fixture(t *testing.T) (dataDir string, dbPath string) {
	t.Helper()
	sqlite3.AutoExtension(fts5.Register)

	root := shortTempDir(t)
	dataDir = filepath.Join(root, "legacy-data")
	for _, sub := range []string{"store", "runtime", "keys"} {
		p := filepath.Join(dataDir, sub)
		if err := os.MkdirAll(p, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(p, 0o700); err != nil {
			t.Fatal(err)
		}
	}

	if err := os.WriteFile(filepath.Join(dataDir, "keys", "active.key"), bytes.Repeat([]byte{0x42}, 48), 0o600); err != nil {
		t.Fatal(err)
	}

	dbPath = filepath.Join(dataDir, "store", "evertrace.sqlite")
	conn, err := sqlite3.OpenFlags(dbPath, sqlite3.OPEN_READWRITE|sqlite3.OPEN_CREATE|sqlite3.OPEN_NOFOLLOW)
	if err != nil {
		t.Fatalf("open legacy fixture db: %v", err)
	}
	if err := fts5.Register(conn); err != nil {
		_ = conn.Close()
		t.Fatal(err)
	}

	ddl := `
		PRAGMA journal_mode = WAL;
		PRAGMA synchronous = FULL;
		CREATE TABLE store_meta (
			id INTEGER PRIMARY KEY CHECK (id = 1),
			frontier BLOB NOT NULL CHECK (length(frontier) = 8),
			schema_version INTEGER NOT NULL,
			projection_digest BLOB NOT NULL CHECK (length(projection_digest) = 32),
			last_event_hash BLOB NOT NULL CHECK (length(last_event_hash) = 32)
		) WITHOUT ROWID;
		CREATE TABLE journal_events (
			seq BLOB NOT NULL PRIMARY KEY CHECK (length(seq) = 8),
			event_id TEXT NOT NULL UNIQUE,
			command_id TEXT NOT NULL,
			command_hash BLOB NOT NULL CHECK (length(command_hash) = 32),
			ordinal INTEGER NOT NULL,
			command_event_count INTEGER NOT NULL,
			event_type TEXT NOT NULL,
			record_class TEXT NOT NULL,
			project_id TEXT,
			repository_id TEXT,
			worktree_id TEXT,
			task_id TEXT,
			workstream_id TEXT,
			session_id TEXT,
			execution_lane_id TEXT,
			occurred_at_us INTEGER NOT NULL,
			ingested_at_us INTEGER NOT NULL,
			source_kind TEXT NOT NULL,
			payload_schema INTEGER NOT NULL,
			payload_json BLOB NOT NULL,
			content_hash BLOB NOT NULL CHECK (length(content_hash) = 32),
			causation_id TEXT,
			correlation_id TEXT,
			effective_config_hash BLOB NOT NULL CHECK (length(effective_config_hash) = 32),
			algorithm_revision TEXT NOT NULL,
			UNIQUE (command_id, ordinal)
		);
		CREATE TABLE object_rows (
			row_id TEXT NOT NULL PRIMARY KEY,
			row_class TEXT NOT NULL CHECK (row_class IN ('object', 'runtime', 'projection')),
			object_family TEXT,
			object_kind TEXT,
			object_id TEXT,
			current_revision_id TEXT,
			lifecycle TEXT,
			epistemic TEXT,
			authority TEXT,
			publication_state TEXT,
			support_state TEXT,
			project_id TEXT,
			repository_id TEXT,
			worktree_id TEXT,
			task_id TEXT,
			workstream_id TEXT,
			session_id TEXT,
			payload_json BLOB NOT NULL,
			source_event_seq BLOB NOT NULL CHECK (length(source_event_seq) = 8),
			projection_generation BLOB NOT NULL CHECK (length(projection_generation) = 8)
		);
		CREATE TABLE relation_rows (
			row_id TEXT NOT NULL PRIMARY KEY,
			relation_kind TEXT NOT NULL,
			source_id TEXT NOT NULL,
			target_id TEXT NOT NULL,
			source_event_seq BLOB NOT NULL CHECK (length(source_event_seq) = 8),
			projection_generation BLOB NOT NULL CHECK (length(projection_generation) = 8)
		) WITHOUT ROWID;
	`
	if err := conn.Exec(ddl); err != nil {
		_ = conn.Close()
		t.Fatal(err)
	}
	if err := conn.Exec(fmt.Sprintf(`PRAGMA application_id = %d; PRAGMA user_version = 8;`, migrate.LegacyApplicationID)); err != nil {
		_ = conn.Close()
		t.Fatal(err)
	}

	var seq uint64
	nextSeq := func() uint64 {
		seq++
		return seq
	}

	insertObj := func(rowID, rowClass, family, kind, objID, revID, lifecycle, repoID, payloadJSON string, s uint64) {
		blob, err := migrate.EncodePayloadBlob(migrate.TagZstdDictV1, []byte(payloadJSON))
		if err != nil {
			t.Fatal(err)
		}
		stmt, _, err := conn.Prepare(`
			INSERT INTO object_rows (
				row_id, row_class, object_family, object_kind, object_id, current_revision_id,
				lifecycle, repository_id, payload_json, source_event_seq, projection_generation
			) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		`)
		if err != nil {
			t.Fatal(err)
		}
		defer stmt.Close()
		sb := migrate.EncodeSeqBlob(s)
		gen := migrate.EncodeSeqBlob(1)
		stmt.BindText(1, rowID)
		stmt.BindText(2, rowClass)
		if family == "" {
			stmt.BindNull(3)
		} else {
			stmt.BindText(3, family)
		}
		stmt.BindText(4, kind)
		if objID == "" {
			stmt.BindNull(5)
		} else {
			stmt.BindText(5, objID)
		}
		if revID == "" {
			stmt.BindNull(6)
		} else {
			stmt.BindText(6, revID)
		}
		if lifecycle == "" {
			stmt.BindNull(7)
		} else {
			stmt.BindText(7, lifecycle)
		}
		if repoID == "" {
			stmt.BindNull(8)
		} else {
			stmt.BindText(8, repoID)
		}
		stmt.BindBlob(9, blob)
		stmt.BindBlob(10, sb[:])
		stmt.BindBlob(11, gen[:])
		if err := stmt.Exec(); err != nil {
			t.Fatalf("insert object_row %s: %v", rowID, err)
		}
	}

	repoID := model.NewRepositoryID()
	wtID := model.NewWorktreeID()
	atomID := model.NewAtomID()
	atomRev := model.NewRevisionID()
	obsRef, err := model.DeriveSourceObservationID("session-codex:s1", "rev1", "bytes:0..64")
	if err != nil {
		t.Fatal(err)
	}

	// 1. Repository & Worktree
	insertObj(
		"object:work:repository:"+repoID.String(), "object", "work", "repository", repoID.String(), "", "", "",
		wrapLegacyEnvelope("repository_instance_recorded", map[string]any{
			"repository_id":         repoID.String(),
			"repository_revision":   1,
			"current_path":          "/work/demo",
			"object_format":         "sha1",
			"common_dir_filesystem": map[string]any{"device": 1, "inode": 100},
			"user_disabled":         false,
			"capability_state":      map[string]any{"trust_revoked": false, "revalidated_inventory_ref": nil},
			"recorded_at_us":        1000,
		}),
		nextSeq(),
	)
	insertObj(
		"object:work:worktree:"+wtID.String(), "object", "work", "worktree", wtID.String(), "", "", repoID.String(),
		wrapLegacyEnvelope("worktree_instance_recorded", map[string]any{
			"worktree_instance_id":   wtID.String(),
			"worktree_revision":      1,
			"repository_instance_id": repoID.String(),
			"kind":                   "main",
			"lifecycle":              "active",
			"current_path":           "/work/demo",
			"recorded_at_us":         1010,
		}),
		nextSeq(),
	)

	// 2. Active Atom
	insertObj(
		"object:atom:atom_revision:"+atomRev.String(), "object", "atom", "atom_revision", atomID.String(), atomRev.String(), "active", repoID.String(),
		wrapLegacyEnvelope("atom_recorded", map[string]any{
			"atom_id": atomID.String(), "revision_id": atomRev.String(), "parent_revision_id": nil,
			"kind": "constraint", "epistemic_status": "not_applicable", "lifecycle_status": "active",
			"authority": "user_explicit",
			"value": map[string]any{
				"text":    "Always build static CGO_ENABLED=0 binaries for EverTrace CLI",
				"subject": "build", "predicate": "requires", "object": "static_elf",
				"qualifiers": []any{}, "critical_revision_refs": []any{},
			},
			"scope":                   map[string]any{"kind": "repository", "repository_instance_id": repoID.String()},
			"condition_ir_version":    1,
			"applicability_expr":      map[string]any{"kind": "always"},
			"validity_interval":       map[string]any{"valid_from_us": 2000, "valid_until_us": nil},
			"provenance":              []string{"user_asserted"},
			"source_observation_refs": []string{obsRef.String()},
			"evidence_refs":           []string{obsRef.String()},
			"created_at_us":           2000,
		}),
		nextSeq(),
	)

	// 3. Pending Proposal & Rejected Proposal
	makeAtomDraft := func(text string) model.AtomDraft {
		return model.AtomDraft{
			Kind:            model.AtomKindFact,
			EpistemicStatus: model.EpistemicUnverified,
			Value: model.AtomValue{
				Text:                 text,
				Subject:              "cli",
				Predicate:            "policy",
				Qualifiers:           codec.NonNilSlice[model.SemanticQualifier]{},
				CriticalRevisionRefs: codec.NonNilSlice[model.RevisionID]{},
			},
			Scope:                   model.RepositoryScope(repoID),
			ApplicabilityExpr:       model.ApplicabilityAlways(),
			ValidityInterval:        model.ValidityInterval{ValidFromUS: 3000},
			Provenance:              codec.NonNilSlice[model.AtomProvenance]{model.ProvenanceLlmDerived},
			SourceObservationRefs:   codec.NonNilSlice[model.SourceObservationID]{obsRef},
			EvidenceRefs:            codec.NonNilSlice[string]{obsRef.String()},
			SupersedesRevisionRefs:  codec.NonNilSlice[model.RevisionID]{},
			SupportsRevisionRefs:    codec.NonNilSlice[model.RevisionID]{},
			ContradictsRevisionRefs: codec.NonNilSlice[model.RevisionID]{},
		}
	}

	pendPropID := model.NewRevisionProposalID()
	pendPropRev := model.NewRevisionID()
	pendDraft := makeAtomDraft("Pending candidate fact for CLI smoke")
	pendProp := model.RevisionProposal{
		ProposalID:         pendPropID,
		ProposalRevisionID: pendPropRev,
		TargetKind:         model.ProposalTargetAtom,
		Operation:          model.ProposalOpCreate,
		Payload: model.ProposalPayload{
			Kind: model.ProposalTargetAtom,
			Atom: &model.AtomProposalPayload{Operation: model.ProposalOpCreate, Draft: &pendDraft},
		},
		EvidenceRefs:     codec.NonNilSlice[string]{obsRef.String()},
		SourceCohortRefs: codec.NonNilSlice[string]{obsRef.String()},
		SourceCohortHash: [32]byte{0x11},
		Fingerprint:      [32]byte{0x22},
		Eligibility:      model.EligibilityManualRequired,
		Status:           model.ProposalStatusPending,
		WaitingOn:        codec.NonNilSlice[model.ProposalWaitingOn]{},
		CreatedBy:        model.ProposalCreatedByAgent,
		CreatedAtUS:      3000,
	}
	insertObj(
		"object:revision_proposal:revision_proposal_revision:"+pendPropRev.String(), "object", "revision_proposal",
		"revision_proposal_revision", pendPropID.String(), pendPropRev.String(), "pending", repoID.String(),
		wrapLegacyEnvelope("revision_proposal_recorded", pendProp),
		nextSeq(),
	)

	rejPropID := model.NewRevisionProposalID()
	rejPropRev := model.NewRevisionID()
	rejDraft := makeAtomDraft("Rejected candidate fact must keep suppression key")
	rejReason := "user_rejected"
	rejAt := int64(3500)
	rejProp := model.RevisionProposal{
		ProposalID:         rejPropID,
		ProposalRevisionID: rejPropRev,
		TargetKind:         model.ProposalTargetAtom,
		Operation:          model.ProposalOpCreate,
		Payload: model.ProposalPayload{
			Kind: model.ProposalTargetAtom,
			Atom: &model.AtomProposalPayload{Operation: model.ProposalOpCreate, Draft: &rejDraft},
		},
		EvidenceRefs:     codec.NonNilSlice[string]{obsRef.String()},
		SourceCohortRefs: codec.NonNilSlice[string]{obsRef.String()},
		SourceCohortHash: [32]byte{0xaa},
		Fingerprint:      [32]byte{0x99},
		Eligibility:      model.EligibilityManualRequired,
		Status:           model.ProposalStatusRejected,
		WaitingOn:        codec.NonNilSlice[model.ProposalWaitingOn]{},
		ReviewReason:     &rejReason,
		CreatedBy:        model.ProposalCreatedByAgent,
		CreatedAtUS:      3100,
		ReviewedAtUS:     &rejAt,
	}
	insertObj(
		"object:revision_proposal:revision_proposal_revision:"+rejPropRev.String(), "object", "revision_proposal",
		"revision_proposal_revision", rejPropID.String(), rejPropRev.String(), "rejected", repoID.String(),
		wrapLegacyEnvelope("revision_proposal_recorded", rejProp),
		nextSeq(),
	)

	// 4. Dormant scenario + wiki_page (must be skipped cleanly and counted)
	insertObj("object:work:scenario:scn:1", "object", "work", "scenario", "scn:1", "", "active", repoID.String(), `{"kind":"scenario","value":{}}`, nextSeq())
	insertObj("projection:wiki:wiki:1", "projection", "", "wiki_page", "wiki:1", "", "active", repoID.String(), `{"kind":"wiki_page","value":{}}`, nextSeq())

	// Seal store_meta with final frontier.
	fb := migrate.EncodeSeqBlob(seq)
	var zero32 [32]byte
	metaStmt, _, err := conn.Prepare(`
		INSERT OR REPLACE INTO store_meta (id, frontier, schema_version, projection_digest, last_event_hash)
		VALUES (1, ?, 8, ?, ?)
	`)
	if err != nil {
		t.Fatal(err)
	}
	metaStmt.BindBlob(1, fb[:])
	metaStmt.BindBlob(2, zero32[:])
	metaStmt.BindBlob(3, zero32[:])
	if err := metaStmt.Exec(); err != nil {
		metaStmt.Close()
		t.Fatal(err)
	}
	metaStmt.Close()

	if _, _, err := conn.WALCheckpoint("main", sqlite3.CHECKPOINT_TRUNCATE); err != nil {
		t.Fatal(err)
	}
	if err := conn.Close(); err != nil {
		t.Fatal(err)
	}
	_ = os.Chmod(dbPath, 0o600)
	_ = os.Remove(dbPath + "-wal")
	_ = os.Remove(dbPath + "-shm")
	return dataDir, dbPath
}

func seedV2StoreWithAtoms(t *testing.T, dataDir string) (globalAtomID, repoAtomID, disabledAtomID model.AtomID) {
	t.Helper()
	st, err := store.OpenWriter(dataDir)
	if err != nil {
		t.Fatalf("OpenWriter: %v", err)
	}
	defer st.Close()

	repoOK := model.NewRepositoryID()
	repoDisabled := model.NewRepositoryID()
	globalAtomID = model.NewAtomID()
	repoAtomID = model.NewAtomID()
	disabledAtomID = model.NewAtomID()

	if err := st.WithWriteTx(context.Background(), func(tx *store.Tx) error {
		if err := tx.UpsertRepository(store.Repository{
			RepositoryID:       repoOK.String(),
			RepositoryRevision: 1,
			CurrentPath:        "/workspace/ok",
			ObjectFormat:       "sha1",
			CommonDirDev:       1,
			CommonDirIno:       11,
			RecordedAtUS:       1000,
			PayloadJSON:        `{"ok":true}`,
		}); err != nil {
			return err
		}
		if err := tx.UpsertRepository(store.Repository{
			RepositoryID:       repoDisabled.String(),
			RepositoryRevision: 1,
			CurrentPath:        "/workspace/disabled",
			ObjectFormat:       "sha1",
			CommonDirDev:       1,
			CommonDirIno:       12,
			UserDisabled:       true,
			RecordedAtUS:       1000,
			PayloadJSON:        `{"disabled":true}`,
		}); err != nil {
			return err
		}
		seedAtom := func(aid model.AtomID, scopeKind string, rid *model.RepositoryID, text string) error {
			revID := model.NewRevisionID()
			var rStr *string
			if rid != nil {
				s := rid.String()
				rStr = &s
			}
			return tx.UpsertAtom(store.Atom{
				AtomID:          aid.String(),
				RevisionID:      revID.String(),
				IsCurrent:       true,
				Kind:            "fact",
				EpistemicStatus: "verified",
				LifecycleStatus: "active",
				Authority:       "user_explicit",
				ScopeKind:       scopeKind,
				RepositoryID:    rStr,
				Subject:         "cli-export",
				Predicate:       "verifies",
				Text:            text,
				CreatedAtUS:     1000,
				OccurredAtUS:    1000,
				IngestedAtUS:    1000,
				PayloadJSON:     fmt.Sprintf(`{"text":%q}`, text),
			})
		}
		if err := seedAtom(globalAtomID, "global", nil, "Global exported atom body"); err != nil {
			return err
		}
		if err := seedAtom(repoAtomID, "repository", &repoOK, "Repo exported atom body"); err != nil {
			return err
		}
		return seedAtom(disabledAtomID, "repository", &repoDisabled, "Disabled repo atom body")
	}); err != nil {
		t.Fatalf("seed v2 store: %v", err)
	}
	return globalAtomID, repoAtomID, disabledAtomID
}

func TestCLIMigrateV2DryRunAndLiveOnSyntheticFixture(t *testing.T) {
	srcDir, srcDB := buildSyntheticLegacyV8Fixture(t)
	shaBefore := sha256File(t, srcDB)
	outRoot := shortTempDir(t)
	dryReportPath := filepath.Join(outRoot, "dry-report.json")

	// 1. --migrate-v2 --dry-run --report-json succeeds (exit 0) and leaves source unchanged.
	var stdout, stderr bytes.Buffer
	code := run(context.Background(), []string{
		"--migrate-v2",
		"--source", srcDir,
		"--dry-run",
		"--report-json", dryReportPath,
	}, newProductionDeps(strings.NewReader(""), &stdout, &stderr))
	if code != 0 {
		t.Fatalf("dry-run migrate-v2 exited %d, want 0 (stdout=%q stderr=%q)", code, stdout.String(), stderr.String())
	}
	for _, needle := range []string{
		"migrate_v2=ok mode=dry_run",
		"atoms: active=1 current=1 total=1",
		"pending=1 (atom=1 procedure=0)",
		"rejected=1 suppression_keys=1",
		"skipped: scenarios=1 wiki_pages=1",
		"fts_parity_ok=true integrity_check=ok foreign_key_violations=0",
		"source_zero_mutation_verified=true",
		"report_json=" + dryReportPath,
	} {
		if !strings.Contains(stdout.String(), needle) {
			t.Errorf("dry-run stdout missing %q:\n%s", needle, stdout.String())
		}
	}
	if shaAfter := sha256File(t, srcDB); shaBefore != shaAfter {
		t.Fatalf("source legacy DB mutated during dry-run: before=%s after=%s", shaBefore, shaAfter)
	}

	rawRep, err := os.ReadFile(dryReportPath)
	if err != nil {
		t.Fatalf("read dry-run report json: %v", err)
	}
	var rep migrate.MigrationReport
	if err := json.Unmarshal(rawRep, &rep); err != nil {
		t.Fatalf("unmarshal dry-run report json: %v", err)
	}
	if !rep.DryRun || !rep.SourceZeroMutationVerified || rep.Counts.AtomsActive != 1 ||
		rep.Counts.ProposalsPending != 1 || rep.Counts.ProposalsRejected != 1 ||
		rep.Counts.RejectedSuppressionKeysComputed != 1 || !rep.Counts.FTSParityOK ||
		rep.Counts.IntegrityCheck != "ok" {
		t.Fatalf("unexpected dry-run report: %+v", rep)
	}
	if info, err := os.Lstat(dryReportPath); err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("expected 0600 report json, got mode=%v err=%v", info.Mode(), err)
	}

	// 2. Live migration without --target fails cleanly with exit code 2.
	stdout.Reset()
	stderr.Reset()
	code = run(context.Background(), []string{"--migrate-v2", "--source", srcDir}, newProductionDeps(strings.NewReader(""), &stdout, &stderr))
	if code != 2 || !strings.HasPrefix(stderr.String(), "evertrace: ") {
		t.Fatalf("live migrate without --target got code=%d stderr=%q", code, stderr.String())
	}

	// 3. Live migration with --target publishes target v2 DB and copies keys/active.key.
	targetDir := filepath.Join(outRoot, "v2-data")
	stdout.Reset()
	stderr.Reset()
	code = run(context.Background(), []string{
		"--migrate-v2",
		"--source", srcDir,
		"--target", targetDir,
	}, newProductionDeps(strings.NewReader(""), &stdout, &stderr))
	if code != 0 {
		t.Fatalf("live migrate-v2 exited %d, want 0 (stdout=%q stderr=%q)", code, stdout.String(), stderr.String())
	}
	if !strings.Contains(stdout.String(), "migrate_v2=ok mode=live") {
		t.Fatalf("live stdout missing mode=live:\n%s", stdout.String())
	}
	if keyInfo, err := os.Lstat(filepath.Join(targetDir, "keys", "active.key")); err != nil || keyInfo.Mode().Perm() != 0o600 {
		t.Fatalf("expected copied 0600 active.key, err=%v", err)
	}
	v2Store, err := store.OpenWriter(targetDir)
	if err != nil {
		t.Fatalf("open migrated v2 store: %v", err)
	}
	_ = v2Store.Close()
}

func TestCLIExportOfflineOpsServiceAndOnlineUDSRetainsPath(t *testing.T) {
	const testVer = "2.0.0-exp"
	root := shortTempDir(t)
	homeDir := filepath.Join(root, "home")
	if err := os.MkdirAll(homeDir, 0o700); err != nil {
		t.Fatal(err)
	}
	dataDir := filepath.Join(root, "data")
	cfgPath := writeValidConfig(t, root, dataDir)
	globalAtom, repoAtom, disabledAtom := seedV2StoreWithAtoms(t, dataDir)

	lookupEnv := func(k string) (string, bool) {
		if k == "HOME" {
			return homeDir, true
		}
		return "", false
	}

	// 1. Offline CLI export via internal/governance.OpsService MUST retain local result.Path!
	var stdout, stderr bytes.Buffer
	code := run(context.Background(), []string{
		"--config", cfgPath,
		"--export", globalAtom.String(), repoAtom.String(),
	}, newProductionDepsWithEnv(strings.NewReader(""), &stdout, &stderr, testVer, lookupEnv))
	if code != 0 {
		t.Fatalf("offline CLI --export exited %d, want 0 (stdout=%q stderr=%q)", code, stdout.String(), stderr.String())
	}
	var res ipc.HumanExportResult
	if err := json.Unmarshal(bytes.TrimSpace(stdout.Bytes()), &res); err != nil {
		t.Fatalf("unmarshal export stdout %q: %v", stdout.String(), err)
	}
	if res.Status != ipc.HumanExportPublished {
		t.Fatalf("expected status=published, got %+v", res)
	}
	if res.Path == nil || *res.Path == "" {
		t.Fatalf("CLI export MUST retain local result.Path, got nil/empty in %+v", res)
	}
	if res.ObjectCount != 2 {
		t.Fatalf("expected object_count=2, got %d", res.ObjectCount)
	}
	mdPath := filepath.Join(*res.Path, "01-object.md")
	mdInfo, err := os.Lstat(mdPath)
	if err != nil || mdInfo.Mode().Perm() != 0o600 {
		t.Fatalf("expected 0600 %s, err=%v", mdPath, err)
	}

	// 2. Offline CLI export of atom in disabled repo MUST deny and exit 2.
	stdout.Reset()
	stderr.Reset()
	code = run(context.Background(), []string{
		"--config", cfgPath,
		"--export", disabledAtom.String(),
	}, newProductionDepsWithEnv(strings.NewReader(""), &stdout, &stderr, testVer, lookupEnv))
	if code != 2 {
		t.Fatalf("disabled repo export got code=%d want 2 (stdout=%q stderr=%q)", code, stdout.String(), stderr.String())
	}
	if !strings.Contains(stdout.String(), `"status":"denied"`) {
		t.Fatalf("expected denied JSON on stdout, got %q", stdout.String())
	}

	// 3. Online UDS path: when daemon listens on evertraced-v1.sock, CLI uses UDS instead of opening writer lock.
	srv, err := ipc.BindServer(dataDir, ipc.DefaultServerOptions(testVer))
	if err != nil {
		t.Fatalf("BindServer: %v", err)
	}
	srvCtx, cancelSrv := context.WithCancel(context.Background())
	serveDone := make(chan error, 1)
	udsExportPath := filepath.Join(dataDir, "exports", "export-uds-live")
	udsCalled := false
	go func() {
		serveDone <- srv.Serve(srvCtx, ipc.Handlers{
			Handle: func(_ context.Context, cc *ipc.ConnContext, _ model.RequestID, cmd ipc.Command) (ipc.Response, error) {
				if cc.ClientKind != ipc.ClientCLI || cmd.Kind != ipc.CommandHumanGovernance || cmd.HumanGovernance == nil || cmd.HumanGovernance.Operation != ipc.HumanGovernanceExport {
					return ipc.Response{}, errors.New("unexpected command")
				}
				udsCalled = true
				return ipc.Response{
					Kind: ipc.ResponseHumanGovernance,
					HumanGovernance: &ipc.HumanGovernanceResponse{
						Kind: ipc.HumanGovRespExport,
						Export: &ipc.HumanExportResult{
							Status:      ipc.HumanExportPublished,
							Path:        &udsExportPath,
							Frontier:    99,
							ObjectCount: uint16(len(cmd.HumanGovernance.Selections)),
							TotalBytes:  256,
						},
					},
				}, nil
			},
		})
	}()
	t.Cleanup(func() {
		cancelSrv()
		<-serveDone
		_ = srv.Close()
	})

	stdout.Reset()
	stderr.Reset()
	code = run(context.Background(), []string{
		"--config", cfgPath,
		"--export", globalAtom.String(),
	}, newProductionDepsWithEnv(strings.NewReader(""), &stdout, &stderr, testVer, lookupEnv))
	if code != 0 || !udsCalled {
		t.Fatalf("online UDS --export: code=%d udsCalled=%t out=%q err=%q", code, udsCalled, stdout.String(), stderr.String())
	}
	if !strings.Contains(stdout.String(), udsExportPath) {
		t.Fatalf("expected daemon path %q in stdout: %q", udsExportPath, stdout.String())
	}
}

func TestCLIExitCodesZeroOneAndTwo(t *testing.T) {
	const testVer = "2.0.0-codes"
	root := shortTempDir(t)
	binDir := filepath.Join(root, "bin")
	if err := os.MkdirAll(binDir, 0o700); err != nil {
		t.Fatal(err)
	}
	cliBin := filepath.Join(binDir, "evertrace")
	daemonBin := filepath.Join(binDir, "evertraced")
	if err := os.WriteFile(cliBin, []byte("#!/bin/sh\nexit 0\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(daemonBin, []byte("#!/bin/sh\necho 'evertraced "+testVer+"'\n"), 0o700); err != nil {
		t.Fatal(err)
	}

	// Exit 1 propagated from --daemon child exec.
	var stdout, stderr bytes.Buffer
	deps := newProductionDepsWithEnv(strings.NewReader(""), &stdout, &stderr, testVer, nil)
	deps.ExecutablePath = func() (string, error) { return cliBin, nil }
	deps.Exec = func(_ string, _, _ []string) (int, error) { return 1, nil }
	if code := run(context.Background(), []string{"--daemon"}, deps); code != 1 {
		t.Fatalf("--daemon child exit 1 returned %d, want 1 (stderr=%q)", code, stderr.String())
	}

	// Exit 2 on bare migrate-v2 subcommand.
	stdout.Reset()
	stderr.Reset()
	if code := run(context.Background(), []string{"migrate-v2"}, newProductionDeps(strings.NewReader(""), &stdout, &stderr)); code != 2 {
		t.Fatalf("bare migrate-v2 returned %d, want 2", code)
	}
}

func TestCompiledStaticBinarySmoke(t *testing.T) {
	const testVer = "2.0.0-smoke"
	workDir, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	repoRoot := filepath.Clean(filepath.Join(workDir, "..", ".."))

	// 1. Verify cmd/evertrace does NOT transitively import internal/web or internal/daemon.
	depsCmd := exec.Command("go", "list", "-deps", "./cmd/evertrace")
	depsCmd.Dir = repoRoot
	depsOut, err := depsCmd.CombinedOutput()
	if err != nil {
		t.Fatalf("go list -deps ./cmd/evertrace: %v\n%s", err, depsOut)
	}
	for _, forbidden := range []string{"evertrace/internal/web", "evertrace/internal/daemon"} {
		for _, line := range strings.Split(string(depsOut), "\n") {
			if strings.TrimSpace(line) == forbidden || strings.HasPrefix(strings.TrimSpace(line), forbidden+"/") {
				t.Fatalf("cmd/evertrace transitively imports forbidden package %s", line)
			}
		}
	}

	// 2. Build static CGO_ENABLED=0 ELF binary into disposable temp dir (never committed).
	buildDir := shortTempDir(t)
	binPath := filepath.Join(buildDir, "evertrace")
	buildCmd := exec.Command(
		"go", "build", "-trimpath",
		"-ldflags", "-s -w -X evertrace/internal/buildinfo.Version="+testVer,
		"-o", binPath, "./cmd/evertrace",
	)
	buildCmd.Dir = repoRoot
	buildCmd.Env = append(filterEnv(os.Environ(), "CGO_ENABLED"), "CGO_ENABLED=0")
	if out, err := buildCmd.CombinedOutput(); err != nil {
		t.Fatalf("static build ./cmd/evertrace failed: %v\n%s", err, out)
	}

	// Verify regular non-symlink ELF binary.
	info, err := os.Lstat(binPath)
	if err != nil || !info.Mode().IsRegular() {
		t.Fatalf("built binary is not a regular non-symlink file: err=%v mode=%v", err, info.Mode())
	}
	hdr := make([]byte, 4)
	f, err := os.Open(binPath)
	if err != nil {
		t.Fatal(err)
	}
	_, readErr := f.Read(hdr)
	_ = f.Close()
	if readErr != nil || !bytes.Equal(hdr, []byte{0x7f, 'E', 'L', 'F'}) {
		t.Fatalf("built binary missing ELF magic: %x err=%v", hdr, readErr)
	}

	// Verify ldd reports static ELF (no dynamic shared library dependencies).
	if lddPath, err := exec.LookPath("ldd"); err == nil {
		lddOut, _ := exec.Command(lddPath, binPath).CombinedOutput()
		lddText := strings.ToLower(string(lddOut))
		if !strings.Contains(lddText, "not a dynamic executable") && !strings.Contains(lddText, "statically linked") {
			t.Fatalf("expected static ELF from ldd, got: %s", string(lddOut))
		}
	}

	runBin := func(args ...string) (int, string, string) {
		cmd := exec.Command(binPath, args...)
		var outBuf, errBuf bytes.Buffer
		cmd.Stdout = &outBuf
		cmd.Stderr = &errBuf
		err := cmd.Run()
		code := 0
		if err != nil {
			var ee *exec.ExitError
			if errors.As(err, &ee) {
				code = ee.ExitCode()
			} else {
				t.Fatalf("exec %v failed: %v", args, err)
			}
		}
		return code, outBuf.String(), errBuf.String()
	}

	// 3. --version
	if code, out, errStr := runBin("--version"); code != 0 || out != "evertrace "+testVer+"\n" || errStr != "" {
		t.Fatalf("--version: code=%d out=%q err=%q", code, out, errStr)
	}

	// 4. --help and no-args
	for _, argv := range [][]string{{"--help"}, {}} {
		code, out, errStr := runBin(argv...)
		if code != 0 || errStr != "" || !strings.Contains(out, "--migrate-v2") || !strings.Contains(out, "--web") || strings.Contains(out, "--tui") {
			t.Fatalf("help %v: code=%d out=%q err=%q", argv, code, out, errStr)
		}
	}

	// 5. --config-check (valid u32::MAX config -> 0; invalid config -> 2)
	cfgRoot := shortTempDir(t)
	dataDir := filepath.Join(cfgRoot, "data")
	cfgPath := writeValidConfig(t, cfgRoot, dataDir)
	if code, out, errStr := runBin("--config", cfgPath, "--config-check"); code != 0 || strings.TrimSpace(out) != "configuration is valid" || errStr != "" {
		t.Fatalf("--config-check valid: code=%d out=%q err=%q", code, out, errStr)
	}
	badCfg := filepath.Join(cfgRoot, "bad.toml")
	if err := os.WriteFile(badCfg, []byte("config_version = 99\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if code, _, errStr := runBin("--config", badCfg, "--config-check"); code != 2 || !strings.HasPrefix(errStr, "evertrace: ") {
		t.Fatalf("--config-check invalid: code=%d err=%q", code, errStr)
	}

	// 6. Bare `migrate-v2` (non-flag subcommand) MUST exit 2!
	for _, bare := range [][]string{{"migrate-v2"}, {"migrate-v2", "--source", "/tmp/old"}} {
		if code, out, errStr := runBin(bare...); code != 2 || out != "" || !strings.HasPrefix(errStr, "evertrace: ") {
			t.Fatalf("bare %v: code=%d out=%q err=%q", bare, code, out, errStr)
		}
	}

	// 7. --migrate-v2 --dry-run on synthetic legacy fixture DB via compiled binary!
	srcDir, srcDB := buildSyntheticLegacyV8Fixture(t)
	shaBefore := sha256File(t, srcDB)
	repPath := filepath.Join(cfgRoot, "bin-dry-report.json")
	code, out, errStr := runBin("--migrate-v2", "--source", srcDir, "--dry-run", "--report-json", repPath)
	if code != 0 {
		t.Fatalf("binary --migrate-v2 --dry-run failed: code=%d out=%q err=%q", code, out, errStr)
	}
	for _, needle := range []string{
		"migrate_v2=ok mode=dry_run",
		"atoms: active=1",
		"rejected=1 suppression_keys=1",
		"fts_parity_ok=true integrity_check=ok",
		"source_zero_mutation_verified=true",
	} {
		if !strings.Contains(out, needle) {
			t.Errorf("binary dry-run stdout missing %q:\n%s", needle, out)
		}
	}
	if shaAfter := sha256File(t, srcDB); shaBefore != shaAfter {
		t.Fatalf("binary dry-run mutated source DB")
	}

	// 8. --export via compiled binary (offline OpsService fallback retaining local result.Path)
	globalAtom, _, _ := seedV2StoreWithAtoms(t, dataDir)
	code, out, errStr = runBin("--config", cfgPath, "--export", globalAtom.String())
	if code != 0 {
		t.Fatalf("binary --export failed: code=%d out=%q err=%q", code, out, errStr)
	}
	var expRes ipc.HumanExportResult
	if err := json.Unmarshal(bytes.TrimSpace([]byte(out)), &expRes); err != nil {
		t.Fatalf("unmarshal binary export output %q: %v", out, err)
	}
	if expRes.Status != ipc.HumanExportPublished || expRes.Path == nil || *expRes.Path == "" {
		t.Fatalf("expected published CLI export retaining local path, got %+v", expRes)
	}
	if _, err := os.Lstat(filepath.Join(*expRes.Path, "01-object.md")); err != nil {
		t.Fatalf("missing exported 01-object.md at %s: %v", *expRes.Path, err)
	}

	// 9. --mcp stdio smoke (pure JSON-RPC 2.0 on stdout, single closed `evertrace` tool <1000B)
	mcpCmd := exec.Command(binPath, "--config", cfgPath, "--mcp")
	mcpCmd.Stdin = strings.NewReader(
		`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-11-25","capabilities":{},"clientInfo":{"name":"cli-smoke","version":"1"}}}` + "\n" +
			`{"jsonrpc":"2.0","method":"notifications/initialized","params":{}}` + "\n" +
			`{"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}}` + "\n",
	)
	var mcpOut, mcpErr bytes.Buffer
	mcpCmd.Stdout = &mcpOut
	mcpCmd.Stderr = &mcpErr
	if err := mcpCmd.Run(); err != nil {
		t.Fatalf("binary --mcp stdio failed: %v (stdout=%q stderr=%q)", err, mcpOut.String(), mcpErr.String())
	}
	lines := strings.Split(strings.TrimSpace(mcpOut.String()), "\n")
	if len(lines) != 2 {
		t.Fatalf("expected 2 JSON-RPC response lines from --mcp, got %d: %q", len(lines), mcpOut.String())
	}
	if !strings.Contains(lines[0], `"serverInfo":{"name":"evertrace","version":"`+testVer+`"}`) {
		t.Fatalf("unexpected initialize response: %s", lines[0])
	}
	if !strings.Contains(lines[1], `"name":"evertrace"`) || !strings.Contains(lines[1], `"default":"@active"`) {
		t.Fatalf("unexpected tools/list response: %s", lines[1])
	}
}

func filterEnv(env []string, dropKey string) []string {
	prefix := dropKey + "="
	out := make([]string, 0, len(env))
	for _, kv := range env {
		if !strings.HasPrefix(kv, prefix) {
			out = append(out, kv)
		}
	}
	return out
}
