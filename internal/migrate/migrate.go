package migrate

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"evertrace/internal/codec"
	"evertrace/internal/model"
	"evertrace/internal/security"
	"evertrace/internal/store"

	"github.com/google/uuid"
	"github.com/ncruces/go-sqlite3"
	"golang.org/x/sys/unix"
)

const rawEvidenceBatchSize = 500

// Migrate performs a strictly read-only, atomic migration from a legacy Rust v4-v8
// EverTrace data directory (and optional runtime/vitality.sqlite sidecar) into a Go v2
// store.Store on a staged target directory, verifying FTS5 parity, SQLite integrity,
// foreign keys, and byte-exact zero mutation of source DB files before atomic rename.
func Migrate(ctx context.Context, opts MigrateOptions) (*MigrationReport, error) {
	start := time.Now()
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	srcDir, targetDir, err := validateOptions(opts)
	if err != nil {
		return nil, err
	}

	report := &MigrationReport{
		SourceDataDir:      srcDir,
		TargetDataDir:      targetDir,
		DryRun:             opts.DryRun,
		IncludeRawEvidence: opts.IncludeRawEvidence,
		ForceVitality:      opts.ForceVitality,
		Counts: MigrationCounts{
			AtomKinds:              make(map[string]int),
			SemanticDigestStatuses: make(map[string]int),
			RelationKinds:          make(map[string]int),
		},
		CopiedFiles: make([]string, 0),
		Warnings:    make([]string, 0),
	}

	// Acquire optional non-mutating sibling lock on source to reject active legacy writers.
	srcLock, err := acquireOptionalSourceLock(srcDir)
	if err != nil {
		return nil, err
	}
	defer srcLock.Close()

	srcDBPath := filepath.Join(srcDir, "store", "evertrace.sqlite")
	srcSHA256Before, srcDBStat, err := hashRegularFileNoFollow(srcDBPath)
	if err != nil {
		return nil, fmt.Errorf("migrate: hash source evertrace.sqlite before: %w", err)
	}
	report.SourceEvertraceSHA256Before = srcSHA256Before

	srcRO, err := openLegacySQLiteReadOnly(srcDBPath)
	if err != nil {
		return nil, err
	}
	defer srcRO.Close()

	appID, userVer, err := validateLegacyHeader(srcRO.conn)
	if err != nil {
		return nil, err
	}
	report.LegacyApplicationID = fmt.Sprintf("0x%08x", appID)
	report.LegacyUserVersion = userVer

	dec, err := NewLegacyPayloadDecoder()
	if err != nil {
		return nil, err
	}
	defer dec.Close()

	// Preflight: read store_meta and journal_events tip.
	metaFrontier, metaSchemaVer, err := readLegacyStoreMeta(srcRO.conn)
	if err != nil {
		return nil, err
	}
	report.LegacySchemaVersion = metaSchemaVer

	journalFrontier, err := readLegacyJournalFrontier(srcRO.conn)
	if err != nil {
		return nil, err
	}
	objRowCount, err := querySingleInt64(srcRO.conn, `SELECT COUNT(*) FROM object_rows`)
	if err != nil {
		return nil, fmt.Errorf("migrate: count legacy object_rows: %w", err)
	}

	legacyFrontier := metaFrontier
	if journalFrontier > legacyFrontier {
		legacyFrontier = journalFrontier
	}
	report.LegacyFrontier = legacyFrontier

	useJournalFallback := (journalFrontier > metaFrontier) || (journalFrontier > 0 && objRowCount == 0)
	overlayObjectRows := useJournalFallback && objRowCount > 0
	report.UsedJournalFallback = useJournalFallback
	if useJournalFallback {
		report.Warnings = append(report.Warnings, fmt.Sprintf(
			"journal fallback activated (meta_frontier=%d, journal_frontier=%d, object_rows=%d)",
			metaFrontier, journalFrontier, objRowCount,
		))
	}

	// Pre-pass on journal_events (timestamps without decompressing cold evidence, plus recall ledger & historical revisions).
	jData, err := scanLegacyJournal(
		ctx, srcRO.conn, dec, useJournalFallback, overlayObjectRows, metaFrontier, report,
	)
	if err != nil {
		return nil, err
	}

	// Prepare isolated staged target directory.
	stageDir, cleanupStage, err := prepareStageDir(targetDir, opts.DryRun)
	if err != nil {
		return nil, err
	}
	stagedRenamed := false
	defer func() {
		if !stagedRenamed {
			cleanupStage()
		}
	}()

	dstStore, err := store.OpenWriter(stageDir)
	if err != nil {
		return nil, fmt.Errorf("migrate: open staged v2 store: %w", err)
	}
	dstClosed := false
	defer func() {
		if !dstClosed {
			_ = dstStore.Close()
		}
	}()

	var (
		vitalityPath      string
		vitalitySHABefore string
	)

	// Single atomic transaction into Go v2 store.Store on staged target dir.
	err = dstStore.WithWriteTx(ctx, func(tx *store.Tx) error {
		m := &migrator{
			ctx:                   ctx,
			src:                   srcRO.conn,
			dec:                   dec,
			tx:                    tx,
			report:                report,
			jData:                 jData,
			useJournalFallback:    useJournalFallback,
			overlayObjectRows:     overlayObjectRows,
			includeRawEvidence:    opts.IncludeRawEvidence,
			deletedTargets:        make(map[string]bool),
			deletedObjectIDs:      make(map[string]bool),
			deletedRevs:           make(map[string]bool),
			purgedRepos:           make(map[string]bool),
			purgedWorktrees:       make(map[string]bool),
			purgedTasks:           make(map[string]bool),
			purgedWorkstreams:     make(map[string]bool),
			purgedEpisodes:        make(map[string]bool),
			purgedObjects:         make(map[string]bool),
			purgedObjectIDs:       make(map[string]bool),
			purgedRevs:            make(map[string]bool),
			suppressedHashes:      make(map[string]bool),
			worktreeRepoMap:       make(map[string]string),
			liveAtoms:             make(map[string]bool),
			liveProcedures:        make(map[string]bool),
			liveProposals:         make(map[string]bool),
			liveEntityIDs:         make(map[string]bool),
			referencedObsIDs:      make(map[string]bool),
			nonCurrentAtomRevs:    make(map[string]bool),
			validSupportBySucc:    make(map[string]supportValidationInfo),
			supportContractCounts: make(map[string]int),
			searchInputs: &searchRebuildInputs{
				suppressedHashes: make(map[string]bool),
			},
		}

		// Step 1: Tombstones FIRST (object_deletions, scope_purges, suppression_hashes).
		if err := m.migrateTombstones(); err != nil {
			return err
		}

		// Step 2: Active repos, worktrees (+ snapshots/transitions/inventories), tasks, workstreams, sessions/catalog.
		if err := m.migrateWorkspaceAndCatalog(); err != nil {
			return err
		}

		// Step 3: Active atom_revisions, procedure_revisions (+ state/usage/negative), core_memberships, support_contracts, work_checkpoints (+ attempts/artifacts/results/bindings).
		if err := m.migrateMemoriesAndProcedures(); err != nil {
			return err
		}

		// Step 4: ALL proposals (accepted, pending, deferred, AND ALL rejected with Go v2 structural ETC1 fingerprints!).
		if err := m.migrateProposals(); err != nil {
			return err
		}

		// Step 5: Closed/active work_episodes, semantic_digests, succeeded derivation_runs, recall, jobs, config audit, relations.
		if err := m.migrateEpisodesDigestsAndGraph(); err != nil {
			return err
		}

		// Step 6: vitality.sqlite -> unified memory_vitality, proposal_audits, deep_dream_negative_pairs.
		vPath, vSHA, vErr := migrateVitality(vitalityMigrationContext{
			sourceDataDir:  srcDir,
			sourceDBDev:    srcDBStat.Dev,
			sourceDBIno:    srcDBStat.Ino,
			legacyFrontier: legacyFrontier,
			forceVitality:  opts.ForceVitality,
			liveAtoms:      m.liveAtoms,
			liveProcedures: m.liveProcedures,
			liveProposals:  m.liveProposals,
		}, tx, report)
		if vErr != nil {
			return vErr
		}
		vitalityPath = vPath
		vitalitySHABefore = vSHA

		// Step 7: Optional streaming source_records (IncludeRawEvidence == true) or referenced observations only.
		if err := m.migrateSourceRecords(); err != nil {
			return err
		}

		// Step 8: Count skipped dormant scenarios / wiki_pages (already omitted from v2).
		if err := m.countSkippedDormant(); err != nil {
			return err
		}

		// Step 9a: Rebuild FTS5 search_docs + search_fts inside the same atomic tx.
		m.searchInputs.suppressedHashes = m.suppressedHashes
		if err := rebuildSearchIndex(tx, m.searchInputs); err != nil {
			return err
		}

		// Finalize store_meta with exact legacy frontier, deletion/purge generations, and config audit.
		if err := m.finalizeStoreMeta(legacyFrontier); err != nil {
			return err
		}
		return nil
	})
	if err != nil {
		return nil, err
	}

	// Step 9b: Post-commit verification (search_docs == search_fts_docsize, integrity_check == ok, foreign_key_check == []).
	if err := verifyStagedV2Store(ctx, dstStore, report); err != nil {
		return nil, err
	}

	// Compact/truncate WAL cleanly and close staged writer before asset copy & rename.
	if err := dstStore.Compact(ctx); err != nil {
		return nil, fmt.Errorf("migrate: compact staged store: %w", err)
	}
	if err := dstStore.Close(); err != nil {
		return nil, fmt.Errorf("migrate: close staged store: %w", err)
	}
	dstClosed = true

	// Remove the temporary sibling writer lock created for stageDir.
	if stageLockPath, lErr := store.SiblingLockPath(stageDir); lErr == nil {
		_ = os.Remove(stageLockPath)
	}

	// Copy non-DB runtime/security assets (0600 inside 0700 dirs, zero symlinks).
	copied, err := copyNonDBAssets(srcDir, stageDir)
	if err != nil {
		return nil, err
	}
	report.CopiedFiles = copied

	// Close read-only source handle BEFORE post-migration SHA-256 verification.
	if err := srcRO.Close(); err != nil {
		return nil, fmt.Errorf("migrate: close source ro handle: %w", err)
	}

	// Verify source DB files are byte-for-byte unchanged!
	srcSHA256After, _, err := hashRegularFileNoFollow(srcDBPath)
	if err != nil {
		return nil, fmt.Errorf("migrate: hash source evertrace.sqlite after: %w", err)
	}
	report.SourceEvertraceSHA256After = srcSHA256After
	if srcSHA256Before != srcSHA256After {
		return nil, fmt.Errorf("%w: evertrace.sqlite before=%s after=%s", ErrSourceMutated, srcSHA256Before, srcSHA256After)
	}

	if vitalityPath != "" {
		vAfter, _, err := hashRegularFileNoFollow(vitalityPath)
		if err != nil {
			return nil, fmt.Errorf("migrate: hash source vitality.sqlite after: %w", err)
		}
		report.SourceVitalitySHA256After = vAfter
		if vitalitySHABefore != vAfter {
			return nil, fmt.Errorf("%w: vitality.sqlite before=%s after=%s", ErrSourceMutated, vitalitySHABefore, vAfter)
		}
	}
	report.SourceZeroMutationVerified = true

	// Atomic publish (live mode only). Use unix.Rename directly (not os.Rename) so
	// Linux atomically replaces an existing EMPTY targetDir (matching cutover runbook Step 4)
	// while still failing atomically with ENOTEMPTY/EEXIST if targetDir is non-empty.
	if !opts.DryRun {
		if err := unix.Rename(stageDir, targetDir); err != nil {
			return nil, fmt.Errorf("migrate: atomic rename %q -> %q: %w", stageDir, targetDir, err)
		}
		stagedRenamed = true
		if err := fsyncDir(filepath.Dir(targetDir)); err != nil {
			return nil, fmt.Errorf("migrate: fsync target parent dir: %w", err)
		}
	}

	report.DurationMS = time.Since(start).Milliseconds()

	if opts.ReportJSONPath != "" {
		rawReport, err := codec.MarshalCanonical(report)
		if err != nil {
			return nil, fmt.Errorf("migrate: marshal report json: %w", err)
		}
		rawReport = append(rawReport, '\n')
		if err := writeFileAtomicPrivate(opts.ReportJSONPath, rawReport, 0o600); err != nil {
			return nil, fmt.Errorf("migrate: write report json %q: %w", opts.ReportJSONPath, err)
		}
	}

	return report, nil
}

func validateOptions(opts MigrateOptions) (srcDir, targetDir string, err error) {
	if strings.TrimSpace(opts.SourceDataDir) == "" {
		return "", "", fmt.Errorf("%w: SourceDataDir is required", ErrInvalidOptions)
	}
	srcClean := filepath.Clean(opts.SourceDataDir)
	if _, err := validateNoSymlinkPath(srcClean, true); err != nil {
		return "", "", fmt.Errorf("migrate: invalid SourceDataDir %q: %w", srcClean, err)
	}

	if opts.DryRun {
		if opts.TargetDataDir != "" {
			targetDir = filepath.Clean(opts.TargetDataDir)
		}
		return srcClean, targetDir, nil
	}

	if strings.TrimSpace(opts.TargetDataDir) == "" {
		return "", "", fmt.Errorf("%w: TargetDataDir is required when DryRun is false", ErrInvalidOptions)
	}
	targetClean := filepath.Clean(opts.TargetDataDir)
	if _, err := security.ValidateLexicalAbsolutePath(targetClean); err != nil {
		return "", "", fmt.Errorf("%w: TargetDataDir must be lexical absolute path: %q", ErrUnsafePath, targetClean)
	}
	if targetClean == srcClean || strings.HasPrefix(targetClean, srcClean+string(os.PathSeparator)) ||
		strings.HasPrefix(srcClean, targetClean+string(os.PathSeparator)) {
		return "", "", fmt.Errorf("%w: TargetDataDir must not overlap SourceDataDir", ErrInvalidOptions)
	}

	// Ensure parent exists (no symlinks) and TargetDataDir either does not exist or is an empty dir.
	targetParent := filepath.Dir(targetClean)
	if _, err := validateNoSymlinkPath(targetParent, true); err != nil {
		return "", "", fmt.Errorf("migrate: target parent dir %q invalid: %w", targetParent, err)
	}
	if _, err := validateNoSymlinkPath(targetClean, true); err == nil {
		entries, rErr := os.ReadDir(targetClean)
		if rErr != nil {
			return "", "", fmt.Errorf("migrate: read existing TargetDataDir: %w", rErr)
		}
		if len(entries) > 0 {
			return "", "", fmt.Errorf("%w: %q contains %d entries", ErrTargetNotEmpty, targetClean, len(entries))
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return "", "", fmt.Errorf("migrate: TargetDataDir %q invalid: %w", targetClean, err)
	}

	return srcClean, targetClean, nil
}

func prepareStageDir(targetDir string, dryRun bool) (stageDir string, cleanup func(), err error) {
	u, err := uuid.NewV7()
	if err != nil {
		return "", nil, err
	}
	if dryRun {
		tmpParent, err := os.MkdirTemp("", "et-migrate-dry-*")
		if err != nil {
			return "", nil, err
		}
		_ = os.Chmod(tmpParent, 0o700)
		stageDir = filepath.Join(tmpParent, "data")
		if err := os.Mkdir(stageDir, 0o700); err != nil {
			_ = os.RemoveAll(tmpParent)
			return "", nil, err
		}
		_ = os.Chmod(stageDir, 0o700)
		return stageDir, func() { _ = os.RemoveAll(tmpParent) }, nil
	}

	parent := filepath.Dir(targetDir)
	base := filepath.Base(targetDir)
	stageDir = filepath.Join(parent, "."+base+".migrating-"+u.String())
	if err := os.Mkdir(stageDir, 0o700); err != nil {
		return "", nil, fmt.Errorf("migrate: create staging dir %q: %w", stageDir, err)
	}
	if err := os.Chmod(stageDir, 0o700); err != nil {
		_ = os.RemoveAll(stageDir)
		return "", nil, err
	}
	return stageDir, func() {
		if lPath, lErr := store.SiblingLockPath(stageDir); lErr == nil {
			_ = os.Remove(lPath)
		}
		_ = os.RemoveAll(stageDir)
	}, nil
}

func verifyStagedV2Store(ctx context.Context, s *store.Store, report *MigrationReport) error {
	return s.WithReadTx(ctx, func(rx *store.ReadTx) error {
		docsCount, ftsCount, ok, err := rx.CheckFTSParity()
		if err != nil {
			return fmt.Errorf("migrate: check fts parity: %w", err)
		}
		report.Counts.SearchDocs = docsCount
		report.Counts.SearchFTSDocsize = ftsCount
		report.Counts.FTSParityOK = ok
		if !ok {
			return fmt.Errorf("%w: search_docs=%d != search_fts_docsize=%d", ErrParityMismatch, docsCount, ftsCount)
		}

		// PRAGMA integrity_check must return single row "ok".
		icStmt, _, err := rx.Conn().Prepare(`PRAGMA integrity_check`)
		if err != nil {
			return fmt.Errorf("migrate: prepare integrity_check: %w", err)
		}
		var icResults []string
		for icStmt.Step() {
			icResults = append(icResults, icStmt.ColumnText(0))
		}
		icErr := icStmt.Err()
		icStmt.Close()
		if icErr != nil {
			return fmt.Errorf("migrate: step integrity_check: %w", icErr)
		}
		if len(icResults) != 1 || icResults[0] != "ok" {
			report.Counts.IntegrityCheck = strings.Join(icResults, "; ")
			return fmt.Errorf("%w: PRAGMA integrity_check = %v", ErrParityMismatch, icResults)
		}
		report.Counts.IntegrityCheck = "ok"

		// PRAGMA foreign_key_check must return 0 rows.
		fkStmt, _, err := rx.Conn().Prepare(`PRAGMA foreign_key_check`)
		if err != nil {
			return fmt.Errorf("migrate: prepare foreign_key_check: %w", err)
		}
		fkCount := 0
		for fkStmt.Step() {
			fkCount++
		}
		fkErr := fkStmt.Err()
		fkStmt.Close()
		if fkErr != nil {
			return fmt.Errorf("migrate: step foreign_key_check: %w", fkErr)
		}
		report.Counts.ForeignKeyViolations = fkCount
		if fkCount != 0 {
			return fmt.Errorf("%w: PRAGMA foreign_key_check found %d violations", ErrParityMismatch, fkCount)
		}
		return nil
	})
}

// ============================================================================
// Legacy Row Scanning & Journal Fallback
// ============================================================================

type seqTimestamp struct {
	OccurredAtUS int64
	IngestedAtUS int64
}

type legacyObjectRow struct {
	RowID            string
	ObjectKind       string
	ObjectID         string
	CurrentRevID     string
	Lifecycle        string
	Epistemic        string
	Authority        string
	PublicationState string
	SupportState     *string
	RepositoryID     *string
	WorktreeID       *string
	TaskID           *string
	WorkstreamID     *string
	SessionID        *string
	PayloadJSON      []byte
	Seq              int64
}

type journalScanData struct {
	seqTimes           map[int64]seqTimestamp
	recallLedgerEvents []store.RecallLedgerEvent
	historicalTasks    []legacyObjectRow
	historicalStreams  []legacyObjectRow
	historicalWTs      []legacyObjectRow
	historicalWTTrans  []legacyObjectRow
	fallbackRows       map[string]legacyObjectRow // populated only when useJournalFallback == true
	fallbackProcStates map[string]string          // procedure_revision_id -> latest to_state in fallback replay
	fallbackRelations  []store.Relation
}

type supportValidationInfo struct {
	depGen int64
	state  string
}

func readLegacyStoreMeta(conn *sqlite3.Conn) (frontier int64, schemaVer int64, err error) {
	stmt, _, err := conn.Prepare(`SELECT frontier, schema_version FROM store_meta WHERE id = 1`)
	if err != nil {
		return 0, 0, fmt.Errorf("migrate: prepare legacy store_meta: %w", err)
	}
	defer stmt.Close()
	if !stmt.Step() {
		if err := stmt.Err(); err != nil {
			return 0, 0, err
		}
		return 0, 0, fmt.Errorf("%w: legacy store_meta singleton row missing", ErrUnsupportedSchema)
	}
	f, err := DecodeSeqBlob(stmt.ColumnRawBlob(0))
	if err != nil {
		return 0, 0, fmt.Errorf("migrate: decode store_meta.frontier: %w", err)
	}
	return f, stmt.ColumnInt64(1), nil
}

func readLegacyJournalFrontier(conn *sqlite3.Conn) (int64, error) {
	stmt, _, err := conn.Prepare(`SELECT seq FROM journal_events ORDER BY seq DESC LIMIT 1`)
	if err != nil {
		return 0, fmt.Errorf("migrate: prepare journal tip: %w", err)
	}
	defer stmt.Close()
	if !stmt.Step() {
		return 0, stmt.Err()
	}
	return DecodeSeqBlob(stmt.ColumnRawBlob(0))
}

func scanLegacyJournal(
	ctx context.Context,
	conn *sqlite3.Conn,
	dec *LegacyPayloadDecoder,
	useJournalFallback bool,
	overlayObjectRows bool,
	metaFrontier int64,
	report *MigrationReport,
) (*journalScanData, error) {
	data := &journalScanData{
		seqTimes: make(map[int64]seqTimestamp),
	}
	if useJournalFallback {
		data.fallbackRows = make(map[string]legacyObjectRow)
		data.fallbackProcStates = make(map[string]string)
	}

	lookupExisting := func(rowID string) (*legacyObjectRow, error) {
		if r, ok := data.fallbackRows[rowID]; ok {
			cp := r
			return &cp, nil
		}
		if !overlayObjectRows {
			return nil, nil
		}
		return loadLegacyObjectRowExact(conn, dec, rowID)
	}

	// First scan only non-payload metadata unless the event needs decoding, avoiding
	// decompression of hundreds of thousands of cold evidence journal events!
	stmt, _, err := conn.Prepare(`
		SELECT seq, event_type, occurred_at_us, ingested_at_us,
		       repository_id, worktree_id, task_id, workstream_id, session_id,
		       typeof(payload_json), payload_json
		FROM journal_events
		ORDER BY seq ASC
	`)
	if err != nil {
		return nil, fmt.Errorf("migrate: prepare journal_events scan: %w", err)
	}
	defer stmt.Close()

	for stmt.Step() {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		seq, err := DecodeSeqBlob(stmt.ColumnRawBlob(0))
		if err != nil {
			return nil, fmt.Errorf("migrate: decode journal_events.seq: %w", err)
		}
		evType := stmt.ColumnText(1)
		occUS := stmt.ColumnInt64(2)
		ingUS := stmt.ColumnInt64(3)

		if isHotTimestampEvent(evType) {
			data.seqTimes[seq] = seqTimestamp{OccurredAtUS: occUS, IngestedAtUS: ingUS}
		}

		replayEvent := useJournalFallback && (!overlayObjectRows || seq > metaFrontier)
		needDecode := replayEvent ||
			evType == "recall_ledger_recorded_v1" ||
			evType == "task_recorded_v1" ||
			evType == "workstream_recorded_v1" ||
			evType == "worktree_instance_recorded_v1" ||
			evType == "worktree_transition_recorded_v1"

		if !needDecode {
			report.Counts.SkippedJournalEvents++
			continue
		}

		rawType := stmt.ColumnText(9)
		rawBytes := readPayloadColumnBytes(stmt, rawType, 10)
		decoded, err := dec.Decode(rawType, rawBytes)
		if err != nil {
			return nil, fmt.Errorf("migrate: decode journal_events seq=%d (%s): %w", seq, evType, err)
		}

		row := legacyObjectRow{
			RepositoryID: colNullText(stmt, 4),
			WorktreeID:   colNullText(stmt, 5),
			TaskID:       colNullText(stmt, 6),
			WorkstreamID: colNullText(stmt, 7),
			SessionID:    colNullText(stmt, 8),
			PayloadJSON:  decoded,
			Seq:          seq,
		}

		switch evType {
		case "recall_ledger_recorded_v1":
			if ev, ok := parseRecallLedgerEvent(decoded, occUS, seq); ok {
				data.recallLedgerEvents = append(data.recallLedgerEvents, ev)
			}
		case "task_recorded_v1":
			row.ObjectKind = "task"
			data.historicalTasks = append(data.historicalTasks, row)
		case "workstream_recorded_v1":
			row.ObjectKind = "workstream"
			data.historicalStreams = append(data.historicalStreams, row)
		case "worktree_instance_recorded_v1":
			row.ObjectKind = "worktree"
			data.historicalWTs = append(data.historicalWTs, row)
		case "worktree_transition_recorded_v1":
			row.ObjectKind = "worktree_transition"
			data.historicalWTTrans = append(data.historicalWTTrans, row)
		}

		if replayEvent {
			if err := applyJournalEventToFallback(evType, row, data, lookupExisting); err != nil {
				return nil, err
			}
		} else {
			report.Counts.SkippedJournalEvents++
		}
	}
	if err := stmt.Err(); err != nil {
		return nil, fmt.Errorf("migrate: step journal_events: %w", err)
	}
	return data, nil
}

func isHotTimestampEvent(evType string) bool {
	switch evType {
	case "atom_recorded_v1",
		"procedure_revision_recorded_v1",
		"revision_proposal_recorded_v1",
		"core_membership_recorded_v1",
		"semantic_digest_recorded_v1",
		"work_episode_recorded_v1",
		"task_recorded_v1",
		"job_state_v1",
		"recall_ledger_recorded_v1":
		return true
	default:
		return false
	}
}

func applyJournalEventToFallback(
	evType string,
	row legacyObjectRow,
	data *journalScanData,
	lookupExisting func(string) (*legacyObjectRow, error),
) error {
	kind, val, ok := unwrapJournalPayload(row.PayloadJSON)
	if !ok {
		return nil
	}
	var m map[string]any
	_ = json.Unmarshal(val, &m)
	str := func(k string) string {
		s, _ := m[k].(string)
		return s
	}
	switch kind {
	case "object_deletion_ledger_recorded":
		if tgt, ok := m["target"].(map[string]any); ok {
			ref := deletionTargetRefFromMap(tgt)
			if ref != "" {
				row.RowID = "projection:object_deletion:" + ref
				row.ObjectKind = "object_deletion_ledger"
				data.fallbackRows[row.RowID] = row
			}
		}
	case "scope_purge_progress_recorded":
		if tgt, ok := m["target"].(map[string]any); ok {
			if rid, _ := tgt["repository_id"].(string); rid != "" {
				row.RowID = "projection:scope_purge:repository:" + rid
				row.ObjectKind = "scope_purge_progress"
				data.fallbackRows[row.RowID] = row
			}
		}
	case "repository_instance_recorded":
		if id := str("repository_id"); id != "" {
			row.RowID = "object:work:repository:" + id
			row.ObjectKind = "repository"
			row.ObjectID = id
			data.fallbackRows[row.RowID] = row
		}
	case "worktree_instance_recorded":
		if id := str("worktree_instance_id"); id != "" {
			row.RowID = "object:work:worktree:" + id
			row.ObjectKind = "worktree"
			row.ObjectID = id
			data.fallbackRows[row.RowID] = row
		}
	case "worktree_snapshot_recorded":
		if id := str("worktree_snapshot_id"); id != "" {
			row.RowID = "object:work:worktree_snapshot:" + id
			row.ObjectKind = "worktree_snapshot"
			row.ObjectID = id
			data.fallbackRows[row.RowID] = row
		}
	case "worktree_transition_recorded":
		if id := str("worktree_transition_id"); id != "" {
			row.RowID = "object:work:worktree_transition:" + id
			row.ObjectKind = "worktree_transition"
			row.ObjectID = id
			data.fallbackRows[row.RowID] = row
		}
	case "capability_inventory_recorded":
		if id := str("job_id"); id != "" {
			row.RowID = "object:evidence:capability_inventory:" + id
			row.ObjectKind = "capability_inventory"
			row.ObjectID = id
			data.fallbackRows[row.RowID] = row
		}
	case "task_recorded":
		if id := str("task_id"); id != "" {
			row.RowID = "object:work:task:" + id
			row.ObjectKind = "task"
			row.ObjectID = id
			data.fallbackRows[row.RowID] = row
		}
	case "workstream_recorded":
		if id := str("workstream_id"); id != "" {
			row.RowID = "object:work:workstream:" + id
			row.ObjectKind = "workstream"
			row.ObjectID = id
			data.fallbackRows[row.RowID] = row
		}
	case "execution_lane_recorded":
		if id := str("execution_lane_id"); id != "" {
			row.RowID = "object:work:execution_lane:" + id
			row.ObjectKind = "execution_lane"
			row.ObjectID = id
			data.fallbackRows[row.RowID] = row
		}
	case "capture_receipt_recorded":
		if laneID := str("execution_lane_id"); laneID != "" {
			row.RowID = "object:evidence:capture_receipt:" + laneID
			row.ObjectKind = "capture_receipt"
			row.ObjectID = laneID
			data.fallbackRows[row.RowID] = row
		}
	case "capture_gap_marker_recorded":
		if id := str("marker_id"); id != "" {
			row.RowID = "object:evidence:capture_gap_marker:" + id
			row.ObjectKind = "capture_gap_marker"
			row.ObjectID = id
			data.fallbackRows[row.RowID] = row
		}
	case "attempt_recorded":
		if revID := str("revision_id"); revID != "" {
			row.RowID = "object:work:attempt:" + revID
			row.ObjectKind = "attempt"
			row.ObjectID = str("attempt_id")
			row.CurrentRevID = revID
			data.fallbackRows[row.RowID] = row
		}
	case "work_artifact_recorded":
		applyWorkArtifactToFallback(m, row, data)
	case "result_evidence_recorded":
		if revID := str("revision_id"); revID != "" {
			row.RowID = "object:work:result_evidence:" + revID
			row.ObjectKind = "result_evidence"
			row.ObjectID = str("result_evidence_id")
			row.CurrentRevID = revID
			data.fallbackRows[row.RowID] = row
		}
	case "work_binding_recorded":
		applyWorkBindingToFallback(m, row, data)
	case "work_episode_recorded":
		if id := str("revision_id"); id != "" {
			row.RowID = "object:work:work_episode:" + id
			row.ObjectKind = "work_episode"
			row.ObjectID = str("episode_id")
			data.fallbackRows[row.RowID] = row
		}
	case "work_checkpoint_recorded":
		if epRev := str("episode_revision_id"); epRev != "" {
			row.RowID = "object:work:work_checkpoint:" + epRev
			row.ObjectKind = "work_checkpoint"
			data.fallbackRows[row.RowID] = row
		}
	case "scenario_recorded":
		id := str("revision_id")
		if id == "" {
			id = str("scenario_id")
		}
		if id != "" {
			row.RowID = "object:work:scenario:" + id
			row.ObjectKind = "scenario"
			data.fallbackRows[row.RowID] = row
		}
	case "atom_recorded":
		if revID := str("revision_id"); revID != "" {
			row.RowID = "object:atom:atom_revision:" + revID
			row.ObjectKind = "atom_revision"
			row.ObjectID = str("atom_id")
			data.fallbackRows[row.RowID] = row
		}
	case "procedure_revision_recorded":
		if pid, revID := str("procedure_id"), str("revision_id"); pid != "" && revID != "" {
			row.RowID = "object:procedure:" + pid + ":" + revID
			row.ObjectKind = "procedure_revision"
			row.ObjectID = pid
			data.fallbackRows[row.RowID] = row
		}
	case "procedure_state_recorded":
		if id := str("state_event_id"); id != "" {
			row.RowID = "object:procedure_state:" + id
			row.ObjectKind = "procedure_state_event"
			data.fallbackRows[row.RowID] = row
		}
		if procRev, toState := str("procedure_revision_id"), str("to_state"); procRev != "" && toState != "" {
			data.fallbackProcStates[procRev] = toState
		}
	case "procedure_usage_recorded":
		if id := str("usage_revision_id"); id != "" {
			row.RowID = "object:procedure_usage:" + id
			row.ObjectKind = "procedure_usage_revision"
			data.fallbackRows[row.RowID] = row
		}
	case "procedure_negative_evidence_recorded":
		if id := str("negative_evidence_id"); id != "" {
			row.RowID = "object:procedure_negative:" + id
			row.ObjectKind = "procedure_negative_evidence"
			data.fallbackRows[row.RowID] = row
		}
	case "procedure_negative_review_recorded":
		id := str("review_event_id")
		if id == "" {
			id = str("review_id")
		}
		if id != "" {
			row.RowID = "object:procedure_negative_review:" + id
			row.ObjectKind = "procedure_negative_review"
			data.fallbackRows[row.RowID] = row
		}
	case "revision_proposal_recorded":
		if revID := str("proposal_revision_id"); revID != "" {
			row.RowID = "object:revision_proposal:revision_proposal_revision:" + revID
			row.ObjectKind = "revision_proposal_revision"
			row.ObjectID = str("proposal_id")
			data.fallbackRows[row.RowID] = row
		}
	case "core_membership_recorded":
		if revID := str("membership_revision_id"); revID != "" {
			row.RowID = "object:atom:core_membership:" + revID
			row.ObjectKind = "core_membership"
			row.ObjectID = str("core_membership_id")
			data.fallbackRows[row.RowID] = row
		}
	case "global_support_contract_recorded":
		if revID := str("support_contract_revision_id"); revID != "" {
			row.RowID = "object:atom:global_support_contract:" + revID
			row.ObjectKind = "global_support_contract"
			data.fallbackRows[row.RowID] = row
		}
	case "global_support_validation_recorded":
		if revID := str("validation_revision_id"); revID != "" {
			row.RowID = "object:atom:global_support_validation:" + revID
			row.ObjectKind = "global_support_validation"
			data.fallbackRows[row.RowID] = row
		}
	case "semantic_digest_recorded":
		if id := str("semantic_digest_id"); id != "" {
			row.RowID = "object:work:semantic_digest:" + id
			row.ObjectKind = "semantic_digest"
			data.fallbackRows[row.RowID] = row
		}
	case "semantic_derivation_run_recorded":
		if id := str("derivation_run_id"); id != "" {
			row.RowID = "object:work:semantic_derivation_run:" + id
			row.ObjectKind = "semantic_derivation_run"
			data.fallbackRows[row.RowID] = row
		}
	case "source_receipt_recorded":
		if id := str("source_receipt_id"); id != "" {
			row.RowID = "object:evidence:source_receipt:" + id
			row.ObjectKind = "source_receipt"
			data.fallbackRows[row.RowID] = row
		}
	case "source_observation_recorded":
		if id := str("source_observation_id"); id != "" {
			row.RowID = "object:evidence:source_observation:" + id
			row.ObjectKind = "source_observation"
			data.fallbackRows[row.RowID] = row
		}
	case "evidence_surface_recorded":
		if id := str("source_observation_revision_ref"); id != "" {
			row.RowID = "projection:evidence_surface:" + id
			row.ObjectKind = "evidence_surface"
			data.fallbackRows[row.RowID] = row
		}
	case "source_ingest_watermark":
		if sid, srev := str("source_instance_id"), str("source_revision"); sid != "" && srev != "" {
			row.RowID = "runtime:watermark:source:" + sid + ":" + srev
			data.fallbackRows[row.RowID] = row
		}
	case "job_state":
		if id := str("job_id"); id != "" {
			row.RowID = "runtime:job:" + id
			data.fallbackRows[row.RowID] = row
		}
	case "config_audit":
		applyConfigAuditToFallback(m, row, data)
	case "session_import_event_recorded":
		if err := applySessionImportEventToFallback(val, row, data, lookupExisting); err != nil {
			return err
		}
	case "session_import_current":
		sourceKey := str("source_instance_id")
		if sourceKey == "" {
			sourceKey = str("session_id")
		}
		if sourceKey != "" {
			row.RowID = "runtime:session_import:" + sourceKey
			row.ObjectKind = "session_import_current"
			row.PayloadJSON = cloneBytes(val)
			data.fallbackRows[row.RowID] = row
		}
	case "recall_ledger_recorded":
		if err := applyRecallLedgerEventToFallback(val, row, data, lookupExisting); err != nil {
			return err
		}
	case "recall_need":
		if id := str("recall_need_id"); id != "" {
			row.RowID = "runtime:recall_need:" + id
			row.ObjectKind = "recall_need"
			data.fallbackRows[row.RowID] = row
		}
	case "recall_trigger", "recall_trigger_index":
		id := str("contract_id")
		if id == "" {
			var fcc struct {
				ID [32]byte `json:"future_cue_contract_id"`
			}
			if json.Unmarshal(val, &fcc) == nil && fcc.ID != ([32]byte{}) {
				id = hex.EncodeToString(fcc.ID[:])
			}
		}
		if id != "" {
			row.RowID = "projection:recall_trigger:" + id
			row.ObjectKind = "recall_trigger_index"
			data.fallbackRows[row.RowID] = row
		}
	}
	_ = evType
	return nil
}

func applyWorkArtifactToFallback(m map[string]any, row legacyObjectRow, data *journalScanData) {
	revMap, ok := m["revision"].(map[string]any)
	if !ok {
		return
	}
	revID, _ := revMap["revision_id"].(string)
	if revID == "" {
		return
	}
	if scopeMap, ok := revMap["scope"].(map[string]any); ok {
		if row.RepositoryID == nil {
			if rid, _ := scopeMap["repository_instance_id"].(string); rid != "" {
				row.RepositoryID = strPtr(rid)
			} else if rid, _ := scopeMap["repository_id"].(string); rid != "" {
				row.RepositoryID = strPtr(rid)
			}
		}
		if row.WorktreeID == nil {
			if wid, _ := scopeMap["worktree_instance_id"].(string); wid != "" {
				row.WorktreeID = strPtr(wid)
			} else if wid, _ := scopeMap["worktree_id"].(string); wid != "" {
				row.WorktreeID = strPtr(wid)
			}
		}
		if row.TaskID == nil {
			if tid, _ := scopeMap["task_id"].(string); tid != "" {
				row.TaskID = strPtr(tid)
			}
		}
	}
	row.RowID = "object:work:work_artifact:" + revID
	row.ObjectKind = "work_artifact"
	if id, _ := m["work_artifact_id"].(string); id != "" {
		row.ObjectID = id
	}
	row.CurrentRevID = revID
	data.fallbackRows[row.RowID] = row
}

func applyWorkBindingToFallback(m map[string]any, row legacyObjectRow, data *journalScanData) {
	revID, _ := m["work_binding_revision_id"].(string)
	if revID == "" {
		return
	}
	if primary, ok := m["primary_binding"].(map[string]any); ok {
		if row.TaskID == nil {
			if tid, _ := primary["task_id"].(string); tid != "" {
				row.TaskID = strPtr(tid)
			}
		}
		if row.WorkstreamID == nil {
			if wsid, _ := primary["workstream_id"].(string); wsid != "" {
				row.WorkstreamID = strPtr(wsid)
			}
		}
	}
	objID, _ := m["work_binding_id"].(string)
	if objID == "" {
		objID = revID
	}
	row.RowID = "object:work:work_binding:" + revID
	row.ObjectKind = "work_binding"
	row.ObjectID = objID
	row.CurrentRevID = revID
	data.fallbackRows[row.RowID] = row
}

func applyConfigAuditToFallback(m map[string]any, row legacyObjectRow, data *journalScanData) {
	reload, hasReload := m["reload"].(map[string]any)
	isApplied := !hasReload
	if hasReload {
		outcome, _ := reload["outcome"].(string)
		isApplied = outcome == "applied"
	}
	if isApplied {
		curRow := row
		curRow.RowID = "runtime:config:current"
		curRow.ObjectKind = "config_audit"
		data.fallbackRows[curRow.RowID] = curRow
	}
	if hasReload {
		attRow := row
		attRow.RowID = "runtime:config:attempt"
		attRow.ObjectKind = "config_audit"
		data.fallbackRows[attRow.RowID] = attRow
	}
}

func applySessionImportEventToFallback(
	val json.RawMessage,
	row legacyObjectRow,
	data *journalScanData,
	lookupExisting func(string) (*legacyObjectRow, error),
) error {
	var ev struct {
		SessionID        string  `json:"session_id"`
		SourceInstanceID *string `json:"source_instance_id"`
		Revision         int64   `json:"revision"`
		Event            struct {
			Kind      string          `json:"kind"`
			Metadata  json.RawMessage `json:"metadata"`
			Decision  *string         `json:"decision"`
			BodyState string          `json:"body_state"`
		} `json:"event"`
	}
	if err := json.Unmarshal(val, &ev); err != nil || ev.SessionID == "" {
		return nil
	}
	sourceKey := ev.SessionID
	if ev.SourceInstanceID != nil && *ev.SourceInstanceID != "" {
		sourceKey = *ev.SourceInstanceID
	}
	rowID := "runtime:session_import:" + sourceKey

	existing, err := lookupExisting(rowID)
	if err != nil {
		return err
	}

	var cur map[string]any
	if existing != nil {
		if parsed, pErr := unmarshalJSONMapPreserveNumbers(unwrapValueOrRaw(existing.PayloadJSON)); pErr == nil && parsed != nil {
			cur = parsed
		}
	}

	switch ev.Event.Kind {
	case "metadata_observed":
		newMeta, pErr := unmarshalJSONMapPreserveNumbers(ev.Event.Metadata)
		if pErr != nil || newMeta == nil {
			return nil
		}
		if cur == nil {
			cur = map[string]any{
				"session_id":       ev.SessionID,
				"revision":         ev.Revision,
				"metadata":         newMeta,
				"access_decision":  nil,
				"body_state":       "not_imported",
				"source_event_seq": row.Seq,
			}
			if ev.SourceInstanceID != nil && *ev.SourceInstanceID != "" {
				cur["source_instance_id"] = *ev.SourceInstanceID
			}
		} else {
			oldMeta, _ := cur["metadata"].(map[string]any)
			sourceChanged := sessionMetadataSourceChanged(oldMeta, newMeta)
			hasRestrict := newMeta["repository_read_restrictions"] != nil
			wsKind, _ := newMeta["workspace_resolution_kind"].(string)
			oldAccess, _ := cur["access_decision"].(string)
			if (sourceChanged || (!hasRestrict && wsKind != "non_repository")) &&
				!(hasRestrict && oldAccess == "revoked") {
				cur["access_decision"] = nil
			}
			cur["revision"] = ev.Revision
			cur["metadata"] = newMeta
			cur["source_event_seq"] = row.Seq
		}
		if rid, _ := newMeta["resolved_repository_instance_id"].(string); rid != "" {
			row.RepositoryID = strPtr(rid)
		}
		if wid, _ := newMeta["resolved_worktree_instance_id"].(string); wid != "" {
			row.WorktreeID = strPtr(wid)
		}
	case "access_decision":
		if cur == nil || ev.Event.Decision == nil {
			return nil
		}
		cur["revision"] = ev.Revision
		cur["access_decision"] = *ev.Event.Decision
		cur["source_event_seq"] = row.Seq
	case "body_state_advanced":
		if cur == nil || ev.Event.BodyState == "" {
			return nil
		}
		cur["revision"] = ev.Revision
		cur["body_state"] = ev.Event.BodyState
		cur["source_event_seq"] = row.Seq
	default:
		return nil
	}

	encoded, err := json.Marshal(cur)
	if err != nil {
		return fmt.Errorf("migrate: marshal fallback session_import %q: %w", rowID, err)
	}
	outRow := row
	if existing != nil {
		if outRow.RepositoryID == nil {
			outRow.RepositoryID = existing.RepositoryID
		}
		if outRow.WorktreeID == nil {
			outRow.WorktreeID = existing.WorktreeID
		}
	}
	outRow.RowID = rowID
	outRow.ObjectKind = "session_import_current"
	outRow.SessionID = strPtr(ev.SessionID)
	outRow.PayloadJSON = encoded
	data.fallbackRows[rowID] = outRow
	return nil
}

func sessionMetadataSourceChanged(oldMeta, newMeta map[string]any) bool {
	if oldMeta == nil || newMeta == nil {
		return false
	}
	oldRev, _ := oldMeta["source_revision"].(string)
	newRev, _ := newMeta["source_revision"].(string)
	if oldRev != newRev {
		return true
	}
	oldSize, _ := jsonNumberInt64(oldMeta["file_size"])
	newSize, _ := jsonNumberInt64(newMeta["file_size"])
	if newSize < oldSize {
		return true
	}
	oldPath, _ := oldMeta["source_path"].(string)
	newPath, _ := newMeta["source_path"].(string)
	oldMtime, _ := jsonNumberInt64(oldMeta["file_mtime_us"])
	newMtime, _ := jsonNumberInt64(newMeta["file_mtime_us"])
	return newPath == oldPath && newSize == oldSize && oldMtime != newMtime
}

func applyRecallLedgerEventToFallback(
	val json.RawMessage,
	row legacyObjectRow,
	data *journalScanData,
	lookupExisting func(string) (*legacyObjectRow, error),
) error {
	var env struct {
		Kind    string          `json:"kind"`
		Need    json.RawMessage `json:"need"`
		Attempt json.RawMessage `json:"attempt"`
		Outcome json.RawMessage `json:"outcome"`
	}
	if err := json.Unmarshal(val, &env); err != nil {
		return nil
	}
	switch env.Kind {
	case "need_recorded":
		var hdr struct {
			RecallNeedID string  `json:"recall_need_id"`
			RevisionID   string  `json:"revision_id"`
			RepositoryID *string `json:"repository_id"`
			WorktreeID   *string `json:"worktree_id"`
			SessionID    string  `json:"session_id"`
		}
		if err := json.Unmarshal(env.Need, &hdr); err != nil || hdr.RecallNeedID == "" {
			return nil
		}
		outRow := row
		outRow.RowID = "runtime:recall_need:" + hdr.RecallNeedID
		outRow.ObjectKind = "recall_need"
		outRow.CurrentRevID = hdr.RevisionID
		if outRow.RepositoryID == nil {
			outRow.RepositoryID = hdr.RepositoryID
		}
		if outRow.WorktreeID == nil {
			outRow.WorktreeID = hdr.WorktreeID
		}
		if outRow.SessionID == nil && hdr.SessionID != "" {
			outRow.SessionID = strPtr(hdr.SessionID)
		}
		outRow.PayloadJSON = cloneBytes(env.Need)
		data.fallbackRows[outRow.RowID] = outRow
	case "presentation_attempt":
		var att struct {
			RecallNeedID          string `json:"recall_need_id"`
			PresentationAttemptID string `json:"presentation_attempt_id"`
			State                 string `json:"state"`
		}
		if err := json.Unmarshal(env.Attempt, &att); err != nil || att.RecallNeedID == "" {
			return nil
		}
		rowID := "runtime:recall_need:" + att.RecallNeedID
		existing, err := lookupExisting(rowID)
		if err != nil || existing == nil {
			return err
		}
		needMap, pErr := unmarshalJSONMapPreserveNumbers(unwrapRecallNeedPayload(existing.PayloadJSON))
		if pErr != nil || needMap == nil {
			return nil
		}
		switch att.State {
		case "claimed_for_boundary":
			needMap["delivery_state"] = string(model.RecallDeliveryClaimedForBoundary)
			if att.PresentationAttemptID != "" {
				needMap["active_presentation_attempt_id"] = att.PresentationAttemptID
			}
		case "failed_pre_emit":
			needMap["delivery_state"] = string(model.RecallDeliveryFailedPreEmit)
			needMap["active_presentation_attempt_id"] = nil
		case "emitted":
			needMap["delivery_state"] = string(model.RecallDeliveryEmitted)
		case "host_presented":
			needMap["delivery_state"] = string(model.RecallDeliveryHostPresented)
		case "presentation_unknown":
			needMap["delivery_state"] = string(model.RecallDeliveryPresentationUnknown)
		default:
			return nil
		}
		encoded, err := json.Marshal(needMap)
		if err != nil {
			return fmt.Errorf("migrate: marshal fallback recall_need %q: %w", rowID, err)
		}
		outRow := *existing
		outRow.Seq = row.Seq
		outRow.PayloadJSON = encoded
		data.fallbackRows[rowID] = outRow
	case "retrieval_outcome":
		var out struct {
			RecallNeedID string `json:"recall_need_id"`
			RequestID    string `json:"request_id"`
			State        string `json:"state"`
		}
		if err := json.Unmarshal(env.Outcome, &out); err != nil || out.RecallNeedID == "" {
			return nil
		}
		rowID := "runtime:recall_need:" + out.RecallNeedID
		existing, err := lookupExisting(rowID)
		if err != nil || existing == nil {
			return err
		}
		needMap, pErr := unmarshalJSONMapPreserveNumbers(unwrapRecallNeedPayload(existing.PayloadJSON))
		if pErr != nil || needMap == nil {
			return nil
		}
		switch out.State {
		case "claimed":
			needMap["agent_response"] = string(model.RecallResponseRetrievalClaimed)
			if out.RequestID != "" {
				needMap["active_retrieval_request_id"] = out.RequestID
			}
		case "returned":
			needMap["agent_response"] = string(model.RecallResponseRetrievalReturned)
		case "unknown":
			needMap["agent_response"] = string(model.RecallResponseRetrievalUnknown)
		default:
			return nil
		}
		encoded, err := json.Marshal(needMap)
		if err != nil {
			return fmt.Errorf("migrate: marshal fallback recall_need %q: %w", rowID, err)
		}
		outRow := *existing
		outRow.Seq = row.Seq
		outRow.PayloadJSON = encoded
		data.fallbackRows[rowID] = outRow
	}
	return nil
}

func unmarshalJSONMapPreserveNumbers(raw []byte) (map[string]any, error) {
	var out map[string]any
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	if err := dec.Decode(&out); err != nil {
		return nil, err
	}
	return out, nil
}

func jsonNumberInt64(v any) (int64, bool) {
	switch n := v.(type) {
	case json.Number:
		i, err := n.Int64()
		return i, err == nil
	case float64:
		return int64(n), true
	case int64:
		return n, true
	default:
		return 0, false
	}
}

// ============================================================================
// Core Migrator (9-Step Pipeline Inside One Atomic Store Transaction)
// ============================================================================

type migrator struct {
	ctx                context.Context
	src                *sqlite3.Conn
	dec                *LegacyPayloadDecoder
	tx                 *store.Tx
	report             *MigrationReport
	jData              *journalScanData
	useJournalFallback bool
	overlayObjectRows  bool
	includeRawEvidence bool

	maxObjDeletionGen int64
	maxScopePurgeGen  int64

	// Anti-resurrection blacklists populated in Steps 1-5.
	deletedTargets    map[string]bool // "<kind>:<id>"
	deletedObjectIDs  map[string]bool // bare target_id
	deletedRevs       map[string]bool // exact_revision_ids
	purgedRepos       map[string]bool // purged repository_ids
	purgedWorktrees   map[string]bool // worktree_ids belonging to purged repos
	purgedTasks       map[string]bool // task_ids belonging exclusively to purged repos/worktrees
	purgedWorkstreams map[string]bool // workstream_ids belonging to purged repos/worktrees/tasks
	purgedEpisodes    map[string]bool // episode_ids belonging to purged repos/worktrees/tasks/workstreams
	purgedObjects     map[string]bool // "<kind>:<id>" of objects whose revisions were all scope-purged
	purgedObjectIDs   map[string]bool // bare object_ids whose revisions were all scope-purged
	purgedRevs        map[string]bool // revision_ids of rows filtered out due to purge/deletion
	suppressedHashes  map[string]bool

	// Cross-step lookup tables.
	worktreeRepoMap       map[string]string
	cachedWBRows          []legacyObjectRow
	liveAtoms             map[string]bool
	liveProcedures        map[string]bool
	liveProposals         map[string]bool
	liveEntityIDs         map[string]bool
	referencedObsIDs      map[string]bool
	nonCurrentAtomRevs    map[string]bool
	fallbackCurrentAtoms  []store.Atom
	validSupportBySucc    map[string]supportValidationInfo
	supportContractCounts map[string]int

	// Config audit extracted from runtime:config:*
	configVersion     int64
	effectiveCfgHash  [32]byte
	configCurrentJSON *string
	configAttemptJSON *string

	searchInputs *searchRebuildInputs
}

func (m *migrator) queryPrefixRows(prefix string) ([]legacyObjectRow, error) {
	if !m.useJournalFallback {
		return m.queryPrefixObjectRows(prefix)
	}
	if !m.overlayObjectRows {
		var rows []legacyObjectRow
		for rowID, r := range m.jData.fallbackRows {
			if strings.HasPrefix(rowID, prefix) {
				rows = append(rows, r)
			}
		}
		sort.Slice(rows, func(i, j int) bool { return rows[i].RowID < rows[j].RowID })
		return rows, nil
	}

	sqlRows, err := m.queryPrefixObjectRows(prefix)
	if err != nil {
		return nil, err
	}
	merged := make(map[string]legacyObjectRow, len(sqlRows))
	for _, r := range sqlRows {
		merged[r.RowID] = r
	}
	for rowID, r := range m.jData.fallbackRows {
		if !strings.HasPrefix(rowID, prefix) {
			continue
		}
		if prev, exists := merged[rowID]; !exists || r.Seq > prev.Seq {
			merged[rowID] = r
		}
	}
	out := make([]legacyObjectRow, 0, len(merged))
	for _, r := range merged {
		out = append(out, r)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].RowID < out[j].RowID })
	return out, nil
}

func (m *migrator) queryPrefixObjectRows(prefix string) ([]legacyObjectRow, error) {
	upper := prefixUpperBound(prefix)
	stmt, _, err := m.src.Prepare(`
		SELECT row_id, object_kind, object_id, current_revision_id,
		       lifecycle, epistemic, authority, publication_state, support_state,
		       repository_id, worktree_id, task_id, workstream_id, session_id,
		       source_event_seq, typeof(payload_json), payload_json
		FROM object_rows
		WHERE row_id >= ? AND row_id < ?
		ORDER BY row_id ASC
	`)
	if err != nil {
		return nil, fmt.Errorf("migrate: prepare object_rows prefix %q: %w", prefix, err)
	}
	defer stmt.Close()
	stmt.BindText(1, prefix)
	stmt.BindText(2, upper)

	var out []legacyObjectRow
	for stmt.Step() {
		if err := m.ctx.Err(); err != nil {
			return nil, err
		}
		seq, err := DecodeSeqBlob(stmt.ColumnRawBlob(14))
		if err != nil {
			return nil, fmt.Errorf("migrate: decode seq for %q: %w", stmt.ColumnText(0), err)
		}
		rawType := stmt.ColumnText(15)
		decoded, err := m.dec.Decode(rawType, readPayloadColumnBytes(stmt, rawType, 16))
		if err != nil {
			return nil, fmt.Errorf("migrate: decode payload for %q: %w", stmt.ColumnText(0), err)
		}
		out = append(out, legacyObjectRow{
			RowID:            stmt.ColumnText(0),
			ObjectKind:       stmt.ColumnText(1),
			ObjectID:         stmt.ColumnText(2),
			CurrentRevID:     stmt.ColumnText(3),
			Lifecycle:        stmt.ColumnText(4),
			Epistemic:        stmt.ColumnText(5),
			Authority:        stmt.ColumnText(6),
			PublicationState: stmt.ColumnText(7),
			SupportState:     colNullText(stmt, 8),
			RepositoryID:     colNullText(stmt, 9),
			WorktreeID:       colNullText(stmt, 10),
			TaskID:           colNullText(stmt, 11),
			WorkstreamID:     colNullText(stmt, 12),
			SessionID:        colNullText(stmt, 13),
			PayloadJSON:      decoded,
			Seq:              seq,
		})
	}
	if err := stmt.Err(); err != nil {
		return nil, fmt.Errorf("migrate: step object_rows prefix %q: %w", prefix, err)
	}
	return out, nil
}

func (m *migrator) queryExactRow(rowID string) (*legacyObjectRow, error) {
	if !m.useJournalFallback {
		return loadLegacyObjectRowExact(m.src, m.dec, rowID)
	}
	fb, hasFB := m.jData.fallbackRows[rowID]
	if !m.overlayObjectRows {
		if !hasFB {
			return nil, nil
		}
		return &fb, nil
	}
	sqlRow, err := loadLegacyObjectRowExact(m.src, m.dec, rowID)
	if err != nil {
		return nil, err
	}
	if hasFB && (sqlRow == nil || fb.Seq > sqlRow.Seq) {
		return &fb, nil
	}
	return sqlRow, nil
}

func loadLegacyObjectRowExact(
	conn *sqlite3.Conn,
	dec *LegacyPayloadDecoder,
	rowID string,
) (*legacyObjectRow, error) {
	stmt, _, err := conn.Prepare(`
		SELECT row_id, object_kind, object_id, current_revision_id,
		       lifecycle, epistemic, authority, publication_state, support_state,
		       repository_id, worktree_id, task_id, workstream_id, session_id,
		       source_event_seq, typeof(payload_json), payload_json
		FROM object_rows
		WHERE row_id = ?
	`)
	if err != nil {
		return nil, err
	}
	defer stmt.Close()
	stmt.BindText(1, rowID)
	if !stmt.Step() {
		return nil, stmt.Err()
	}
	seq, err := DecodeSeqBlob(stmt.ColumnRawBlob(14))
	if err != nil {
		return nil, err
	}
	rawType := stmt.ColumnText(15)
	decoded, err := dec.Decode(rawType, readPayloadColumnBytes(stmt, rawType, 16))
	if err != nil {
		return nil, err
	}
	return &legacyObjectRow{
		RowID:            stmt.ColumnText(0),
		ObjectKind:       stmt.ColumnText(1),
		ObjectID:         stmt.ColumnText(2),
		CurrentRevID:     stmt.ColumnText(3),
		Lifecycle:        stmt.ColumnText(4),
		Epistemic:        stmt.ColumnText(5),
		Authority:        stmt.ColumnText(6),
		PublicationState: stmt.ColumnText(7),
		SupportState:     colNullText(stmt, 8),
		RepositoryID:     colNullText(stmt, 9),
		WorktreeID:       colNullText(stmt, 10),
		TaskID:           colNullText(stmt, 11),
		WorkstreamID:     colNullText(stmt, 12),
		SessionID:        colNullText(stmt, 13),
		PayloadJSON:      decoded,
		Seq:              seq,
	}, nil
}

func (m *migrator) countPrefixRows(prefix string) (int, error) {
	if m.useJournalFallback && !m.overlayObjectRows {
		n := 0
		for rowID := range m.jData.fallbackRows {
			if strings.HasPrefix(rowID, prefix) {
				n++
			}
		}
		return n, nil
	}
	upper := prefixUpperBound(prefix)
	n, err := querySingleInt64(
		m.src,
		`SELECT COUNT(*) FROM object_rows WHERE row_id >= ? AND row_id < ?`,
		prefix, upper,
	)
	if err != nil || !m.overlayObjectRows {
		return int(n), err
	}
	for rowID := range m.jData.fallbackRows {
		if !strings.HasPrefix(rowID, prefix) {
			continue
		}
		exists, qErr := querySingleInt64(
			m.src, `SELECT EXISTS(SELECT 1 FROM object_rows WHERE row_id = ?)`, rowID,
		)
		if qErr != nil {
			return 0, qErr
		}
		if exists == 0 {
			n++
		}
	}
	return int(n), nil
}

func prefixUpperBound(prefix string) string {
	// Prefix ends with ':' (0x3A); replacing trailing ':' with ';' (0x3B) yields exact B-tree range.
	b := []byte(prefix)
	b[len(b)-1]++
	return string(b)
}

func (m *migrator) timesForSeq(seq, fallbackUS int64) (occUS, ingUS int64) {
	if t, ok := m.jData.seqTimes[seq]; ok {
		return t.OccurredAtUS, t.IngestedAtUS
	}
	return fallbackUS, fallbackUS
}

func (m *migrator) isRepoPurged(repoID *string) bool {
	return repoID != nil && *repoID != "" && m.purgedRepos[*repoID]
}

func (m *migrator) isWorktreePurged(wtID *string) bool {
	return wtID != nil && *wtID != "" && m.purgedWorktrees[*wtID]
}

func (m *migrator) isTaskPurged(taskID *string) bool {
	return taskID != nil && *taskID != "" && m.purgedTasks[*taskID]
}

func (m *migrator) isWorkstreamPurged(wsID *string) bool {
	return wsID != nil && *wsID != "" && m.purgedWorkstreams[*wsID]
}

func (m *migrator) isEpisodePurged(epID *string) bool {
	return epID != nil && *epID != "" && m.purgedEpisodes[*epID]
}

func (m *migrator) anyWorktreePurged(wtIDs []string) bool {
	for _, wid := range wtIDs {
		if wid != "" && m.purgedWorktrees[wid] {
			return true
		}
	}
	return false
}

func (m *migrator) isModelScopePurged(s model.Scope) bool {
	if s.RepositoryID != "" && m.purgedRepos[s.RepositoryID.String()] {
		return true
	}
	if s.WorktreeID != "" && m.purgedWorktrees[s.WorktreeID.String()] {
		return true
	}
	if s.TaskID != "" && m.purgedTasks[s.TaskID.String()] {
		return true
	}
	return false
}

func (m *migrator) proposalPayloadHasPurgedScope(p *model.RevisionProposal) bool {
	if p == nil {
		return false
	}
	switch p.Payload.Kind {
	case model.ProposalTargetAtom:
		if p.Payload.Atom != nil {
			if p.Payload.Atom.Draft != nil && m.isModelScopePurged(p.Payload.Atom.Draft.Scope) {
				return true
			}
			for i := range p.Payload.Atom.Drafts {
				if m.isModelScopePurged(p.Payload.Atom.Drafts[i].Scope) {
					return true
				}
			}
		}
	case model.ProposalTargetProcedure:
		if p.Payload.Procedure != nil && p.Payload.Procedure.Draft != nil &&
			m.isModelScopePurged(p.Payload.Procedure.Draft.Scope) {
			return true
		}
	case model.ProposalTargetCoreMembership:
		if p.Payload.CoreMembership != nil {
			if m.isModelScopePurged(p.Payload.CoreMembership.ScopeIdentity.AsScope()) {
				return true
			}
			if p.Payload.CoreMembership.AtomRevisionID != "" &&
				m.purgedRevs[p.Payload.CoreMembership.AtomRevisionID.String()] {
				return true
			}
		}
	}
	if p.Acceptance != nil && p.Acceptance.AuthorityBasis.Intent != nil {
		intent := p.Acceptance.AuthorityBasis.Intent
		if intent.DeprecatedAtomScope != nil && m.isModelScopePurged(*intent.DeprecatedAtomScope) {
			return true
		}
		if intent.DeprecatedProcedureScope != nil &&
			m.isModelScopePurged(*intent.DeprecatedProcedureScope) {
			return true
		}
	}
	return false
}

func (m *migrator) isPurgedOrDeletedRelationEndpoint(id string) bool {
	return m.deletedObjectIDs[id] || m.deletedRevs[id] ||
		m.purgedRepos[id] || m.purgedWorktrees[id] ||
		m.purgedTasks[id] || m.purgedWorkstreams[id] ||
		m.purgedEpisodes[id] || m.purgedObjectIDs[id] || m.purgedRevs[id]
}

func firstNonEmptyPtr(ptrs ...*string) *string {
	for _, p := range ptrs {
		if p != nil && *p != "" {
			return p
		}
	}
	return nil
}

func hasNonEmptyPtr(p *string) bool {
	return p != nil && *p != ""
}

// ============================================================================
// Step 1: Tombstones FIRST (object_deletions, scope_purges, suppression_hashes)
// ============================================================================

func (m *migrator) migrateTombstones() error {
	// 1a. object_deletions + suppression_hashes
	delRows, err := m.queryPrefixRows("projection:object_deletion:")
	if err != nil {
		return err
	}
	for _, r := range delRows {
		rawVal := unwrapValueOrRaw(r.PayloadJSON)
		var ev model.ObjectDeletionLedgerEvent
		if err := codec.UnmarshalStrict(rawVal, &ev); err != nil {
			return fmt.Errorf("migrate: parse object_deletion %q: %w", r.RowID, err)
		}
		targetKind := ev.Target.KindName()
		targetID := ev.Target.ObjectRef()
		gen := int64(ev.DeletionGeneration)
		if gen > m.maxObjDeletionGen {
			m.maxObjDeletionGen = gen
		}

		exactRevsJSON, err := codec.MarshalCanonical(ev.ExactRevisionIDs)
		if err != nil {
			return err
		}
		canonPayload, err := codec.MarshalCanonical(ev)
		if err != nil {
			return err
		}

		if err := execSQL(m.tx.Conn(), `
			INSERT INTO object_deletions (
				target_kind, target_id, phase, deletion_generation, purge_job_id, purge_job_audit_ref,
				semantic_kind_hash, canonical_payload_hash, scope_identity_hash, source_derivation_guard_hash,
				exact_revision_ids_json, recorded_at_us, updated_seq, payload_json
			) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
			ON CONFLICT(target_kind, target_id) DO UPDATE SET
				phase                        = excluded.phase,
				deletion_generation          = excluded.deletion_generation,
				purge_job_id                 = excluded.purge_job_id,
				purge_job_audit_ref          = excluded.purge_job_audit_ref,
				semantic_kind_hash           = excluded.semantic_kind_hash,
				canonical_payload_hash       = excluded.canonical_payload_hash,
				scope_identity_hash          = excluded.scope_identity_hash,
				source_derivation_guard_hash = excluded.source_derivation_guard_hash,
				exact_revision_ids_json      = excluded.exact_revision_ids_json,
				recorded_at_us               = excluded.recorded_at_us,
				updated_seq                  = excluded.updated_seq,
				payload_json                 = excluded.payload_json
		`, targetKind, targetID, string(ev.Phase), gen, ev.PurgeJobID.String(), ev.PurgeJobAuditRef,
			ev.SemanticKindHash, ev.CanonicalPayloadHash, ev.ScopeIdentityHash, ev.SourceDerivationGuardHash,
			string(exactRevsJSON), ev.RecordedAtUS, r.Seq, string(canonPayload)); err != nil {
			return fmt.Errorf("migrate: insert object_deletion %s/%s: %w", targetKind, targetID, err)
		}

		m.deletedTargets[targetKind+":"+targetID] = true
		m.deletedObjectIDs[targetID] = true
		for _, rev := range ev.ExactRevisionIDs {
			m.deletedRevs[rev.String()] = true
		}
		m.report.Counts.ObjectDeletions++

		for _, h := range ev.DefaultRetrievalSuppressionRefHashes {
			if err := execSQL(m.tx.Conn(), `
				INSERT INTO suppression_hashes (ref_hash, target_kind, target_id)
				VALUES (?, ?, ?)
				ON CONFLICT(ref_hash) DO NOTHING
			`, h, targetKind, targetID); err != nil {
				return fmt.Errorf("migrate: insert suppression_hash %s: %w", h, err)
			}
			if !m.suppressedHashes[h] {
				m.suppressedHashes[h] = true
				m.report.Counts.SuppressionHashes++
			}
		}
	}

	// 1b. scope_purges
	purgeRows, err := m.queryPrefixRows("projection:scope_purge:repository:")
	if err != nil {
		return err
	}
	for _, r := range purgeRows {
		rawVal := unwrapValueOrRaw(r.PayloadJSON)
		var sp struct {
			SchemaVersion uint16 `json:"schema_version"`
			Target        struct {
				Kind               string `json:"kind"`
				RepositoryID       string `json:"repository_id"`
				RepositoryRevision int64  `json:"repository_revision"`
			} `json:"target"`
			ConfirmationFrontier int64   `json:"confirmation_frontier"`
			DeletionGeneration   int64   `json:"deletion_generation"`
			Stage                string  `json:"stage"`
			NextOrdinal          int64   `json:"next_ordinal"`
			PurgeJobID           string  `json:"purge_job_id"`
			RecordedAtUS         int64   `json:"recorded_at_us"`
			TerminalAuditRef     *string `json:"terminal_audit_ref"`
		}
		if err := json.Unmarshal(rawVal, &sp); err != nil {
			return fmt.Errorf("migrate: parse scope_purge %q: %w", r.RowID, err)
		}
		if sp.Target.RepositoryID == "" {
			return fmt.Errorf("%w: scope_purge missing repository_id in %q", ErrCorruptPayload, r.RowID)
		}
		if sp.DeletionGeneration > m.maxScopePurgeGen {
			m.maxScopePurgeGen = sp.DeletionGeneration
		}
		if err := execSQL(m.tx.Conn(), `
			INSERT INTO scope_purges (
				repository_id, repository_revision, stage, confirmation_frontier,
				deletion_generation, next_ordinal, purge_job_id, terminal_audit_ref,
				recorded_at_us, updated_seq, payload_json
			) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
			ON CONFLICT(repository_id) DO UPDATE SET
				repository_revision   = excluded.repository_revision,
				stage                 = excluded.stage,
				confirmation_frontier = excluded.confirmation_frontier,
				deletion_generation   = excluded.deletion_generation,
				next_ordinal          = excluded.next_ordinal,
				purge_job_id          = excluded.purge_job_id,
				terminal_audit_ref    = excluded.terminal_audit_ref,
				recorded_at_us        = excluded.recorded_at_us,
				updated_seq           = excluded.updated_seq,
				payload_json          = excluded.payload_json
		`, sp.Target.RepositoryID, sp.Target.RepositoryRevision, sp.Stage, sp.ConfirmationFrontier,
			sp.DeletionGeneration, sp.NextOrdinal, sp.PurgeJobID, sp.TerminalAuditRef,
			sp.RecordedAtUS, r.Seq, string(rawVal)); err != nil {
			return fmt.Errorf("migrate: insert scope_purge %s: %w", sp.Target.RepositoryID, err)
		}
		m.purgedRepos[sp.Target.RepositoryID] = true
		m.report.Counts.ScopePurges++
	}
	return nil
}

// ============================================================================
// Step 2: Active Repos, Worktrees, Tasks, Workstreams, Sessions/Catalog
// ============================================================================

func (m *migrator) migrateWorkspaceAndCatalog() error {
	// 2a. Repositories
	repoRows, err := m.queryPrefixRows("object:work:repository:")
	if err != nil {
		return err
	}
	for _, r := range repoRows {
		rawVal := unwrapValueOrRaw(r.PayloadJSON)
		var repo struct {
			RepositoryID        string  `json:"repository_id"`
			RepositoryRevision  int64   `json:"repository_revision"`
			PredecessorRevision *int64  `json:"predecessor_revision"`
			DerivedFrom         *string `json:"derived_from"`
			ObjectFormat        *string `json:"object_format"`
			CommonDirFilesystem *struct {
				Device uint64 `json:"device"`
				Inode  uint64 `json:"inode"`
			} `json:"common_dir_filesystem"`
			CurrentPath     string `json:"current_path"`
			UserDisabled    bool   `json:"user_disabled"`
			CapabilityState *struct {
				TrustRevoked            bool    `json:"trust_revoked"`
				RevalidatedInventoryRef *string `json:"revalidated_inventory_ref"`
			} `json:"capability_state"`
			RecordedAtUS int64 `json:"recorded_at_us"`
		}
		if err := json.Unmarshal(rawVal, &repo); err != nil {
			return fmt.Errorf("migrate: parse repository %q: %w", r.RowID, err)
		}
		if m.purgedRepos[repo.RepositoryID] {
			m.report.Counts.FilteredPurgedRepoRows++
			continue
		}
		objFmt := "sha1"
		if repo.ObjectFormat != nil && *repo.ObjectFormat != "" {
			objFmt = *repo.ObjectFormat
		}
		var dev, ino int64
		if repo.CommonDirFilesystem != nil {
			dev = int64(repo.CommonDirFilesystem.Device)
			ino = int64(repo.CommonDirFilesystem.Inode)
		}
		var trustRevoked bool
		var revalInv *string
		if repo.CapabilityState != nil {
			trustRevoked = repo.CapabilityState.TrustRevoked
			revalInv = repo.CapabilityState.RevalidatedInventoryRef
		}
		if err := m.tx.UpsertRepository(store.Repository{
			RepositoryID:           repo.RepositoryID,
			RepositoryRevision:     repo.RepositoryRevision,
			PredecessorRevision:    repo.PredecessorRevision,
			DerivedFrom:            repo.DerivedFrom,
			ObjectFormat:           objFmt,
			CommonDirDev:           dev,
			CommonDirIno:           ino,
			CurrentPath:            repo.CurrentPath,
			UserDisabled:           repo.UserDisabled,
			TrustRevoked:           trustRevoked,
			RevalidatedInventoryID: revalInv,
			RecordedAtUS:           repo.RecordedAtUS,
			UpdatedSeq:             r.Seq,
			PayloadJSON:            string(rawVal),
		}); err != nil {
			return fmt.Errorf("migrate: upsert repository %s: %w", repo.RepositoryID, err)
		}
		m.liveEntityIDs[repo.RepositoryID] = true
		m.report.Counts.Repositories++
	}

	// 2b. Worktrees (combine object_rows + historical journal revisions, highest rev gets is_current=1)
	wtRows, err := m.queryPrefixRows("object:work:worktree:")
	if err != nil {
		return err
	}
	type wtRec struct {
		wt  store.Worktree
		seq int64
	}
	wtByIDRev := make(map[string]wtRec)
	addWT := func(r legacyObjectRow) error {
		rawVal := unwrapValueOrRaw(r.PayloadJSON)
		var wt struct {
			WorktreeID       string  `json:"worktree_instance_id"`
			WorktreeRevision int64   `json:"worktree_revision"`
			RepositoryID     string  `json:"repository_instance_id"`
			Kind             string  `json:"kind"`
			Lifecycle        string  `json:"lifecycle"`
			CurrentPath      *string `json:"current_path"`
			CurrentSnapshot  *string `json:"current_snapshot_id"`
			RecreatedFrom    *string `json:"recreated_from_worktree_instance_id"`
			RecordedAtUS     int64   `json:"recorded_at_us"`
		}
		if err := json.Unmarshal(rawVal, &wt); err != nil {
			return fmt.Errorf("migrate: parse worktree %q: %w", r.RowID, err)
		}
		if wt.WorktreeID == "" {
			return nil
		}
		if m.purgedRepos[wt.RepositoryID] || m.isRepoPurged(r.RepositoryID) {
			m.purgedWorktrees[wt.WorktreeID] = true
			m.purgedRevs[fmt.Sprintf("%s@%d", wt.WorktreeID, wt.WorktreeRevision)] = true
			m.report.Counts.FilteredPurgedRepoRows++
			return nil
		}
		m.worktreeRepoMap[wt.WorktreeID] = wt.RepositoryID
		key := fmt.Sprintf("%s@%d", wt.WorktreeID, wt.WorktreeRevision)
		wtByIDRev[key] = wtRec{
			wt: store.Worktree{
				WorktreeID:              wt.WorktreeID,
				WorktreeRevision:        wt.WorktreeRevision,
				RepositoryID:            wt.RepositoryID,
				Kind:                    wt.Kind,
				Lifecycle:               wt.Lifecycle,
				CurrentPath:             wt.CurrentPath,
				CurrentSnapshotID:       wt.CurrentSnapshot,
				RecreatedFromWorktreeID: wt.RecreatedFrom,
				RecordedAtUS:            wt.RecordedAtUS,
				UpdatedSeq:              r.Seq,
				PayloadJSON:             string(rawVal),
			},
			seq: r.Seq,
		}
		return nil
	}
	for _, r := range m.jData.historicalWTs {
		if err := addWT(r); err != nil {
			return err
		}
	}
	for _, r := range wtRows {
		if err := addWT(r); err != nil {
			return err
		}
	}
	wtList := make([]wtRec, 0, len(wtByIDRev))
	for _, rec := range wtByIDRev {
		wtList = append(wtList, rec)
	}
	sort.Slice(wtList, func(i, j int) bool {
		if wtList[i].wt.WorktreeID != wtList[j].wt.WorktreeID {
			return wtList[i].wt.WorktreeID < wtList[j].wt.WorktreeID
		}
		return wtList[i].wt.WorktreeRevision < wtList[j].wt.WorktreeRevision
	})
	for i, rec := range wtList {
		rec.wt.IsCurrent = i == len(wtList)-1 || wtList[i+1].wt.WorktreeID != rec.wt.WorktreeID
		if err := m.tx.UpsertWorktree(rec.wt); err != nil {
			return fmt.Errorf("migrate: upsert worktree %s: %w", rec.wt.WorktreeID, err)
		}
		m.liveEntityIDs[fmt.Sprintf("%s@%d", rec.wt.WorktreeID, rec.wt.WorktreeRevision)] = true
		if rec.wt.IsCurrent {
			m.liveEntityIDs[rec.wt.WorktreeID] = true
			m.report.Counts.Worktrees++
		}
	}

	// 2c. Worktree Snapshots
	snapRows, err := m.queryPrefixRows("object:work:worktree_snapshot:")
	if err != nil {
		return err
	}
	for _, r := range snapRows {
		rawVal := unwrapValueOrRaw(r.PayloadJSON)
		var snap struct {
			SnapshotID    string  `json:"worktree_snapshot_id"`
			WorktreeID    string  `json:"worktree_instance_id"`
			BranchRef     *string `json:"branch_ref"`
			HeadOID       *string `json:"head_oid"`
			CaptureStatus string  `json:"capture_status"`
			CapturedAtUS  int64   `json:"captured_at_us"`
		}
		if err := json.Unmarshal(rawVal, &snap); err != nil {
			return fmt.Errorf("migrate: parse worktree_snapshot %q: %w", r.RowID, err)
		}
		repoID := ""
		if r.RepositoryID != nil {
			repoID = *r.RepositoryID
		}
		if repoID == "" {
			repoID = m.worktreeRepoMap[snap.WorktreeID]
		}
		if m.purgedRepos[repoID] || m.purgedWorktrees[snap.WorktreeID] || m.isWorktreePurged(r.WorktreeID) {
			if m.purgedRepos[repoID] && snap.WorktreeID != "" {
				m.purgedWorktrees[snap.WorktreeID] = true
			}
			m.report.Counts.FilteredPurgedRepoRows++
			continue
		}
		if err := m.tx.UpsertWorktreeSnapshot(store.WorktreeSnapshot{
			WorktreeSnapshotID: snap.SnapshotID,
			WorktreeID:         snap.WorktreeID,
			RepositoryID:       repoID,
			BranchRef:          snap.BranchRef,
			HeadOID:            snap.HeadOID,
			CaptureStatus:      snap.CaptureStatus,
			RecordedAtUS:       snap.CapturedAtUS,
			UpdatedSeq:         r.Seq,
			PayloadJSON:        string(rawVal),
		}); err != nil {
			return fmt.Errorf("migrate: upsert worktree_snapshot %s: %w", snap.SnapshotID, err)
		}
		m.liveEntityIDs[snap.SnapshotID] = true
		m.report.Counts.WorktreeSnapshots++
	}

	// 2d. Worktree Transitions
	trRows, err := m.queryPrefixRows("object:work:worktree_transition:")
	if err != nil {
		return err
	}
	type trRec struct {
		tr store.WorktreeTransition
	}
	trByKey := make(map[string]trRec)
	addTR := func(r legacyObjectRow) error {
		rawVal := unwrapValueOrRaw(r.PayloadJSON)
		var tr struct {
			ID                string  `json:"worktree_transition_id"`
			Revision          int64   `json:"transition_revision"`
			FromWorktreeID    string  `json:"from_worktree_instance_id"`
			ToWorktreeID      string  `json:"to_worktree_instance_id"`
			FromSnapshotID    *string `json:"from_snapshot_id"`
			ToSnapshotID      *string `json:"to_snapshot_id"`
			Kind              string  `json:"kind"`
			LineageAssessment string  `json:"lineage_assessment"`
			SourceWatermark   int64   `json:"source_watermark"`
			Actionable        bool    `json:"actionable"`
		}
		if err := json.Unmarshal(rawVal, &tr); err != nil {
			return fmt.Errorf("migrate: parse worktree_transition %q: %w", r.RowID, err)
		}
		if tr.ID == "" {
			return nil
		}
		if tr.Revision == 0 {
			tr.Revision = 1
		}
		if m.isRepoPurged(r.RepositoryID) || m.purgedWorktrees[tr.FromWorktreeID] || m.purgedWorktrees[tr.ToWorktreeID] {
			m.purgedRevs[fmt.Sprintf("%s@%d", tr.ID, tr.Revision)] = true
			m.report.Counts.FilteredPurgedRepoRows++
			return nil
		}
		key := fmt.Sprintf("%s@%d", tr.ID, tr.Revision)
		trByKey[key] = trRec{
			tr: store.WorktreeTransition{
				WorktreeTransitionID: tr.ID,
				TransitionRevision:   tr.Revision,
				FromWorktreeID:       tr.FromWorktreeID,
				ToWorktreeID:         tr.ToWorktreeID,
				FromSnapshotID:       tr.FromSnapshotID,
				ToSnapshotID:         tr.ToSnapshotID,
				Kind:                 tr.Kind,
				LineageAssessment:    tr.LineageAssessment,
				SourceWatermark:      tr.SourceWatermark,
				Actionable:           tr.Actionable,
				UpdatedSeq:           r.Seq,
				PayloadJSON:          string(rawVal),
			},
		}
		return nil
	}
	for _, r := range m.jData.historicalWTTrans {
		if err := addTR(r); err != nil {
			return err
		}
	}
	for _, r := range trRows {
		if err := addTR(r); err != nil {
			return err
		}
	}
	trList := make([]trRec, 0, len(trByKey))
	for _, rec := range trByKey {
		trList = append(trList, rec)
	}
	sort.Slice(trList, func(i, j int) bool {
		if trList[i].tr.WorktreeTransitionID != trList[j].tr.WorktreeTransitionID {
			return trList[i].tr.WorktreeTransitionID < trList[j].tr.WorktreeTransitionID
		}
		return trList[i].tr.TransitionRevision < trList[j].tr.TransitionRevision
	})
	for i, rec := range trList {
		rec.tr.IsCurrent = i == len(trList)-1 || trList[i+1].tr.WorktreeTransitionID != rec.tr.WorktreeTransitionID
		if err := m.tx.UpsertWorktreeTransition(rec.tr); err != nil {
			return fmt.Errorf("migrate: upsert worktree_transition %s: %w", rec.tr.WorktreeTransitionID, err)
		}
		m.liveEntityIDs[fmt.Sprintf("%s@%d", rec.tr.WorktreeTransitionID, rec.tr.TransitionRevision)] = true
		if rec.tr.IsCurrent {
			m.liveEntityIDs[rec.tr.WorktreeTransitionID] = true
			m.report.Counts.WorktreeTransitions++
		}
	}

	// 2e. Capability Inventories
	invRows, err := m.queryPrefixRows("object:evidence:capability_inventory:")
	if err != nil {
		return err
	}
	for _, r := range invRows {
		rawVal := unwrapValueOrRaw(r.PayloadJSON)
		var inv struct {
			JobID        string `json:"job_id"`
			RepositoryID string `json:"repository_id"`
			WorktreeID   string `json:"worktree_id"`
			Cwd          string `json:"cwd"`
			Context      *struct {
				RepositoryID string `json:"repository_id"`
				WorktreeID   string `json:"worktree_id"`
				Cwd          string `json:"cwd"`
			} `json:"context"`
			RepositoryRevision int64  `json:"repository_revision"`
			SnapshotCasRef     string `json:"snapshot_cas_ref"`
			RecordedAtUS       int64  `json:"recorded_at_us"`
		}
		if err := json.Unmarshal(rawVal, &inv); err != nil {
			return fmt.Errorf("migrate: parse capability_inventory %q: %w", r.RowID, err)
		}
		if inv.Context != nil {
			if inv.RepositoryID == "" {
				inv.RepositoryID = inv.Context.RepositoryID
			}
			if inv.WorktreeID == "" {
				inv.WorktreeID = inv.Context.WorktreeID
			}
			if inv.Cwd == "" {
				inv.Cwd = inv.Context.Cwd
			}
		}
		if m.purgedRepos[inv.RepositoryID] || m.isRepoPurged(r.RepositoryID) ||
			m.purgedWorktrees[inv.WorktreeID] || m.isWorktreePurged(r.WorktreeID) {
			if (m.purgedRepos[inv.RepositoryID] || m.isRepoPurged(r.RepositoryID)) && inv.WorktreeID != "" {
				m.purgedWorktrees[inv.WorktreeID] = true
			}
			m.report.Counts.FilteredPurgedRepoRows++
			continue
		}
		if err := m.tx.UpsertCapabilityInventory(store.CapabilityInventory{
			JobID:              inv.JobID,
			RepositoryID:       inv.RepositoryID,
			WorktreeID:         inv.WorktreeID,
			Cwd:                inv.Cwd,
			RepositoryRevision: inv.RepositoryRevision,
			SnapshotCasRef:     inv.SnapshotCasRef,
			RecordedAtUS:       inv.RecordedAtUS,
			UpdatedSeq:         r.Seq,
			PayloadJSON:        string(rawVal),
		}); err != nil {
			return fmt.Errorf("migrate: upsert capability_inventory %s: %w", inv.JobID, err)
		}
		m.report.Counts.CapabilityInventories++
	}

	// 2f. Tasks & 2g. Workstreams (object_rows + historical journal revisions)
	// Resolve purgedTasks closure across tasks, workstreams, and work_bindings before upserting.
	taskRows, err := m.queryPrefixRows("object:work:task:")
	if err != nil {
		return err
	}
	type taskScopeMembership struct {
		RepositoryInstanceID *string  `json:"repository_instance_id"`
		RepositoryID         *string  `json:"repository_id"`
		WorktreeInstanceIDs  []string `json:"worktree_instance_ids"`
		WorktreeID           *string  `json:"worktree_id"`
		WorktreeInstanceID   *string  `json:"worktree_instance_id"`
	}
	isTaskScopeMembershipPurged := func(sm taskScopeMembership) bool {
		repoID := firstNonEmptyPtr(sm.RepositoryInstanceID, sm.RepositoryID)
		if m.isRepoPurged(repoID) {
			return true
		}
		if hasNonEmptyPtr(repoID) {
			return false
		}
		wtCount := 0
		for _, wid := range sm.WorktreeInstanceIDs {
			if wid == "" {
				continue
			}
			wtCount++
			if !m.purgedWorktrees[wid] {
				return false
			}
		}
		for _, wptr := range []*string{sm.WorktreeID, sm.WorktreeInstanceID} {
			if !hasNonEmptyPtr(wptr) {
				continue
			}
			wtCount++
			if !m.purgedWorktrees[*wptr] {
				return false
			}
		}
		return wtCount > 0
	}
	taskByRev := make(map[string]store.Task)
	purgedTaskCandidates := make(map[string]bool)
	taskHasLiveScope := make(map[string]bool)
	addTask := func(r legacyObjectRow) error {
		rawVal := unwrapValueOrRaw(r.PayloadJSON)
		var tk struct {
			TaskID           string                `json:"task_id"`
			RevisionID       string                `json:"revision_id"`
			Lifecycle        string                `json:"lifecycle"`
			CanonicalGoal    string                `json:"canonical_goal"`
			CreatedAtUS      int64                 `json:"created_at_us"`
			ScopeMemberships []taskScopeMembership `json:"scope_memberships"`
		}
		if err := json.Unmarshal(rawVal, &tk); err != nil {
			return fmt.Errorf("migrate: parse task %q: %w", r.RowID, err)
		}
		if tk.RevisionID == "" || tk.TaskID == "" {
			return nil
		}
		revPurged := m.isRepoPurged(r.RepositoryID) || m.isWorktreePurged(r.WorktreeID)
		if !revPurged && len(tk.ScopeMemberships) > 0 {
			allPurged := true
			for _, sm := range tk.ScopeMemberships {
				if !isTaskScopeMembershipPurged(sm) {
					allPurged = false
					break
				}
			}
			revPurged = allPurged
		}
		if revPurged {
			if !m.purgedRevs[tk.RevisionID] {
				m.report.Counts.FilteredPurgedRepoRows++
			}
			m.purgedRevs[tk.RevisionID] = true
			purgedTaskCandidates[tk.TaskID] = true
			return nil
		}
		if len(tk.ScopeMemberships) > 0 || hasNonEmptyPtr(r.RepositoryID) || hasNonEmptyPtr(r.WorktreeID) {
			taskHasLiveScope[tk.TaskID] = true
		}
		occ, ing := m.timesForSeq(r.Seq, tk.CreatedAtUS)
		taskByRev[tk.RevisionID] = store.Task{
			RevisionID:    tk.RevisionID,
			TaskID:        tk.TaskID,
			Lifecycle:     tk.Lifecycle,
			CanonicalGoal: tk.CanonicalGoal,
			CreatedAtUS:   tk.CreatedAtUS,
			OccurredAtUS:  occ,
			IngestedAtUS:  ing,
			UpdatedSeq:    r.Seq,
			PayloadJSON:   string(rawVal),
		}
		return nil
	}
	for _, r := range m.jData.historicalTasks {
		if err := addTask(r); err != nil {
			return err
		}
	}
	for _, r := range taskRows {
		if err := addTask(r); err != nil {
			return err
		}
	}
	liveTaskIDs := make(map[string]bool, len(taskByRev))
	for _, tk := range taskByRev {
		liveTaskIDs[tk.TaskID] = true
	}
	for tid := range purgedTaskCandidates {
		if !liveTaskIDs[tid] {
			m.purgedTasks[tid] = true
		}
	}

	wsRows, err := m.queryPrefixRows("object:work:workstream:")
	if err != nil {
		return err
	}
	wsByRev := make(map[string]store.Workstream)
	purgedWSCandidates := make(map[string]bool)
	purgedRefTasks := make(map[string]bool)
	liveRefTasks := make(map[string]bool)
	addWS := func(r legacyObjectRow) error {
		rawVal := unwrapValueOrRaw(r.PayloadJSON)
		var ws struct {
			WorkstreamID        string   `json:"workstream_id"`
			RevisionID          string   `json:"revision_id"`
			TaskID              string   `json:"task_id"`
			RepositoryID        *string  `json:"repository_instance_id"`
			ActiveWorktreeID    *string  `json:"active_worktree_instance_id"`
			WorktreeInstanceIDs []string `json:"worktree_instance_ids"`
			Status              string   `json:"status"`
		}
		if err := json.Unmarshal(rawVal, &ws); err != nil {
			return fmt.Errorf("migrate: parse workstream %q: %w", r.RowID, err)
		}
		if ws.RevisionID == "" || ws.WorkstreamID == "" {
			return nil
		}
		if ws.TaskID == "" && r.TaskID != nil {
			ws.TaskID = *r.TaskID
		}
		if ws.RepositoryID == nil {
			ws.RepositoryID = r.RepositoryID
		}
		if ws.ActiveWorktreeID == nil {
			ws.ActiveWorktreeID = r.WorktreeID
		}
		if m.isRepoPurged(ws.RepositoryID) || m.isRepoPurged(r.RepositoryID) ||
			m.isWorktreePurged(ws.ActiveWorktreeID) || m.isWorktreePurged(r.WorktreeID) ||
			m.anyWorktreePurged(ws.WorktreeInstanceIDs) || m.purgedTasks[ws.TaskID] {
			if !m.purgedRevs[ws.RevisionID] {
				m.report.Counts.FilteredPurgedRepoRows++
			}
			m.purgedRevs[ws.RevisionID] = true
			purgedWSCandidates[ws.WorkstreamID] = true
			if ws.TaskID != "" {
				purgedRefTasks[ws.TaskID] = true
			}
			return nil
		}
		if ws.TaskID != "" {
			liveRefTasks[ws.TaskID] = true
		}
		wsByRev[ws.RevisionID] = store.Workstream{
			RevisionID:   ws.RevisionID,
			WorkstreamID: ws.WorkstreamID,
			TaskID:       ws.TaskID,
			RepositoryID: ws.RepositoryID,
			WorktreeID:   ws.ActiveWorktreeID,
			Status:       ws.Status,
			UpdatedSeq:   r.Seq,
			PayloadJSON:  string(rawVal),
		}
		return nil
	}
	for _, r := range m.jData.historicalStreams {
		if err := addWS(r); err != nil {
			return err
		}
	}
	for _, r := range wsRows {
		if err := addWS(r); err != nil {
			return err
		}
	}
	liveWSIDs := make(map[string]bool, len(wsByRev))
	for _, ws := range wsByRev {
		liveWSIDs[ws.WorkstreamID] = true
	}
	for wsID := range purgedWSCandidates {
		if !liveWSIDs[wsID] {
			m.purgedWorkstreams[wsID] = true
		}
	}

	// Pre-scan work_bindings (reused in migrateWorkAuxTables) so tasks whose only
	// references in workstreams/work_bindings belong solely to purged repos/worktrees
	// are marked purged before upserting tasks or migrating Step 3+.
	wbRows, err := m.queryPrefixRows("object:work:work_binding:")
	if err != nil {
		return err
	}
	m.cachedWBRows = wbRows
	for _, r := range wbRows {
		rawVal := unwrapValueOrRaw(r.PayloadJSON)
		var wb struct {
			PrimaryBinding *struct {
				TaskID       *string `json:"task_id"`
				WorkstreamID *string `json:"workstream_id"`
			} `json:"primary_binding"`
		}
		if err := json.Unmarshal(rawVal, &wb); err != nil {
			continue
		}
		var pbTask, pbWS *string
		if wb.PrimaryBinding != nil {
			pbTask = wb.PrimaryBinding.TaskID
			pbWS = wb.PrimaryBinding.WorkstreamID
		}
		taskID := firstNonEmptyPtr(pbTask, r.TaskID)
		wsID := firstNonEmptyPtr(pbWS, r.WorkstreamID)
		if taskID == nil {
			continue
		}
		if m.isRepoPurged(r.RepositoryID) || m.isWorktreePurged(r.WorktreeID) ||
			m.isWorkstreamPurged(wsID) {
			purgedRefTasks[*taskID] = true
		} else if hasNonEmptyPtr(r.RepositoryID) || hasNonEmptyPtr(r.WorktreeID) ||
			(wsID != nil && liveWSIDs[*wsID]) {
			liveRefTasks[*taskID] = true
		}
	}
	for tid := range purgedRefTasks {
		if !taskHasLiveScope[tid] && !liveRefTasks[tid] {
			m.purgedTasks[tid] = true
		}
	}
	for revID, tk := range taskByRev {
		if m.purgedTasks[tk.TaskID] {
			delete(taskByRev, revID)
			m.purgedRevs[revID] = true
			m.report.Counts.FilteredPurgedRepoRows++
		}
	}
	for revID, ws := range wsByRev {
		if m.purgedTasks[ws.TaskID] {
			delete(wsByRev, revID)
			m.purgedRevs[revID] = true
			purgedWSCandidates[ws.WorkstreamID] = true
			m.report.Counts.FilteredPurgedRepoRows++
		}
	}
	clear(liveWSIDs)
	for _, ws := range wsByRev {
		liveWSIDs[ws.WorkstreamID] = true
	}
	for wsID := range purgedWSCandidates {
		if !liveWSIDs[wsID] {
			m.purgedWorkstreams[wsID] = true
		}
	}

	taskList := make([]store.Task, 0, len(taskByRev))
	for _, tk := range taskByRev {
		taskList = append(taskList, tk)
	}
	sort.Slice(taskList, func(i, j int) bool {
		if taskList[i].TaskID != taskList[j].TaskID {
			return taskList[i].TaskID < taskList[j].TaskID
		}
		if taskList[i].UpdatedSeq != taskList[j].UpdatedSeq {
			return taskList[i].UpdatedSeq < taskList[j].UpdatedSeq
		}
		return taskList[i].RevisionID < taskList[j].RevisionID
	})
	for i, tk := range taskList {
		tk.IsCurrent = i == len(taskList)-1 || taskList[i+1].TaskID != tk.TaskID
		if err := m.tx.UpsertTask(tk); err != nil {
			return fmt.Errorf("migrate: upsert task %s: %w", tk.RevisionID, err)
		}
		m.searchInputs.tasks = append(m.searchInputs.tasks, tk)
		m.liveEntityIDs[tk.RevisionID] = true
		if tk.IsCurrent {
			m.liveEntityIDs[tk.TaskID] = true
			m.report.Counts.Tasks++
		}
	}

	wsList := make([]store.Workstream, 0, len(wsByRev))
	for _, ws := range wsByRev {
		wsList = append(wsList, ws)
	}
	sort.Slice(wsList, func(i, j int) bool {
		if wsList[i].WorkstreamID != wsList[j].WorkstreamID {
			return wsList[i].WorkstreamID < wsList[j].WorkstreamID
		}
		if wsList[i].UpdatedSeq != wsList[j].UpdatedSeq {
			return wsList[i].UpdatedSeq < wsList[j].UpdatedSeq
		}
		return wsList[i].RevisionID < wsList[j].RevisionID
	})
	for i, ws := range wsList {
		ws.IsCurrent = i == len(wsList)-1 || wsList[i+1].WorkstreamID != ws.WorkstreamID
		if err := m.tx.UpsertWorkstream(ws); err != nil {
			return fmt.Errorf("migrate: upsert workstream %s: %w", ws.RevisionID, err)
		}
		m.searchInputs.workstreams = append(m.searchInputs.workstreams, ws)
		m.liveEntityIDs[ws.RevisionID] = true
		if ws.IsCurrent {
			m.liveEntityIDs[ws.WorkstreamID] = true
			m.report.Counts.Workstreams++
		}
	}

	// 2h. Sessions / Source Catalog (`runtime:session_import:*` is bare SessionImportCurrent JSON)
	sessRows, err := m.queryPrefixRows("runtime:session_import:")
	if err != nil {
		return err
	}
	for _, r := range sessRows {
		rawVal := unwrapValueOrRaw(r.PayloadJSON)
		var sc struct {
			SessionID        string  `json:"session_id"`
			SourceInstanceID *string `json:"source_instance_id"`
			Revision         int64   `json:"revision"`
			AccessDecision   *string `json:"access_decision"`
			BodyState        string  `json:"body_state"`
			SourceEventSeq   int64   `json:"source_event_seq"`
			Metadata         struct {
				SourcePath              string  `json:"source_path"`
				SourceFormat            string  `json:"source_format"`
				StartedAtUS             *int64  `json:"started_at_us"`
				EndedAtUS               *int64  `json:"ended_at_us"`
				Host                    *string `json:"host"`
				ModelProfile            *string `json:"model_profile"`
				Title                   *string `json:"title"`
				IsSubagent              bool    `json:"is_subagent"`
				SourceMissing           bool    `json:"source_missing"`
				WorkspaceHint           *string `json:"workspace_hint"`
				WorkspaceResolutionKind string  `json:"workspace_resolution_kind"`
				ResolvedRepoID          *string `json:"resolved_repository_instance_id"`
				ResolvedWTID            *string `json:"resolved_worktree_instance_id"`
				ProspectiveOrigin       *struct {
					Closed bool `json:"closed"`
				} `json:"prospective_origin"`
				FileSize          int64  `json:"file_size"`
				FileMtimeUS       int64  `json:"file_mtime_us"`
				SourceFingerprint string `json:"source_fingerprint"`
				SourceRevision    string `json:"source_revision"`
				MetadataState     string `json:"metadata_state"`
			} `json:"metadata"`
		}
		if err := json.Unmarshal(rawVal, &sc); err != nil {
			return fmt.Errorf("migrate: parse session_import %q: %w", r.RowID, err)
		}
		if m.isRepoPurged(sc.Metadata.ResolvedRepoID) || m.isRepoPurged(r.RepositoryID) ||
			m.isWorktreePurged(sc.Metadata.ResolvedWTID) || m.isWorktreePurged(r.WorktreeID) {
			m.report.Counts.FilteredPurgedRepoRows++
			continue
		}
		sourceKey := sc.SessionID
		if sc.SourceInstanceID != nil && *sc.SourceInstanceID != "" {
			sourceKey = *sc.SourceInstanceID
		}
		var prospClosed *bool
		if sc.Metadata.ProspectiveOrigin != nil {
			c := sc.Metadata.ProspectiveOrigin.Closed
			prospClosed = &c
		}
		seq := r.Seq
		if sc.SourceEventSeq > 0 {
			seq = sc.SourceEventSeq
		}
		updatedAt := store.ComputeSessionUpdatedAtUS(sc.Metadata.StartedAtUS, sc.Metadata.EndedAtUS, sc.Metadata.FileMtimeUS)
		if err := m.tx.UpsertSession(store.Session{
			SourceKey:               sourceKey,
			SessionID:               sc.SessionID,
			SourceInstanceID:        sc.SourceInstanceID,
			Revision:                sc.Revision,
			SourcePath:              sc.Metadata.SourcePath,
			SourceFormat:            sc.Metadata.SourceFormat,
			SourceRevision:          sc.Metadata.SourceRevision,
			SourceFingerprint:       sc.Metadata.SourceFingerprint,
			Host:                    sc.Metadata.Host,
			ModelProfile:            sc.Metadata.ModelProfile,
			Title:                   sc.Metadata.Title,
			IsSubagent:              sc.Metadata.IsSubagent,
			SourceMissing:           sc.Metadata.SourceMissing,
			MetadataState:           sc.Metadata.MetadataState,
			BodyState:               sc.BodyState,
			AccessDecision:          sc.AccessDecision,
			WorkspaceResolutionKind: sc.Metadata.WorkspaceResolutionKind,
			WorkspaceHint:           sc.Metadata.WorkspaceHint,
			ResolvedRepositoryID:    sc.Metadata.ResolvedRepoID,
			ResolvedWorktreeID:      sc.Metadata.ResolvedWTID,
			ProspectiveOriginClosed: prospClosed,
			FileSize:                sc.Metadata.FileSize,
			FileMtimeUS:             sc.Metadata.FileMtimeUS,
			StartedAtUS:             sc.Metadata.StartedAtUS,
			EndedAtUS:               sc.Metadata.EndedAtUS,
			UpdatedAtUS:             updatedAt,
			UpdatedSeq:              seq,
			MetadataJSON:            string(rawVal),
		}); err != nil {
			return fmt.Errorf("migrate: upsert session %s: %w", sourceKey, err)
		}
		m.report.Counts.Sessions++
	}

	// 2i. Source Watermarks (`runtime:watermark:source:*`)
	wmRows, err := m.queryPrefixRows("runtime:watermark:source:")
	if err != nil {
		return err
	}
	for _, r := range wmRows {
		rawVal := unwrapValueOrRaw(r.PayloadJSON)
		var wm struct {
			SourceInstanceID      string  `json:"source_instance_id"`
			SourceRevision        string  `json:"source_revision"`
			SourceSequence        int64   `json:"source_sequence"`
			ConfirmedPrefixDigest *string `json:"confirmed_prefix_digest"`
			EarlierPrefix         *struct {
				FenceByte    int64   `json:"fence_byte"`
				ThroughByte  int64   `json:"through_byte"`
				PrefixDigest *string `json:"prefix_digest"`
			} `json:"earlier_prefix"`
		}
		if err := json.Unmarshal(rawVal, &wm); err != nil {
			return fmt.Errorf("migrate: parse source_watermark %q: %w", r.RowID, err)
		}
		if wm.SourceInstanceID == "" || wm.SourceRevision == "" {
			continue
		}
		var ef, et *int64
		var ed *string
		if wm.EarlierPrefix != nil {
			f, t := wm.EarlierPrefix.FenceByte, wm.EarlierPrefix.ThroughByte
			ef, et, ed = &f, &t, wm.EarlierPrefix.PrefixDigest
		}
		if err := m.tx.UpsertSourceWatermark(store.SourceWatermark{
			SourceInstanceID:      wm.SourceInstanceID,
			SourceRevision:        wm.SourceRevision,
			RevisionMode:          "append",
			AdmissionSeq:          r.Seq,
			SourceSequence:        wm.SourceSequence,
			ConfirmedPrefixDigest: wm.ConfirmedPrefixDigest,
			EarlierFenceByte:      ef,
			EarlierThroughByte:    et,
			EarlierPrefixDigest:   ed,
			UpdatedSeq:            r.Seq,
		}); err != nil {
			return fmt.Errorf("migrate: upsert source_watermark %s/%s: %w", wm.SourceInstanceID, wm.SourceRevision, err)
		}
		m.report.Counts.SourceWatermarks++
	}

	// 2j. Capture Lanes & Capture Gaps
	laneRows, err := m.queryPrefixRows("object:work:execution_lane:")
	if err != nil {
		return err
	}
	receiptByLane := make(map[string]legacyObjectRow)
	capRecRows, err := m.queryPrefixRows("object:evidence:capture_receipt:")
	if err != nil {
		return err
	}
	for _, r := range capRecRows {
		rawVal := unwrapValueOrRaw(r.PayloadJSON)
		var cr struct {
			ExecutionLaneID string `json:"execution_lane_id"`
		}
		if json.Unmarshal(rawVal, &cr) == nil && cr.ExecutionLaneID != "" {
			if prev, exists := receiptByLane[cr.ExecutionLaneID]; !exists || r.Seq > prev.Seq || (r.Seq == prev.Seq && r.RowID > prev.RowID) {
				receiptByLane[cr.ExecutionLaneID] = r
			}
		}
	}
	for _, r := range laneRows {
		rawVal := unwrapValueOrRaw(r.PayloadJSON)
		var lane struct {
			ExecutionLaneID  string `json:"execution_lane_id"`
			LaneRevision     int64  `json:"lane_revision"`
			Status           string `json:"status"`
			ActiveReceiptRev string `json:"active_capture_receipt_revision_id"`
		}
		if err := json.Unmarshal(rawVal, &lane); err != nil {
			return fmt.Errorf("migrate: parse execution_lane %q: %w", r.RowID, err)
		}
		if m.isRepoPurged(r.RepositoryID) || m.isWorktreePurged(r.WorktreeID) ||
			m.isTaskPurged(r.TaskID) || m.isWorkstreamPurged(r.WorkstreamID) {
			m.report.Counts.FilteredPurgedRepoRows++
			continue
		}
		var recJSON *string
		var recRev *string
		if lane.ActiveReceiptRev != "" {
			recRev = strPtr(lane.ActiveReceiptRev)
		}
		if cr, ok := receiptByLane[lane.ExecutionLaneID]; ok {
			s := string(unwrapValueOrRaw(cr.PayloadJSON))
			recJSON = &s
		}
		if err := m.tx.UpsertCaptureLane(store.CaptureLane{
			ExecutionLaneID:    lane.ExecutionLaneID,
			LaneRevision:       lane.LaneRevision,
			Status:             lane.Status,
			Actionable:         lane.Status == "unresolved" || lane.Status == "interrupted_unconfirmed",
			LatestReceiptRevID: recRev,
			UpdatedSeq:         r.Seq,
			LaneJSON:           string(rawVal),
			ReceiptJSON:        recJSON,
		}); err != nil {
			return fmt.Errorf("migrate: upsert capture_lane %s: %w", lane.ExecutionLaneID, err)
		}
		m.report.Counts.CaptureLanes++
	}

	gapRows, err := m.queryPrefixRows("object:evidence:capture_gap_marker:")
	if err != nil {
		return err
	}
	for _, r := range gapRows {
		rawVal := unwrapValueOrRaw(r.PayloadJSON)
		var gap struct {
			MarkerID               string  `json:"marker_id"`
			SourceInstanceID       *string `json:"source_instance_id"`
			SourceRevision         *string `json:"source_revision"`
			SessionRef             string  `json:"session_ref"`
			Reconciled             bool    `json:"reconciled"`
			ReconciliationRevision int64   `json:"reconciliation_revision"`
		}
		if err := json.Unmarshal(rawVal, &gap); err != nil {
			return fmt.Errorf("migrate: parse capture_gap %q: %w", r.RowID, err)
		}
		if gap.MarkerID == "" {
			continue
		}
		if err := m.tx.UpsertCaptureGap(store.CaptureGap{
			MarkerID:               gap.MarkerID,
			SourceInstanceID:       gap.SourceInstanceID,
			SourceRevision:         gap.SourceRevision,
			SessionRef:             gap.SessionRef,
			Reconciled:             gap.Reconciled,
			ReconciliationRevision: gap.ReconciliationRevision,
			UpdatedSeq:             r.Seq,
			PayloadJSON:            string(rawVal),
		}); err != nil {
			return fmt.Errorf("migrate: upsert capture_gap %s: %w", gap.MarkerID, err)
		}
		m.report.Counts.CaptureGaps++
	}

	return nil
}

// ============================================================================
// Step 3: Atoms, Procedures (+ state/usage/negative), Core Memberships,
//         Support Contracts, Work Checkpoints (+ attempts/artifacts/results/bindings)
// ============================================================================

func (m *migrator) migrateMemoriesAndProcedures() error {
	// 3a. Atoms (`object:atom:atom_revision:*`)
	atomRows, err := m.queryPrefixRows("object:atom:atom_revision:")
	if err != nil {
		return err
	}
	type atomParsed struct {
		row store.Atom
	}
	var parsedAtoms []atomParsed
	purgedAtomCandidates := make(map[string]bool)
	for _, r := range atomRows {
		rawVal := unwrapValueOrRaw(r.PayloadJSON)
		var a struct {
			AtomID           string  `json:"atom_id"`
			RevisionID       string  `json:"revision_id"`
			ParentRevisionID *string `json:"parent_revision_id"`
			Kind             string  `json:"kind"`
			EpistemicStatus  string  `json:"epistemic_status"`
			LifecycleStatus  string  `json:"lifecycle_status"`
			Authority        string  `json:"authority"`
			Value            struct {
				Text      string `json:"text"`
				Subject   string `json:"subject"`
				Predicate string `json:"predicate"`
			} `json:"value"`
			Scope struct {
				Kind         string  `json:"kind"`
				RepositoryID *string `json:"repository_instance_id"`
				WorktreeID   *string `json:"worktree_instance_id"`
				TaskID       *string `json:"task_id"`
			} `json:"scope"`
			SourceObservationRefs []string `json:"source_observation_refs"`
			CreatedAtUS           int64    `json:"created_at_us"`
		}
		if err := json.Unmarshal(rawVal, &a); err != nil {
			return fmt.Errorf("migrate: parse atom_revision %q: %w", r.RowID, err)
		}
		if m.deletedTargets["atom:"+a.AtomID] || m.deletedRevs[a.RevisionID] {
			m.purgedRevs[a.RevisionID] = true
			m.report.Counts.FilteredDeletedObjects++
			continue
		}
		if m.isRepoPurged(a.Scope.RepositoryID) || m.isRepoPurged(r.RepositoryID) ||
			m.isWorktreePurged(a.Scope.WorktreeID) || m.isWorktreePurged(r.WorktreeID) ||
			m.isTaskPurged(a.Scope.TaskID) || m.isTaskPurged(r.TaskID) {
			m.purgedRevs[a.RevisionID] = true
			if a.AtomID != "" {
				purgedAtomCandidates[a.AtomID] = true
			}
			m.report.Counts.FilteredPurgedRepoRows++
			continue
		}
		for _, obsRef := range a.SourceObservationRefs {
			m.referencedObsIDs[obsRef] = true
		}
		occ, ing := m.timesForSeq(r.Seq, a.CreatedAtUS)
		rec := store.Atom{
			RevisionID:       a.RevisionID,
			AtomID:           a.AtomID,
			ParentRevisionID: a.ParentRevisionID,
			Kind:             a.Kind,
			ScopeKind:        a.Scope.Kind,
			RepositoryID:     a.Scope.RepositoryID,
			WorktreeID:       a.Scope.WorktreeID,
			TaskID:           a.Scope.TaskID,
			LifecycleStatus:  a.LifecycleStatus,
			EpistemicStatus:  a.EpistemicStatus,
			Authority:        a.Authority,
			SupportState:     r.SupportState,
			Subject:          a.Value.Subject,
			Predicate:        a.Value.Predicate,
			Text:             a.Value.Text,
			CreatedAtUS:      a.CreatedAtUS,
			OccurredAtUS:     occ,
			IngestedAtUS:     ing,
			UpdatedSeq:       r.Seq,
			PayloadJSON:      string(rawVal),
		}
		parsedAtoms = append(parsedAtoms, atomParsed{row: rec})
	}
	sort.Slice(parsedAtoms, func(i, j int) bool {
		if parsedAtoms[i].row.AtomID != parsedAtoms[j].row.AtomID {
			return parsedAtoms[i].row.AtomID < parsedAtoms[j].row.AtomID
		}
		if parsedAtoms[i].row.UpdatedSeq != parsedAtoms[j].row.UpdatedSeq {
			return parsedAtoms[i].row.UpdatedSeq < parsedAtoms[j].row.UpdatedSeq
		}
		return parsedAtoms[i].row.RevisionID < parsedAtoms[j].row.RevisionID
	})
	for i, pa := range parsedAtoms {
		pa.row.IsCurrent = i == len(parsedAtoms)-1 || parsedAtoms[i+1].row.AtomID != pa.row.AtomID
		if err := m.tx.UpsertAtom(pa.row); err != nil {
			return fmt.Errorf("migrate: upsert atom %s: %w", pa.row.RevisionID, err)
		}
		m.searchInputs.atoms = append(m.searchInputs.atoms, pa.row)
		m.liveEntityIDs[pa.row.RevisionID] = true
		m.report.Counts.AtomsTotal++
		if pa.row.IsCurrent {
			m.liveAtoms[pa.row.AtomID] = true
			m.liveEntityIDs[pa.row.AtomID] = true
			m.report.Counts.AtomsCurrent++
			if pa.row.LifecycleStatus == "active" {
				m.report.Counts.AtomsActive++
				m.report.Counts.AtomKinds[pa.row.Kind]++
				if m.useJournalFallback {
					m.fallbackCurrentAtoms = append(m.fallbackCurrentAtoms, pa.row)
				}
			} else {
				m.nonCurrentAtomRevs[pa.row.RevisionID] = true
			}
		} else {
			m.nonCurrentAtomRevs[pa.row.RevisionID] = true
		}
	}
	for aid := range purgedAtomCandidates {
		if !m.liveAtoms[aid] {
			m.purgedObjects["atom:"+aid] = true
			m.purgedObjectIDs[aid] = true
		}
	}

	// 3b. Procedures (`object:procedure:*`) & Procedure State Events (`object:procedure_state:*`)
	// Parse procedure_state_events BEFORE finalizing procedures so each revision's
	// publication_state and per-procedure is_current selection reconcile rolled-back,
	// superseded, suspended, and restored revisions accurately.
	procRows, err := m.queryPrefixRows("object:procedure:")
	if err != nil {
		return err
	}
	type procParsed struct {
		row         store.Procedure
		creationSeq int64
		stateSeq    int64
		stateAtUS   int64
	}
	var parsedProcs []procParsed
	liveProcRevs := make(map[string]bool)
	purgedProcCandidates := make(map[string]bool)
	for _, r := range procRows {
		rawVal := unwrapValueOrRaw(r.PayloadJSON)
		normVal, err := normalizeLegacyProcedureJSON(rawVal)
		if err != nil {
			return fmt.Errorf("migrate: normalize procedure %q: %w", r.RowID, err)
		}
		var p struct {
			ProcedureID string `json:"procedure_id"`
			RevisionID  string `json:"revision_id"`
			Draft       struct {
				Scope struct {
					Kind         string  `json:"kind"`
					RepositoryID *string `json:"repository_instance_id"`
					WorktreeID   *string `json:"worktree_instance_id"`
					TaskID       *string `json:"task_id"`
				} `json:"scope"`
				Title   string `json:"title"`
				Summary string `json:"summary"`
			} `json:"draft"`
			CreatedAtUS int64 `json:"created_at_us"`
		}
		if err := json.Unmarshal(normVal, &p); err != nil {
			return fmt.Errorf("migrate: parse procedure_revision %q: %w", r.RowID, err)
		}
		if m.deletedTargets["procedure:"+p.ProcedureID] || m.deletedRevs[p.RevisionID] {
			m.purgedRevs[p.RevisionID] = true
			m.report.Counts.FilteredDeletedObjects++
			continue
		}
		if m.isRepoPurged(p.Draft.Scope.RepositoryID) || m.isRepoPurged(r.RepositoryID) ||
			m.isWorktreePurged(p.Draft.Scope.WorktreeID) || m.isWorktreePurged(r.WorktreeID) ||
			m.isTaskPurged(p.Draft.Scope.TaskID) || m.isTaskPurged(r.TaskID) {
			m.purgedRevs[p.RevisionID] = true
			if p.ProcedureID != "" {
				purgedProcCandidates[p.ProcedureID] = true
			}
			m.report.Counts.FilteredPurgedRepoRows++
			continue
		}
		pubState := r.PublicationState
		if m.useJournalFallback {
			if st, ok := m.jData.fallbackProcStates[p.RevisionID]; ok && st != "" {
				pubState = st
			}
		}
		occ, ing := m.timesForSeq(r.Seq, p.CreatedAtUS)
		rec := store.Procedure{
			RevisionID:       p.RevisionID,
			ProcedureID:      p.ProcedureID,
			ScopeKind:        p.Draft.Scope.Kind,
			RepositoryID:     p.Draft.Scope.RepositoryID,
			WorktreeID:       p.Draft.Scope.WorktreeID,
			PublicationState: pubState,
			SupportState:     r.SupportState,
			Title:            p.Draft.Title,
			Summary:          p.Draft.Summary,
			CreatedAtUS:      p.CreatedAtUS,
			OccurredAtUS:     occ,
			IngestedAtUS:     ing,
			UpdatedSeq:       r.Seq,
			PayloadJSON:      string(normVal),
		}
		parsedProcs = append(parsedProcs, procParsed{row: rec, creationSeq: r.Seq})
		liveProcRevs[p.RevisionID] = true
	}

	// 3c. Procedure State Events (`object:procedure_state:*`) parsed prior to finalizing procedures.
	psRows, err := m.queryPrefixRows("object:procedure_state:")
	if err != nil {
		return err
	}
	var parsedPS []store.ProcedureStateEvent
	for _, r := range psRows {
		rawVal := unwrapValueOrRaw(r.PayloadJSON)
		var ev struct {
			StateEventID        string  `json:"state_event_id"`
			ProcedureRevisionID string  `json:"procedure_revision_id"`
			FromState           *string `json:"from_state"`
			ToState             string  `json:"to_state"`
			Reason              string  `json:"reason"`
			ResumeState         *string `json:"resume_state"`
			CreatedAtUS         int64   `json:"created_at_us"`
		}
		if err := json.Unmarshal(rawVal, &ev); err != nil {
			return fmt.Errorf("migrate: parse procedure_state %q: %w", r.RowID, err)
		}
		if m.deletedRevs[ev.ProcedureRevisionID] || !liveProcRevs[ev.ProcedureRevisionID] {
			m.report.Counts.FilteredDeletedObjects++
			continue
		}
		parsedPS = append(parsedPS, store.ProcedureStateEvent{
			StateEventID:        ev.StateEventID,
			ProcedureRevisionID: ev.ProcedureRevisionID,
			FromState:           ev.FromState,
			ToState:             ev.ToState,
			Reason:              ev.Reason,
			ResumeState:         ev.ResumeState,
			CreatedAtUS:         ev.CreatedAtUS,
			UpdatedSeq:          r.Seq,
			PayloadJSON:         string(rawVal),
		})
	}
	sort.Slice(parsedPS, func(i, j int) bool {
		if parsedPS[i].ProcedureRevisionID != parsedPS[j].ProcedureRevisionID {
			return parsedPS[i].ProcedureRevisionID < parsedPS[j].ProcedureRevisionID
		}
		if parsedPS[i].UpdatedSeq != parsedPS[j].UpdatedSeq {
			return parsedPS[i].UpdatedSeq < parsedPS[j].UpdatedSeq
		}
		if parsedPS[i].CreatedAtUS != parsedPS[j].CreatedAtUS {
			return parsedPS[i].CreatedAtUS < parsedPS[j].CreatedAtUS
		}
		return parsedPS[i].StateEventID < parsedPS[j].StateEventID
	})
	latestProcState := make(map[string]store.ProcedureStateEvent, len(liveProcRevs))
	for i := range parsedPS {
		isLatest := i == len(parsedPS)-1 || parsedPS[i+1].ProcedureRevisionID != parsedPS[i].ProcedureRevisionID
		parsedPS[i].IsCurrent = isLatest
		if isLatest {
			latestProcState[parsedPS[i].ProcedureRevisionID] = parsedPS[i]
		}
	}

	// Reconcile each procedure revision's publication_state & latest activity seq from state events.
	for i := range parsedProcs {
		pp := &parsedProcs[i]
		if st, ok := latestProcState[pp.row.RevisionID]; ok {
			if st.ToState != "" {
				pp.row.PublicationState = st.ToState
			}
			pp.stateSeq = st.UpdatedSeq
			pp.stateAtUS = st.CreatedAtUS
			if st.UpdatedSeq > pp.row.UpdatedSeq {
				pp.row.UpdatedSeq = st.UpdatedSeq
			}
		}
		if pp.row.PublicationState == "" {
			pp.row.PublicationState = "active_probationary"
		}
	}
	sort.Slice(parsedProcs, func(i, j int) bool {
		a, b := parsedProcs[i], parsedProcs[j]
		if a.row.ProcedureID != b.row.ProcedureID {
			return a.row.ProcedureID < b.row.ProcedureID
		}
		aTerm := isProcedureTerminalState(a.row.PublicationState)
		bTerm := isProcedureTerminalState(b.row.PublicationState)
		if aTerm != bTerm {
			// Terminal revisions sort before live (non-terminal) revisions so live wins IsCurrent.
			return aTerm
		}
		if a.row.UpdatedSeq != b.row.UpdatedSeq {
			return a.row.UpdatedSeq < b.row.UpdatedSeq
		}
		if a.stateSeq != b.stateSeq {
			return a.stateSeq < b.stateSeq
		}
		if a.creationSeq != b.creationSeq {
			return a.creationSeq < b.creationSeq
		}
		if a.stateAtUS != b.stateAtUS {
			return a.stateAtUS < b.stateAtUS
		}
		return a.row.RevisionID < b.row.RevisionID
	})
	for i := range parsedProcs {
		p := parsedProcs[i].row
		p.IsCurrent = i == len(parsedProcs)-1 || parsedProcs[i+1].row.ProcedureID != p.ProcedureID
		if err := m.tx.UpsertProcedure(p); err != nil {
			return fmt.Errorf("migrate: upsert procedure %s: %w", p.RevisionID, err)
		}
		m.searchInputs.procedures = append(m.searchInputs.procedures, p)
		m.liveEntityIDs[p.RevisionID] = true
		m.report.Counts.ProceduresTotal++
		if p.IsCurrent {
			m.liveProcedures[p.ProcedureID] = true
			m.liveEntityIDs[p.ProcedureID] = true
			m.report.Counts.ProceduresCurrent++
		}
	}
	for pid := range purgedProcCandidates {
		if !m.liveProcedures[pid] {
			m.purgedObjects["procedure:"+pid] = true
			m.purgedObjectIDs[pid] = true
		}
	}
	for _, ev := range parsedPS {
		if err := m.tx.UpsertProcedureStateEvent(ev); err != nil {
			return fmt.Errorf("migrate: upsert procedure_state_event %s: %w", ev.StateEventID, err)
		}
		m.report.Counts.ProcedureStateEvents++
	}

	// 3d. Procedure Usages (`object:procedure_usage:*`)
	puRows, err := m.queryPrefixRows("object:procedure_usage:")
	if err != nil {
		return err
	}
	var parsedPU []store.ProcedureUsage
	for _, r := range puRows {
		rawVal := unwrapValueOrRaw(r.PayloadJSON)
		var u struct {
			UsageRevisionID     string `json:"usage_revision_id"`
			ProcedureUsageID    string `json:"procedure_usage_id"`
			ProcedureRevisionID string `json:"procedure_revision_id"`
			TaskID              string `json:"task_id"`
			WorkstreamID        string `json:"workstream_id"`
			OutcomeSupported    string `json:"outcome_supported"`
			LocalContext        struct {
				RepositoryID *string `json:"repository_id"`
				WorktreeID   *string `json:"worktree_id"`
			} `json:"local_context"`
		}
		if err := json.Unmarshal(rawVal, &u); err != nil {
			return fmt.Errorf("migrate: parse procedure_usage %q: %w", r.RowID, err)
		}
		if m.deletedRevs[u.ProcedureRevisionID] || !liveProcRevs[u.ProcedureRevisionID] {
			m.purgedRevs[u.UsageRevisionID] = true
			m.report.Counts.FilteredDeletedObjects++
			continue
		}
		if m.isRepoPurged(u.LocalContext.RepositoryID) || m.isRepoPurged(r.RepositoryID) ||
			m.isWorktreePurged(u.LocalContext.WorktreeID) || m.isWorktreePurged(r.WorktreeID) ||
			m.purgedTasks[u.TaskID] || m.isTaskPurged(r.TaskID) ||
			m.purgedWorkstreams[u.WorkstreamID] || m.isWorkstreamPurged(r.WorkstreamID) {
			m.purgedRevs[u.UsageRevisionID] = true
			m.report.Counts.FilteredPurgedRepoRows++
			continue
		}
		parsedPU = append(parsedPU, store.ProcedureUsage{
			UsageRevisionID:     u.UsageRevisionID,
			ProcedureUsageID:    u.ProcedureUsageID,
			ProcedureRevisionID: u.ProcedureRevisionID,
			TaskID:              u.TaskID,
			WorkstreamID:        u.WorkstreamID,
			RepositoryID:        u.LocalContext.RepositoryID,
			WorktreeID:          u.LocalContext.WorktreeID,
			OutcomeSupported:    u.OutcomeSupported,
			UpdatedSeq:          r.Seq,
			PayloadJSON:         string(rawVal),
		})
	}
	sort.Slice(parsedPU, func(i, j int) bool {
		if parsedPU[i].ProcedureUsageID != parsedPU[j].ProcedureUsageID {
			return parsedPU[i].ProcedureUsageID < parsedPU[j].ProcedureUsageID
		}
		if parsedPU[i].UpdatedSeq != parsedPU[j].UpdatedSeq {
			return parsedPU[i].UpdatedSeq < parsedPU[j].UpdatedSeq
		}
		return parsedPU[i].UsageRevisionID < parsedPU[j].UsageRevisionID
	})
	for i, u := range parsedPU {
		u.IsCurrent = i == len(parsedPU)-1 || parsedPU[i+1].ProcedureUsageID != u.ProcedureUsageID
		if err := m.tx.UpsertProcedureUsage(u); err != nil {
			return fmt.Errorf("migrate: upsert procedure_usage %s: %w", u.UsageRevisionID, err)
		}
		m.liveEntityIDs[u.UsageRevisionID] = true
		m.liveEntityIDs[u.ProcedureUsageID] = true
		m.report.Counts.ProcedureUsages++
	}

	// 3e. Procedure Negative Evidence & Reviews
	revRows, err := m.queryPrefixRows("object:procedure_negative_review:")
	if err != nil {
		return err
	}
	type negReviewInfo struct {
		reviewID string
		status   string
		seq      int64
		rawJSON  string
	}
	latestReview := make(map[string]negReviewInfo)
	for _, r := range revRows {
		rawVal := unwrapValueOrRaw(r.PayloadJSON)
		var rev struct {
			ReviewID           string `json:"review_id"`
			ReviewEventID      string `json:"review_event_id"`
			NegativeEvidenceID string `json:"negative_evidence_id"`
			Status             string `json:"status"`
		}
		if err := json.Unmarshal(rawVal, &rev); err != nil {
			return fmt.Errorf("migrate: parse procedure_negative_review %q: %w", r.RowID, err)
		}
		if rev.ReviewID == "" {
			rev.ReviewID = rev.ReviewEventID
		}
		if prev, exists := latestReview[rev.NegativeEvidenceID]; !exists || r.Seq > prev.seq || (r.Seq == prev.seq && rev.ReviewID > prev.reviewID) {
			latestReview[rev.NegativeEvidenceID] = negReviewInfo{
				reviewID: rev.ReviewID,
				status:   rev.Status,
				seq:      r.Seq,
				rawJSON:  string(rawVal),
			}
		}
	}
	negRows, err := m.queryPrefixRows("object:procedure_negative:")
	if err != nil {
		return err
	}
	for _, r := range negRows {
		rawVal := unwrapValueOrRaw(r.PayloadJSON)
		var neg struct {
			NegativeEvidenceID  string `json:"negative_evidence_id"`
			ProcedureRevisionID string `json:"procedure_revision_id"`
			TaskID              string `json:"task_id"`
			Level               string `json:"level"`
			LocalContext        *struct {
				RepositoryID *string `json:"repository_id"`
				WorktreeID   *string `json:"worktree_id"`
			} `json:"local_context"`
		}
		if err := json.Unmarshal(rawVal, &neg); err != nil {
			return fmt.Errorf("migrate: parse procedure_negative %q: %w", r.RowID, err)
		}
		var repoID, wtID *string
		if neg.LocalContext != nil {
			repoID = neg.LocalContext.RepositoryID
			wtID = neg.LocalContext.WorktreeID
		}
		if m.deletedRevs[neg.ProcedureRevisionID] || !liveProcRevs[neg.ProcedureRevisionID] {
			m.report.Counts.FilteredDeletedObjects++
			continue
		}
		if m.isRepoPurged(repoID) || m.isRepoPurged(r.RepositoryID) ||
			m.isWorktreePurged(wtID) || m.isWorktreePurged(r.WorktreeID) ||
			m.purgedTasks[neg.TaskID] || m.isTaskPurged(r.TaskID) {
			m.report.Counts.FilteredPurgedRepoRows++
			continue
		}
		reviewStatus := "pending"
		var revID, revJSON *string
		if lr, ok := latestReview[neg.NegativeEvidenceID]; ok {
			if lr.status != "" {
				reviewStatus = lr.status
			}
			revID = strPtr(lr.reviewID)
			revJSON = strPtr(lr.rawJSON)
		} else if r.Lifecycle != "" {
			reviewStatus = r.Lifecycle
		}
		if err := m.tx.UpsertProcedureNegativeEvidence(store.ProcedureNegativeEvidence{
			NegativeEvidenceID:  neg.NegativeEvidenceID,
			ProcedureRevisionID: neg.ProcedureRevisionID,
			TaskID:              neg.TaskID,
			RepositoryID:        repoID,
			WorktreeID:          wtID,
			Level:               neg.Level,
			ReviewStatus:        reviewStatus,
			LatestReviewID:      revID,
			UpdatedSeq:          r.Seq,
			PayloadJSON:         string(rawVal),
			LatestReviewJSON:    revJSON,
		}); err != nil {
			return fmt.Errorf("migrate: upsert procedure_negative %s: %w", neg.NegativeEvidenceID, err)
		}
		m.liveEntityIDs[neg.NegativeEvidenceID] = true
		m.report.Counts.ProcedureNegativeEvidence++
	}

	// 3f. Core Memberships (`object:atom:core_membership:*`)
	cmRows, err := m.queryPrefixRows("object:atom:core_membership:")
	if err != nil {
		return err
	}
	var parsedCM []store.CoreMembership
	purgedCMCandidates := make(map[string]bool)
	liveCMs := make(map[string]bool)
	for _, r := range cmRows {
		rawVal := unwrapValueOrRaw(r.PayloadJSON)
		var cm struct {
			CoreMembershipID     string `json:"core_membership_id"`
			MembershipRevisionID string `json:"membership_revision_id"`
			AtomRevisionID       string `json:"atom_revision_id"`
			ScopeIdentity        struct {
				Kind string  `json:"kind"`
				ID   *string `json:"id"`
			} `json:"scope_identity"`
			SupportContractRef string `json:"support_contract_ref"`
			Active             bool   `json:"active"`
		}
		if err := json.Unmarshal(rawVal, &cm); err != nil {
			return fmt.Errorf("migrate: parse core_membership %q: %w", r.RowID, err)
		}
		if m.deletedTargets["core_membership:"+cm.CoreMembershipID] ||
			m.deletedRevs[cm.MembershipRevisionID] ||
			m.deletedRevs[cm.AtomRevisionID] {
			m.purgedRevs[cm.MembershipRevisionID] = true
			m.report.Counts.FilteredDeletedObjects++
			continue
		}
		if m.isRepoPurged(cm.ScopeIdentity.ID) || m.isRepoPurged(r.RepositoryID) ||
			m.isWorktreePurged(cm.ScopeIdentity.ID) || m.isWorktreePurged(r.WorktreeID) ||
			m.isTaskPurged(cm.ScopeIdentity.ID) || m.isTaskPurged(r.TaskID) ||
			m.purgedRevs[cm.AtomRevisionID] {
			m.purgedRevs[cm.MembershipRevisionID] = true
			if cm.CoreMembershipID != "" {
				purgedCMCandidates[cm.CoreMembershipID] = true
			}
			m.report.Counts.FilteredPurgedRepoRows++
			continue
		}
		liveCMs[cm.CoreMembershipID] = true
		occ, ing := m.timesForSeq(r.Seq, 0)
		parsedCM = append(parsedCM, store.CoreMembership{
			MembershipRevisionID: cm.MembershipRevisionID,
			CoreMembershipID:     cm.CoreMembershipID,
			ScopeKind:            cm.ScopeIdentity.Kind,
			RepositoryID:         cm.ScopeIdentity.ID,
			AtomRevisionID:       cm.AtomRevisionID,
			SupportContractRef:   cm.SupportContractRef,
			Active:               cm.Active,
			OccurredAtUS:         occ,
			IngestedAtUS:         ing,
			UpdatedSeq:           r.Seq,
			PayloadJSON:          string(rawVal),
		})
	}
	sort.Slice(parsedCM, func(i, j int) bool {
		if parsedCM[i].CoreMembershipID != parsedCM[j].CoreMembershipID {
			return parsedCM[i].CoreMembershipID < parsedCM[j].CoreMembershipID
		}
		if parsedCM[i].UpdatedSeq != parsedCM[j].UpdatedSeq {
			return parsedCM[i].UpdatedSeq < parsedCM[j].UpdatedSeq
		}
		return parsedCM[i].MembershipRevisionID < parsedCM[j].MembershipRevisionID
	})
	for i, cm := range parsedCM {
		cm.IsCurrent = i == len(parsedCM)-1 || parsedCM[i+1].CoreMembershipID != cm.CoreMembershipID
		if err := m.tx.UpsertCoreMembership(cm); err != nil {
			return fmt.Errorf("migrate: upsert core_membership %s: %w", cm.MembershipRevisionID, err)
		}
		m.searchInputs.coreMemberships = append(m.searchInputs.coreMemberships, cm)
		m.liveEntityIDs[cm.MembershipRevisionID] = true
		m.liveEntityIDs[cm.CoreMembershipID] = true
		m.report.Counts.CoreMemberships++
	}
	for cmid := range purgedCMCandidates {
		if !liveCMs[cmid] {
			m.purgedObjects["core_membership:"+cmid] = true
			m.purgedObjectIDs[cmid] = true
		}
	}

	// 3g. Support Contracts & Latest Validations
	valRows, err := m.queryPrefixRows("object:atom:global_support_validation:")
	if err != nil {
		return err
	}
	type valInfo struct {
		valID   string
		depGen  int64
		state   string
		seq     int64
		rawJSON string
	}
	latestVal := make(map[string]valInfo)
	for _, r := range valRows {
		rawVal := unwrapValueOrRaw(r.PayloadJSON)
		var v struct {
			ValidationRevisionID string `json:"validation_revision_id"`
			SupportContractRef   string `json:"support_contract_ref"`
			DependencyGeneration int64  `json:"dependency_generation"`
			State                string `json:"state"`
		}
		if err := json.Unmarshal(rawVal, &v); err != nil {
			return fmt.Errorf("migrate: parse global_support_validation %q: %w", r.RowID, err)
		}
		prev, exists := latestVal[v.SupportContractRef]
		if !exists || v.DependencyGeneration > prev.depGen ||
			(v.DependencyGeneration == prev.depGen && (r.Seq > prev.seq || (r.Seq == prev.seq && v.ValidationRevisionID > prev.valID))) {
			latestVal[v.SupportContractRef] = valInfo{
				valID:   v.ValidationRevisionID,
				depGen:  v.DependencyGeneration,
				state:   v.State,
				seq:     r.Seq,
				rawJSON: string(rawVal),
			}
		}
	}
	scRows, err := m.queryPrefixRows("object:atom:global_support_contract:")
	if err != nil {
		return err
	}
	for _, r := range scRows {
		rawVal := unwrapValueOrRaw(r.PayloadJSON)
		var sc struct {
			SupportContractRevisionID string `json:"support_contract_revision_id"`
			SuccessorRef              string `json:"successor_revision_or_membership_ref"`
		}
		if err := json.Unmarshal(rawVal, &sc); err != nil {
			return fmt.Errorf("migrate: parse global_support_contract %q: %w", r.RowID, err)
		}
		if m.deletedRevs[sc.SuccessorRef] || m.deletedObjectIDs[sc.SuccessorRef] ||
			m.purgedRevs[sc.SuccessorRef] || m.purgedObjectIDs[sc.SuccessorRef] {
			m.purgedRevs[sc.SupportContractRevisionID] = true
			m.report.Counts.FilteredDeletedObjects++
			continue
		}
		rec := store.SupportContract{
			SupportContractRevisionID: sc.SupportContractRevisionID,
			SuccessorRef:              sc.SuccessorRef,
			UpdatedSeq:                r.Seq,
			ContractJSON:              string(rawVal),
		}
		m.supportContractCounts[sc.SuccessorRef]++
		if lv, ok := latestVal[sc.SupportContractRevisionID]; ok {
			rec.CurrentValidationID = strPtr(lv.valID)
			rec.DependencyGeneration = lv.depGen
			rec.ValidationState = strPtr(lv.state)
			rec.ValidationJSON = strPtr(lv.rawJSON)
			if lv.seq > rec.UpdatedSeq {
				rec.UpdatedSeq = lv.seq
			}
			if lv.state == "valid" {
				m.validSupportBySucc[sc.SuccessorRef] = supportValidationInfo{
					depGen: lv.depGen,
					state:  lv.state,
				}
			}
		}
		if err := m.tx.UpsertSupportContract(rec); err != nil {
			return fmt.Errorf("migrate: upsert support_contract %s: %w", rec.SupportContractRevisionID, err)
		}
		m.searchInputs.supportContracts = append(m.searchInputs.supportContracts, rec)
		m.liveEntityIDs[rec.SupportContractRevisionID] = true
		m.report.Counts.SupportContracts++
	}

	return nil
}

func (m *migrator) migrateWorkCheckpoints() error {
	// Work Checkpoints (`object:work:work_checkpoint:*`)
	cpRows, err := m.queryPrefixRows("object:work:work_checkpoint:")
	if err != nil {
		return err
	}
	for _, r := range cpRows {
		rawVal := unwrapValueOrRaw(r.PayloadJSON)
		var cp struct {
			EpisodeID         *string `json:"episode_id"`
			EpisodeRevisionID string  `json:"episode_revision_id"`
			TaskID            *string `json:"task_id"`
			WorkstreamID      *string `json:"workstream_id"`
		}
		if err := json.Unmarshal(rawVal, &cp); err != nil {
			return fmt.Errorf("migrate: parse work_checkpoint %q: %w", r.RowID, err)
		}
		if m.isRepoPurged(r.RepositoryID) || m.isWorktreePurged(r.WorktreeID) ||
			m.isTaskPurged(cp.TaskID) || m.isTaskPurged(r.TaskID) ||
			m.isWorkstreamPurged(cp.WorkstreamID) || m.isWorkstreamPurged(r.WorkstreamID) ||
			m.isEpisodePurged(cp.EpisodeID) || m.purgedRevs[cp.EpisodeRevisionID] {
			m.report.Counts.FilteredPurgedRepoRows++
			continue
		}
		cpKey := strings.TrimPrefix(r.RowID, "object:work:work_checkpoint:")
		if cpKey == "" {
			cpKey = cp.EpisodeRevisionID
		}
		if err := m.tx.UpsertWorkCheckpoint(store.WorkCheckpoint{
			CheckpointKey:     cpKey,
			EpisodeRevisionID: cp.EpisodeRevisionID,
			UpdatedSeq:        r.Seq,
			PayloadJSON:       string(rawVal),
		}); err != nil {
			return fmt.Errorf("migrate: upsert work_checkpoint %s: %w", cpKey, err)
		}
		m.report.Counts.WorkCheckpoints++
	}
	return nil
}

func (m *migrator) migrateWorkAuxTables() error {
	// Attempts
	attRows, err := m.queryPrefixRows("object:work:attempt:")
	if err != nil {
		return err
	}
	var parsedAtt []store.WorkAttempt
	purgedAttemptIDs := make(map[string]bool)
	for _, r := range attRows {
		rawVal := unwrapValueOrRaw(r.PayloadJSON)
		var a struct {
			AttemptID            string   `json:"attempt_id"`
			RevisionID           string   `json:"revision_id"`
			TaskID               string   `json:"task_id"`
			WorkstreamID         string   `json:"workstream_id"`
			EpisodeID            *string  `json:"episode_id"`
			RepositoryID         *string  `json:"repository_instance_id"`
			WorktreeID           *string  `json:"worktree_instance_id"`
			WorktreeInstanceIDs  []string `json:"worktree_instance_ids"`
			ResumesFromAttemptID *string  `json:"resumes_from_attempt_id"`
			LifecycleStatus      string   `json:"lifecycle_status"`
		}
		if err := json.Unmarshal(rawVal, &a); err != nil {
			return fmt.Errorf("migrate: parse attempt %q: %w", r.RowID, err)
		}
		if m.isRepoPurged(a.RepositoryID) || m.isRepoPurged(r.RepositoryID) ||
			m.isWorktreePurged(a.WorktreeID) || m.isWorktreePurged(r.WorktreeID) ||
			m.anyWorktreePurged(a.WorktreeInstanceIDs) ||
			m.purgedTasks[a.TaskID] || m.isTaskPurged(r.TaskID) ||
			m.purgedWorkstreams[a.WorkstreamID] || m.isWorkstreamPurged(r.WorkstreamID) ||
			m.isEpisodePurged(a.EpisodeID) {
			m.purgedRevs[a.RevisionID] = true
			purgedAttemptIDs[a.AttemptID] = true
			m.report.Counts.FilteredPurgedRepoRows++
			continue
		}
		parsedAtt = append(parsedAtt, store.WorkAttempt{
			RevisionID:           a.RevisionID,
			AttemptID:            a.AttemptID,
			TaskID:               a.TaskID,
			WorkstreamID:         a.WorkstreamID,
			EpisodeID:            a.EpisodeID,
			RepositoryID:         a.RepositoryID,
			WorktreeID:           a.WorktreeID,
			ResumesFromAttemptID: a.ResumesFromAttemptID,
			LifecycleStatus:      a.LifecycleStatus,
			Actionable:           a.LifecycleStatus == "active" || a.LifecycleStatus == "interrupted",
			UpdatedSeq:           r.Seq,
			PayloadJSON:          string(rawVal),
		})
	}
	sort.Slice(parsedAtt, func(i, j int) bool {
		if parsedAtt[i].AttemptID != parsedAtt[j].AttemptID {
			return parsedAtt[i].AttemptID < parsedAtt[j].AttemptID
		}
		if parsedAtt[i].UpdatedSeq != parsedAtt[j].UpdatedSeq {
			return parsedAtt[i].UpdatedSeq < parsedAtt[j].UpdatedSeq
		}
		return parsedAtt[i].RevisionID < parsedAtt[j].RevisionID
	})
	for i, a := range parsedAtt {
		a.IsCurrent = i == len(parsedAtt)-1 || parsedAtt[i+1].AttemptID != a.AttemptID
		if err := m.tx.UpsertWorkAttempt(a); err != nil {
			return fmt.Errorf("migrate: upsert work_attempt %s: %w", a.RevisionID, err)
		}
		m.searchInputs.attempts = append(m.searchInputs.attempts, a)
		m.liveEntityIDs[a.RevisionID] = true
		m.liveEntityIDs[a.AttemptID] = true
		m.report.Counts.WorkAttempts++
	}

	// Work Artifacts
	artRows, err := m.queryPrefixRows("object:work:work_artifact:")
	if err != nil {
		return err
	}
	var parsedArt []store.WorkArtifact
	for _, r := range artRows {
		rawVal := unwrapValueOrRaw(r.PayloadJSON)
		var art struct {
			WorkArtifactID string `json:"work_artifact_id"`
			Revision       struct {
				RevisionID     string  `json:"revision_id"`
				PayloadStatus  string  `json:"payload_status"`
				ContentBlobRef *string `json:"content_blob_ref"`
				CreatedAtUS    int64   `json:"created_at_us"`
				Scope          *struct {
					Kind                 string  `json:"kind"`
					RepositoryInstanceID *string `json:"repository_instance_id"`
					RepositoryID         *string `json:"repository_id"`
					WorktreeInstanceID   *string `json:"worktree_instance_id"`
					WorktreeID           *string `json:"worktree_id"`
					TaskID               *string `json:"task_id"`
				} `json:"scope"`
			} `json:"revision"`
		}
		if err := json.Unmarshal(rawVal, &art); err != nil {
			return fmt.Errorf("migrate: parse work_artifact %q: %w", r.RowID, err)
		}
		var scopeRepo, scopeWT, scopeTask *string
		if art.Revision.Scope != nil {
			scopeRepo = firstNonEmptyPtr(art.Revision.Scope.RepositoryInstanceID, art.Revision.Scope.RepositoryID)
			scopeWT = firstNonEmptyPtr(art.Revision.Scope.WorktreeInstanceID, art.Revision.Scope.WorktreeID)
			scopeTask = art.Revision.Scope.TaskID
		}
		repoID := firstNonEmptyPtr(r.RepositoryID, scopeRepo)
		wtID := firstNonEmptyPtr(r.WorktreeID, scopeWT)
		taskID := firstNonEmptyPtr(r.TaskID, scopeTask)
		if m.isRepoPurged(r.RepositoryID) || m.isRepoPurged(scopeRepo) ||
			m.isWorktreePurged(r.WorktreeID) || m.isWorktreePurged(scopeWT) ||
			m.isTaskPurged(r.TaskID) || m.isTaskPurged(scopeTask) {
			m.purgedRevs[art.Revision.RevisionID] = true
			m.report.Counts.FilteredPurgedRepoRows++
			continue
		}
		parsedArt = append(parsedArt, store.WorkArtifact{
			RevisionID:     art.Revision.RevisionID,
			WorkArtifactID: art.WorkArtifactID,
			PayloadStatus:  art.Revision.PayloadStatus,
			ContentBlobRef: art.Revision.ContentBlobRef,
			RepositoryID:   repoID,
			WorktreeID:     wtID,
			TaskID:         taskID,
			CreatedAtUS:    art.Revision.CreatedAtUS,
			UpdatedSeq:     r.Seq,
			PayloadJSON:    string(rawVal),
		})
	}
	sort.Slice(parsedArt, func(i, j int) bool {
		if parsedArt[i].WorkArtifactID != parsedArt[j].WorkArtifactID {
			return parsedArt[i].WorkArtifactID < parsedArt[j].WorkArtifactID
		}
		if parsedArt[i].UpdatedSeq != parsedArt[j].UpdatedSeq {
			return parsedArt[i].UpdatedSeq < parsedArt[j].UpdatedSeq
		}
		return parsedArt[i].RevisionID < parsedArt[j].RevisionID
	})
	for i, art := range parsedArt {
		art.IsCurrent = i == len(parsedArt)-1 || parsedArt[i+1].WorkArtifactID != art.WorkArtifactID
		if err := m.tx.UpsertWorkArtifact(art); err != nil {
			return fmt.Errorf("migrate: upsert work_artifact %s: %w", art.RevisionID, err)
		}
		m.searchInputs.artifacts = append(m.searchInputs.artifacts, art)
		m.liveEntityIDs[art.RevisionID] = true
		m.liveEntityIDs[art.WorkArtifactID] = true
		m.report.Counts.WorkArtifacts++
	}

	// Result Evidence
	resRows, err := m.queryPrefixRows("object:work:result_evidence:")
	if err != nil {
		return err
	}
	var parsedRes []store.ResultEvidence
	for _, r := range resRows {
		rawVal := unwrapValueOrRaw(r.PayloadJSON)
		var res struct {
			ResultEvidenceID string `json:"result_evidence_id"`
			RevisionID       string `json:"revision_id"`
			AttemptID        string `json:"attempt_id"`
			Completeness     string `json:"completeness"`
			CreatedAtUS      int64  `json:"created_at_us"`
		}
		if err := json.Unmarshal(rawVal, &res); err != nil {
			return fmt.Errorf("migrate: parse result_evidence %q: %w", r.RowID, err)
		}
		if m.isRepoPurged(r.RepositoryID) || m.isWorktreePurged(r.WorktreeID) ||
			m.isTaskPurged(r.TaskID) || m.isWorkstreamPurged(r.WorkstreamID) ||
			(purgedAttemptIDs[res.AttemptID] && !m.liveEntityIDs[res.AttemptID]) {
			m.purgedRevs[res.RevisionID] = true
			m.report.Counts.FilteredPurgedRepoRows++
			continue
		}
		parsedRes = append(parsedRes, store.ResultEvidence{
			RevisionID:       res.RevisionID,
			ResultEvidenceID: res.ResultEvidenceID,
			AttemptID:        res.AttemptID,
			Completeness:     res.Completeness,
			CreatedAtUS:      res.CreatedAtUS,
			UpdatedSeq:       r.Seq,
			PayloadJSON:      string(rawVal),
		})
	}
	sort.Slice(parsedRes, func(i, j int) bool {
		if parsedRes[i].ResultEvidenceID != parsedRes[j].ResultEvidenceID {
			return parsedRes[i].ResultEvidenceID < parsedRes[j].ResultEvidenceID
		}
		if parsedRes[i].UpdatedSeq != parsedRes[j].UpdatedSeq {
			return parsedRes[i].UpdatedSeq < parsedRes[j].UpdatedSeq
		}
		return parsedRes[i].RevisionID < parsedRes[j].RevisionID
	})
	for i, res := range parsedRes {
		res.IsCurrent = i == len(parsedRes)-1 || parsedRes[i+1].ResultEvidenceID != res.ResultEvidenceID
		if err := m.tx.UpsertResultEvidence(res); err != nil {
			return fmt.Errorf("migrate: upsert result_evidence %s: %w", res.RevisionID, err)
		}
		m.searchInputs.results = append(m.searchInputs.results, res)
		m.liveEntityIDs[res.RevisionID] = true
		m.liveEntityIDs[res.ResultEvidenceID] = true
		m.report.Counts.ResultEvidence++
	}

	// Work Bindings (`object:work:work_binding:*`)
	wbRows := m.cachedWBRows
	if wbRows == nil {
		wbRows, err = m.queryPrefixRows("object:work:work_binding:")
		if err != nil {
			return err
		}
	}
	var parsedWB []store.WorkBinding
	for _, r := range wbRows {
		rawVal := unwrapValueOrRaw(r.PayloadJSON)
		var wb struct {
			WorkBindingRevisionID string  `json:"work_binding_revision_id"`
			WorkBindingID         string  `json:"work_binding_id"`
			PredecessorID         *string `json:"predecessor_revision_id"`
			Generation            int64   `json:"revision_generation"`
			AssignmentStatus      string  `json:"assignment_status"`
			RecordedAtUS          int64   `json:"recorded_at_us"`
			PrimaryBinding        *struct {
				TaskID       *string `json:"task_id"`
				WorkstreamID *string `json:"workstream_id"`
				EpisodeID    *string `json:"episode_id"`
				AttemptID    *string `json:"attempt_id"`
			} `json:"primary_binding"`
		}
		if err := json.Unmarshal(rawVal, &wb); err != nil {
			return fmt.Errorf("migrate: parse work_binding %q: %w", r.RowID, err)
		}
		var pbTask, pbWS, pbEp, pbAtt *string
		if wb.PrimaryBinding != nil {
			pbTask = wb.PrimaryBinding.TaskID
			pbWS = wb.PrimaryBinding.WorkstreamID
			pbEp = wb.PrimaryBinding.EpisodeID
			pbAtt = wb.PrimaryBinding.AttemptID
		}
		primaryTaskID := firstNonEmptyPtr(r.TaskID, pbTask)
		primaryWSID := firstNonEmptyPtr(r.WorkstreamID, pbWS)
		if m.isRepoPurged(r.RepositoryID) || m.isWorktreePurged(r.WorktreeID) ||
			m.isTaskPurged(r.TaskID) || m.isTaskPurged(pbTask) ||
			m.isWorkstreamPurged(r.WorkstreamID) || m.isWorkstreamPurged(pbWS) ||
			m.isEpisodePurged(pbEp) ||
			(pbAtt != nil && purgedAttemptIDs[*pbAtt] && !m.liveEntityIDs[*pbAtt]) {
			if wb.WorkBindingRevisionID != "" {
				m.purgedRevs[wb.WorkBindingRevisionID] = true
			}
			m.report.Counts.FilteredPurgedRepoRows++
			continue
		}
		if wb.WorkBindingRevisionID == "" {
			continue
		}
		objID := wb.WorkBindingID
		if objID == "" {
			objID = wb.WorkBindingRevisionID
		}
		gen := wb.Generation
		if gen <= 0 {
			gen = 1
		}
		resState := wb.AssignmentStatus
		if resState == "" {
			resState = "resolved"
		}
		parsedWB = append(parsedWB, store.WorkBinding{
			RecordID:            wb.WorkBindingRevisionID,
			RecordKind:          "work_binding",
			ObjectID:            objID,
			RevisionID:          wb.WorkBindingRevisionID,
			Generation:          gen,
			PredecessorRecordID: wb.PredecessorID,
			PrimaryTaskID:       primaryTaskID,
			PrimaryWorkstreamID: primaryWSID,
			RepositoryID:        r.RepositoryID,
			WorktreeID:          r.WorktreeID,
			ResolutionState:     resState,
			RecordedAtUS:        wb.RecordedAtUS,
			UpdatedSeq:          r.Seq,
			PayloadJSON:         string(rawVal),
		})
	}
	sort.Slice(parsedWB, func(i, j int) bool {
		if parsedWB[i].RecordKind != parsedWB[j].RecordKind {
			return parsedWB[i].RecordKind < parsedWB[j].RecordKind
		}
		if parsedWB[i].ObjectID != parsedWB[j].ObjectID {
			return parsedWB[i].ObjectID < parsedWB[j].ObjectID
		}
		if parsedWB[i].Generation != parsedWB[j].Generation {
			return parsedWB[i].Generation < parsedWB[j].Generation
		}
		if parsedWB[i].UpdatedSeq != parsedWB[j].UpdatedSeq {
			return parsedWB[i].UpdatedSeq < parsedWB[j].UpdatedSeq
		}
		return parsedWB[i].RecordID < parsedWB[j].RecordID
	})
	for i, wb := range parsedWB {
		wb.IsCurrent = i == len(parsedWB)-1 || parsedWB[i+1].RecordKind != wb.RecordKind || parsedWB[i+1].ObjectID != wb.ObjectID
		if err := m.tx.UpsertWorkBinding(wb); err != nil {
			return fmt.Errorf("migrate: upsert work_binding %s: %w", wb.RecordID, err)
		}
		m.liveEntityIDs[wb.RecordID] = true
		m.liveEntityIDs[wb.ObjectID] = true
		m.report.Counts.WorkBindings++
	}
	return nil
}

// ============================================================================
// Step 4: ALL Proposals (accepted, pending, deferred, AND ALL rejected with
//         Go v2 structural ETC1 fingerprints & suppression_key preserved!)
// ============================================================================

func (m *migrator) migrateProposals() error {
	propRows, err := m.queryPrefixRows("object:revision_proposal:revision_proposal_revision:")
	if err != nil {
		return err
	}

	var parsed []convertedProposalRow
	purgedPropCandidates := make(map[string]bool)
	for _, r := range propRows {
		rawVal := unwrapValueOrRaw(r.PayloadJSON)
		conv, err := convertLegacyProposal(rawVal)
		if err != nil {
			return fmt.Errorf("migrate: convert proposal %q: %w", r.RowID, err)
		}
		p := conv.Proposal

		// Anti-resurrection check against tombstones and purged repositories/tasks.
		var targetIDPtr *string
		if p.TargetID != nil {
			s := p.TargetID.String()
			targetIDPtr = &s
			if m.deletedTargets[string(p.TargetKind)+":"+s] || m.deletedObjectIDs[s] {
				m.purgedRevs[p.ProposalRevisionID.String()] = true
				m.report.Counts.FilteredDeletedObjects++
				continue
			}
			if m.purgedObjects[string(p.TargetKind)+":"+s] {
				m.purgedRevs[p.ProposalRevisionID.String()] = true
				purgedPropCandidates[p.ProposalID.String()] = true
				m.report.Counts.FilteredPurgedRepoRows++
				continue
			}
		}
		var baseRevPtr *string
		if p.BaseRevisionID != nil {
			s := p.BaseRevisionID.String()
			baseRevPtr = &s
			if m.deletedRevs[s] {
				m.purgedRevs[p.ProposalRevisionID.String()] = true
				m.report.Counts.FilteredDeletedObjects++
				continue
			}
			if m.purgedRevs[s] {
				m.purgedRevs[p.ProposalRevisionID.String()] = true
				purgedPropCandidates[p.ProposalID.String()] = true
				m.report.Counts.FilteredPurgedRepoRows++
				continue
			}
		}
		repoID := firstNonEmptyPtr(conv.RepositoryID, r.RepositoryID)
		wtID := firstNonEmptyPtr(conv.WorktreeID, r.WorktreeID)
		taskID := firstNonEmptyPtr(conv.TaskID, r.TaskID)
		if m.isRepoPurged(conv.RepositoryID) || m.isRepoPurged(r.RepositoryID) ||
			m.isWorktreePurged(conv.WorktreeID) || m.isWorktreePurged(r.WorktreeID) ||
			m.isTaskPurged(conv.TaskID) || m.isTaskPurged(r.TaskID) ||
			m.proposalPayloadHasPurgedScope(&p) {
			m.purgedRevs[p.ProposalRevisionID.String()] = true
			purgedPropCandidates[p.ProposalID.String()] = true
			m.report.Counts.FilteredPurgedRepoRows++
			continue
		}

		// Record referenced observations for default-mode minimal evidence retention.
		if p.Payload.Kind == model.ProposalTargetAtom && p.Payload.Atom != nil && p.Payload.Atom.Draft != nil {
			for _, obsID := range p.Payload.Atom.Draft.SourceObservationRefs {
				m.referencedObsIDs[obsID.String()] = true
			}
		}

		occ, ing := m.timesForSeq(r.Seq, p.CreatedAtUS)
		row := store.Proposal{
			ProposalRevisionID:  p.ProposalRevisionID.String(),
			ProposalID:          p.ProposalID.String(),
			TargetKind:          string(p.TargetKind),
			TargetID:            targetIDPtr,
			BaseRevisionID:      baseRevPtr,
			Operation:           string(p.Operation),
			Status:              string(p.Status),
			CreatedBy:           string(p.CreatedBy),
			AcceptanceAuthority: conv.AcceptanceAuthority,
			ReviewReason:        p.ReviewReason,
			ScopeKind:           conv.ScopeKind,
			RepositoryID:        repoID,
			WorktreeID:          wtID,
			TaskID:              taskID,
			CreatedAtUS:         p.CreatedAtUS,
			OccurredAtUS:        occ,
			IngestedAtUS:        ing,
			UpdatedSeq:          r.Seq,
			PayloadJSON:         conv.CanonicalJSON,
		}
		parsed = append(parsed, convertedProposalRow{Row: row, Converted: conv})
	}

	sort.Slice(parsed, func(i, j int) bool {
		if parsed[i].Row.ProposalID != parsed[j].Row.ProposalID {
			return parsed[i].Row.ProposalID < parsed[j].Row.ProposalID
		}
		if parsed[i].Row.UpdatedSeq != parsed[j].Row.UpdatedSeq {
			return parsed[i].Row.UpdatedSeq < parsed[j].Row.UpdatedSeq
		}
		return parsed[i].Row.ProposalRevisionID < parsed[j].Row.ProposalRevisionID
	})

	for i := range parsed {
		pr := &parsed[i]
		pr.Row.IsCurrent = i == len(parsed)-1 || parsed[i+1].Row.ProposalID != pr.Row.ProposalID
		if err := m.tx.UpsertProposal(pr.Row); err != nil {
			return fmt.Errorf("migrate: upsert proposal %s: %w", pr.Row.ProposalRevisionID, err)
		}
		m.searchInputs.proposals = append(m.searchInputs.proposals, *pr)
		m.liveEntityIDs[pr.Row.ProposalRevisionID] = true
		m.report.Counts.ProposalsTotal++

		if pr.Row.IsCurrent {
			m.liveProposals[pr.Row.ProposalID] = true
			m.liveEntityIDs[pr.Row.ProposalID] = true
			m.report.Counts.ProposalsDistinct++
			switch pr.Row.Status {
			case "accepted":
				m.report.Counts.ProposalsAccepted++
			case "pending":
				m.report.Counts.ProposalsPending++
				switch pr.Row.TargetKind {
				case "atom":
					m.report.Counts.ProposalsPendingAtom++
				case "procedure":
					m.report.Counts.ProposalsPendingProcedure++
				}
			case "deferred":
				m.report.Counts.ProposalsDeferred++
			case "rejected":
				m.report.Counts.ProposalsRejected++
				m.report.Counts.RejectedSuppressionKeysComputed++
			case "superseded":
				m.report.Counts.ProposalsSuperseded++
			case "validating":
				m.report.Counts.ProposalsValidating++
			}
		}
	}
	for pid := range purgedPropCandidates {
		if !m.liveProposals[pid] {
			m.purgedObjectIDs[pid] = true
		}
	}
	return nil
}

// ============================================================================
// Step 5: Episodes, Digests, Succeeded Derivation Runs, Recall, Jobs, Config, Relations
// ============================================================================

func (m *migrator) migrateEpisodesDigestsAndGraph() error {
	// 5a. Work Episodes (`object:work:work_episode:*`) + episode_sessions
	epRows, err := m.queryPrefixRows("object:work:work_episode:")
	if err != nil {
		return err
	}
	type epEntry struct {
		info       migratedEpisodeInfo
		sessionIDs []string
	}
	var parsedEps []epEntry
	purgedEpCandidates := make(map[string]bool)
	for _, r := range epRows {
		rawVal := unwrapValueOrRaw(r.PayloadJSON)
		var ep struct {
			EpisodeID         string   `json:"episode_id"`
			RevisionID        string   `json:"revision_id"`
			TaskID            string   `json:"task_id"`
			WorkstreamID      string   `json:"workstream_id"`
			RepositoryID      *string  `json:"repository_instance_id"`
			WorktreeID        *string  `json:"worktree_instance_id"`
			WorktreeIDs       []string `json:"worktree_instance_ids"`
			LifecycleStatus   string   `json:"lifecycle_status"`
			BoundaryStatus    string   `json:"boundary_status"`
			SourceWatermark   int64    `json:"source_watermark"`
			SemanticWatermark int64    `json:"semantic_watermark"`
			SessionIDs        []string `json:"session_ids"`
			OpenLoops         []string `json:"open_loops"`
			FailureRefs       []string `json:"failure_refs"`
			InterruptionRefs  []string `json:"interruption_refs"`
			CompletedRefs     []string `json:"completed_outcome_refs"`
			SelectedRefs      []string `json:"selected_outcome_refs"`
			VerificationRefs  []string `json:"verification_refs"`
			DigestRefs        []string `json:"semantic_digest_refs"`
			PhaseContract     struct {
				LocalGoal               string   `json:"local_goal"`
				PhaseLabel              string   `json:"phase_label"`
				PrimaryTargets          []string `json:"primary_targets"`
				AcceptanceBoundary      string   `json:"acceptance_boundary"`
				ExpectedStateTransition string   `json:"expected_state_transition"`
			} `json:"phase_contract"`
		}
		if err := json.Unmarshal(rawVal, &ep); err != nil {
			return fmt.Errorf("migrate: parse work_episode %q: %w", r.RowID, err)
		}
		if m.isRepoPurged(ep.RepositoryID) || m.isRepoPurged(r.RepositoryID) ||
			m.isWorktreePurged(ep.WorktreeID) || m.isWorktreePurged(r.WorktreeID) ||
			m.anyWorktreePurged(ep.WorktreeIDs) ||
			m.purgedTasks[ep.TaskID] || m.isTaskPurged(r.TaskID) ||
			m.purgedWorkstreams[ep.WorkstreamID] || m.isWorkstreamPurged(r.WorkstreamID) {
			m.purgedRevs[ep.RevisionID] = true
			if ep.EpisodeID != "" {
				purgedEpCandidates[ep.EpisodeID] = true
			}
			m.report.Counts.FilteredPurgedRepoRows++
			continue
		}
		occ, ing := m.timesForSeq(r.Seq, 0)
		row := store.WorkEpisode{
			RevisionID:        ep.RevisionID,
			EpisodeID:         ep.EpisodeID,
			TaskID:            ep.TaskID,
			WorkstreamID:      ep.WorkstreamID,
			RepositoryID:      ep.RepositoryID,
			WorktreeID:        ep.WorktreeID,
			LifecycleStatus:   ep.LifecycleStatus,
			BoundaryStatus:    ep.BoundaryStatus,
			SourceWatermark:   ep.SourceWatermark,
			SemanticWatermark: ep.SemanticWatermark,
			HasOpenLoops:      len(ep.OpenLoops) > 0,
			OpenLoopCount:     int64(len(ep.OpenLoops)),
			Actionable:        len(ep.OpenLoops) > 0,
			OccurredAtUS:      occ,
			IngestedAtUS:      ing,
			UpdatedSeq:        r.Seq,
			PayloadJSON:       string(rawVal),
		}
		parsedEps = append(parsedEps, epEntry{
			info: migratedEpisodeInfo{
				Row:        row,
				PhaseGoal:  ep.PhaseContract.LocalGoal,
				PhaseLabel: ep.PhaseContract.PhaseLabel,
				AcceptBnd:  ep.PhaseContract.AcceptanceBoundary,
				ExpectedTr: ep.PhaseContract.ExpectedStateTransition,
				Targets:    ep.PhaseContract.PrimaryTargets,
				OpenLoops:  ep.OpenLoops,
				FailRefs:   ep.FailureRefs,
				IntRefs:    ep.InterruptionRefs,
				CompRefs:   ep.CompletedRefs,
				SelRefs:    ep.SelectedRefs,
				VerRefs:    ep.VerificationRefs,
				DigestRefs: ep.DigestRefs,
			},
			sessionIDs: ep.SessionIDs,
		})
	}
	sort.Slice(parsedEps, func(i, j int) bool {
		if parsedEps[i].info.Row.EpisodeID != parsedEps[j].info.Row.EpisodeID {
			return parsedEps[i].info.Row.EpisodeID < parsedEps[j].info.Row.EpisodeID
		}
		if parsedEps[i].info.Row.UpdatedSeq != parsedEps[j].info.Row.UpdatedSeq {
			return parsedEps[i].info.Row.UpdatedSeq < parsedEps[j].info.Row.UpdatedSeq
		}
		return parsedEps[i].info.Row.RevisionID < parsedEps[j].info.Row.RevisionID
	})
	for i, entry := range parsedEps {
		entry.info.Row.IsCurrent = i == len(parsedEps)-1 || parsedEps[i+1].info.Row.EpisodeID != entry.info.Row.EpisodeID
		var sessArgs []string
		if entry.info.Row.IsCurrent {
			sessArgs = entry.sessionIDs
		}
		if err := m.tx.UpsertWorkEpisode(entry.info.Row, sessArgs...); err != nil {
			return fmt.Errorf("migrate: upsert work_episode %s: %w", entry.info.Row.RevisionID, err)
		}
		m.searchInputs.episodes = append(m.searchInputs.episodes, entry.info)
		m.liveEntityIDs[entry.info.Row.RevisionID] = true
		m.report.Counts.WorkEpisodesTotal++
		if entry.info.Row.IsCurrent {
			m.liveEntityIDs[entry.info.Row.EpisodeID] = true
			m.report.Counts.WorkEpisodesCurrent++
			if entry.info.Row.LifecycleStatus == "closed" {
				m.report.Counts.WorkEpisodesClosed++
			}
			for _, sid := range entry.sessionIDs {
				if sid != "" {
					m.report.Counts.EpisodeSessions++
				}
			}
		}
	}
	for epID := range purgedEpCandidates {
		if !m.liveEntityIDs[epID] {
			m.purgedEpisodes[epID] = true
		}
	}

	// 5a-bis. Work Checkpoints & Work Aux Tables (after work_episodes so purgedEpisodes is ready)
	if err := m.migrateWorkCheckpoints(); err != nil {
		return err
	}
	if err := m.migrateWorkAuxTables(); err != nil {
		return err
	}

	// 5b. Semantic Digests (`object:work:semantic_digest:*`)
	digRows, err := m.queryPrefixRows("object:work:semantic_digest:")
	if err != nil {
		return err
	}
	for _, r := range digRows {
		rawVal := unwrapValueOrRaw(r.PayloadJSON)
		var d struct {
			SemanticDigestID string   `json:"semantic_digest_id"`
			EpisodeID        *string  `json:"episode_id"`
			TaskID           *string  `json:"task_id"`
			RepositoryID     *string  `json:"repository_id"`
			RepositoryInstID *string  `json:"repository_instance_id"`
			WorktreeID       *string  `json:"worktree_id"`
			WorktreeInstID   *string  `json:"worktree_instance_id"`
			FromWatermark    int64    `json:"from_watermark"`
			ToWatermark      int64    `json:"to_watermark"`
			Trigger          string   `json:"trigger"`
			Status           string   `json:"status"`
			CreatedAtUS      int64    `json:"created_at_us"`
			SelectedRefs     []string `json:"selected_direct_refs"`
			SourceTarget     *struct {
				SourceInstanceID string  `json:"source_instance_id"`
				RepositoryID     *string `json:"repository_id"`
			} `json:"source_target"`
			Application struct {
				KeyInsight    *string          `json:"key_insight"`
				Approach      *string          `json:"approach"`
				DecisionDelta []rawDigestDelta `json:"decision_delta"`
				FailedRoutes  []rawDigestDelta `json:"failed_routes"`
				OutcomeDelta  []rawDigestDelta `json:"outcome_delta"`
				OpenLoops     []rawDigestDelta `json:"open_loops"`
				ResolvedItems []rawDigestDelta `json:"resolved_items"`
				ProgressDelta []rawDigestDelta `json:"progress_delta"`
			} `json:"application"`
		}
		if err := json.Unmarshal(rawVal, &d); err != nil {
			return fmt.Errorf("migrate: parse semantic_digest %q: %w", r.RowID, err)
		}
		var srcRepoID *string
		if d.SourceTarget != nil {
			srcRepoID = d.SourceTarget.RepositoryID
		}
		repoID := firstNonEmptyPtr(d.RepositoryID, d.RepositoryInstID, srcRepoID, r.RepositoryID)
		wtID := firstNonEmptyPtr(d.WorktreeID, d.WorktreeInstID, r.WorktreeID)
		taskID := firstNonEmptyPtr(d.TaskID, r.TaskID)
		if m.isRepoPurged(d.RepositoryID) || m.isRepoPurged(d.RepositoryInstID) ||
			m.isRepoPurged(srcRepoID) || m.isRepoPurged(r.RepositoryID) ||
			m.isWorktreePurged(d.WorktreeID) || m.isWorktreePurged(d.WorktreeInstID) || m.isWorktreePurged(r.WorktreeID) ||
			m.isTaskPurged(d.TaskID) || m.isTaskPurged(r.TaskID) ||
			m.isEpisodePurged(d.EpisodeID) {
			if d.SemanticDigestID != "" {
				m.purgedRevs[d.SemanticDigestID] = true
			}
			m.report.Counts.FilteredPurgedRepoRows++
			continue
		}
		var srcInst *string
		if d.SourceTarget != nil && d.SourceTarget.SourceInstanceID != "" {
			srcInst = strPtr(d.SourceTarget.SourceInstanceID)
		}
		occ, ing := m.timesForSeq(r.Seq, d.CreatedAtUS)
		row := store.SemanticDigest{
			SemanticDigestID: d.SemanticDigestID,
			EpisodeID:        d.EpisodeID,
			SourceInstanceID: srcInst,
			Status:           d.Status,
			TriggerKind:      d.Trigger,
			FromWatermark:    d.FromWatermark,
			ToWatermark:      d.ToWatermark,
			RepositoryID:     repoID,
			WorktreeID:       wtID,
			TaskID:           taskID,
			CreatedAtUS:      d.CreatedAtUS,
			OccurredAtUS:     occ,
			IngestedAtUS:     ing,
			UpdatedSeq:       r.Seq,
			PayloadJSON:      string(rawVal),
		}
		if err := m.tx.UpsertSemanticDigest(row); err != nil {
			return fmt.Errorf("migrate: upsert semantic_digest %s: %w", row.SemanticDigestID, err)
		}
		info := migratedDigestInfo{
			Row:        row,
			DirectRefs: d.SelectedRefs,
		}
		if d.Application.KeyInsight != nil {
			info.KeyInsight = *d.Application.KeyInsight
		}
		if d.Application.Approach != nil {
			info.Approach = *d.Application.Approach
		}
		info.Deltas[0] = toDeltaItems(d.Application.DecisionDelta)
		info.Deltas[1] = toDeltaItems(d.Application.FailedRoutes)
		info.Deltas[2] = toDeltaItems(d.Application.OutcomeDelta)
		info.Deltas[3] = toDeltaItems(d.Application.OpenLoops)
		info.Deltas[4] = toDeltaItems(d.Application.ResolvedItems)
		info.Deltas[5] = toDeltaItems(d.Application.ProgressDelta)
		m.searchInputs.digests = append(m.searchInputs.digests, info)
		m.liveEntityIDs[row.SemanticDigestID] = true
		m.report.Counts.SemanticDigests++
		m.report.Counts.SemanticDigestStatuses[row.Status]++
	}

	// 5c. Semantic Derivation Runs: keep ONLY succeeded runs; SKIP failed/rejected runs!
	runRows, err := m.queryPrefixRows("object:work:semantic_derivation_run:")
	if err != nil {
		return err
	}
	for _, r := range runRows {
		rawVal := unwrapValueOrRaw(r.PayloadJSON)
		var run struct {
			DerivationRunID   string          `json:"derivation_run_id"`
			EpisodeID         *string         `json:"episode_id"`
			EpisodeRevisionID *string         `json:"episode_revision_id"`
			ToWatermark       int64           `json:"to_watermark"`
			Status            string          `json:"status"`
			JobFingerprint    []byte          `json:"job_fingerprint"`
			CreatedAtUS       int64           `json:"created_at_us"`
			QuotaUsage        json.RawMessage `json:"quota_usage"`
			Usage             json.RawMessage `json:"usage"`
			SourceTarget      *struct {
				RepositoryID *string `json:"repository_id"`
			} `json:"source_target"`
		}
		if err := json.Unmarshal(rawVal, &run); err != nil {
			return fmt.Errorf("migrate: parse semantic_derivation_run %q: %w", r.RowID, err)
		}
		if run.Status != "succeeded" {
			m.report.Counts.SkippedFailedDerivationRuns++
			continue
		}
		if m.isRepoPurged(r.RepositoryID) || m.isWorktreePurged(r.WorktreeID) ||
			m.isTaskPurged(r.TaskID) || m.isWorkstreamPurged(r.WorkstreamID) ||
			m.isEpisodePurged(run.EpisodeID) ||
			(run.SourceTarget != nil && m.isRepoPurged(run.SourceTarget.RepositoryID)) ||
			(run.EpisodeRevisionID != nil && m.purgedRevs[*run.EpisodeRevisionID]) {
			m.report.Counts.FilteredPurgedRepoRows++
			continue
		}
		usageJSON := "{}"
		if q := bytes.TrimSpace(run.QuotaUsage); len(q) > 0 && !bytes.Equal(q, []byte("null")) {
			usageJSON = string(q)
		} else if u := bytes.TrimSpace(run.Usage); len(u) > 0 && !bytes.Equal(u, []byte("null")) {
			usageJSON = string(u)
		}
		if err := m.tx.UpsertDerivationRun(store.DerivationRun{
			DerivationRunID:   run.DerivationRunID,
			EpisodeID:         run.EpisodeID,
			EpisodeRevisionID: run.EpisodeRevisionID,
			ToWatermark:       run.ToWatermark,
			Status:            run.Status,
			Fingerprint:       run.JobFingerprint,
			CreatedAtUS:       run.CreatedAtUS,
			UpdatedSeq:        r.Seq,
			UsageJSON:         usageJSON,
			PayloadJSON:       string(rawVal),
		}); err != nil {
			return fmt.Errorf("migrate: upsert derivation_run %s: %w", run.DerivationRunID, err)
		}
		m.liveEntityIDs[run.DerivationRunID] = true
		m.report.Counts.DerivationRunsSucceeded++
	}

	// 5d. Recall Triggers, Recall Needs (downgrading claimed states), and Recall Ledger Events
	if err := m.migrateRecallAndJobsAndConfig(); err != nil {
		return err
	}

	// 5e. Relations (skip edges touching purged/deleted/skipped endpoints)
	if err := m.migrateRelations(); err != nil {
		return err
	}

	return nil
}

func (m *migrator) migrateRecallAndJobsAndConfig() error {
	// Recall Triggers
	trigRows, err := m.queryPrefixRows("projection:recall_trigger:")
	if err != nil {
		return err
	}
	seenTriggerSrcRev := make(map[string]bool)
	for _, r := range trigRows {
		rawVal := unwrapValueOrRaw(r.PayloadJSON)
		var tr struct {
			ContractID       string  `json:"contract_id"`
			SourceRevisionID string  `json:"source_revision_id"`
			RepositoryID     *string `json:"repository_id"`
			WorktreeID       *string `json:"worktree_id"`
			TaskID           *string `json:"task_id"`
			SupportState     *string `json:"support_state"`
			SourceWatermark  int64   `json:"source_watermark"`
		}
		if err := json.Unmarshal(rawVal, &tr); err != nil {
			return fmt.Errorf("migrate: parse recall_trigger %q: %w", r.RowID, err)
		}
		if tr.ContractID == "" {
			tr.ContractID = strings.TrimPrefix(r.RowID, "projection:recall_trigger:")
		}
		if tr.RepositoryID == nil {
			tr.RepositoryID = r.RepositoryID
		}
		if tr.WorktreeID == nil {
			tr.WorktreeID = r.WorktreeID
		}
		if tr.TaskID == nil {
			tr.TaskID = r.TaskID
		}
		if tr.SupportState == nil {
			tr.SupportState = r.SupportState
		}
		if tr.SourceRevisionID == "" || m.deletedRevs[tr.SourceRevisionID] || m.purgedRevs[tr.SourceRevisionID] ||
			(m.useJournalFallback && m.nonCurrentAtomRevs[tr.SourceRevisionID]) ||
			m.isRepoPurged(tr.RepositoryID) || m.isRepoPurged(r.RepositoryID) ||
			m.isWorktreePurged(tr.WorktreeID) || m.isWorktreePurged(r.WorktreeID) ||
			m.isTaskPurged(tr.TaskID) || m.isTaskPurged(r.TaskID) {
			m.report.Counts.FilteredDeletedObjects++
			continue
		}
		if err := m.tx.UpsertRecallTrigger(store.RecallTrigger{
			ContractID:       tr.ContractID,
			SourceRevisionID: tr.SourceRevisionID,
			RepositoryID:     tr.RepositoryID,
			WorktreeID:       tr.WorktreeID,
			TaskID:           tr.TaskID,
			SupportState:     tr.SupportState,
			SourceWatermark:  tr.SourceWatermark,
			PayloadJSON:      string(rawVal),
		}); err != nil {
			return fmt.Errorf("migrate: upsert recall_trigger %s: %w", tr.ContractID, err)
		}
		seenTriggerSrcRev[tr.SourceRevisionID] = true
		m.report.Counts.RecallTriggers++
	}
	if m.useJournalFallback {
		if err := m.compileFallbackRecallTriggers(seenTriggerSrcRev); err != nil {
			return err
		}
	}

	// Recall Needs (downgrade claimed_for_boundary -> presentation_unknown, retrieval_claimed -> retrieval_unknown)
	needRows, err := m.queryPrefixRows("runtime:recall_need:")
	if err != nil {
		return err
	}
	liveNeedIDs := make(map[string]bool)
	for _, r := range needRows {
		rawVal := unwrapRecallNeedPayload(r.PayloadJSON)
		var n struct {
			RecallNeedID                string  `json:"recall_need_id"`
			RevisionID                  string  `json:"revision_id"`
			SessionID                   string  `json:"session_id"`
			ExecutionLaneID             string  `json:"execution_lane_id"`
			TaskID                      string  `json:"task_id"`
			WorkstreamID                string  `json:"workstream_id"`
			EpisodeRevisionID           string  `json:"episode_revision_id"`
			RepositoryID                *string `json:"repository_id"`
			WorktreeID                  *string `json:"worktree_id"`
			ObligationState             string  `json:"obligation_state"`
			DeliveryState               string  `json:"delivery_state"`
			AgentResponse               string  `json:"agent_response"`
			ActivePresentationAttemptID *string `json:"active_presentation_attempt_id"`
			ActiveRetrievalRequestID    *string `json:"active_retrieval_request_id"`
		}
		if err := json.Unmarshal(rawVal, &n); err != nil {
			return fmt.Errorf("migrate: parse recall_need %q: %w", r.RowID, err)
		}
		if n.RecallNeedID == "" || m.deletedRevs[n.RevisionID] || m.purgedRevs[n.RevisionID] ||
			m.purgedRevs[n.EpisodeRevisionID] ||
			m.isRepoPurged(n.RepositoryID) || m.isRepoPurged(r.RepositoryID) ||
			m.isWorktreePurged(n.WorktreeID) || m.isWorktreePurged(r.WorktreeID) ||
			m.purgedTasks[n.TaskID] || m.isTaskPurged(r.TaskID) ||
			m.purgedWorkstreams[n.WorkstreamID] || m.isWorkstreamPurged(r.WorkstreamID) {
			m.report.Counts.FilteredDeletedObjects++
			continue
		}
		downgradeDelivery := n.DeliveryState == string(model.RecallDeliveryClaimedForBoundary)
		downgradeResponse := n.AgentResponse == string(model.RecallResponseRetrievalClaimed)
		payloadJSON := string(rawVal)
		if downgradeDelivery || downgradeResponse {
			var payloadObj map[string]json.RawMessage
			if err := json.Unmarshal(rawVal, &payloadObj); err != nil || payloadObj == nil {
				return fmt.Errorf("migrate: parse recall_need payload object %q: %w", r.RowID, err)
			}
			if downgradeDelivery {
				n.DeliveryState = string(model.RecallDeliveryPresentationUnknown)
				payloadObj["delivery_state"] = json.RawMessage(`"presentation_unknown"`)
				if n.ActivePresentationAttemptID != nil && *n.ActivePresentationAttemptID != "" {
					rawAtt, err := json.Marshal(*n.ActivePresentationAttemptID)
					if err != nil {
						return fmt.Errorf("migrate: marshal active_presentation_attempt_id %q: %w", n.RecallNeedID, err)
					}
					payloadObj["active_presentation_attempt_id"] = rawAtt
				}
			}
			if downgradeResponse {
				n.AgentResponse = string(model.RecallResponseRetrievalUnknown)
				payloadObj["agent_response"] = json.RawMessage(`"retrieval_unknown"`)
				if n.ActiveRetrievalRequestID != nil && *n.ActiveRetrievalRequestID != "" {
					rawReq, err := json.Marshal(*n.ActiveRetrievalRequestID)
					if err != nil {
						return fmt.Errorf("migrate: marshal active_retrieval_request_id %q: %w", n.RecallNeedID, err)
					}
					payloadObj["active_retrieval_request_id"] = rawReq
				}
			}
			updatedPayload, err := json.Marshal(payloadObj)
			if err != nil {
				return fmt.Errorf("migrate: marshal downgraded recall_need %q: %w", n.RecallNeedID, err)
			}
			payloadJSON = string(updatedPayload)
		}
		if err := m.tx.UpsertRecallNeed(store.RecallNeed{
			RecallNeedID:                n.RecallNeedID,
			RevisionID:                  n.RevisionID,
			SessionID:                   n.SessionID,
			ExecutionLaneID:             n.ExecutionLaneID,
			TaskID:                      n.TaskID,
			WorkstreamID:                n.WorkstreamID,
			EpisodeRevisionID:           n.EpisodeRevisionID,
			RepositoryID:                n.RepositoryID,
			WorktreeID:                  n.WorktreeID,
			ObligationState:             n.ObligationState,
			DeliveryState:               n.DeliveryState,
			AgentResponse:               n.AgentResponse,
			ActivePresentationAttemptID: n.ActivePresentationAttemptID,
			ActiveRetrievalRequestID:    n.ActiveRetrievalRequestID,
			UpdatedSeq:                  r.Seq,
			PayloadJSON:                 payloadJSON,
		}); err != nil {
			return fmt.Errorf("migrate: upsert recall_need %s: %w", n.RecallNeedID, err)
		}
		liveNeedIDs[n.RecallNeedID] = true
		m.liveEntityIDs[n.RecallNeedID] = true
		m.report.Counts.RecallNeeds++
	}

	// Recall Ledger Events from journal_events
	for _, ev := range m.jData.recallLedgerEvents {
		if !liveNeedIDs[ev.RecallNeedID] {
			continue
		}
		if _, err := m.tx.AppendRecallLedgerEvent(ev); err != nil {
			return fmt.Errorf("migrate: append recall_ledger_event %s: %w", ev.RecallNeedID, err)
		}
		m.report.Counts.RecallLedgerEvents++
	}

	// Durable Jobs (`runtime:job:*`): reset any state='leased' -> 'queued' (lease_until_us=NULL).
	jobRows, err := m.queryPrefixRows("runtime:job:")
	if err != nil {
		return err
	}
	for _, r := range jobRows {
		rawVal := unwrapValueOrRaw(r.PayloadJSON)
		var j struct {
			JobID             string          `json:"job_id"`
			IdempotencyKey    string          `json:"idempotency_key"`
			Kind              string          `json:"kind"`
			TargetRevision    string          `json:"target_revision"`
			TargetWatermark   int64           `json:"target_watermark"`
			TargetGeneration  int64           `json:"target_generation"`
			AlgorithmRevision string          `json:"algorithm_revision"`
			ModelID           *string         `json:"model_id"`
			Priority          int64           `json:"priority"`
			State             string          `json:"state"`
			Attempt           int64           `json:"attempt"`
			LeaseUntilUS      *int64          `json:"lease_until_us"`
			BackoffUntilUS    *int64          `json:"backoff_until_us"`
			ConfigHash        json.RawMessage `json:"config_hash"`
			Budget            json.RawMessage `json:"budget"`
			Terminal          json.RawMessage `json:"terminal"`
		}
		if err := json.Unmarshal(rawVal, &j); err != nil {
			return fmt.Errorf("migrate: parse job %q: %w", r.RowID, err)
		}
		// Prune retired v1 job kinds cleanly.
		if j.Kind == "phase_refinement_v1" || j.Kind == "procedure_review_v1" || j.Kind == "objects_projection" {
			continue
		}
		if m.isRepoPurged(r.RepositoryID) || m.isWorktreePurged(r.WorktreeID) ||
			m.isTaskPurged(r.TaskID) || m.isWorkstreamPurged(r.WorkstreamID) ||
			m.isPurgedOrDeletedRelationEndpoint(j.TargetRevision) {
			m.report.Counts.FilteredPurgedRepoRows++
			continue
		}
		if j.State == "leased" {
			j.State = "queued"
			j.LeaseUntilUS = nil
		}
		cfgHash := parse32ByteHash(j.ConfigHash)
		budgetJSON := "{}"
		if len(j.Budget) > 0 {
			budgetJSON = string(j.Budget)
		}
		var termJSON *string
		if len(j.Terminal) > 0 && string(j.Terminal) != "null" {
			s := string(j.Terminal)
			termJSON = &s
		}
		occ, _ := m.timesForSeq(r.Seq, 0)
		if err := m.tx.UpsertJob(store.Job{
			JobID:             j.JobID,
			IdempotencyKey:    j.IdempotencyKey,
			Kind:              j.Kind,
			TargetRevision:    j.TargetRevision,
			TargetWatermark:   j.TargetWatermark,
			TargetGeneration:  j.TargetGeneration,
			AlgorithmRevision: j.AlgorithmRevision,
			ModelID:           j.ModelID,
			Priority:          j.Priority,
			State:             j.State,
			Attempt:           j.Attempt,
			LeaseUntilUS:      j.LeaseUntilUS,
			BackoffUntilUS:    j.BackoffUntilUS,
			ConfigHash:        cfgHash,
			BudgetJSON:        budgetJSON,
			TerminalJSON:      termJSON,
			OccurredAtUS:      occ,
			UpdatedSeq:        r.Seq,
		}); err != nil {
			return fmt.Errorf("migrate: upsert job %s: %w", j.JobID, err)
		}
		m.report.Counts.Jobs++
	}

	// Config Audit (`runtime:config:current` / `runtime:config:attempt`)
	if cur, err := m.queryExactRow("runtime:config:current"); err == nil && cur != nil {
		rawVal := unwrapValueOrRaw(cur.PayloadJSON)
		s := string(rawVal)
		m.configCurrentJSON = &s
		var cfg struct {
			ConfigVersion       int64           `json:"config_version"`
			EffectiveConfigHash json.RawMessage `json:"effective_config_hash"`
		}
		if json.Unmarshal(rawVal, &cfg) == nil {
			m.configVersion = cfg.ConfigVersion
			m.effectiveCfgHash = parse32ByteHash(cfg.EffectiveConfigHash)
		}
	}
	if att, err := m.queryExactRow("runtime:config:attempt"); err == nil && att != nil {
		s := string(unwrapValueOrRaw(att.PayloadJSON))
		m.configAttemptJSON = &s
	}

	return nil
}

func (m *migrator) migrateRelations() error {
	if !sqliteTableExists(m.src, "relation_rows") {
		return nil
	}
	stmt, _, err := m.src.Prepare(`
		SELECT relation_kind, source_id, target_id, source_event_seq
		FROM relation_rows
		ORDER BY row_id ASC
	`)
	if err != nil {
		return fmt.Errorf("migrate: prepare relation_rows: %w", err)
	}
	defer stmt.Close()

	for stmt.Step() {
		kind := stmt.ColumnText(0)
		srcID := stmt.ColumnText(1)
		tgtID := stmt.ColumnText(2)
		seq, err := DecodeSeqBlob(stmt.ColumnRawBlob(3))
		if err != nil {
			return fmt.Errorf("migrate: decode relation_rows seq: %w", err)
		}
		// Skip edges touching deleted objects/revisions or purged repos/worktrees/tasks/workstreams/episodes/revisions.
		if m.isPurgedOrDeletedRelationEndpoint(srcID) || m.isPurgedOrDeletedRelationEndpoint(tgtID) {
			continue
		}
		// Skip edges whose source/target is a skipped entity (e.g., purged repo episode/task/workstream).
		// Note: atom_from_source_observation targets obs:*, which we collect into referencedObsIDs!
		if kind == "atom_from_source_observation" {
			if !m.liveEntityIDs[srcID] {
				continue
			}
			m.referencedObsIDs[tgtID] = true
		} else {
			// If we migrated any entities of the corresponding kind and an endpoint isn't live, skip orphaned edge.
			if m.isOrphanedRelationEndpoint(srcID) || m.isOrphanedRelationEndpoint(tgtID) {
				continue
			}
		}

		if err := m.tx.UpsertRelation(store.Relation{
			RelationKind: kind,
			SourceID:     srcID,
			TargetID:     tgtID,
			UpdatedSeq:   seq,
		}); err != nil {
			return fmt.Errorf("migrate: upsert relation %s %s->%s: %w", kind, srcID, tgtID, err)
		}
		m.report.Counts.Relations++
		m.report.Counts.RelationKinds[kind]++
	}
	return stmt.Err()
}

func (m *migrator) isOrphanedRelationEndpoint(id string) bool {
	// Any migrated entity ID (episode/task/workstream/atom/procedure/core_membership/
	// repo/worktree/snapshot/transition/attempt/artifact/result/proposal/digest/run/
	// procedure_usage/procedure_negative/work_binding/recall_need) that was filtered out
	// (e.g. belonging to a purged repo or deleted object), as well as skipped dormant
	// projections (scenario/wiki/core), won't be in liveEntityIDs.
	for _, prefix := range []string{
		"ep:", "task:", "ws:", "atom:", "proc:", "coremem:", "repo:", "wt:",
		"wts:", "wtt:", "att:", "art:", "result:", "proposal:", "sdig:", "srun:",
		"puse:", "pneg:", "wb:", "need:",
		"scenario:", "wiki:", "core:",
	} {
		if strings.HasPrefix(id, prefix) {
			return !m.liveEntityIDs[id]
		}
	}
	return false
}

// ============================================================================
// Step 7: Source Records (Streaming when IncludeRawEvidence == true;
//         referenced observations only by default; v4 session_id IS NULL fallback)
// ============================================================================

func (m *migrator) migrateSourceRecords() error {
	if !m.includeRawEvidence {
		// Count bulk raw evidence rows skipped in lean mode.
		recCount, err := m.countPrefixRows("object:evidence:source_receipt:")
		if err != nil {
			return err
		}
		obsCount, err := m.countPrefixRows("object:evidence:source_observation:")
		if err != nil {
			return err
		}
		surfCount, err := m.countPrefixRows("projection:evidence_surface:")
		if err != nil {
			return err
		}
		m.report.Counts.SkippedRawEvidenceRows = recCount + obsCount + surfCount

		// Migrate ONLY observations directly referenced by migrated atoms/proposals!
		if len(m.referencedObsIDs) == 0 {
			return nil
		}
		obsIDs := make([]string, 0, len(m.referencedObsIDs))
		for id := range m.referencedObsIDs {
			obsIDs = append(obsIDs, id)
		}
		sort.Strings(obsIDs)
		for _, obsID := range obsIDs {
			obsRow, err := m.queryExactRow("object:evidence:source_observation:" + obsID)
			if err != nil {
				return err
			}
			if obsRow == nil {
				continue
			}
			obsVal := unwrapValueOrRaw(obsRow.PayloadJSON)
			var obsMeta struct {
				SourceReceiptRef string `json:"source_receipt_ref"`
			}
			if err := json.Unmarshal(obsVal, &obsMeta); err != nil || obsMeta.SourceReceiptRef == "" {
				continue
			}
			recRow, err := m.queryExactRow("object:evidence:source_receipt:" + obsMeta.SourceReceiptRef)
			if err != nil {
				return err
			}
			if recRow == nil {
				continue
			}
			surfRow, err := m.queryExactRow("projection:evidence_surface:" + obsID)
			if err != nil {
				return err
			}
			if err := m.insertMigratedSourceRecord(recRow, obsRow, surfRow); err != nil {
				return err
			}
		}
		return nil
	}

	// IncludeRawEvidence == true: stream ALL source_receipt rows in bounded 500-row keyset batches.
	if m.useJournalFallback && !m.overlayObjectRows {
		recRows, err := m.queryPrefixRows("object:evidence:source_receipt:")
		if err != nil {
			return err
		}
		for i := range recRows {
			recRow := &recRows[i]
			obsID := extractReceiptObservationID(recRow.PayloadJSON)
			if obsID == "" {
				continue
			}
			obsRow, _ := m.queryExactRow("object:evidence:source_observation:" + obsID)
			if obsRow == nil {
				continue
			}
			surfRow, _ := m.queryExactRow("projection:evidence_surface:" + obsID)
			if err := m.insertMigratedSourceRecord(recRow, obsRow, surfRow); err != nil {
				return err
			}
		}
		return nil
	}

	seenReceipts := make(map[string]bool)
	prefix := "object:evidence:source_receipt:"
	upper := prefixUpperBound(prefix)
	cursor := prefix
	firstPage := true

	for {
		if err := m.ctx.Err(); err != nil {
			return err
		}
		var op string
		if firstPage {
			op = ">="
			firstPage = false
		} else {
			op = ">"
		}
		stmt, _, err := m.src.Prepare(fmt.Sprintf(`
			SELECT row_id, repository_id, worktree_id, task_id, session_id,
			       source_event_seq, typeof(payload_json), payload_json
			FROM object_rows
			WHERE row_id %s ? AND row_id < ?
			ORDER BY row_id ASC
			LIMIT ?
		`, op))
		if err != nil {
			return fmt.Errorf("migrate: prepare stream source_receipt: %w", err)
		}
		stmt.BindText(1, cursor)
		stmt.BindText(2, upper)
		stmt.BindInt64(3, rawEvidenceBatchSize)

		var batch []legacyObjectRow
		for stmt.Step() {
			seq, err := DecodeSeqBlob(stmt.ColumnRawBlob(5))
			if err != nil {
				stmt.Close()
				return fmt.Errorf("migrate: decode source_receipt seq: %w", err)
			}
			rawType := stmt.ColumnText(6)
			decoded, err := m.dec.Decode(rawType, readPayloadColumnBytes(stmt, rawType, 7))
			if err != nil {
				stmt.Close()
				return fmt.Errorf("migrate: decode source_receipt %q: %w", stmt.ColumnText(0), err)
			}
			batch = append(batch, legacyObjectRow{
				RowID:        stmt.ColumnText(0),
				RepositoryID: colNullText(stmt, 1),
				WorktreeID:   colNullText(stmt, 2),
				TaskID:       colNullText(stmt, 3),
				SessionID:    colNullText(stmt, 4),
				PayloadJSON:  decoded,
				Seq:          seq,
			})
		}
		stepErr := stmt.Err()
		stmt.Close()
		if stepErr != nil {
			return fmt.Errorf("migrate: step stream source_receipt: %w", stepErr)
		}
		if len(batch) == 0 {
			break
		}

		for i := range batch {
			recRow := &batch[i]
			cursor = recRow.RowID
			if m.overlayObjectRows {
				seenReceipts[recRow.RowID] = true
				if fb, ok := m.jData.fallbackRows[recRow.RowID]; ok && fb.Seq > recRow.Seq {
					cp := fb
					recRow = &cp
				}
			}
			obsID := extractReceiptObservationID(recRow.PayloadJSON)
			if obsID == "" {
				continue
			}
			obsRow, err := m.queryExactRow("object:evidence:source_observation:" + obsID)
			if err != nil {
				return err
			}
			if obsRow == nil {
				continue
			}
			surfRow, err := m.queryExactRow("projection:evidence_surface:" + obsID)
			if err != nil {
				return err
			}
			if err := m.insertMigratedSourceRecord(recRow, obsRow, surfRow); err != nil {
				return err
			}
		}

		if len(batch) < rawEvidenceBatchSize {
			break
		}
	}

	if m.overlayObjectRows {
		var extra []legacyObjectRow
		for rowID, r := range m.jData.fallbackRows {
			if strings.HasPrefix(rowID, prefix) && !seenReceipts[rowID] {
				extra = append(extra, r)
			}
		}
		sort.Slice(extra, func(i, j int) bool { return extra[i].RowID < extra[j].RowID })
		for i := range extra {
			recRow := &extra[i]
			obsID := extractReceiptObservationID(recRow.PayloadJSON)
			if obsID == "" {
				continue
			}
			obsRow, err := m.queryExactRow("object:evidence:source_observation:" + obsID)
			if err != nil {
				return err
			}
			if obsRow == nil {
				continue
			}
			surfRow, err := m.queryExactRow("projection:evidence_surface:" + obsID)
			if err != nil {
				return err
			}
			if err := m.insertMigratedSourceRecord(recRow, obsRow, surfRow); err != nil {
				return err
			}
		}
	}
	return nil
}

func extractReceiptObservationID(payloadJSON []byte) string {
	rawVal := unwrapValueOrRaw(payloadJSON)
	var rec struct {
		SourceObservationID string `json:"source_observation_id"`
	}
	_ = json.Unmarshal(rawVal, &rec)
	return rec.SourceObservationID
}

func (m *migrator) insertMigratedSourceRecord(recRow, obsRow, surfRow *legacyObjectRow) error {
	recVal := unwrapValueOrRaw(recRow.PayloadJSON)
	obsVal := unwrapValueOrRaw(obsRow.PayloadJSON)

	var rec struct {
		SourceReceiptID      string `json:"source_receipt_id"`
		SourceObservationID  string `json:"source_observation_id"`
		SourceInstanceID     string `json:"source_instance_id"`
		SourceRevision       string `json:"source_revision"`
		SourceRecordIdentity string `json:"source_record_identity"`
		SourceSessionRef     string `json:"source_session_ref"`
		SourceKind           string `json:"source_kind"`
		IdentityDomain       string `json:"identity_domain"`
		ObservationRole      string `json:"observation_role"`
		ArchiveMode          string `json:"archive_mode"`
		SourceSequence       int64  `json:"source_sequence"`
		SourceSequenceOrigin *int64 `json:"source_sequence_origin"`
		CloseWatermark       *int64 `json:"close_watermark"`
		SourceByteRange      *struct {
			Start int64 `json:"start"`
			End   int64 `json:"end"`
		} `json:"source_byte_range"`
		CasRef           string          `json:"cas_ref"`
		ProtectedLength  int64           `json:"protected_length"`
		OriginalLength   int64           `json:"original_length"`
		EventTimeUS      int64           `json:"event_time_us"`
		RecordedAtUS     int64           `json:"recorded_at_us"`
		RepositoryID     *string         `json:"repository_instance_id"`
		WorktreeID       *string         `json:"worktree_instance_id"`
		TaskID           *string         `json:"task_id"`
		UnsupportedClass json.RawMessage `json:"unsupported_record_classification"`
		Lifecycle        json.RawMessage `json:"lifecycle"`
	}
	if err := json.Unmarshal(recVal, &rec); err != nil {
		return fmt.Errorf("migrate: parse source_receipt %q: %w", recRow.RowID, err)
	}
	if m.isRepoPurged(rec.RepositoryID) || m.isRepoPurged(recRow.RepositoryID) || m.isRepoPurged(obsRow.RepositoryID) ||
		m.isWorktreePurged(rec.WorktreeID) || m.isWorktreePurged(recRow.WorktreeID) || m.isWorktreePurged(obsRow.WorktreeID) ||
		m.isTaskPurged(rec.TaskID) || m.isTaskPurged(recRow.TaskID) || m.isTaskPurged(obsRow.TaskID) ||
		(surfRow != nil && (m.isRepoPurged(surfRow.RepositoryID) ||
			m.isWorktreePurged(surfRow.WorktreeID) || m.isTaskPurged(surfRow.TaskID))) {
		m.report.Counts.FilteredPurgedRepoRows++
		return nil
	}

	// Legacy v4 compatibility: when object_rows.session_id IS NULL, fall back to payload.value.source_session_ref!
	sessionRef := ""
	if recRow.SessionID != nil && *recRow.SessionID != "" {
		sessionRef = *recRow.SessionID
	} else if rec.SourceSessionRef != "" {
		sessionRef = rec.SourceSessionRef
		m.report.Counts.V4SessionIDFallbacks++
	}

	var byteStart, byteEnd *int64
	if rec.SourceByteRange != nil {
		s, e := rec.SourceByteRange.Start, rec.SourceByteRange.End
		byteStart, byteEnd = &s, &e
	}
	hasUnsupported := len(rec.UnsupportedClass) > 0 && string(rec.UnsupportedClass) != "null"
	hasLifecycle := len(rec.Lifecycle) > 0 && string(rec.Lifecycle) != "null"

	sr := store.SourceRecord{
		SourceObservationID:  rec.SourceObservationID,
		SourceReceiptID:      rec.SourceReceiptID,
		SourceInstanceID:     rec.SourceInstanceID,
		SourceRevision:       rec.SourceRevision,
		SourceRecordIdentity: rec.SourceRecordIdentity,
		SourceSessionRef:     sessionRef,
		SourceKind:           rec.SourceKind,
		ObservationRole:      rec.ObservationRole,
		ArchiveMode:          rec.ArchiveMode,
		SourceSequence:       rec.SourceSequence,
		SourceSequenceOrigin: rec.SourceSequenceOrigin,
		CloseWatermark:       rec.CloseWatermark,
		ByteStart:            byteStart,
		ByteEnd:              byteEnd,
		CasRef:               rec.CasRef,
		ProtectedLength:      rec.ProtectedLength,
		OriginalLength:       rec.OriginalLength,
		EventTimeUS:          rec.EventTimeUS,
		RecordedAtUS:         rec.RecordedAtUS,
		RepositoryID:         rec.RepositoryID,
		WorktreeID:           rec.WorktreeID,
		TaskID:               rec.TaskID,
		HasUnsupportedClass:  hasUnsupported,
		HasLifecycle:         hasLifecycle,
		IsWeakSessionImport:  model.EvidenceSourceKind(rec.SourceKind).IsSessionTranscript() && !hasLifecycle,
		UpdatedSeq:           recRow.Seq,
		ReceiptJSON:          string(recVal),
		ObservationJSON:      string(obsVal),
	}

	if surfRow != nil {
		surfVal := unwrapValueOrRaw(surfRow.PayloadJSON)
		var surf struct {
			ProtectedText           string `json:"protected_text"`
			SpanHash                string `json:"span_hash"`
			CanonicalizationVersion uint32 `json:"canonicalization_version"`
		}
		if err := json.Unmarshal(surfVal, &surf); err == nil && surf.ProtectedText != "" {
			sr.SurfaceText = strPtr(surf.ProtectedText)
			if surf.SpanHash != "" {
				sr.SurfaceSpanHash = strPtr(surf.SpanHash)
			}
			sSeq := surfRow.Seq
			sr.SurfaceSeq = &sSeq
			sJSON := string(surfVal)
			sr.SurfaceJSON = &sJSON
			if suppHash, err := computeSuppressionRefHash(
				rec.SourceKind,
				rec.IdentityDomain,
				rec.SourceRecordIdentity,
				surf.CanonicalizationVersion,
				surf.ProtectedText,
			); err == nil {
				sr.SuppressionRefHash = strPtr(suppHash)
			}
		}
	}

	if err := m.tx.UpsertSourceRecord(sr); err != nil {
		return fmt.Errorf("migrate: upsert source_record %s: %w", sr.SourceObservationID, err)
	}
	m.searchInputs.sourceRecords = append(m.searchInputs.sourceRecords, sr)
	m.report.Counts.SourceRecords++
	return nil
}

// ============================================================================
// Step 8 & Store Meta Finalization
// ============================================================================

func (m *migrator) countSkippedDormant() error {
	scnCount, err := m.countPrefixRows("object:work:scenario:")
	if err != nil {
		return err
	}
	wikiCount, err := m.countPrefixRows("projection:wiki:")
	if err != nil {
		return err
	}
	m.report.Counts.SkippedScenarios = scnCount
	m.report.Counts.SkippedWikiPages = wikiCount
	return nil
}

func (m *migrator) finalizeStoreMeta(legacyFrontier int64) error {
	return execSQL(m.tx.Conn(), `
		UPDATE store_meta
		SET seq_counter                = ?,
		    object_deletion_generation = ?,
		    scope_purge_generation     = ?,
		    config_version             = ?,
		    effective_config_hash      = ?,
		    config_current_json        = ?,
		    config_attempt_json        = ?
		WHERE id = 1
	`, legacyFrontier, m.maxObjDeletionGen, m.maxScopePurgeGen,
		m.configVersion, m.effectiveCfgHash[:], m.configCurrentJSON, m.configAttemptJSON)
}

// ============================================================================
// Small Pure Helpers
// ============================================================================

type rawDigestDelta struct {
	Label      string   `json:"label"`
	Value      string   `json:"value"`
	DirectRefs []string `json:"direct_refs"`
}

func toDeltaItems(in []rawDigestDelta) []digestDeltaItem {
	if len(in) == 0 {
		return nil
	}
	out := make([]digestDeltaItem, len(in))
	for i, d := range in {
		out[i] = digestDeltaItem{Label: d.Label, Value: d.Value, DirectRefs: d.DirectRefs}
	}
	return out
}

func unwrapJournalPayload(raw []byte) (kind string, val json.RawMessage, ok bool) {
	var env struct {
		Kind  string          `json:"kind"`
		Value json.RawMessage `json:"value"`
	}
	if err := json.Unmarshal(raw, &env); err != nil || env.Kind == "" || len(env.Value) == 0 {
		return "", nil, false
	}
	return env.Kind, env.Value, true
}

// unwrapValueOrRaw returns the inner `.value` when payload_json is a Rust JournalPayload
// envelope `{"kind":"...","value":{...}}`, or raw directly when the row stores a bare struct
// (e.g. runtime:session_import:*).
func unwrapValueOrRaw(raw []byte) json.RawMessage {
	if _, val, ok := unwrapJournalPayload(raw); ok {
		return val
	}
	return raw
}

// unwrapRecallNeedPayload unwraps both synthetic `{"kind":"recall_need","value":{...}}` and
// canonical Rust `{"kind":"recall_ledger_recorded","value":{"kind":"need_recorded","need":{...}}}`
// payloads into the bare RecallNeed JSON object.
func unwrapRecallNeedPayload(raw []byte) json.RawMessage {
	rawVal := unwrapValueOrRaw(raw)
	var env struct {
		Kind string          `json:"kind"`
		Need json.RawMessage `json:"need"`
	}
	if json.Unmarshal(rawVal, &env) == nil && env.Kind == "need_recorded" && len(env.Need) > 0 {
		return env.Need
	}
	return rawVal
}

func (m *migrator) compileFallbackRecallTriggers(seenSrcRev map[string]bool) error {
	for _, atomRow := range m.fallbackCurrentAtoms {
		if seenSrcRev[atomRow.RevisionID] || atomRow.UpdatedSeq <= 0 {
			continue
		}
		var modelAtom model.Atom
		if err := codec.UnmarshalStrict([]byte(atomRow.PayloadJSON), &modelAtom); err != nil {
			continue
		}
		var depGenPtr *uint64
		var supportState *string
		if modelAtom.Scope.Kind == model.ScopeGlobal {
			if m.supportContractCounts[atomRow.RevisionID] != 1 {
				continue
			}
			info, ok := m.validSupportBySucc[atomRow.RevisionID]
			if !ok || info.state != "valid" || info.depGen <= 0 {
				continue
			}
			g := uint64(info.depGen)
			depGenPtr = &g
			supportState = strPtr("valid")
		}
		contract, _, ok := model.CompileAtomFutureCue(
			modelAtom, true, depGenPtr, uint64(atomRow.UpdatedSeq),
		)
		if !ok {
			continue
		}
		payloadBytes, err := codec.MarshalCanonical(contract)
		if err != nil {
			return fmt.Errorf("migrate: marshal fallback recall_trigger %s: %w", atomRow.RevisionID, err)
		}
		contractID := hex.EncodeToString(contract.FutureCueContractID[:])
		if err := m.tx.UpsertRecallTrigger(store.RecallTrigger{
			ContractID:       contractID,
			SourceRevisionID: atomRow.RevisionID,
			RepositoryID:     atomRow.RepositoryID,
			WorktreeID:       atomRow.WorktreeID,
			TaskID:           atomRow.TaskID,
			SupportState:     supportState,
			SourceWatermark:  atomRow.UpdatedSeq,
			PayloadJSON:      string(payloadBytes),
		}); err != nil {
			return fmt.Errorf("migrate: upsert fallback recall_trigger %s: %w", contractID, err)
		}
		seenSrcRev[atomRow.RevisionID] = true
		m.report.Counts.RecallTriggers++
	}
	return nil
}

func normalizeLegacyProcedureJSON(raw json.RawMessage) ([]byte, error) {
	var obj map[string]any
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	if err := dec.Decode(&obj); err != nil {
		return nil, err
	}
	if draftMap, ok := obj["draft"].(map[string]any); ok {
		normalizeLegacyScopeMap(draftMap["scope"])
	}
	return codec.MarshalCanonical(obj)
}

func readPayloadColumnBytes(stmt *sqlite3.Stmt, sqlType string, col int) []byte {
	switch sqlType {
	case "null":
		return nil
	case "text":
		return []byte(stmt.ColumnText(col))
	default:
		return cloneBytes(stmt.ColumnRawBlob(col))
	}
}

func deletionTargetRefFromMap(tgt map[string]any) string {
	for _, k := range []string{"atom_id", "procedure_id", "core_membership_id"} {
		if s, ok := tgt[k].(string); ok && s != "" {
			return s
		}
	}
	return ""
}

func parseRecallLedgerEvent(decoded []byte, occUS, seq int64) (store.RecallLedgerEvent, bool) {
	rawVal := unwrapValueOrRaw(decoded)
	var env struct {
		Kind    string          `json:"kind"`
		Need    json.RawMessage `json:"need"`
		Attempt json.RawMessage `json:"attempt"`
		Outcome json.RawMessage `json:"outcome"`
	}
	if err := json.Unmarshal(rawVal, &env); err != nil || env.Kind == "" {
		return store.RecallLedgerEvent{}, false
	}
	var sub json.RawMessage
	switch env.Kind {
	case "need_recorded":
		sub = env.Need
	case "presentation_attempt":
		sub = env.Attempt
	case "retrieval_outcome":
		sub = env.Outcome
	default:
		return store.RecallLedgerEvent{}, false
	}
	var idHolder struct {
		RecallNeedID     string  `json:"recall_need_id"`
		RetirementReason *string `json:"retirement_reason"`
	}
	if err := json.Unmarshal(sub, &idHolder); err != nil || idHolder.RecallNeedID == "" {
		return store.RecallLedgerEvent{}, false
	}
	return store.RecallLedgerEvent{
		RecallNeedID:     idHolder.RecallNeedID,
		EventKind:        env.Kind,
		RetirementReason: idHolder.RetirementReason,
		OccurredAtUS:     occUS,
		SourceSeq:        seq,
		PayloadJSON:      string(rawVal),
	}, true
}

func parse32ByteHash(raw json.RawMessage) [32]byte {
	var out [32]byte
	if len(raw) == 0 || string(raw) == "null" {
		return out
	}
	var arr [32]byte
	if err := json.Unmarshal(raw, &arr); err == nil {
		return arr
	}
	var hexStr string
	if err := json.Unmarshal(raw, &hexStr); err == nil && len(hexStr) == 64 {
		for i := 0; i < 32; i++ {
			hi := fromHexNibble(hexStr[2*i])
			lo := fromHexNibble(hexStr[2*i+1])
			if hi < 0 || lo < 0 {
				return out
			}
			arr[i] = byte((hi << 4) | lo)
		}
		return arr
	}
	return out
}

func fromHexNibble(c byte) int {
	switch {
	case c >= '0' && c <= '9':
		return int(c - '0')
	case c >= 'a' && c <= 'f':
		return int(c-'a') + 10
	case c >= 'A' && c <= 'F':
		return int(c-'A') + 10
	default:
		return -1
	}
}

func querySingleInt64(conn *sqlite3.Conn, q string, args ...any) (int64, error) {
	stmt, _, err := conn.Prepare(q)
	if err != nil {
		return 0, err
	}
	defer stmt.Close()
	if err := bindArgs(stmt, args); err != nil {
		return 0, err
	}
	if !stmt.Step() {
		return 0, stmt.Err()
	}
	return stmt.ColumnInt64(0), nil
}

func execSQL(conn *sqlite3.Conn, q string, args ...any) error {
	stmt, _, err := conn.Prepare(q)
	if err != nil {
		return err
	}
	defer stmt.Close()
	if err := bindArgs(stmt, args); err != nil {
		return err
	}
	return stmt.Exec()
}

func bindArgs(stmt *sqlite3.Stmt, args []any) error {
	for i, a := range args {
		idx := i + 1
		switch v := a.(type) {
		case nil:
			stmt.BindNull(idx)
		case string:
			stmt.BindText(idx, v)
		case *string:
			if v == nil {
				stmt.BindNull(idx)
			} else {
				stmt.BindText(idx, *v)
			}
		case int:
			stmt.BindInt64(idx, int64(v))
		case int64:
			stmt.BindInt64(idx, v)
		case *int64:
			if v == nil {
				stmt.BindNull(idx)
			} else {
				stmt.BindInt64(idx, *v)
			}
		case bool:
			if v {
				stmt.BindInt64(idx, 1)
			} else {
				stmt.BindInt64(idx, 0)
			}
		case []byte:
			if v == nil {
				stmt.BindNull(idx)
			} else {
				stmt.BindBlob(idx, v)
			}
		default:
			return fmt.Errorf("migrate: unsupported bind arg type %T", a)
		}
	}
	return nil
}

func colNullText(stmt *sqlite3.Stmt, col int) *string {
	if stmt.ColumnType(col) == sqlite3.NULL {
		return nil
	}
	s := stmt.ColumnText(col)
	return &s
}

func colNullInt64(stmt *sqlite3.Stmt, col int) *int64 {
	if stmt.ColumnType(col) == sqlite3.NULL {
		return nil
	}
	v := stmt.ColumnInt64(col)
	return &v
}

func strPtr(s string) *string { return &s }

func nonEmptyStrPtr(s string) *string {
	if s == "" {
		return nil
	}
	return &s
}

func isProcedureTerminalState(state string) bool {
	switch state {
	case "superseded", "rolled_back", "suspended":
		return true
	default:
		return false
	}
}

func cloneBytes(b []byte) []byte {
	if b == nil {
		return nil
	}
	out := make([]byte, len(b))
	copy(out, b)
	return out
}
