package migrate

import (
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

	"evertrace/core/codec"
	"evertrace/core/model"
	"evertrace/core/security"
	"evertrace/storage/sqlite"
	"evertrace/storage/store"
	"github.com/google/uuid"
	"github.com/ncruces/go-sqlite3"
	"golang.org/x/sys/unix"
)

const rawEvidenceBatchSize = 500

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

	metaFrontier, metaSchemaVer, err := readLegacyStoreMeta(srcRO.conn)
	if err != nil {
		return nil, err
	}
	report.LegacySchemaVersion = metaSchemaVer

	journalFrontier, err := readLegacyJournalFrontier(srcRO.conn)
	if err != nil {
		return nil, err
	}
	objRowCount, err := sqlite.QuerySingleInt64(srcRO.conn, `SELECT COUNT(*) FROM object_rows`)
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

	jData, err := scanLegacyJournal(
		ctx, srcRO.conn, dec, useJournalFallback, overlayObjectRows, metaFrontier, report,
	)
	if err != nil {
		return nil, err
	}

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

		if err := m.migrateTombstones(); err != nil {
			return err
		}

		if err := m.migrateWorkspaceAndCatalog(); err != nil {
			return err
		}

		if err := m.migrateMemoriesAndProcedures(); err != nil {
			return err
		}

		if err := m.migrateProposals(); err != nil {
			return err
		}

		if err := m.migrateEpisodesDigestsAndGraph(); err != nil {
			return err
		}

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

		if err := m.migrateSourceRecords(); err != nil {
			return err
		}

		if err := m.countSkippedDormant(); err != nil {
			return err
		}

		m.searchInputs.suppressedHashes = m.suppressedHashes
		if err := rebuildSearchIndex(tx, m.searchInputs); err != nil {
			return err
		}

		if err := m.finalizeStoreMeta(legacyFrontier); err != nil {
			return err
		}
		return nil
	})
	if err != nil {
		return nil, err
	}

	if err := verifyStagedV2Store(ctx, dstStore, report); err != nil {
		return nil, err
	}

	if err := dstStore.Compact(ctx); err != nil {
		return nil, fmt.Errorf("migrate: compact staged store: %w", err)
	}
	if err := dstStore.Close(); err != nil {
		return nil, fmt.Errorf("migrate: close staged store: %w", err)
	}
	dstClosed = true

	if stageLockPath, lErr := store.SiblingLockPath(stageDir); lErr == nil {
		_ = os.Remove(stageLockPath)
	}

	copied, err := copyNonDBAssets(srcDir, stageDir)
	if err != nil {
		return nil, err
	}
	report.CopiedFiles = copied

	if err := srcRO.Close(); err != nil {
		return nil, fmt.Errorf("migrate: close source ro handle: %w", err)
	}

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

	// Use unix.Rename (not os.Rename): Go's os.Rename rejects even empty target dirs
	// with EEXIST on Unix, whereas Linux rename(2) atomically replaces empty dirs.
	if !opts.DryRun {
		if err := unix.Rename(stageDir, targetDir); err != nil {
			return nil, fmt.Errorf("migrate: atomic rename %q -> %q: %w", stageDir, targetDir, err)
		}
		stagedRenamed = true
		if err := security.FsyncDir(filepath.Dir(targetDir)); err != nil {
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
	return m.tx.SetMigrationMeta(store.MigrationMeta{
		SeqCounter:               legacyFrontier,
		ObjectDeletionGeneration: m.maxObjDeletionGen,
		ScopePurgeGeneration:     m.maxScopePurgeGen,
		ConfigVersion:            m.configVersion,
		EffectiveConfigHash:      m.effectiveCfgHash,
		ConfigCurrentJSON:        m.configCurrentJSON,
		ConfigAttemptJSON:        m.configAttemptJSON,
	})
}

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

func unwrapValueOrRaw(raw []byte) json.RawMessage {
	if _, val, ok := unwrapJournalPayload(raw); ok {
		return val
	}
	return raw
}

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
	obj, err := unmarshalJSONMapPreserveNumbers(raw)
	if err != nil {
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
		if decoded, err := hex.DecodeString(hexStr); err == nil && len(decoded) == 32 {
			copy(out[:], decoded)
			return out
		}
	}
	return out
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

func sortAndMarkCurrent[T any](
	items []T,
	key func(*T) (entityID string, orderKey int64, revID string),
	setCurrent func(*T, bool),
) {
	sort.Slice(items, func(i, j int) bool {
		ea, oa, ra := key(&items[i])
		eb, ob, rb := key(&items[j])
		if ea != eb {
			return ea < eb
		}
		if oa != ob {
			return oa < ob
		}
		return ra < rb
	})
	for i := range items {
		curID, _, _ := key(&items[i])
		isCur := i == len(items)-1
		if !isCur {
			nextID, _, _ := key(&items[i+1])
			isCur = nextID != curID
		}
		setCurrent(&items[i], isCur)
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
