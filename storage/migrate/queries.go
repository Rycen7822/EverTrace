package migrate

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"strings"

	"evertrace/core/model"
	"evertrace/storage/sqlite"
	"evertrace/storage/store"
	"github.com/ncruces/go-sqlite3"
)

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

	deletedTargets    map[string]bool
	deletedObjectIDs  map[string]bool
	deletedRevs       map[string]bool
	purgedRepos       map[string]bool
	purgedWorktrees   map[string]bool
	purgedTasks       map[string]bool
	purgedWorkstreams map[string]bool
	purgedEpisodes    map[string]bool
	purgedObjects     map[string]bool
	purgedObjectIDs   map[string]bool
	purgedRevs        map[string]bool
	suppressedHashes  map[string]bool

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

const legacyObjectRowSelectCols = `
	row_id, object_kind, object_id, current_revision_id,
	lifecycle, epistemic, authority, publication_state, support_state,
	repository_id, worktree_id, task_id, workstream_id, session_id,
	source_event_seq, typeof(payload_json), payload_json
`

func scanLegacyObjectRow(stmt *sqlite3.Stmt, dec *LegacyPayloadDecoder) (legacyObjectRow, error) {
	rowID := stmt.ColumnText(0)
	seq, err := DecodeSeqBlob(stmt.ColumnRawBlob(14))
	if err != nil {
		return legacyObjectRow{}, fmt.Errorf("migrate: decode seq for %q: %w", rowID, err)
	}
	rawType := stmt.ColumnText(15)
	decoded, err := dec.Decode(rawType, readPayloadColumnBytes(stmt, rawType, 16))
	if err != nil {
		return legacyObjectRow{}, fmt.Errorf("migrate: decode payload for %q: %w", rowID, err)
	}
	return legacyObjectRow{
		RowID:            rowID,
		ObjectKind:       stmt.ColumnText(1),
		ObjectID:         stmt.ColumnText(2),
		CurrentRevID:     stmt.ColumnText(3),
		Lifecycle:        stmt.ColumnText(4),
		Epistemic:        stmt.ColumnText(5),
		Authority:        stmt.ColumnText(6),
		PublicationState: stmt.ColumnText(7),
		SupportState:     sqlite.ScanNullText(stmt, 8),
		RepositoryID:     sqlite.ScanNullText(stmt, 9),
		WorktreeID:       sqlite.ScanNullText(stmt, 10),
		TaskID:           sqlite.ScanNullText(stmt, 11),
		WorkstreamID:     sqlite.ScanNullText(stmt, 12),
		SessionID:        sqlite.ScanNullText(stmt, 13),
		PayloadJSON:      decoded,
		Seq:              seq,
	}, nil
}

func (m *migrator) queryPrefixObjectRows(prefix string) ([]legacyObjectRow, error) {
	upper := prefixUpperBound(prefix)
	var out []legacyObjectRow
	err := sqlite.ForEach(m.src, `SELECT `+legacyObjectRowSelectCols+`
		FROM object_rows
		WHERE row_id >= ? AND row_id < ?
		ORDER BY row_id ASC
	`, func(stmt *sqlite3.Stmt) error {
		if err := m.ctx.Err(); err != nil {
			return err
		}
		row, err := scanLegacyObjectRow(stmt, m.dec)
		if err != nil {
			return err
		}
		out = append(out, row)
		return nil
	}, prefix, upper)
	if err != nil {
		return nil, fmt.Errorf("migrate: query object_rows prefix %q: %w", prefix, err)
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
	row, err := sqlite.QueryOne(conn, `SELECT `+legacyObjectRowSelectCols+`
		FROM object_rows
		WHERE row_id = ?
	`, func(stmt *sqlite3.Stmt) (legacyObjectRow, error) {
		return scanLegacyObjectRow(stmt, dec)
	}, rowID)
	if errors.Is(err, sqlite.ErrNotFound) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &row, nil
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
	n, err := sqlite.QuerySingleInt64(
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
		exists, qErr := sqlite.QuerySingleInt64(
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
