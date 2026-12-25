package search

import (
	"encoding/json"
	"fmt"
	"math"
	"sort"
	"strings"

	"evertrace/internal/model"
	"evertrace/internal/store"
	"evertrace/internal/vector"
	"github.com/ncruces/go-sqlite3"
)

// HardFilter captures every pre-LIMIT SQLite search_docs predicate and its
// superset vector.ScopeFilter translation.
type HardFilter struct {
	ReadableRefs               map[string]struct{} // nil = unrestricted; non-nil empty = fail closed
	ConditionLiterals          []string            // matched via instr(s.text, ?) — NEVER LIKE!
	ExcludedIdentifiers        []string            // excluded via doc_id/candidate_id/source_ref inequality + instr(s.text, ?) = 0
	ProcedureRevisions         map[string]struct{} // nil = unrestricted; non-nil limits procedure_revision candidates
	MethodProposalRevisions    map[string]struct{} // non-nil limits revision_proposal_revision candidates
	ObjectKind                 string
	RequestedObjectKind        string
	StateRevisions             map[string]struct{} // nil = unrestricted
	TaskID                     string
	RepositoryID               string
	WorktreeID                 string
	BoundRepositoryID          string // AND-enforced workspace ceiling when ScopeBoundary narrows
	BoundWorktreeID            string // AND-enforced worktree ceiling when ScopeBoundary narrows
	InheritedGlobalConstraints map[string]struct{}
	SourceKind                 string
	SourceRole                 string
	SourceRoles                []string
	ContentTrust               string
	CaptureCompleteness        string
	Authority                  string
	Lifecycle                  string
	ObjectOnly                 bool
	EvidenceOnly               bool
	GlobalOnly                 bool
	CurrentOnly                bool
	ExcludeOpenWorkEpisodes    bool
	SuppressedHashes           map[string]struct{}
	SuppressedRefs             map[string]struct{}
	ExcludeSuppressedDB        bool
	EventTimeAsOf              *int64
	EventTimeBefore            *int64
	EventTimeAfter             *int64
	EventTimeInterval          *[2]int64
	SourceSeqAtMost            *uint64
	SourceSeqBefore            *uint64
	SourceSeqAfter             *uint64
	ValidityAsOf               *int64
	ValidityStartsBefore       *int64
	ValidityStartsAfter        *int64
	ValidityInterval           *[2]int64
}

// ToVectorScopeFilter builds the superset metadata pre-filter evaluated before
// SQ8 dot products so out-of-scope vectors never saturate top-K.
func (f HardFilter) ToVectorScopeFilter() vector.ScopeFilter {
	var kinds []string
	if f.ObjectKind != "" {
		kinds = append(kinds, f.ObjectKind)
	}
	if f.RequestedObjectKind != "" && f.RequestedObjectKind != f.ObjectKind {
		kinds = append(kinds, f.RequestedObjectKind)
	}
	return vector.ScopeFilter{
		ObjectKinds:        kinds,
		GlobalOnly:         f.GlobalOnly,
		TaskID:             f.TaskID,
		RepoID:             f.RepositoryID,
		WtID:               f.WorktreeID,
		IncludeGlobalAtoms: len(f.InheritedGlobalConstraints) > 0,
	}
}

// ValidateSearchDoc enforces EverTrace projection invariants (including preventing
// open work_episode rows from entering non-canonical lexical/vector search).
func ValidateSearchDoc(doc store.SearchDoc, canonical bool) error {
	if doc.DocID == "" || doc.InstructionAuthority != "none" {
		return ErrCorrupt
	}
	if doc.RowVariant == "object" {
		if !canonical && doc.ObjectKind != nil && *doc.ObjectKind == "work_episode" {
			if doc.Lifecycle == nil || *doc.Lifecycle != "terminal" {
				return ErrCorrupt
			}
		}
	}
	return nil
}

const searchDocSelectCols = `
	s.doc_id, s.row_variant, s.candidate_id, s.source_ref, s.source_kind, s.object_kind,
	s.currentness, s.lifecycle, s.epistemic, s.authority, s.instruction_authority,
	s.source_role, s.content_trust, s.capture_completeness, s.task_id, s.repository_id,
	s.worktree_id, s.event_time_us, s.recorded_at_us, s.source_sequence, s.time_domain,
	s.retrieval_completeness, s.suppression_ref_hash, s.text, s.updated_seq
`

// buildFilterClauses builds parameterized WHERE clauses and arguments for HardFilter.
// Returns (nil, nil, false) if the filter is statically unsatisfiable (e.g. empty ReadableRefs).
func (f HardFilter) buildFilterClauses() (conds []string, args []any, satisfiable bool) {
	if f.ReadableRefs != nil {
		if len(f.ReadableRefs) == 0 {
			return nil, nil, false
		}
		refs := sortedSetKeys(f.ReadableRefs)
		ph := sqlPlaceholders(len(refs))
		conds = append(conds, `(s.candidate_id IN (`+ph+`) OR s.source_ref IN (`+ph+`))`)
		for _, id := range refs {
			args = append(args, id)
		}
		for _, id := range refs {
			args = append(args, id)
		}
	}

	if f.StateRevisions != nil {
		if len(f.StateRevisions) == 0 {
			return nil, nil, false
		}
		revs := sortedSetKeys(f.StateRevisions)
		conds = append(conds, `s.candidate_id IN (`+sqlPlaceholders(len(revs))+`)`)
		for _, id := range revs {
			args = append(args, id)
		}
	}

	if f.MethodProposalRevisions != nil {
		if len(f.MethodProposalRevisions) == 0 {
			conds = append(conds, `(s.object_kind IS NULL OR s.object_kind <> 'revision_proposal_revision')`)
		} else {
			revs := sortedSetKeys(f.MethodProposalRevisions)
			conds = append(conds, `(s.object_kind IS NULL OR s.object_kind <> 'revision_proposal_revision' OR s.candidate_id IN (`+sqlPlaceholders(len(revs))+`))`)
			for _, id := range revs {
				args = append(args, id)
			}
		}
	}

	if f.ProcedureRevisions != nil {
		if len(f.ProcedureRevisions) == 0 {
			conds = append(conds, `(s.object_kind IS NULL OR s.object_kind <> 'procedure_revision')`)
		} else {
			revs := sortedSetKeys(f.ProcedureRevisions)
			conds = append(conds, `(s.object_kind IS NULL OR s.object_kind <> 'procedure_revision' OR s.candidate_id IN (`+sqlPlaceholders(len(revs))+`))`)
			for _, id := range revs {
				args = append(args, id)
			}
		}
	}

	if f.ObjectKind != "" {
		conds = append(conds, `s.object_kind = ?`)
		args = append(args, f.ObjectKind)
	}
	if f.RequestedObjectKind != "" {
		conds = append(conds, `s.object_kind = ?`)
		args = append(args, f.RequestedObjectKind)
	}
	if f.GlobalOnly {
		conds = append(conds, `s.task_id IS NULL AND s.repository_id IS NULL AND s.worktree_id IS NULL`)
	}
	if f.ObjectOnly && f.EvidenceOnly {
		return nil, nil, false
	}
	if f.ObjectOnly {
		conds = append(conds, `s.row_variant = 'object'`)
	}
	if f.EvidenceOnly {
		conds = append(conds, `s.row_variant = 'evidence_surface'`)
	}
	if f.CurrentOnly {
		conds = append(conds, `s.currentness = 'current'`)
	}
	if f.ExcludeOpenWorkEpisodes {
		conds = append(conds, `(s.object_kind IS NULL OR s.object_kind <> 'work_episode' OR s.lifecycle = 'terminal')`)
	}

	var scopeOr []string
	if f.TaskID != "" {
		scopeOr = append(scopeOr, `s.task_id = ?`)
		args = append(args, f.TaskID)
	}
	if f.RepositoryID != "" {
		scopeOr = append(scopeOr, `s.repository_id = ?`)
		args = append(args, f.RepositoryID)
	}
	if f.WorktreeID != "" {
		scopeOr = append(scopeOr, `s.worktree_id = ?`)
		args = append(args, f.WorktreeID)
	}
	if len(scopeOr) > 0 {
		if len(f.InheritedGlobalConstraints) > 0 {
			refs := sortedSetKeys(f.InheritedGlobalConstraints)
			scopeOr = append(scopeOr, `(s.object_kind = 'atom_revision' AND s.currentness = 'current' AND s.task_id IS NULL AND s.repository_id IS NULL AND s.worktree_id IS NULL AND s.candidate_id IN (`+sqlPlaceholders(len(refs))+`))`)
			for _, id := range refs {
				args = append(args, id)
			}
		}
		conds = append(conds, `(`+strings.Join(scopeOr, ` OR `)+`)`)
	}
	if f.BoundRepositoryID != "" {
		conds = append(conds, `(s.repository_id IS NULL OR s.repository_id = ?)`)
		args = append(args, f.BoundRepositoryID)
	}
	if f.BoundWorktreeID != "" {
		conds = append(conds, `(s.worktree_id IS NULL OR s.worktree_id = ?)`)
		args = append(args, f.BoundWorktreeID)
	}

	for _, kv := range [][2]string{
		{"s.source_kind", f.SourceKind},
		{"s.source_role", f.SourceRole},
		{"s.content_trust", f.ContentTrust},
		{"s.capture_completeness", f.CaptureCompleteness},
		{"s.authority", f.Authority},
		{"s.lifecycle", f.Lifecycle},
	} {
		if kv[1] != "" {
			conds = append(conds, kv[0]+` = ?`)
			args = append(args, kv[1])
		}
	}

	if len(f.SourceRoles) > 0 {
		conds = append(conds, `s.source_role IN (`+sqlPlaceholders(len(f.SourceRoles))+`)`)
		for _, r := range f.SourceRoles {
			args = append(args, r)
		}
	}

	if f.ExcludeSuppressedDB {
		conds = append(conds, `(s.suppression_ref_hash IS NULL OR NOT EXISTS (SELECT 1 FROM suppression_hashes sh WHERE sh.ref_hash = s.suppression_ref_hash))`)
	}
	if len(f.SuppressedHashes) > 0 {
		hashes := sortedSetKeys(f.SuppressedHashes)
		conds = append(conds, `(s.suppression_ref_hash IS NULL OR s.suppression_ref_hash NOT IN (`+sqlPlaceholders(len(hashes))+`))`)
		for _, h := range hashes {
			args = append(args, h)
		}
	}
	if len(f.SuppressedRefs) > 0 {
		refs := sortedSetKeys(f.SuppressedRefs)
		ph := sqlPlaceholders(len(refs))
		conds = append(conds, `(s.candidate_id IS NULL OR s.candidate_id NOT IN (`+ph+`)) AND (s.source_ref IS NULL OR s.source_ref NOT IN (`+ph+`))`)
		for _, ref := range refs {
			args = append(args, ref)
		}
		for _, ref := range refs {
			args = append(args, ref)
		}
	}

	for _, lit := range f.ConditionLiterals {
		if lit == "" {
			continue
		}
		// Strictly instr() — immune to SQL LIKE % and _ wildcards.
		conds = append(conds, `instr(s.text, ?) > 0`)
		args = append(args, lit)
	}
	for _, ex := range f.ExcludedIdentifiers {
		if ex == "" {
			continue
		}
		conds = append(conds, `s.doc_id <> ? AND (s.candidate_id IS NULL OR s.candidate_id <> ?) AND (s.source_ref IS NULL OR s.source_ref <> ?) AND instr(s.text, ?) = 0`)
		args = append(args, ex, ex, ex, ex)
	}

	const sqlEventTimeDomain = `s.time_domain IN ('event_time', 'source_timestamp', 'event')`
	if f.EventTimeAsOf != nil {
		conds = append(conds, sqlEventTimeDomain+` AND s.event_time_us <= ?`)
		args = append(args, *f.EventTimeAsOf)
	}
	if f.EventTimeBefore != nil {
		conds = append(conds, sqlEventTimeDomain+` AND s.event_time_us < ?`)
		args = append(args, *f.EventTimeBefore)
	}
	if f.EventTimeAfter != nil {
		conds = append(conds, sqlEventTimeDomain+` AND s.event_time_us > ?`)
		args = append(args, *f.EventTimeAfter)
	}
	if f.EventTimeInterval != nil {
		conds = append(conds, sqlEventTimeDomain+` AND s.event_time_us >= ? AND s.event_time_us < ?`)
		args = append(args, f.EventTimeInterval[0], f.EventTimeInterval[1])
	}

	if f.SourceSeqAtMost != nil || f.SourceSeqBefore != nil || f.SourceSeqAfter != nil {
		if f.ObjectOnly {
			return nil, nil, false
		}
		conds = append(conds, `s.row_variant = 'evidence_surface' AND s.source_sequence >= 0`)
		if f.SourceSeqAtMost != nil && *f.SourceSeqAtMost <= math.MaxInt64 {
			conds = append(conds, `s.source_sequence <= ?`)
			args = append(args, int64(*f.SourceSeqAtMost))
		}
		if f.SourceSeqBefore != nil {
			if *f.SourceSeqBefore == 0 {
				return nil, nil, false
			}
			if *f.SourceSeqBefore <= math.MaxInt64 {
				conds = append(conds, `s.source_sequence < ?`)
				args = append(args, int64(*f.SourceSeqBefore))
			}
		}
		if f.SourceSeqAfter != nil {
			if *f.SourceSeqAfter >= math.MaxInt64 {
				return nil, nil, false
			}
			conds = append(conds, `s.source_sequence > ?`)
			args = append(args, int64(*f.SourceSeqAfter))
		}
	}

	if f.ValidityAsOf != nil || f.ValidityStartsBefore != nil ||
		f.ValidityStartsAfter != nil || f.ValidityInterval != nil {
		if f.EvidenceOnly || !f.ObjectOnly {
			return nil, nil, false
		}
		conds = append(conds, `s.row_variant = 'object' AND s.object_kind = 'atom_revision'`)
		const (
			sqlVFrom  = `json_extract(a.payload_json, '$.validity_interval.valid_from_us')`
			sqlVUntil = `json_extract(a.payload_json, '$.validity_interval.valid_until_us')`
		)
		vConds := []string{
			`a.revision_id = s.candidate_id`,
			`json_valid(a.payload_json) = 1`,
			`typeof(` + sqlVFrom + `) = 'integer'`,
			sqlVFrom + ` >= 0`,
			`(` + sqlVUntil + ` IS NULL OR (typeof(` + sqlVUntil + `) = 'integer' AND ` +
				sqlVUntil + ` > ` + sqlVFrom + `))`,
		}
		if f.ValidityAsOf != nil {
			vConds = append(vConds,
				sqlVFrom+` <= ? AND (`+sqlVUntil+` IS NULL OR `+sqlVUntil+` > ?)`,
			)
			args = append(args, *f.ValidityAsOf, *f.ValidityAsOf)
		}
		if f.ValidityStartsBefore != nil {
			vConds = append(vConds, sqlVFrom+` < ?`)
			args = append(args, *f.ValidityStartsBefore)
		}
		if f.ValidityStartsAfter != nil {
			vConds = append(vConds, sqlVFrom+` > ?`)
			args = append(args, *f.ValidityStartsAfter)
		}
		if f.ValidityInterval != nil {
			vConds = append(vConds,
				sqlVFrom+` < ? AND (`+sqlVUntil+` IS NULL OR `+sqlVUntil+` > ?)`,
			)
			args = append(args, f.ValidityInterval[1], f.ValidityInterval[0])
		}
		conds = append(conds, `EXISTS (SELECT 1 FROM atoms a WHERE `+strings.Join(vConds, ` AND `)+`)`)
	}

	return conds, args, true
}

func isEventTimeDomain(domain string) bool {
	return domain == "event_time" || domain == "source_timestamp" || domain == "event"
}

type sourceStreamKey struct {
	instanceID string
	revision   string
}

func loadAtomValidityMap(rx *store.ReadTx, revIDs []string) map[string]model.ValidityInterval {
	out := make(map[string]model.ValidityInterval)
	if rx == nil || len(revIDs) == 0 {
		return out
	}
	dedup := make([]string, 0, len(revIDs))
	seen := make(map[string]struct{}, len(revIDs))
	for _, id := range revIDs {
		if id == "" {
			continue
		}
		if _, dup := seen[id]; !dup {
			seen[id] = struct{}{}
			dedup = append(dedup, id)
		}
	}
	if len(dedup) == 0 {
		return out
	}
	stmt, _, err := rx.Conn().Prepare(
		`SELECT revision_id, payload_json FROM atoms WHERE revision_id IN (` +
			sqlPlaceholders(len(dedup)) + `)`,
	)
	if err != nil {
		return out
	}
	defer stmt.Close()
	for i, id := range dedup {
		stmt.BindText(i+1, id)
	}
	type rawValidityEnvelope struct {
		ValidityInterval *struct {
			ValidFromUS  *int64 `json:"valid_from_us"`
			ValidUntilUS *int64 `json:"valid_until_us"`
		} `json:"validity_interval"`
	}
	for stmt.Step() {
		revID := stmt.ColumnText(0)
		var env rawValidityEnvelope
		if json.Unmarshal([]byte(stmt.ColumnText(1)), &env) != nil ||
			env.ValidityInterval == nil || env.ValidityInterval.ValidFromUS == nil {
			continue
		}
		vi := model.ValidityInterval{
			ValidFromUS:  *env.ValidityInterval.ValidFromUS,
			ValidUntilUS: env.ValidityInterval.ValidUntilUS,
		}
		if vi.Validate() == nil {
			out[revID] = vi
		}
	}
	return out
}

func loadSourceStreamMap(rx *store.ReadTx, obsIDs []string) map[string]sourceStreamKey {
	out := make(map[string]sourceStreamKey)
	if rx == nil || len(obsIDs) == 0 {
		return out
	}
	dedup := make([]string, 0, len(obsIDs))
	seen := make(map[string]struct{}, len(obsIDs))
	for _, id := range obsIDs {
		if id == "" {
			continue
		}
		if _, dup := seen[id]; !dup {
			seen[id] = struct{}{}
			dedup = append(dedup, id)
		}
	}
	if len(dedup) == 0 {
		return out
	}
	stmt, _, err := rx.Conn().Prepare(
		`SELECT source_observation_id, source_instance_id, source_revision ` +
			`FROM source_records WHERE source_observation_id IN (` +
			sqlPlaceholders(len(dedup)) + `)`,
	)
	if err != nil {
		return out
	}
	defer stmt.Close()
	for i, id := range dedup {
		stmt.BindText(i+1, id)
	}
	for stmt.Step() {
		out[stmt.ColumnText(0)] = sourceStreamKey{
			instanceID: stmt.ColumnText(1),
			revision:   stmt.ColumnText(2),
		}
	}
	return out
}

// QueryStructured performs exact-ID lookups against doc_id, candidate_id, or source_ref
// with HardFilter evaluated before LIMIT.
func QueryStructured(rx *store.ReadTx, exactIDs []string, filter HardFilter, limit int) ([]store.SearchDoc, error) {
	if rx == nil || limit <= 0 || len(exactIDs) == 0 {
		return nil, nil
	}
	dedup := make([]string, 0, len(exactIDs))
	orderIdx := make(map[string]int, len(exactIDs))
	for _, id := range exactIDs {
		if id == "" {
			continue
		}
		if _, seen := orderIdx[id]; !seen {
			orderIdx[id] = len(dedup)
			dedup = append(dedup, id)
		}
	}
	if len(dedup) == 0 {
		return nil, nil
	}

	conds, args, ok := filter.buildFilterClauses()
	if !ok {
		return nil, nil
	}
	ph := sqlPlaceholders(len(dedup))
	selector := `(s.doc_id IN (` + ph + `) OR s.candidate_id IN (` + ph + `) OR s.source_ref IN (` + ph + `))`
	selArgs := make([]any, 0, len(dedup)*3+len(args)+1)
	for range 3 {
		for _, id := range dedup {
			selArgs = append(selArgs, id)
		}
	}
	allConds := append([]string{selector}, conds...)
	selArgs = append(selArgs, args...)
	selArgs = append(selArgs, int64(limit))

	q := `SELECT ` + searchDocSelectCols + ` FROM search_docs s WHERE ` + strings.Join(allConds, ` AND `) + ` ORDER BY s.doc_id ASC LIMIT ?`
	docs, err := querySearchDocs(rx.Conn(), q, selArgs)
	if err != nil {
		return nil, err
	}
	// Preserve caller's exact-ID precedence order (tie-break by doc_id ASC).
	rankOf := func(d store.SearchDoc) int {
		best := len(dedup)
		if idx, ok := orderIdx[d.DocID]; ok && idx < best {
			best = idx
		}
		if d.CandidateID != nil {
			if idx, ok := orderIdx[*d.CandidateID]; ok && idx < best {
				best = idx
			}
		}
		if d.SourceRef != nil {
			if idx, ok := orderIdx[*d.SourceRef]; ok && idx < best {
				best = idx
			}
		}
		return best
	}
	sort.Slice(docs, func(i, j int) bool {
		ri, rj := rankOf(docs[i]), rankOf(docs[j])
		if ri != rj {
			return ri < rj
		}
		return docs[i].DocID < docs[j].DocID
	})
	return docs, nil
}

// QueryFTS executes a pre-tokenized CJK/ASCII FTS5 search using store.BuildMatchQuery,
// applies full HardFilter predicates BEFORE LIMIT, and enforces deterministic
// `ORDER BY bm25(search_fts) ASC, s.doc_id ASC` fallback on boundary ties.
func QueryFTS(rx *store.ReadTx, query string, filter HardFilter, limit int) ([]store.FTSSearchHit, error) {
	if rx == nil || limit <= 0 {
		return nil, nil
	}
	matchExpr, ok := store.BuildMatchQuery(query)
	if !ok {
		return nil, nil
	}
	conds, filterArgs, satisfiable := filter.buildFilterClauses()
	if !satisfiable {
		return nil, nil
	}

	allConds := append([]string{`search_fts MATCH ?`}, conds...)
	baseArgs := make([]any, 0, len(filterArgs)+2)
	baseArgs = append(baseArgs, matchExpr)
	baseArgs = append(baseArgs, filterArgs...)
	whereClause := strings.Join(allConds, ` AND `)

	fastSQL := `SELECT ` + searchDocSelectCols + `, -search_fts.rank AS _score FROM search_fts JOIN search_docs s ON s.rowid = search_fts.rowid WHERE ` +
		whereClause + ` ORDER BY search_fts.rank ASC LIMIT ?`
	fastArgs := append(append([]any(nil), baseArgs...), int64(limit+1))

	rows, err := runFTSSearch(rx.Conn(), fastSQL, fastArgs)
	if err != nil {
		return nil, err
	}

	// Deterministic BM25 boundary tie-break fallback.
	if len(rows) > limit && rows[limit-1].Score == rows[limit].Score {
		tieSQL := `SELECT ` + searchDocSelectCols + `, -bm25(search_fts) AS _score FROM search_fts JOIN search_docs s ON s.rowid = search_fts.rowid WHERE ` +
			whereClause + ` ORDER BY bm25(search_fts) ASC, s.doc_id ASC LIMIT ?`
		tieArgs := append(append([]any(nil), baseArgs...), int64(limit))
		return runFTSSearch(rx.Conn(), tieSQL, tieArgs)
	}

	if len(rows) > limit {
		rows = rows[:limit]
	}
	sort.Slice(rows, func(i, j int) bool {
		if rows[i].Score != rows[j].Score {
			return rows[i].Score > rows[j].Score
		}
		return rows[i].Doc.DocID < rows[j].Doc.DocID
	})
	return rows, nil
}

// QueryByDocIDs post-filters vector candidate doc_ids through full HardFilter.
func QueryByDocIDs(rx *store.ReadTx, docIDs []string, filter HardFilter, limit int) ([]store.SearchDoc, error) {
	if rx == nil || limit <= 0 || len(docIDs) == 0 {
		return nil, nil
	}
	dedup := make([]string, 0, len(docIDs))
	seen := make(map[string]struct{}, len(docIDs))
	for _, id := range docIDs {
		if id == "" {
			continue
		}
		if _, dup := seen[id]; !dup {
			seen[id] = struct{}{}
			dedup = append(dedup, id)
		}
	}
	if len(dedup) == 0 {
		return nil, nil
	}
	conds, filterArgs, satisfiable := filter.buildFilterClauses()
	if !satisfiable {
		return nil, nil
	}
	allConds := append([]string{`s.doc_id IN (` + sqlPlaceholders(len(dedup)) + `)`}, conds...)
	args := make([]any, 0, len(dedup)+len(filterArgs)+1)
	for _, id := range dedup {
		args = append(args, id)
	}
	args = append(args, filterArgs...)
	args = append(args, int64(limit))

	q := `SELECT ` + searchDocSelectCols + ` FROM search_docs s WHERE ` + strings.Join(allConds, ` AND `) + ` ORDER BY s.doc_id ASC LIMIT ?`
	return querySearchDocs(rx.Conn(), q, args)
}

// QueryScopedNormativeRows fetches active task/worktree normative atom_revision
// rows (`epistemic='not_applicable' AND authority IN ('user_explicit','project_policy')`).
func QueryScopedNormativeRows(rx *store.ReadTx, taskID, worktreeID string, limit int) ([]store.SearchDoc, error) {
	if rx == nil || limit <= 0 || (taskID == "" && worktreeID == "") {
		return nil, nil
	}
	var scopeOr []string
	var args []any
	if taskID != "" {
		scopeOr = append(scopeOr, `s.task_id = ?`)
		args = append(args, taskID)
	}
	if worktreeID != "" {
		scopeOr = append(scopeOr, `s.worktree_id = ?`)
		args = append(args, worktreeID)
	}
	args = append(args, int64(limit))
	q := `SELECT ` + searchDocSelectCols + `
		FROM search_docs s
		WHERE s.row_variant = 'object'
		  AND s.object_kind = 'atom_revision'
		  AND s.currentness = 'current'
		  AND s.lifecycle = 'active'
		  AND s.epistemic = 'not_applicable'
		  AND s.authority IN ('user_explicit', 'project_policy')
		  AND (` + strings.Join(scopeOr, ` OR `) + `)
		ORDER BY s.doc_id ASC
		LIMIT ?`
	return querySearchDocs(rx.Conn(), q, args)
}

// QueryAtomObservationEdges fetches outgoing atom_from_source_observation edges
// for Episode/Atom joint boost corroboration (capped at perAtomLimit per atom).
func QueryAtomObservationEdges(rx *store.ReadTx, atomCandidateIDs []string, perAtomLimit int) (map[string]map[string]struct{}, error) {
	out := make(map[string]map[string]struct{})
	if rx == nil || len(atomCandidateIDs) == 0 || perAtomLimit <= 0 {
		return out, nil
	}
	for _, atomID := range atomCandidateIDs {
		if atomID == "" {
			continue
		}
		rels, err := rx.ListOutgoingRelations(atomID, AtomFromSourceObservationRel, perAtomLimit)
		if err != nil {
			return nil, err
		}
		if len(rels) == 0 {
			continue
		}
		set := make(map[string]struct{}, len(rels))
		for _, rel := range rels {
			set[rel.TargetID] = struct{}{}
		}
		out[atomID] = set
	}
	return out, nil
}

// LoadCurrentSuppression loads the current suppression_hashes set and
// object_deletion_generation from unified SQLite.
func LoadCurrentSuppression(rx *store.ReadTx) (SuppressionSnapshot, error) {
	if rx == nil {
		return UnavailableSuppression(), nil
	}
	meta, err := rx.GetStoreMeta()
	if err != nil {
		return UnavailableSuppression(), err
	}
	stmt, _, err := rx.Conn().Prepare(`SELECT ref_hash FROM suppression_hashes`)
	if err != nil {
		return UnavailableSuppression(), err
	}
	defer stmt.Close()
	hashes := make(map[string]struct{})
	for stmt.Step() {
		hashes[stmt.ColumnText(0)] = struct{}{}
	}
	if err := stmt.Err(); err != nil {
		return UnavailableSuppression(), err
	}
	return CurrentSuppression(meta.ObjectDeletionGeneration, hashes), nil
}

// LoadVitalityOverlayFromDB builds a VitalityOverlaySnapshot directly from the
// unified memory_vitality table (used when no in-memory VitalityOverlay service
// is injected).
func LoadVitalityOverlayFromDB(rx *store.ReadTx) (VitalityOverlaySnapshot, error) {
	snap := VitalityOverlaySnapshot{
		DormantIDs: make(map[string]struct{}),
		FadeBps:    make(map[string]uint16),
	}
	if rx == nil {
		return snap, nil
	}
	stmt, _, err := rx.Conn().Prepare(`
		SELECT object_id, state, fade_multiplier_bps
		FROM memory_vitality
		WHERE state IN ('fading', 'dormant')
	`)
	if err != nil {
		return snap, err
	}
	defer stmt.Close()
	for stmt.Step() {
		id := stmt.ColumnText(0)
		state := stmt.ColumnText(1)
		bps := stmt.ColumnInt64(2)
		if state == "dormant" {
			snap.DormantIDs[id] = struct{}{}
		} else if state == "fading" {
			if bps < 0 {
				bps = 0
			}
			if bps > 10_000 {
				bps = 10_000
			}
			snap.FadeBps[id] = uint16(bps)
		}
	}
	return snap, stmt.Err()
}

// loadEffectiveVitalityOverlay loads the live vitality overlay for rx directly
// from memory_vitality in the current SQLite read transaction. When an
// in-memory VitalityOverlay is also wired, persisted memory_vitality rows in rx
// override stale in-memory state so concurrent dormancy or wake commits are
// always observed in Phase 3 while in-memory-only test doubles remain intact.
func loadEffectiveVitalityOverlay(
	rx *store.ReadTx,
	overlay VitalityOverlay,
) (VitalityOverlaySnapshot, error) {
	if overlay == nil {
		return LoadVitalityOverlayFromDB(rx)
	}
	memSnap := overlay.OverlaySnapshot()
	snap := VitalityOverlaySnapshot{
		DormantIDs: make(map[string]struct{}, len(memSnap.DormantIDs)),
		FadeBps:    make(map[string]uint16, len(memSnap.FadeBps)),
	}
	for id := range memSnap.DormantIDs {
		snap.DormantIDs[id] = struct{}{}
	}
	for id, bps := range memSnap.FadeBps {
		snap.FadeBps[id] = bps
	}
	if rx == nil {
		return snap, nil
	}
	stmt, _, err := rx.Conn().Prepare(`
		SELECT object_id, state, fade_multiplier_bps
		FROM memory_vitality
	`)
	if err != nil {
		return VitalityOverlaySnapshot{}, err
	}
	defer stmt.Close()
	for stmt.Step() {
		id := stmt.ColumnText(0)
		state := stmt.ColumnText(1)
		bps := stmt.ColumnInt64(2)
		switch state {
		case "dormant":
			snap.DormantIDs[id] = struct{}{}
			delete(snap.FadeBps, id)
		case "fading":
			delete(snap.DormantIDs, id)
			if bps < 0 {
				bps = 0
			}
			if bps > 10_000 {
				bps = 10_000
			}
			snap.FadeBps[id] = uint16(bps)
		default:
			delete(snap.DormantIDs, id)
			delete(snap.FadeBps, id)
		}
	}
	if err := stmt.Err(); err != nil {
		return VitalityOverlaySnapshot{}, err
	}
	return snap, nil
}

// --- SQLite Row Scanning & Binding Helpers ---

func querySearchDocs(conn *sqlite3.Conn, q string, args []any) ([]store.SearchDoc, error) {
	stmt, _, err := conn.Prepare(q)
	if err != nil {
		return nil, fmt.Errorf("search: prepare search_docs query: %w", err)
	}
	defer stmt.Close()
	if err := bindArgs(stmt, args); err != nil {
		return nil, err
	}
	docs := make([]store.SearchDoc, 0)
	for stmt.Step() {
		docs = append(docs, scanSearchDocRow(stmt))
	}
	if err := stmt.Err(); err != nil {
		return nil, fmt.Errorf("search: step search_docs query: %w", err)
	}
	return docs, nil
}

func runFTSSearch(conn *sqlite3.Conn, q string, args []any) ([]store.FTSSearchHit, error) {
	stmt, _, err := conn.Prepare(q)
	if err != nil {
		return nil, fmt.Errorf("search: prepare fts query: %w", err)
	}
	defer stmt.Close()
	if err := bindArgs(stmt, args); err != nil {
		return nil, err
	}
	hits := make([]store.FTSSearchHit, 0)
	for stmt.Step() {
		doc := scanSearchDocRow(stmt)
		score := stmt.ColumnFloat(25)
		if math.IsNaN(score) || math.IsInf(score, 0) {
			return nil, fmt.Errorf("%w: non-finite bm25 score for %q", ErrCorrupt, doc.DocID)
		}
		hits = append(hits, store.FTSSearchHit{Doc: doc, Score: score})
	}
	if err := stmt.Err(); err != nil {
		return nil, fmt.Errorf("search: step fts query: %w", err)
	}
	return hits, nil
}

func scanSearchDocRow(stmt *sqlite3.Stmt) store.SearchDoc {
	return store.SearchDoc{
		DocID:                 stmt.ColumnText(0),
		RowVariant:            stmt.ColumnText(1),
		CandidateID:           scanOptText(stmt, 2),
		SourceRef:             scanOptText(stmt, 3),
		SourceKind:            scanOptText(stmt, 4),
		ObjectKind:            scanOptText(stmt, 5),
		Currentness:           scanOptText(stmt, 6),
		Lifecycle:             scanOptText(stmt, 7),
		Epistemic:             scanOptText(stmt, 8),
		Authority:             scanOptText(stmt, 9),
		InstructionAuthority:  stmt.ColumnText(10),
		SourceRole:            scanOptText(stmt, 11),
		ContentTrust:          scanOptText(stmt, 12),
		CaptureCompleteness:   scanOptText(stmt, 13),
		TaskID:                scanOptText(stmt, 14),
		RepositoryID:          scanOptText(stmt, 15),
		WorktreeID:            scanOptText(stmt, 16),
		EventTimeUS:           stmt.ColumnInt64(17),
		RecordedAtUS:          stmt.ColumnInt64(18),
		SourceSequence:        stmt.ColumnInt64(19),
		TimeDomain:            stmt.ColumnText(20),
		RetrievalCompleteness: stmt.ColumnText(21),
		SuppressionRefHash:    scanOptText(stmt, 22),
		Text:                  stmt.ColumnText(23),
		UpdatedSeq:            stmt.ColumnInt64(24),
	}
}

func scanOptText(stmt *sqlite3.Stmt, col int) *string {
	if stmt.ColumnType(col) == sqlite3.NULL {
		return nil
	}
	s := stmt.ColumnText(col)
	return &s
}

func scanOptInt64(stmt *sqlite3.Stmt, col int) *int64 {
	if stmt.ColumnType(col) == sqlite3.NULL {
		return nil
	}
	v := stmt.ColumnInt64(col)
	return &v
}

func bindArgs(stmt *sqlite3.Stmt, args []any) error {
	for i, arg := range args {
		idx := i + 1
		switch v := arg.(type) {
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
		case int64:
			stmt.BindInt64(idx, v)
		case int:
			stmt.BindInt64(idx, int64(v))
		case bool:
			if v {
				stmt.BindInt64(idx, 1)
			} else {
				stmt.BindInt64(idx, 0)
			}
		case []byte:
			stmt.BindBlob(idx, v)
		default:
			return fmt.Errorf("search: unsupported sql arg type %T", arg)
		}
	}
	return nil
}

func sqlPlaceholders(n int) string {
	if n <= 0 {
		return ""
	}
	var sb strings.Builder
	sb.Grow(n*2 - 1)
	for i := 0; i < n; i++ {
		if i > 0 {
			sb.WriteByte(',')
		}
		sb.WriteByte('?')
	}
	return sb.String()
}

func sortedSetKeys(m map[string]struct{}) []string {
	if len(m) == 0 {
		return nil
	}
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

func derefStr(p *string) string {
	if p == nil {
		return ""
	}
	return *p
}
