package search

import (
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"sort"
	"strings"

	"evertrace/core/model"
	"evertrace/storage/sqlite"
	"evertrace/storage/store"
	"evertrace/storage/vector"
	"github.com/ncruces/go-sqlite3"
)

type HardFilter struct {
	Unsatisfiable              bool
	ConditionLiterals          []string
	ExcludedIdentifiers        []string
	RequestedObjectKind        string
	StateRevisions             map[string]struct{}
	TaskID                     string
	RepositoryID               string
	WorktreeID                 string
	BoundRepositoryID          string
	BoundWorktreeID            string
	InheritedGlobalConstraints map[string]struct{}
	SourceRole                 string
	EvidenceSourceRole         string
	ContentTrust               string
	CaptureCompleteness        string
	Authority                  string
	Lifecycle                  string
	ObjectOnly                 bool
	EvidenceOnly               bool
	IncludeEvidence            bool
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

func (f HardFilter) WithObjectOnly() HardFilter {
	f.ObjectOnly = true
	f.IncludeEvidence = false
	if f.EvidenceOnly {
		f.Unsatisfiable = true
	}
	return f
}

func (f HardFilter) ToVectorScopeFilter() vector.ScopeFilter {
	var kinds []string
	if f.RequestedObjectKind != "" {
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

const searchDocSelectCols = `
	s.doc_id, s.row_variant, s.candidate_id, s.source_ref, s.source_kind, s.object_kind,
	s.currentness, s.lifecycle, s.epistemic, s.authority, s.instruction_authority,
	s.source_role, s.content_trust, s.capture_completeness, s.task_id, s.repository_id,
	s.worktree_id, s.event_time_us, s.recorded_at_us, s.source_sequence, s.time_domain,
	s.retrieval_completeness, s.suppression_ref_hash, s.text, s.updated_seq
`

func (f HardFilter) buildCommonClauses() (conds []string, args []any, satisfiable bool) {
	if f.Unsatisfiable || (f.ObjectOnly && f.EvidenceOnly) {
		return nil, nil, false
	}
	if f.StateRevisions != nil {
		if len(f.StateRevisions) == 0 {
			return nil, nil, false
		}
		revs := sortedSetKeys(f.StateRevisions)
		conds = append(conds, `s.candidate_id IN (`+sqlite.Placeholders(len(revs))+`)`)
		for _, id := range revs {
			args = append(args, id)
		}
	}
	if f.GlobalOnly {
		conds = append(conds, `s.task_id IS NULL AND s.repository_id IS NULL AND s.worktree_id IS NULL`)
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
			scopeOr = append(scopeOr,
				`(s.object_kind = 'atom_revision' AND s.currentness = 'current' AND s.task_id IS NULL AND `+
					`s.repository_id IS NULL AND s.worktree_id IS NULL AND s.candidate_id IN (`+
					sqlite.Placeholders(len(refs))+`))`,
			)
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
	if f.ContentTrust != "" {
		conds = append(conds, `s.content_trust = ?`)
		args = append(args, f.ContentTrust)
	}
	if f.CaptureCompleteness != "" {
		conds = append(conds, `s.capture_completeness = ?`)
		args = append(args, f.CaptureCompleteness)
	}
	if f.ExcludeSuppressedDB {
		conds = append(conds,
			`(s.suppression_ref_hash IS NULL OR NOT EXISTS (SELECT 1 FROM suppression_hashes sh WHERE sh.ref_hash = s.suppression_ref_hash))`)
	}
	if len(f.SuppressedHashes) > 0 {
		hashes := sortedSetKeys(f.SuppressedHashes)
		conds = append(conds, `(s.suppression_ref_hash IS NULL OR s.suppression_ref_hash NOT IN (`+sqlite.Placeholders(len(hashes))+`))`)
		for _, h := range hashes {
			args = append(args, h)
		}
	}
	if len(f.SuppressedRefs) > 0 {
		refs := sortedSetKeys(f.SuppressedRefs)
		ph := sqlite.Placeholders(len(refs))
		conds = append(conds, `(s.candidate_id IS NULL OR s.candidate_id NOT IN (`+ph+`)) AND (s.source_ref IS NULL OR s.source_ref NOT IN (`+ph+`))`)
		for range 2 {
			for _, ref := range refs {
				args = append(args, ref)
			}
		}
	}
	for _, lit := range f.ConditionLiterals {
		if lit != "" {
			conds = append(conds, `instr(s.text, ?) > 0`)
			args = append(args, lit)
		}
	}
	for _, ex := range f.ExcludedIdentifiers {
		if ex != "" {
			conds = append(conds,
				`s.doc_id <> ? AND (s.candidate_id IS NULL OR s.candidate_id <> ?) AND `+
					`(s.source_ref IS NULL OR s.source_ref <> ?) AND instr(lower(s.text), ?) = 0`)
			args = append(args, ex, ex, ex, strings.ToLower(ex))
		}
	}

	const (
		sqlEventTimeValid = `(s.time_domain IN ('event_time', 'source_timestamp', 'event') OR ` +
			`(s.time_domain = 'recorded' AND (s.event_time_us > 0 OR s.recorded_at_us > 0)))`
		sqlEventTimeExpr = `(CASE WHEN s.time_domain = 'recorded' AND s.event_time_us <= 0 ` +
			`THEN s.recorded_at_us ELSE s.event_time_us END)`
	)
	if f.EventTimeAsOf != nil {
		conds = append(conds, sqlEventTimeValid+` AND `+sqlEventTimeExpr+` <= ?`)
		args = append(args, *f.EventTimeAsOf)
	}
	if f.EventTimeBefore != nil {
		conds = append(conds, sqlEventTimeValid+` AND `+sqlEventTimeExpr+` < ?`)
		args = append(args, *f.EventTimeBefore)
	}
	if f.EventTimeAfter != nil {
		conds = append(conds, sqlEventTimeValid+` AND `+sqlEventTimeExpr+` > ?`)
		args = append(args, *f.EventTimeAfter)
	}
	if f.EventTimeInterval != nil {
		conds = append(conds, sqlEventTimeValid+` AND `+sqlEventTimeExpr+` >= ? AND `+sqlEventTimeExpr+` < ?`)
		args = append(args, f.EventTimeInterval[0], f.EventTimeInterval[1])
	}
	return conds, args, true
}

func (f HardFilter) buildObjectBranchClauses(requireVariant bool) (conds []string, args []any, ok bool) {
	if requireVariant {
		conds = append(conds, `s.row_variant = 'object'`)
	}
	if f.RequestedObjectKind != "" {
		conds = append(conds, `s.object_kind = ?`)
		args = append(args, f.RequestedObjectKind)
	}
	if f.CurrentOnly {
		conds = append(conds, `s.currentness = 'current'`)
	}
	if f.ExcludeOpenWorkEpisodes {
		conds = append(conds, `(s.object_kind IS NULL OR s.object_kind <> 'work_episode' OR s.lifecycle = 'terminal')`)
	}
	for _, kv := range [][2]string{
		{"s.source_role", f.SourceRole},
		{"s.authority", f.Authority},
		{"s.lifecycle", f.Lifecycle},
	} {
		if kv[1] != "" {
			conds = append(conds, kv[0]+` = ?`)
			args = append(args, kv[1])
		}
	}
	if f.ValidityAsOf != nil || f.ValidityStartsBefore != nil || f.ValidityStartsAfter != nil || f.ValidityInterval != nil {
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
			`(` + sqlVUntil + ` IS NULL OR (typeof(` + sqlVUntil + `) = 'integer' AND ` + sqlVUntil + ` > ` + sqlVFrom + `))`,
		}
		if f.ValidityAsOf != nil {
			vConds = append(vConds, sqlVFrom+` <= ? AND (`+sqlVUntil+` IS NULL OR `+sqlVUntil+` > ?)`)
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
			vConds = append(vConds, sqlVFrom+` < ? AND (`+sqlVUntil+` IS NULL OR `+sqlVUntil+` > ?)`)
			args = append(args, f.ValidityInterval[1], f.ValidityInterval[0])
		}
		conds = append(conds, `EXISTS (SELECT 1 FROM atoms a WHERE `+strings.Join(vConds, ` AND `)+`)`)
	}
	return conds, args, true
}

func (f HardFilter) buildEvidenceBranchClauses() (conds []string, args []any, ok bool) {
	conds = append(conds, `s.row_variant = 'evidence_surface'`)
	evRole := f.EvidenceSourceRole
	if !f.IncludeEvidence && f.EvidenceOnly && evRole == "" {
		evRole = f.SourceRole
	}
	if evRole != "" {
		conds = append(conds, `s.source_role = ?`)
		args = append(args, evRole)
	}
	if f.SourceSeqAtMost != nil || f.SourceSeqBefore != nil || f.SourceSeqAfter != nil {
		conds = append(conds, `s.source_sequence >= 0`)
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
	return conds, args, true
}

func (f HardFilter) buildFilterClauses() (conds []string, args []any, satisfiable bool) {
	conds, args, ok := f.buildCommonClauses()
	if !ok {
		return nil, nil, false
	}

	hasSeq := f.SourceSeqAtMost != nil || f.SourceSeqBefore != nil || f.SourceSeqAfter != nil
	hasVal := f.ValidityAsOf != nil || f.ValidityStartsBefore != nil || f.ValidityStartsAfter != nil || f.ValidityInterval != nil

	if !f.IncludeEvidence {
		if hasSeq && f.ObjectOnly {
			return nil, nil, false
		}
		if hasVal && (f.EvidenceOnly || !f.ObjectOnly) {
			return nil, nil, false
		}
		if f.EvidenceOnly || hasSeq {
			evConds, evArgs, evOK := f.buildEvidenceBranchClauses()
			if !evOK {
				return nil, nil, false
			}
			return append(conds, evConds...), append(args, evArgs...), true
		}
		objConds, objArgs, _ := f.buildObjectBranchClauses(f.ObjectOnly)
		return append(conds, objConds...), append(args, objArgs...), true
	}

	var objConds, evConds []string
	var objArgs, evArgs []any
	var objOK, evOK bool
	if !f.EvidenceOnly && !hasSeq {
		objConds, objArgs, objOK = f.buildObjectBranchClauses(true)
	}
	if !f.ObjectOnly && !hasVal {
		evConds, evArgs, evOK = f.buildEvidenceBranchClauses()
	}
	switch {
	case !objOK && !evOK:
		return nil, nil, false
	case objOK && !evOK:
		return append(conds, objConds...), append(args, objArgs...), true
	case !objOK && evOK:
		return append(conds, evConds...), append(args, evArgs...), true
	default:
		conds = append(conds, `( (`+strings.Join(objConds, ` AND `)+`) OR (`+strings.Join(evConds, ` AND `)+`) )`)
		args = append(args, objArgs...)
		args = append(args, evArgs...)
		return conds, args, true
	}
}

func isEventTimeDomain(domain string) bool {
	return domain == "event_time" || domain == "source_timestamp" || domain == "event"
}

func docEventTimeUS(doc store.SearchDoc) (int64, bool) {
	if isEventTimeDomain(doc.TimeDomain) {
		return doc.EventTimeUS, true
	}
	if doc.TimeDomain == "recorded" {
		if doc.EventTimeUS > 0 {
			return doc.EventTimeUS, true
		}
		if doc.RecordedAtUS > 0 {
			return doc.RecordedAtUS, true
		}
	}
	return 0, false
}

type sourceStreamKey struct {
	instanceID string
	revision   string
}

func dedupNonEmpty(in []string) []string {
	out := make([]string, 0, len(in))
	seen := make(map[string]struct{}, len(in))
	for _, s := range in {
		if s == "" {
			continue
		}
		if _, dup := seen[s]; !dup {
			seen[s] = struct{}{}
			out = append(out, s)
		}
	}
	return out
}

func loadAtomValidityMap(rx *store.ReadTx, revIDs []string) map[string]model.ValidityInterval {
	out := make(map[string]model.ValidityInterval)
	dedup := dedupNonEmpty(revIDs)
	if rx == nil || len(dedup) == 0 {
		return out
	}
	type rawValidityEnvelope struct {
		ValidityInterval *struct {
			ValidFromUS  *int64 `json:"valid_from_us"`
			ValidUntilUS *int64 `json:"valid_until_us"`
		} `json:"validity_interval"`
	}
	_ = sqlite.ForEach(rx.Conn(),
		`SELECT revision_id, payload_json FROM atoms WHERE revision_id IN (`+sqlite.Placeholders(len(dedup))+`)`,
		func(stmt *sqlite3.Stmt) error {
			revID := stmt.ColumnText(0)
			var env rawValidityEnvelope
			if json.Unmarshal([]byte(stmt.ColumnText(1)), &env) != nil ||
				env.ValidityInterval == nil || env.ValidityInterval.ValidFromUS == nil {
				return nil
			}
			vi := model.ValidityInterval{
				ValidFromUS:  *env.ValidityInterval.ValidFromUS,
				ValidUntilUS: env.ValidityInterval.ValidUntilUS,
			}
			if vi.Validate() == nil {
				out[revID] = vi
			}
			return nil
		}, stringsToAny(dedup)...)
	return out
}

func loadSourceStreamMap(rx *store.ReadTx, obsIDs []string) map[string]sourceStreamKey {
	out := make(map[string]sourceStreamKey)
	dedup := dedupNonEmpty(obsIDs)
	if rx == nil || len(dedup) == 0 {
		return out
	}
	_ = sqlite.ForEach(rx.Conn(),
		`SELECT source_observation_id, source_instance_id, source_revision `+
			`FROM source_records WHERE source_observation_id IN (`+sqlite.Placeholders(len(dedup))+`)`,
		func(stmt *sqlite3.Stmt) error {
			out[stmt.ColumnText(0)] = sourceStreamKey{
				instanceID: stmt.ColumnText(1),
				revision:   stmt.ColumnText(2),
			}
			return nil
		}, stringsToAny(dedup)...)
	return out
}

func QueryStructured(rx *store.ReadTx, exactIDs []string, filter HardFilter, limit int) ([]store.SearchDoc, error) {
	if rx == nil || limit <= 0 || len(exactIDs) == 0 {
		return nil, nil
	}
	dedup := dedupNonEmpty(exactIDs)
	if len(dedup) == 0 {
		return nil, nil
	}
	orderIdx := make(map[string]int, len(dedup))
	for i, id := range dedup {
		orderIdx[id] = i
	}

	conds, args, ok := filter.buildFilterClauses()
	if !ok {
		return nil, nil
	}
	ph := sqlite.Placeholders(len(dedup))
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
	rankOf := func(d store.SearchDoc) int {
		best := len(dedup)
		for _, k := range []string{d.DocID, derefStr(d.CandidateID), derefStr(d.SourceRef)} {
			if idx, ok := orderIdx[k]; ok && idx < best {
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
	baseArgs := make([]any, 0, len(filterArgs)+1)
	baseArgs = append(baseArgs, matchExpr)
	baseArgs = append(baseArgs, filterArgs...)
	whereClause := strings.Join(allConds, ` AND `)

	hits, err := store.QueryFTSWithTieBreak(rx, whereClause, baseArgs, limit)
	if err != nil {
		if errors.Is(err, store.ErrStoreCorrupt) {
			return nil, fmt.Errorf("%w: %w", ErrCorrupt, err)
		}
		return nil, err
	}
	return hits, nil
}

func QueryByDocIDs(rx *store.ReadTx, docIDs []string, filter HardFilter, limit int) ([]store.SearchDoc, error) {
	if rx == nil || limit <= 0 || len(docIDs) == 0 {
		return nil, nil
	}
	dedup := dedupNonEmpty(docIDs)
	if len(dedup) == 0 {
		return nil, nil
	}
	conds, filterArgs, satisfiable := filter.buildFilterClauses()
	if !satisfiable {
		return nil, nil
	}
	allConds := append([]string{`s.doc_id IN (` + sqlite.Placeholders(len(dedup)) + `)`}, conds...)
	args := make([]any, 0, len(dedup)+len(filterArgs)+1)
	for _, id := range dedup {
		args = append(args, id)
	}
	args = append(args, filterArgs...)
	args = append(args, int64(limit))

	q := `SELECT ` + searchDocSelectCols + ` FROM search_docs s WHERE ` + strings.Join(allConds, ` AND `) + ` ORDER BY s.doc_id ASC LIMIT ?`
	return querySearchDocs(rx.Conn(), q, args)
}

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

func LoadCurrentSuppression(rx *store.ReadTx) (SuppressionSnapshot, error) {
	if rx == nil {
		return UnavailableSuppression(), nil
	}
	meta, err := rx.GetStoreMeta()
	if err != nil {
		return UnavailableSuppression(), err
	}
	hashes := make(map[string]struct{})
	if err := sqlite.ForEach(rx.Conn(), `SELECT ref_hash FROM suppression_hashes`, func(stmt *sqlite3.Stmt) error {
		hashes[stmt.ColumnText(0)] = struct{}{}
		return nil
	}); err != nil {
		return UnavailableSuppression(), err
	}
	return CurrentSuppression(meta.ObjectDeletionGeneration, hashes), nil
}

func LoadVitalityOverlayFromDB(rx *store.ReadTx) (VitalityOverlaySnapshot, error) {
	snap := VitalityOverlaySnapshot{
		DormantIDs: make(map[string]struct{}),
		FadeBps:    make(map[string]uint16),
	}
	if rx == nil {
		return snap, nil
	}
	err := sqlite.ForEach(rx.Conn(), `
		SELECT atom_id, vitality_state, fade_multiplier_bps
		FROM atoms WHERE is_current = 1 AND vitality_state IN ('fading', 'dormant')
		UNION ALL
		SELECT procedure_id, vitality_state, fade_multiplier_bps
		FROM procedures WHERE is_current = 1 AND vitality_state IN ('fading', 'dormant')
	`, func(stmt *sqlite3.Stmt) error {
		id, state, bps := stmt.ColumnText(0), stmt.ColumnText(1), stmt.ColumnInt64(2)
		if state == "dormant" {
			snap.DormantIDs[id] = struct{}{}
		} else if state == "fading" {
			snap.FadeBps[id] = uint16(clampInt(int(bps), 0, 10_000))
		}
		return nil
	})
	return snap, err
}

func querySearchDocs(conn *sqlite3.Conn, q string, args []any) ([]store.SearchDoc, error) {
	docs, err := sqlite.QueryAll(conn, q, func(stmt *sqlite3.Stmt) (store.SearchDoc, error) {
		return store.ScanSearchDoc(stmt, 0), nil
	}, args...)
	if err != nil {
		return nil, fmt.Errorf("search: query search_docs: %w", err)
	}
	return docs, nil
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
