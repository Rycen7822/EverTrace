package store

import (
	"context"
	"errors"
	"fmt"
	"math"
	"sort"
	"strings"
	"unicode"

	"github.com/ncruces/go-sqlite3"
)

// MaxQueryTerms caps the number of deduplicated FTS5 MATCH clauses emitted by
// NormalizeQueryText / BuildMatchQuery, matching Rust fts.rs:13.
const MaxQueryTerms = 64

// NormalizeIndexText deterministically pre-tokenizes text for SQLite FTS5
// `unicode61` indexing, matching Rust crates/evertrace-store/src/fts.rs:15-74
// byte-for-byte:
//   - Folds common Latin diacritics to ASCII and lowercases all non-CJK runes.
//   - Splits non-CJK alphanumeric runs on punctuation and underscores.
//   - Emits CJK single runes as unigrams, and CJK runs of length >= 2 as all
//     overlapping bigrams FOLLOWED BY all unigrams.
func NormalizeIndexText(input string) string {
	var out strings.Builder
	out.Grow(len(input) + len(input)/2)

	var word strings.Builder
	word.Grow(32)
	var cjk []rune

	pushWord := func() {
		trimmed := strings.TrimSpace(word.String())
		if trimmed != "" {
			if out.Len() > 0 {
				out.WriteByte(' ')
			}
			out.WriteString(trimmed)
		}
		word.Reset()
	}

	pushCJK := func() {
		if len(cjk) == 0 {
			return
		}
		if len(cjk) == 1 {
			if out.Len() > 0 {
				out.WriteByte(' ')
			}
			out.WriteRune(cjk[0])
		} else {
			for i := 0; i+1 < len(cjk); i++ {
				if out.Len() > 0 {
					out.WriteByte(' ')
				}
				out.WriteRune(cjk[i])
				out.WriteRune(cjk[i+1])
			}
			for _, r := range cjk {
				if out.Len() > 0 {
					out.WriteByte(' ')
				}
				out.WriteRune(r)
			}
		}
		cjk = cjk[:0]
	}

	for _, r := range input {
		if isCJK(r) {
			pushWord()
			cjk = append(cjk, r)
			continue
		}
		pushCJK()
		for _, folded := range foldRune(r) {
			if isAlphanumeric(folded) {
				word.WriteRune(folded)
			} else {
				pushWord()
			}
		}
	}
	pushWord()
	pushCJK()
	return out.String()
}

// NormalizeQueryText builds a safe SQLite FTS5 MATCH expression from a raw
// lexical query, matching Rust crates/evertrace-store/src/fts.rs:78-95 byte-for-byte.
// Returns ("", false) when the query contains no indexable terms.
func NormalizeQueryText(query string) (string, bool) {
	return BuildMatchQuery(query)
}

// BuildMatchQuery builds a safe SQLite FTS5 MATCH expression:
//   - CJK runs of length >= 2 emit overlapping bigrams ONLY (no unigrams).
//   - Underscores inside alphanumeric runs group into a single quoted phrase
//     (e.g. "S19_SECRET_CANARY" -> `"s19 secret canary"`).
//   - Deduplicates preserving first-seen order up to MaxQueryTerms (64).
//   - Escapes `"` -> `""`, wraps every term in double quotes, joins with " OR ".
func BuildMatchQuery(query string) (string, bool) {
	raw := collectQueryTerms(query, false, true)
	seen := make(map[string]struct{}, len(raw))
	clauses := make([]string, 0, min(len(raw), MaxQueryTerms))
	for _, term := range raw {
		if len(clauses) >= MaxQueryTerms {
			break
		}
		if _, dup := seen[term]; dup {
			continue
		}
		seen[term] = struct{}{}
		escaped := strings.ReplaceAll(term, `"`, `""`)
		clauses = append(clauses, `"`+escaped+`"`)
	}
	if len(clauses) == 0 {
		return "", false
	}
	return strings.Join(clauses, " OR "), true
}

func collectQueryTerms(input string, includeCJKUnigrams, groupUnderscores bool) []string {
	var out []string
	var word strings.Builder
	var cjk []rune

	flushWord := func() {
		trimmed := strings.TrimSpace(word.String())
		if trimmed != "" {
			out = append(out, trimmed)
		}
		word.Reset()
	}

	flushCJK := func() {
		if len(cjk) == 0 {
			return
		}
		if len(cjk) == 1 {
			out = append(out, string(cjk[0]))
		} else {
			for i := 0; i+1 < len(cjk); i++ {
				out = append(out, string([]rune{cjk[i], cjk[i+1]}))
			}
			if includeCJKUnigrams {
				for _, r := range cjk {
					out = append(out, string(r))
				}
			}
		}
		cjk = cjk[:0]
	}

	for _, r := range input {
		if isCJK(r) {
			flushWord()
			cjk = append(cjk, r)
			continue
		}
		flushCJK()
		for _, folded := range foldRune(r) {
			if isAlphanumeric(folded) {
				word.WriteRune(folded)
			} else if groupUnderscores && folded == '_' {
				if word.Len() > 0 {
					s := word.String()
					if s[len(s)-1] != ' ' {
						word.WriteByte(' ')
					}
				}
			} else {
				flushWord()
			}
		}
	}
	flushWord()
	flushCJK()
	return out
}

func isCJK(r rune) bool {
	return (r >= 0x3400 && r <= 0x4DBF) ||
		(r >= 0x4E00 && r <= 0x9FFF) ||
		(r >= 0xF900 && r <= 0xFAFF) ||
		(r >= 0x3040 && r <= 0x30FF) ||
		(r >= 0xAC00 && r <= 0xD7AF) ||
		(r >= 0x20000 && r <= 0x2A6DF)
}

func isAlphanumeric(r rune) bool {
	return unicode.IsLetter(r) || unicode.IsNumber(r) || unicode.Is(unicode.Other_Alphabetic, r)
}

// foldRune mirrors Rust fts.rs:163-189 exactly.
func foldRune(r rune) []rune {
	var folded rune
	switch {
	case (r >= 'À' && r <= 'Å') || (r >= 'à' && r <= 'å') || (r >= 'Ā' && r <= 'ą'):
		folded = 'a'
	case r == 'Ç' || r == 'ç' || (r >= 'Ć' && r <= 'č'):
		folded = 'c'
	case r == 'Ď' || r == 'ď' || r == 'Đ' || r == 'đ':
		folded = 'd'
	case (r >= 'È' && r <= 'Ë') || (r >= 'è' && r <= 'ë') || (r >= 'Ē' && r <= 'ě'):
		folded = 'e'
	case r >= 'Ĝ' && r <= 'ģ':
		folded = 'g'
	case r >= 'Ĥ' && r <= 'ħ':
		folded = 'h'
	case (r >= 'Ì' && r <= 'Ï') || (r >= 'ì' && r <= 'ï') || (r >= 'Ĩ' && r <= 'ı'):
		folded = 'i'
	case r == 'Ĵ' || r == 'ĵ':
		folded = 'j'
	case r == 'Ķ' || r == 'ķ':
		folded = 'k'
	case r >= 'Ĺ' && r <= 'ł':
		folded = 'l'
	case r == 'Ñ' || r == 'ñ' || (r >= 'Ń' && r <= 'ň'):
		folded = 'n'
	case (r >= 'Ò' && r <= 'Ö') || r == 'Ø' || (r >= 'ò' && r <= 'ö') || r == 'ø' || (r >= 'Ō' && r <= 'ő'):
		folded = 'o'
	case r >= 'Ŕ' && r <= 'ř':
		folded = 'r'
	case r >= 'Ś' && r <= 'š':
		folded = 's'
	case r >= 'Ţ' && r <= 'ŧ':
		folded = 't'
	case (r >= 'Ù' && r <= 'Ü') || (r >= 'ù' && r <= 'ü') || (r >= 'Ũ' && r <= 'ų'):
		folded = 'u'
	case r == 'Ŵ' || r == 'ŵ':
		folded = 'w'
	case r == 'Ý' || r == 'ý' || r == 'ÿ' || (r >= 'Ŷ' && r <= 'Ÿ'):
		folded = 'y'
	case r >= 'Ź' && r <= 'ž':
		folded = 'z'
	default:
		folded = unicode.ToLower(r)
	}
	return []rune{folded}
}

// UpsertSearchDoc inserts or updates a search_docs row while strictly deleting
// any prior search_fts rowid BEFORE replacing the inverted entry, preventing
// duplicate FTS5 entries. Returns the assigned SQLite rowid.
func (tx *Tx) UpsertSearchDoc(doc SearchDoc) (int64, error) {
	if doc.DocID == "" || doc.RowVariant == "" || doc.InstructionAuthority == "" {
		return 0, fmt.Errorf("%w: search_doc requires doc_id, row_variant, instruction_authority", ErrInvalidInput)
	}
	if doc.TimeDomain == "" {
		doc.TimeDomain = "none"
	}
	if doc.RetrievalCompleteness == "" {
		doc.RetrievalCompleteness = "complete"
	}
	seq := doc.UpdatedSeq
	if seq == 0 {
		seq = tx.seq
	}

	// Step 1: Look up existing rowid and manually delete from search_fts first.
	oldRowID, found, err := lookupSearchDocRowID(tx.conn, doc.DocID)
	if err != nil {
		return 0, err
	}
	if found {
		if err := deleteSearchFTSByRowID(tx.conn, oldRowID); err != nil {
			return 0, err
		}
	}

	// Step 2: Upsert search_docs and capture rowid.
	stmt, _, err := tx.conn.Prepare(`
		INSERT INTO search_docs (
			doc_id, row_variant, candidate_id, source_ref, source_kind, object_kind,
			currentness, lifecycle, epistemic, authority, instruction_authority,
			source_role, content_trust, capture_completeness, task_id, repository_id,
			worktree_id, event_time_us, recorded_at_us, source_sequence, time_domain,
			retrieval_completeness, suppression_ref_hash, text, updated_seq
		) VALUES (
			?, ?, ?, ?, ?, ?,
			?, ?, ?, ?, ?,
			?, ?, ?, ?, ?,
			?, ?, ?, ?, ?,
			?, ?, ?, ?
		)
		ON CONFLICT(doc_id) DO UPDATE SET
			row_variant            = excluded.row_variant,
			candidate_id           = excluded.candidate_id,
			source_ref             = excluded.source_ref,
			source_kind            = excluded.source_kind,
			object_kind            = excluded.object_kind,
			currentness            = excluded.currentness,
			lifecycle              = excluded.lifecycle,
			epistemic              = excluded.epistemic,
			authority              = excluded.authority,
			instruction_authority  = excluded.instruction_authority,
			source_role            = excluded.source_role,
			content_trust          = excluded.content_trust,
			capture_completeness   = excluded.capture_completeness,
			task_id                = excluded.task_id,
			repository_id          = excluded.repository_id,
			worktree_id            = excluded.worktree_id,
			event_time_us          = excluded.event_time_us,
			recorded_at_us         = excluded.recorded_at_us,
			source_sequence        = excluded.source_sequence,
			time_domain            = excluded.time_domain,
			retrieval_completeness = excluded.retrieval_completeness,
			suppression_ref_hash   = excluded.suppression_ref_hash,
			text                   = excluded.text,
			updated_seq            = excluded.updated_seq
		RETURNING rowid
	`)
	if err != nil {
		return 0, fmt.Errorf("store: prepare upsert search_docs: %w", err)
	}
	defer stmt.Close()

	stmt.BindText(1, doc.DocID)
	stmt.BindText(2, doc.RowVariant)
	bindNullText(stmt, 3, doc.CandidateID)
	bindNullText(stmt, 4, doc.SourceRef)
	bindNullText(stmt, 5, doc.SourceKind)
	bindNullText(stmt, 6, doc.ObjectKind)
	bindNullText(stmt, 7, doc.Currentness)
	bindNullText(stmt, 8, doc.Lifecycle)
	bindNullText(stmt, 9, doc.Epistemic)
	bindNullText(stmt, 10, doc.Authority)
	stmt.BindText(11, doc.InstructionAuthority)
	bindNullText(stmt, 12, doc.SourceRole)
	bindNullText(stmt, 13, doc.ContentTrust)
	bindNullText(stmt, 14, doc.CaptureCompleteness)
	bindNullText(stmt, 15, doc.TaskID)
	bindNullText(stmt, 16, doc.RepositoryID)
	bindNullText(stmt, 17, doc.WorktreeID)
	stmt.BindInt64(18, doc.EventTimeUS)
	stmt.BindInt64(19, doc.RecordedAtUS)
	stmt.BindInt64(20, doc.SourceSequence)
	stmt.BindText(21, doc.TimeDomain)
	stmt.BindText(22, doc.RetrievalCompleteness)
	bindNullText(stmt, 23, doc.SuppressionRefHash)
	stmt.BindText(24, doc.Text)
	stmt.BindInt64(25, seq)

	if !stmt.Step() {
		if err := stmt.Err(); err != nil {
			return 0, fmt.Errorf("store: upsert search_docs: %w", err)
		}
		return 0, fmt.Errorf("%w: upsert search_docs returned no rowid", ErrStoreCorrupt)
	}
	rowID := stmt.ColumnInt64(0)

	// Step 3: Insert pre-tokenized FTS5 document at matching rowid.
	ftsStmt, _, err := tx.conn.Prepare(`INSERT INTO search_fts(rowid, text_fts) VALUES (?, ?)`)
	if err != nil {
		return 0, fmt.Errorf("store: prepare insert search_fts: %w", err)
	}
	ftsStmt.BindInt64(1, rowID)
	ftsStmt.BindText(2, NormalizeIndexText(doc.Text))
	ftsErr := ftsStmt.Exec()
	ftsStmt.Close()
	if ftsErr != nil {
		return 0, fmt.Errorf("store: insert search_fts: %w", ftsErr)
	}
	return rowID, nil
}

// DeleteSearchDoc removes a search_docs entry and its search_fts rowid;
// search_vectors rows cascade automatically via ON DELETE CASCADE.
func (tx *Tx) DeleteSearchDoc(docID string) error {
	return tx.DeleteSearchDocs([]string{docID})
}

// DeleteSearchDocs removes multiple search_docs entries and their search_fts
// rowids; search_vectors rows cascade automatically via ON DELETE CASCADE.
func (tx *Tx) DeleteSearchDocs(docIDs []string) error {
	if len(docIDs) == 0 {
		return nil
	}
	for _, docID := range docIDs {
		if docID == "" {
			continue
		}
		rowID, found, err := lookupSearchDocRowID(tx.conn, docID)
		if err != nil {
			return err
		}
		if !found {
			continue
		}
		if err := deleteSearchFTSByRowID(tx.conn, rowID); err != nil {
			return err
		}
		stmt, _, err := tx.conn.Prepare(`DELETE FROM search_docs WHERE doc_id = ?`)
		if err != nil {
			return fmt.Errorf("store: prepare delete search_docs: %w", err)
		}
		stmt.BindText(1, docID)
		delErr := stmt.Exec()
		stmt.Close()
		if delErr != nil {
			return fmt.Errorf("store: delete search_docs %q: %w", docID, delErr)
		}
		tx.MarkVectorsDirty()
	}
	return nil
}

// DeleteSearchDocsWhere deletes all search_docs matching the SQL WHERE clause
// (aliased or unaliased columns on search_docs), syncing search_fts first so
// search_docs == search_fts_docsize parity is preserved and search_vectors
// cascades cleanly.
func (tx *Tx) deleteSearchDocsWhere(whereSQL string, bind func(stmt *sqlite3.Stmt)) (int, error) {
	selSQL := `SELECT rowid, doc_id FROM search_docs WHERE ` + whereSQL
	stmt, _, err := tx.conn.Prepare(selSQL)
	if err != nil {
		return 0, fmt.Errorf("store: prepare select search_docs for delete: %w", err)
	}
	if bind != nil {
		bind(stmt)
	}
	type pair struct {
		rowID int64
		docID string
	}
	var toDelete []pair
	for stmt.Step() {
		toDelete = append(toDelete, pair{rowID: stmt.ColumnInt64(0), docID: stmt.ColumnText(1)})
	}
	stepErr := stmt.Err()
	stmt.Close()
	if stepErr != nil {
		return 0, fmt.Errorf("store: step select search_docs for delete: %w", stepErr)
	}
	if len(toDelete) == 0 {
		return 0, nil
	}

	ftsDel, _, err := tx.conn.Prepare(`DELETE FROM search_fts WHERE rowid = ?`)
	if err != nil {
		return 0, fmt.Errorf("store: prepare batch delete search_fts: %w", err)
	}
	defer ftsDel.Close()

	docDel, _, err := tx.conn.Prepare(`DELETE FROM search_docs WHERE doc_id = ?`)
	if err != nil {
		return 0, fmt.Errorf("store: prepare batch delete search_docs: %w", err)
	}
	defer docDel.Close()

	for _, p := range toDelete {
		ftsDel.BindInt64(1, p.rowID)
		if err := ftsDel.Exec(); err != nil {
			return 0, fmt.Errorf("store: delete search_fts rowid=%d: %w", p.rowID, err)
		}
		if err := ftsDel.Reset(); err != nil {
			return 0, err
		}
		docDel.BindText(1, p.docID)
		if err := docDel.Exec(); err != nil {
			return 0, fmt.Errorf("store: delete search_docs doc_id=%q: %w", p.docID, err)
		}
		if err := docDel.Reset(); err != nil {
			return 0, err
		}
	}
	tx.MarkVectorsDirty()
	return len(toDelete), nil
}

// GetSearchDoc retrieves a single search_docs row by doc_id.
func (r *ReadTx) GetSearchDoc(docID string) (*SearchDoc, error) {
	stmt, _, err := r.conn.Prepare(`
		SELECT doc_id, row_variant, candidate_id, source_ref, source_kind, object_kind,
		       currentness, lifecycle, epistemic, authority, instruction_authority,
		       source_role, content_trust, capture_completeness, task_id, repository_id,
		       worktree_id, event_time_us, recorded_at_us, source_sequence, time_domain,
		       retrieval_completeness, suppression_ref_hash, text, updated_seq
		FROM search_docs WHERE doc_id = ?
	`)
	if err != nil {
		return nil, fmt.Errorf("store: prepare get search_doc: %w", err)
	}
	defer stmt.Close()
	stmt.BindText(1, docID)
	if !stmt.Step() {
		if err := stmt.Err(); err != nil {
			return nil, err
		}
		return nil, ErrNotFound
	}
	doc := scanSearchDoc(stmt, 0)
	return &doc, nil
}

// CheckFTSParity verifies O(1) parity between search_docs and search_fts_docsize.
func (r *ReadTx) CheckFTSParity() (docsCount, ftsCount int64, ok bool, err error) {
	return checkFTSParityConn(r.conn)
}

func checkFTSParityConn(conn *sqlite3.Conn) (docsCount, ftsCount int64, ok bool, err error) {
	docsCount, err = querySingleInt64(conn, `SELECT COUNT(*) FROM search_docs`)
	if err != nil {
		return 0, 0, false, err
	}
	ftsCount, err = querySingleInt64(conn, `SELECT COUNT(*) FROM search_fts_docsize`)
	if err != nil {
		return 0, 0, false, err
	}
	return docsCount, ftsCount, docsCount == ftsCount, nil
}

// FTSSearchRequest configures a lexical FTS5 search against search_docs/search_fts.
type FTSSearchRequest struct {
	Query               string
	Limit               int
	ObjectKinds         []string
	CurrentOnly         bool
	Lifecycle           string // active | terminal | ""
	RepositoryID        string
	WorktreeID          string
	TaskID              string
	GlobalOnly          bool
	IncludeGlobalAtoms  bool
	RowVariant          string // object | evidence_surface | ""
	SuppressedRefHashes []string
	ExcludeSuppressedDB bool     // when true, excludes any row whose suppression_ref_hash is in suppression_hashes
	ConditionLiterals   []string // matched via instr(s.text, ?) — NEVER LIKE!
	ExcludedIdentifiers []string // excluded via instr(s.text, ?) and doc_id/source_ref inequality
}

// FTSSearchHit represents a single BM25-ranked lexical hit.
type FTSSearchHit struct {
	Doc   SearchDoc
	Score float64 // positive higher-is-better (-bm25)
}

// SearchFTS executes a pre-tokenized CJK/ASCII FTS5 search with pre-LIMIT hard
// filters, instr() literal matching (immune to SQL LIKE wildcards), and
// deterministic bm25(search_fts) ASC, s.doc_id ASC boundary tie-break fallback.
func (r *ReadTx) SearchFTS(req FTSSearchRequest) ([]FTSSearchHit, error) {
	if req.Limit <= 0 {
		return []FTSSearchHit{}, nil
	}
	matchExpr, ok := BuildMatchQuery(req.Query)
	if !ok {
		return []FTSSearchHit{}, nil
	}

	var conds []string
	var args []any

	conds = append(conds, `search_fts MATCH ?`)
	args = append(args, matchExpr)

	if req.RowVariant != "" {
		conds = append(conds, `s.row_variant = ?`)
		args = append(args, req.RowVariant)
	}
	if len(req.ObjectKinds) > 0 {
		conds = append(conds, `s.object_kind IN (`+placeholders(len(req.ObjectKinds))+`)`)
		for _, k := range req.ObjectKinds {
			args = append(args, k)
		}
	}
	if req.CurrentOnly {
		conds = append(conds, `s.currentness = 'current'`)
	}
	if req.Lifecycle != "" {
		conds = append(conds, `s.lifecycle = ?`)
		args = append(args, req.Lifecycle)
	}
	if req.GlobalOnly {
		conds = append(conds, `s.repository_id IS NULL AND s.worktree_id IS NULL AND s.task_id IS NULL`)
	} else if req.TaskID != "" || req.RepositoryID != "" || req.WorktreeID != "" {
		var scopeOr []string
		if req.TaskID != "" {
			scopeOr = append(scopeOr, `s.task_id = ?`)
			args = append(args, req.TaskID)
		}
		if req.RepositoryID != "" {
			scopeOr = append(scopeOr, `s.repository_id = ?`)
			args = append(args, req.RepositoryID)
		}
		if req.WorktreeID != "" {
			scopeOr = append(scopeOr, `s.worktree_id = ?`)
			args = append(args, req.WorktreeID)
		}
		if req.IncludeGlobalAtoms {
			scopeOr = append(scopeOr, `(s.object_kind = 'atom_revision' AND s.repository_id IS NULL AND s.worktree_id IS NULL AND s.task_id IS NULL)`)
		}
		conds = append(conds, `(`+strings.Join(scopeOr, ` OR `)+`)`)
	}

	if req.ExcludeSuppressedDB {
		conds = append(conds, `(s.suppression_ref_hash IS NULL OR NOT EXISTS (SELECT 1 FROM suppression_hashes sh WHERE sh.ref_hash = s.suppression_ref_hash))`)
	}
	if len(req.SuppressedRefHashes) > 0 {
		conds = append(conds, `(s.suppression_ref_hash IS NULL OR s.suppression_ref_hash NOT IN (`+placeholders(len(req.SuppressedRefHashes))+`))`)
		for _, h := range req.SuppressedRefHashes {
			args = append(args, h)
		}
	}
	for _, lit := range req.ConditionLiterals {
		if lit == "" {
			continue
		}
		// Strictly instr() — immune to SQL LIKE % and _ wildcards.
		conds = append(conds, `instr(s.text, ?) > 0`)
		args = append(args, lit)
	}
	for _, ex := range req.ExcludedIdentifiers {
		if ex == "" {
			continue
		}
		conds = append(conds, `s.doc_id <> ? AND (s.source_ref IS NULL OR s.source_ref <> ?) AND instr(s.text, ?) = 0`)
		args = append(args, ex, ex, ex)
	}

	whereClause := strings.Join(conds, ` AND `)
	return QueryFTSWithTieBreak(r, whereClause, args, req.Limit)
}

const ftsSelectCols = `
	s.doc_id, s.row_variant, s.candidate_id, s.source_ref, s.source_kind, s.object_kind,
	s.currentness, s.lifecycle, s.epistemic, s.authority, s.instruction_authority,
	s.source_role, s.content_trust, s.capture_completeness, s.task_id, s.repository_id,
	s.worktree_id, s.event_time_us, s.recorded_at_us, s.source_sequence, s.time_domain,
	s.retrieval_completeness, s.suppression_ref_hash, s.text, s.updated_seq
`

// QueryFTSWithTieBreak executes an FTS5 search over search_fts JOIN search_docs s
// using whereClause (which must include `search_fts MATCH ?`) and args, running
// the fast `ORDER BY search_fts.rank ASC LIMIT N+1` path with deterministic
// `ORDER BY bm25(search_fts) ASC, s.doc_id ASC` fallback on boundary ties and
// rejecting non-finite BM25 scores with ErrStoreCorrupt.
func QueryFTSWithTieBreak(r Reader, whereClause string, args []any, limit int) ([]FTSSearchHit, error) {
	if r == nil || r.Conn() == nil || limit <= 0 || whereClause == "" {
		return []FTSSearchHit{}, nil
	}
	conn := r.Conn()

	// Fast path: ORDER BY search_fts.rank ASC LIMIT N+1.
	fastSQL := `SELECT ` + ftsSelectCols + `, -search_fts.rank AS _score ` +
		`FROM search_fts JOIN search_docs s ON s.rowid = search_fts.rowid WHERE ` +
		whereClause + ` ORDER BY search_fts.rank ASC LIMIT ?`
	fastArgs := append(append([]any(nil), args...), int64(limit+1))

	rows, err := runFTSSearchQuery(conn, fastSQL, fastArgs)
	if err != nil {
		return nil, err
	}

	// Deterministic boundary tie-break fallback: if row[limit-1].Score == row[limit].Score,
	// re-query with ORDER BY bm25(search_fts) ASC, s.doc_id ASC LIMIT N.
	if len(rows) > limit && rows[limit-1].Score == rows[limit].Score {
		tieSQL := `SELECT ` + ftsSelectCols + `, -bm25(search_fts) AS _score ` +
			`FROM search_fts JOIN search_docs s ON s.rowid = search_fts.rowid WHERE ` +
			whereClause + ` ORDER BY bm25(search_fts) ASC, s.doc_id ASC LIMIT ?`
		tieArgs := append(append([]any(nil), args...), int64(limit))
		return runFTSSearchQuery(conn, tieSQL, tieArgs)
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

func runFTSSearchQuery(conn *sqlite3.Conn, querySQL string, args []any) ([]FTSSearchHit, error) {
	stmt, _, err := conn.Prepare(querySQL)
	if err != nil {
		return nil, fmt.Errorf("store: prepare fts search: %w", err)
	}
	defer stmt.Close()
	if err := bindAnyArgs(stmt, args); err != nil {
		return nil, err
	}
	hits := make([]FTSSearchHit, 0)
	for stmt.Step() {
		doc := ScanSearchDoc(stmt, 0)
		score := stmt.ColumnFloat(25)
		if math.IsNaN(score) || math.IsInf(score, 0) {
			return nil, fmt.Errorf("%w: non-finite bm25 score for %q", ErrStoreCorrupt, doc.DocID)
		}
		hits = append(hits, FTSSearchHit{Doc: doc, Score: score})
	}
	if err := stmt.Err(); err != nil {
		return nil, fmt.Errorf("store: step fts search: %w", err)
	}
	return hits, nil
}

// Optimize merges FTS5 segments and runs SQLite PRAGMA optimize.
func (s *Store) Optimize(ctx context.Context) error {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if s.closed.Load() {
		return ErrStoreClosed
	}
	if s.poisoned.Load() {
		return ErrStoreCorrupt
	}
	s.writerMu.Lock()
	defer s.writerMu.Unlock()
	if err := ctx.Err(); err != nil {
		return err
	}
	if s.closed.Load() {
		return ErrStoreClosed
	}
	if s.poisoned.Load() || s.writer == nil {
		return ErrStoreCorrupt
	}
	if err := s.lock.ValidateHeld(); err != nil {
		return s.poisonWriterLocked(err)
	}
	if err := s.checkDataVersionLocked(); err != nil {
		return err
	}
	oldCtx := s.writer.SetInterrupt(ctx)
	defer func() {
		if s.writer != nil {
			s.writer.SetInterrupt(oldCtx)
		}
	}()

	execErr := s.writer.Exec(`INSERT INTO search_fts(search_fts) VALUES('optimize'); PRAGMA optimize;`)
	// Clear interrupt before housekeeping/rollback so caller cancellation never poisons the store.
	s.writer.SetInterrupt(context.Background())
	s.writeEpoch.Add(1)
	if execErr != nil {
		if !s.writer.GetAutocommit() {
			if rbErr := s.writer.Exec(`ROLLBACK`); rbErr != nil {
				return s.poisonWriterLocked(fmt.Errorf("rollback after optimize failed: %v (orig: %v)", rbErr, execErr))
			}
		}
		if errors.Is(execErr, sqlite3.INTERRUPT) && ctx.Err() != nil {
			return fmt.Errorf("store: optimize: %w (%w)", ctx.Err(), execErr)
		}
		return fmt.Errorf("store: optimize: %w", execErr)
	}
	return s.checkDataVersionLocked()
}

// Compact acquires the exclusive write fence, closes all pooled RO connections,
// optimizes FTS5, runs PRAGMA optimize + VACUUM + PRAGMA wal_checkpoint(TRUNCATE),
// and validates data_version.
func (s *Store) Compact(ctx context.Context) error {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if s.closed.Load() {
		return ErrStoreClosed
	}
	if s.poisoned.Load() {
		return ErrStoreCorrupt
	}

	s.fence.Lock()
	defer s.fence.Unlock()
	s.writerMu.Lock()
	defer s.writerMu.Unlock()

	if err := ctx.Err(); err != nil {
		return err
	}
	if s.closed.Load() {
		return ErrStoreClosed
	}
	if s.poisoned.Load() || s.writer == nil {
		return ErrStoreCorrupt
	}
	if err := s.lock.ValidateHeld(); err != nil {
		return s.poisonWriterLocked(err)
	}
	if err := s.checkDataVersionLocked(); err != nil {
		return err
	}
	if err := s.closeAllIdleReaders(); err != nil {
		return err
	}

	oldCtx := s.writer.SetInterrupt(ctx)
	defer func() {
		if s.writer != nil {
			s.writer.SetInterrupt(oldCtx)
		}
	}()

	execErr := s.writer.Exec(`INSERT INTO search_fts(search_fts) VALUES('optimize'); PRAGMA optimize; VACUUM;`)
	// Clear interrupt before housekeeping/rollback/data_version refresh so routine
	// caller cancellation never aborts PRAGMA data_version and poisons the store.
	s.writer.SetInterrupt(context.Background())
	s.writeEpoch.Add(1)
	if execErr != nil {
		if !s.writer.GetAutocommit() {
			if rbErr := s.writer.Exec(`ROLLBACK`); rbErr != nil {
				return s.poisonWriterLocked(fmt.Errorf("rollback after compact failed: %v (orig: %v)", rbErr, execErr))
			}
		}
		if errors.Is(execErr, sqlite3.INTERRUPT) && ctx.Err() != nil {
			return fmt.Errorf("store: compact vacuum: %w (%w)", ctx.Err(), execErr)
		}
		return fmt.Errorf("store: compact vacuum: %w", execErr)
	}
	if s.vectorIndex != nil {
		s.vectorIndex.Invalidate()
	}
	// After VACUUM, refresh our baseline data_version on the writer connection.
	dv, err := queryPragmaInt64(s.writer, `PRAGMA data_version`)
	if err != nil {
		if isContextInterruptErr(err) {
			return err
		}
		return s.poisonWriterLocked(err)
	}
	s.dataVer = dv

	if err := ctx.Err(); err != nil {
		return err
	}
	s.writer.SetInterrupt(ctx)
	busy, err := checkpointWALTruncate(s.writer)
	s.writer.SetInterrupt(context.Background())
	if err != nil {
		if errors.Is(err, sqlite3.INTERRUPT) && ctx.Err() != nil {
			return fmt.Errorf("store: compact checkpoint: %w (%w)", ctx.Err(), err)
		}
		return fmt.Errorf("store: compact checkpoint: %w", err)
	}
	if busy != 0 {
		return ErrBackupWALBusy
	}
	return nil
}

func lookupSearchDocRowID(conn *sqlite3.Conn, docID string) (int64, bool, error) {
	stmt, _, err := conn.Prepare(`SELECT rowid FROM search_docs WHERE doc_id = ?`)
	if err != nil {
		return 0, false, fmt.Errorf("store: prepare lookup search_docs rowid: %w", err)
	}
	defer stmt.Close()
	stmt.BindText(1, docID)
	if !stmt.Step() {
		if err := stmt.Err(); err != nil {
			return 0, false, err
		}
		return 0, false, nil
	}
	return stmt.ColumnInt64(0), true, nil
}

func deleteSearchFTSByRowID(conn *sqlite3.Conn, rowID int64) error {
	stmt, _, err := conn.Prepare(`DELETE FROM search_fts WHERE rowid = ?`)
	if err != nil {
		return fmt.Errorf("store: prepare delete search_fts: %w", err)
	}
	defer stmt.Close()
	stmt.BindInt64(1, rowID)
	if err := stmt.Exec(); err != nil {
		return fmt.Errorf("store: delete search_fts rowid=%d: %w", rowID, err)
	}
	return nil
}

func checkpointWALTruncate(conn *sqlite3.Conn) (busy int64, err error) {
	stmt, _, err := conn.Prepare(`PRAGMA wal_checkpoint(TRUNCATE)`)
	if err != nil {
		return 0, err
	}
	defer stmt.Close()
	if !stmt.Step() {
		if err := stmt.Err(); err != nil {
			return 0, err
		}
		return 0, fmt.Errorf("%w: wal_checkpoint returned no rows", ErrStoreCorrupt)
	}
	return stmt.ColumnInt64(0), nil
}
