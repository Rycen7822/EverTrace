package store

import (
	"context"
	"errors"
	"fmt"
	"math"
	"sort"
	"strings"
	"unicode"

	"evertrace/storage/sqlite"
	"github.com/ncruces/go-sqlite3"
)

const MaxQueryTerms = 64

const ftsSelectCols = `
	s.doc_id, s.row_variant, s.candidate_id, s.source_ref, s.source_kind, s.object_kind,
	s.currentness, s.lifecycle, s.epistemic, s.authority, s.instruction_authority,
	s.source_role, s.content_trust, s.capture_completeness, s.task_id, s.repository_id,
	s.worktree_id, s.event_time_us, s.recorded_at_us, s.source_sequence, s.time_domain,
	s.retrieval_completeness, s.suppression_ref_hash, s.text, s.updated_seq
`

func ScanSearchDoc(stmt *sqlite3.Stmt, off int) SearchDoc {
	return SearchDoc{
		DocID:                 stmt.ColumnText(off + 0),
		RowVariant:            stmt.ColumnText(off + 1),
		CandidateID:           sqlite.ScanNullText(stmt, off+2),
		SourceRef:             sqlite.ScanNullText(stmt, off+3),
		SourceKind:            sqlite.ScanNullText(stmt, off+4),
		ObjectKind:            sqlite.ScanNullText(stmt, off+5),
		Currentness:           sqlite.ScanNullText(stmt, off+6),
		Lifecycle:             sqlite.ScanNullText(stmt, off+7),
		Epistemic:             sqlite.ScanNullText(stmt, off+8),
		Authority:             sqlite.ScanNullText(stmt, off+9),
		InstructionAuthority:  stmt.ColumnText(off + 10),
		SourceRole:            sqlite.ScanNullText(stmt, off+11),
		ContentTrust:          sqlite.ScanNullText(stmt, off+12),
		CaptureCompleteness:   sqlite.ScanNullText(stmt, off+13),
		TaskID:                sqlite.ScanNullText(stmt, off+14),
		RepositoryID:          sqlite.ScanNullText(stmt, off+15),
		WorktreeID:            sqlite.ScanNullText(stmt, off+16),
		EventTimeUS:           stmt.ColumnInt64(off + 17),
		RecordedAtUS:          stmt.ColumnInt64(off + 18),
		SourceSequence:        stmt.ColumnInt64(off + 19),
		TimeDomain:            stmt.ColumnText(off + 20),
		RetrievalCompleteness: stmt.ColumnText(off + 21),
		SuppressionRefHash:    sqlite.ScanNullText(stmt, off+22),
		Text:                  stmt.ColumnText(off + 23),
		UpdatedSeq:            stmt.ColumnInt64(off + 24),
	}
}

func NormalizeIndexText(input string) string {
	return strings.Join(collectQueryTerms(input, true, false), " ")
}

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
		if trimmed := strings.TrimSpace(word.String()); trimmed != "" {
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
		folded := foldRune(r)
		if isAlphanumeric(folded) {
			word.WriteRune(folded)
		} else if groupUnderscores && folded == '_' {
			if word.Len() > 0 && word.String()[word.Len()-1] != ' ' {
				word.WriteByte(' ')
			}
		} else {
			flushWord()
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

func foldRune(r rune) rune {
	switch {
	case (r >= 'À' && r <= 'Å') || (r >= 'à' && r <= 'å') || (r >= 'Ā' && r <= 'ą'):
		return 'a'
	case r == 'Ç' || r == 'ç' || (r >= 'Ć' && r <= 'č'):
		return 'c'
	case r == 'Ď' || r == 'ď' || r == 'Đ' || r == 'đ':
		return 'd'
	case (r >= 'È' && r <= 'Ë') || (r >= 'è' && r <= 'ë') || (r >= 'Ē' && r <= 'ě'):
		return 'e'
	case r >= 'Ĝ' && r <= 'ģ':
		return 'g'
	case r >= 'Ĥ' && r <= 'ħ':
		return 'h'
	case (r >= 'Ì' && r <= 'Ï') || (r >= 'ì' && r <= 'ï') || (r >= 'Ĩ' && r <= 'ı'):
		return 'i'
	case r == 'Ĵ' || r == 'ĵ':
		return 'j'
	case r == 'Ķ' || r == 'ķ':
		return 'k'
	case r >= 'Ĺ' && r <= 'ł':
		return 'l'
	case r == 'Ñ' || r == 'ñ' || (r >= 'Ń' && r <= 'ň'):
		return 'n'
	case (r >= 'Ò' && r <= 'Ö') || r == 'Ø' || (r >= 'ò' && r <= 'ö') || r == 'ø' || (r >= 'Ō' && r <= 'ő'):
		return 'o'
	case r >= 'Ŕ' && r <= 'ř':
		return 'r'
	case r >= 'Ś' && r <= 'š':
		return 's'
	case r >= 'Ţ' && r <= 'ŧ':
		return 't'
	case (r >= 'Ù' && r <= 'Ü') || (r >= 'ù' && r <= 'ü') || (r >= 'Ũ' && r <= 'ų'):
		return 'u'
	case r == 'Ŵ' || r == 'ŵ':
		return 'w'
	case r == 'Ý' || r == 'ý' || r == 'ÿ' || (r >= 'Ŷ' && r <= 'Ÿ'):
		return 'y'
	case r >= 'Ź' && r <= 'ž':
		return 'z'
	default:
		return unicode.ToLower(r)
	}
}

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

	if oldRowID, found, err := lookupSearchDocRowID(tx.conn, doc.DocID); err != nil {
		return 0, err
	} else if found {
		if err := deleteSearchFTSByRowID(tx.conn, oldRowID); err != nil {
			return 0, err
		}
	}

	rowID, err := sqlite.QuerySingleInt64(tx.conn, `
		INSERT INTO search_docs (
			doc_id, row_variant, candidate_id, source_ref, source_kind, object_kind,
			currentness, lifecycle, epistemic, authority, instruction_authority,
			source_role, content_trust, capture_completeness, task_id, repository_id,
			worktree_id, event_time_us, recorded_at_us, source_sequence, time_domain,
			retrieval_completeness, suppression_ref_hash, text, updated_seq
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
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
		RETURNING rowid`,
		doc.DocID, doc.RowVariant, doc.CandidateID, doc.SourceRef, doc.SourceKind, doc.ObjectKind,
		doc.Currentness, doc.Lifecycle, doc.Epistemic, doc.Authority, doc.InstructionAuthority,
		doc.SourceRole, doc.ContentTrust, doc.CaptureCompleteness, doc.TaskID, doc.RepositoryID,
		doc.WorktreeID, doc.EventTimeUS, doc.RecordedAtUS, doc.SourceSequence, doc.TimeDomain,
		doc.RetrievalCompleteness, doc.SuppressionRefHash, doc.Text, seq)
	if err != nil {
		if errors.Is(err, sqlite.ErrNotFound) {
			return 0, fmt.Errorf("%w: upsert search_docs returned no rowid", ErrStoreCorrupt)
		}
		return 0, fmt.Errorf("store: upsert search_docs: %w", err)
	}
	if err := sqlite.Exec(tx.conn, `INSERT INTO search_fts(rowid, text_fts) VALUES (?, ?)`, rowID, NormalizeIndexText(doc.Text)); err != nil {
		return 0, fmt.Errorf("store: insert search_fts: %w", err)
	}
	return rowID, nil
}

func (tx *Tx) MarkSearchDocsHistorical(docIDs []string) error {
	for _, docID := range docIDs {
		prevDoc, err := tx.GetSearchDoc(docID)
		if err != nil {
			if errors.Is(err, ErrNotFound) {
				continue
			}
			return err
		}
		hist := "historical"
		prevDoc.Currentness = &hist
		prevDoc.UpdatedSeq = tx.seq
		if _, err := tx.UpsertSearchDoc(*prevDoc); err != nil {
			return err
		}
	}
	return nil
}

func (tx *Tx) MarkParentSearchDocsHistorical(parentRevID string) error {
	if parentRevID == "" {
		return nil
	}
	docIDs, err := findSearchDocIDsByRevision(tx.conn, parentRevID)
	if err != nil {
		return err
	}
	return tx.MarkSearchDocsHistorical(docIDs)
}

func (tx *Tx) UpsertRevisionSearchDoc(doc SearchDoc) error {
	revID := doc.DocID
	if revID == "" && doc.CandidateID != nil {
		revID = *doc.CandidateID
	}
	docIDs, err := findSearchDocIDsByRevision(tx.conn, revID)
	if err != nil {
		return err
	}
	if len(docIDs) == 0 {
		if doc.UpdatedSeq == 0 {
			doc.UpdatedSeq = tx.seq
		}
		_, err := tx.UpsertSearchDoc(doc)
		return err
	}
	for _, existingID := range docIDs {
		existing, err := tx.GetSearchDoc(existingID)
		if err != nil {
			if errors.Is(err, ErrNotFound) {
				continue
			}
			return err
		}
		updated := doc
		updated.DocID = existing.DocID
		if updated.SourceKind == nil {
			updated.SourceKind = existing.SourceKind
		}
		if updated.SuppressionRefHash == nil {
			updated.SuppressionRefHash = existing.SuppressionRefHash
		}
		if updated.SourceRole == nil {
			updated.SourceRole = existing.SourceRole
		}
		if updated.ContentTrust == nil {
			updated.ContentTrust = existing.ContentTrust
		}
		if updated.CaptureCompleteness == nil {
			updated.CaptureCompleteness = existing.CaptureCompleteness
		}
		if updated.SourceSequence == 0 {
			updated.SourceSequence = existing.SourceSequence
		}
		updated.UpdatedSeq = tx.seq
		if _, err := tx.UpsertSearchDoc(updated); err != nil {
			return err
		}
	}
	return nil
}

func findSearchDocIDsByRevision(conn *sqlite3.Conn, revID string) ([]string, error) {
	if revID == "" {
		return nil, nil
	}
	return queryStringColumn(conn, `SELECT doc_id FROM search_docs WHERE doc_id = ? OR candidate_id = ? ORDER BY doc_id ASC`, revID, revID)
}

func (r *ReadTx) GetSearchDoc(docID string) (*SearchDoc, error) {
	doc, err := queryOne(r.conn,
		`SELECT `+ftsSelectCols+` FROM search_docs s WHERE s.doc_id = ?`,
		func(stmt *sqlite3.Stmt) (SearchDoc, error) { return ScanSearchDoc(stmt, 0), nil }, docID)
	if err != nil {
		return nil, err
	}
	return &doc, nil
}

func (r *ReadTx) CheckFTSParity() (docsCount, ftsCount int64, ok bool, err error) {
	docsCount, err = querySingleInt64(r.conn, `SELECT COUNT(*) FROM search_docs`)
	if err != nil {
		return 0, 0, false, err
	}
	ftsCount, err = querySingleInt64(r.conn, `SELECT COUNT(*) FROM search_fts_docsize`)
	if err != nil {
		return 0, 0, false, err
	}
	return docsCount, ftsCount, docsCount == ftsCount, nil
}

type FTSSearchHit struct {
	Doc   SearchDoc
	Score float64 // positive higher-is-better (-bm25)
}

// QueryFTSWithTieBreak requires whereClause to contain "search_fts MATCH ?" and returns ErrStoreCorrupt on non-finite BM25 scores.
func QueryFTSWithTieBreak(r Reader, whereClause string, args []any, limit int) ([]FTSSearchHit, error) {
	if r == nil || r.Conn() == nil || limit <= 0 || whereClause == "" {
		return []FTSSearchHit{}, nil
	}
	conn := r.Conn()

	// SQLite FTS5 only enables its rank-order optimization when ORDER BY is solely search_fts.rank;
	// fall back to bm25+doc_id only on a boundary tie.
	fastSQL := `SELECT ` + ftsSelectCols + `, -search_fts.rank AS _score ` +
		`FROM search_fts JOIN search_docs s ON s.rowid = search_fts.rowid WHERE ` +
		whereClause + ` ORDER BY search_fts.rank ASC LIMIT ?`
	rows, err := runFTSSearchQuery(conn, fastSQL, append(append([]any(nil), args...), int64(limit+1)))
	if err != nil {
		return nil, err
	}

	if len(rows) > limit && rows[limit-1].Score == rows[limit].Score {
		tieSQL := `SELECT ` + ftsSelectCols + `, -bm25(search_fts) AS _score ` +
			`FROM search_fts JOIN search_docs s ON s.rowid = search_fts.rowid WHERE ` +
			whereClause + ` ORDER BY bm25(search_fts) ASC, s.doc_id ASC LIMIT ?`
		return runFTSSearchQuery(conn, tieSQL, append(append([]any(nil), args...), int64(limit)))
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
	return sqlite.QueryAll(conn, querySQL, func(stmt *sqlite3.Stmt) (FTSSearchHit, error) {
		doc := ScanSearchDoc(stmt, 0)
		score := stmt.ColumnFloat(25)
		if math.IsNaN(score) || math.IsInf(score, 0) {
			return FTSSearchHit{}, fmt.Errorf("%w: non-finite bm25 score for %q", ErrStoreCorrupt, doc.DocID)
		}
		return FTSSearchHit{Doc: doc, Score: score}, nil
	}, args...)
}

func (s *Store) Compact(ctx context.Context) error {
	return s.runWriterMaintenance(ctx, true, func(ctx context.Context) error {
		s.roPool.EvictAll()

		oldCtx := s.writer.SetInterrupt(ctx)
		defer func() {
			if s.writer != nil {
				s.writer.SetInterrupt(oldCtx)
			}
		}()

		execErr := s.writer.Exec(`INSERT INTO search_fts(search_fts) VALUES('optimize'); PRAGMA optimize; VACUUM;`)
		s.writer.SetInterrupt(context.Background())
		s.writeEpoch.Add(1)
		if execErr != nil {
			if !s.writer.GetAutocommit() {
				_ = s.writer.Exec(`ROLLBACK`)
			}
			if errors.Is(execErr, sqlite3.INTERRUPT) && ctx.Err() != nil {
				return fmt.Errorf("store: compact vacuum: %w (%w)", ctx.Err(), execErr)
			}
			return fmt.Errorf("store: compact vacuum: %w", execErr)
		}
		if s.vectorIndex != nil {
			s.vectorIndex.Invalidate()
		}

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
	})
}

func lookupSearchDocRowID(conn *sqlite3.Conn, docID string) (int64, bool, error) {
	rowID, err := sqlite.QuerySingleInt64(conn, `SELECT rowid FROM search_docs WHERE doc_id = ?`, docID)
	if err != nil {
		if errors.Is(err, sqlite.ErrNotFound) {
			return 0, false, nil
		}
		return 0, false, err
	}
	return rowID, true, nil
}

func deleteSearchFTSByRowID(conn *sqlite3.Conn, rowID int64) error {
	if err := sqlite.Exec(conn, `DELETE FROM search_fts WHERE rowid = ?`, rowID); err != nil {
		return fmt.Errorf("store: delete search_fts rowid=%d: %w", rowID, err)
	}
	return nil
}

func checkpointWALTruncate(conn *sqlite3.Conn) (busy int64, err error) {
	busy, err = sqlite.QuerySingleInt64(conn, `PRAGMA wal_checkpoint(TRUNCATE)`)
	if err != nil {
		if errors.Is(err, sqlite.ErrNotFound) {
			return 0, fmt.Errorf("%w: wal_checkpoint returned no rows", ErrStoreCorrupt)
		}
		return 0, err
	}
	return busy, nil
}
