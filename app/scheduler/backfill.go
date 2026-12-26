package scheduler

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"

	"github.com/ncruces/go-sqlite3"

	"evertrace/core/config"
	"evertrace/memory/llm"
	"evertrace/memory/search"
	"evertrace/storage/sqlite"
	"evertrace/storage/store"
	"evertrace/storage/vector"
)

type embeddingSweepKey struct {
	frontier   int64
	model      string
	dimensions uint32
}

type backfillCandidate struct {
	docID, contentHash, objectKind, repoID, wtID, taskID, text string
}

type EmbeddingBackfillCoordinator struct {
	mu               sync.Mutex
	dailyInitialized bool
	dailyDay         int64
	dailyCalls       uint32
	cursor           string
	activeSweep      *embeddingSweepKey
	completedSweep   *embeddingSweepKey

	authLoadCount   atomic.Int64
	BeforeEmbedHook func(batchDocIDs []string)
}

func NewEmbeddingBackfillCoordinator() *EmbeddingBackfillCoordinator {
	return &EmbeddingBackfillCoordinator{}
}

func (c *EmbeddingBackfillCoordinator) Cursor() string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.cursor
}

func IsEligibleEmbeddingRow(doc store.SearchDoc) bool {
	if doc.ObjectKind == nil || doc.Currentness == nil || *doc.Currentness != "current" || strings.TrimSpace(doc.Text) == "" {
		return false
	}
	switch *doc.ObjectKind {
	case "work_episode", "semantic_digest", "atom_revision", "procedure_revision":
		return true
	default:
		return false
	}
}

func EmbeddingContentHash(model string, dimensions uint32, text string) string {
	h := sha256.New()
	_, _ = h.Write([]byte(model))
	_, _ = h.Write([]byte{0})
	_, _ = h.Write([]byte(strconv.FormatUint(uint64(dimensions), 10)))
	_, _ = h.Write([]byte{0})
	_, _ = h.Write([]byte(text))
	return hex.EncodeToString(h.Sum(nil))
}

func (c *EmbeddingBackfillCoordinator) isDailyBudgetExhausted(utcDay int64, budget uint32) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	if budget == 0 {
		return true
	}
	if !c.dailyInitialized || utcDay > c.dailyDay {
		return false
	}
	return utcDay < c.dailyDay || c.dailyCalls >= budget
}

func (c *EmbeddingBackfillCoordinator) consumeDailyCall(utcDay int64, budget uint32) (uint32, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if budget == 0 {
		return 0, false
	}
	if !c.dailyInitialized || utcDay > c.dailyDay {
		c.dailyInitialized = true
		c.dailyDay = utcDay
		c.dailyCalls = 0
	} else if utcDay < c.dailyDay || c.dailyCalls >= budget {
		return 0, false
	}
	c.dailyCalls++
	return budget - c.dailyCalls, true
}

func (c *EmbeddingBackfillCoordinator) beginSweep(key embeddingSweepKey) (string, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.completedSweep != nil && *c.completedSweep == key {
		return "", false
	}
	c.completedSweep = nil
	if c.activeSweep == nil || c.activeSweep.model != key.model || c.activeSweep.dimensions != key.dimensions {
		if c.activeSweep != nil {
			c.cursor = ""
		}
		cp := key
		c.activeSweep = &cp
	}
	return c.cursor, true
}

func (c *EmbeddingBackfillCoordinator) finishPage(nextCursor string, sweepKey, catchupKey embeddingSweepKey, sameSweep, allowRetry bool) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	if nextCursor != "" {
		c.cursor = nextCursor
		return allowRetry
	}
	c.cursor = ""
	if sameSweep && c.activeSweep != nil && *c.activeSweep == sweepKey {
		c.activeSweep = nil
		cp := sweepKey
		c.completedSweep = &cp
		return false
	}
	cp := catchupKey
	c.activeSweep = &cp
	c.completedSweep = nil
	return allowRetry
}

func (c *EmbeddingBackfillCoordinator) RunOnce(
	ctx context.Context,
	cfg config.EmbeddingConfig,
	st *store.Store,
	client llm.EmbeddingClient,
	nowUS int64,
) (Progress, error) {
	if !cfg.Enabled || st == nil || client == nil {
		return Progress{}, nil
	}
	utcDay := llm.UTCDay(nowUS)
	budget := cfg.DailyCallBudget
	if budget == 0 || c.isDailyBudgetExhausted(utcDay, budget) {
		return Progress{}, nil
	}
	modelName, dimensions := client.Model(), client.Dimensions()
	if modelName == "" || dimensions == 0 {
		return Progress{}, nil
	}

	batchLimit := max(int(client.BatchSize()), 1)
	pageLimit := min(max(batchLimit*4, 64), 256)

	var currentFrontier int64
	if err := st.WithReadTx(ctx, func(rx *store.ReadTx) error {
		meta, err := rx.GetStoreMeta()
		if err == nil {
			currentFrontier = meta.SeqCounter
		}
		return err
	}); err != nil {
		return Progress{}, err
	}

	sweepKey := embeddingSweepKey{frontier: currentFrontier, model: modelName, dimensions: dimensions}
	cursor, shouldRun := c.beginSweep(sweepKey)
	if !shouldRun {
		return Progress{}, nil
	}

	var (
		page       []store.SearchDoc
		candidates []backfillCandidate
		staleCount int
	)
	if err := st.WithReadTx(ctx, func(rx *store.ReadTx) error {
		var err error
		page, err = listEmbeddingCandidatePage(rx.Conn(), cursor, pageLimit)
		if err != nil || len(page) == 0 {
			return err
		}
		ids := make([]string, 0, len(page))
		for _, doc := range page {
			if IsEligibleEmbeddingRow(doc) {
				ids = append(ids, doc.DocID)
			}
		}
		if len(ids) == 0 {
			return nil
		}
		existingHashes, err := rx.ExistingVectorHashes(modelName, dimensions, ids)
		if err != nil {
			return err
		}
		staleDocs := make([]store.SearchDoc, 0, len(page))
		staleHashes := make(map[string]string, len(page))
		for _, doc := range page {
			if !IsEligibleEmbeddingRow(doc) {
				continue
			}
			if hash := EmbeddingContentHash(modelName, dimensions, doc.Text); existingHashes[doc.DocID] != hash {
				staleDocs = append(staleDocs, doc)
				staleHashes[doc.DocID] = hash
			}
		}
		staleCount = len(staleDocs)
		if staleCount == 0 {
			return nil
		}
		c.authLoadCount.Add(1)
		candidates, err = authorizeBackfillDocs(ctx, rx, staleDocs, staleHashes)
		return err
	}); err != nil {
		return Progress{}, err
	}

	if len(page) == 0 {
		return Progress{Retryable: c.finishPage("", sweepKey, sweepKey, true, true)}, nil
	}
	pageFull := len(page) == pageLimit
	pageLastDocID := page[len(page)-1].DocID
	if staleCount == 0 || len(candidates) == 0 {
		nextCur := ""
		if pageFull {
			nextCur = pageLastDocID
		}
		return Progress{Retryable: c.finishPage(nextCur, sweepKey, sweepKey, true, true)}, nil
	}

	maxBatchBytes := llm.EmbeddingRequestMaxBytes - 4_096
	batch := make([]backfillCandidate, 0, min(batchLimit, len(candidates)))
	usedBytes := 256
	for _, cand := range candidates {
		if len(batch) >= batchLimit {
			break
		}
		itemBytes := len(cand.text) + 16
		if encoded, err := json.Marshal(cand.text); err == nil {
			itemBytes = len(encoded) + 2
		}
		if len(batch) > 0 && usedBytes+itemBytes > maxBatchBytes {
			break
		}
		usedBytes += itemBytes
		batch = append(batch, cand)
	}
	hasMoreInPage := len(batch) < len(candidates)
	batchLastDocID := batch[len(batch)-1].docID

	remainingBudget, ok := c.consumeDailyCall(utcDay, budget)
	if !ok {
		return Progress{}, nil
	}

	batchIDs := make([]string, len(batch))
	texts := make([]string, len(batch))
	for i := range batch {
		batchIDs[i] = batch[i].docID
		texts[i] = batch[i].text
	}
	if c.BeforeEmbedHook != nil {
		c.BeforeEmbedHook(batchIDs)
	}

	vectors, err := client.EmbedBatch(ctx, texts)
	if err != nil || len(vectors) != len(batch) {
		return Progress{}, nil
	}

	// Atomic per-batch re-authorization and commit inside one WriteTx:
	// concurrent unrelated ingests never starve/abort backfill, while any doc
	// deleted, suppressed, or repo-blocked mid-flight is dropped before upsert.
	var (
		written        int
		commitFrontier int64
	)
	if err := st.WithWriteTx(ctx, func(tx *store.Tx) error {
		commitFrontier = tx.Seq()
		freshDocs, err := loadSearchDocsByIDs(tx.Conn(), batchIDs)
		if err != nil {
			return err
		}
		freshHashes := make(map[string]string, len(freshDocs))
		for _, doc := range freshDocs {
			if IsEligibleEmbeddingRow(doc) {
				freshHashes[doc.DocID] = EmbeddingContentHash(modelName, dimensions, doc.Text)
			}
		}
		c.authLoadCount.Add(1)
		stillAuth, err := authorizeBackfillDocs(ctx, tx.ReadTx, freshDocs, freshHashes)
		if err != nil {
			return err
		}
		stillByID := make(map[string]backfillCandidate, len(stillAuth))
		for _, cand := range stillAuth {
			stillByID[cand.docID] = cand
		}
		entries := make([]vector.UpsertEntry, 0, len(batch))
		for i, cand := range batch {
			if cur, ok := stillByID[cand.docID]; ok && cur.contentHash == cand.contentHash {
				entries = append(entries, vector.UpsertEntry{
					DocID: cur.docID, ContentHash: cur.contentHash, ObjectKind: cur.objectKind,
					RepoID: cur.repoID, WtID: cur.wtID, TaskID: cur.taskID, Embedding: vectors[i],
				})
			}
		}
		if len(entries) == 0 {
			return nil
		}
		if err := tx.UpsertVectors(modelName, dimensions, entries, nowUS); err != nil {
			return err
		}
		written = len(entries)
		return nil
	}); err != nil {
		return Progress{}, err
	}

	nextCur := ""
	if hasMoreInPage {
		nextCur = batchLastDocID
	} else if pageFull {
		nextCur = pageLastDocID
	}
	catchup := embeddingSweepKey{frontier: commitFrontier, model: modelName, dimensions: dimensions}
	retryable := c.finishPage(nextCur, sweepKey, catchup, written == 0 && commitFrontier-1 == currentFrontier, remainingBudget > 0)
	completed := 0
	if written > 0 {
		completed = 1
	}
	return Progress{Completed: completed, Retryable: retryable}, nil
}

func authorizeBackfillDocs(
	ctx context.Context,
	rx *store.ReadTx,
	docs []store.SearchDoc,
	hashes map[string]string,
) ([]backfillCandidate, error) {
	if len(docs) == 0 {
		return nil, nil
	}
	searchCands := make([]search.SearchCandidate, 0, len(docs))
	docByID := make(map[string]store.SearchDoc, len(docs))
	for _, doc := range docs {
		if !IsEligibleEmbeddingRow(doc) {
			continue
		}
		searchCands = append(searchCands, search.SearchCandidate{
			CandidateID:        firstNonEmpty(derefString(doc.CandidateID), doc.DocID),
			DocID:              doc.DocID,
			SourceRef:          derefString(doc.SourceRef),
			RowVariant:         search.SearchCandidateVariant(doc.RowVariant),
			ObjectKind:         derefString(doc.ObjectKind),
			RepositoryID:       derefString(doc.RepositoryID),
			WorktreeID:         derefString(doc.WorktreeID),
			TaskID:             derefString(doc.TaskID),
			SuppressionRefHash: derefString(doc.SuppressionRefHash),
			Text:               doc.Text,
		})
		docByID[doc.DocID] = doc
	}
	if len(searchCands) == 0 {
		return nil, nil
	}
	authCands, _, err := (&search.DefaultReadAuthorizer{}).AuthorizeCandidates(ctx, rx, nil, searchCands)
	if err != nil {
		return nil, err
	}
	out := make([]backfillCandidate, 0, len(authCands))
	for _, c := range authCands {
		doc := docByID[c.DocID]
		if blocked, err := isBackfillProvenanceBlocked(ctx, rx, doc); err != nil {
			return nil, err
		} else if !blocked {
			out = append(out, backfillCandidate{
				docID: doc.DocID, contentHash: hashes[doc.DocID], objectKind: derefString(doc.ObjectKind),
				repoID: derefString(doc.RepositoryID), wtID: derefString(doc.WorktreeID),
				taskID: derefString(doc.TaskID), text: doc.Text,
			})
		}
	}
	return out, nil
}

func extractPayloadRefs(raw string, obsRefs *[]string, epID *string) {
	if raw == "" {
		return
	}
	var p struct {
		EpisodeID             *string  `json:"episode_id"`
		SourceObservationRefs []string `json:"source_observation_refs"`
		EvidenceRefs          []string `json:"evidence_refs"`
		SelectedDirectRefs    []string `json:"selected_direct_refs"`
		Draft                 struct {
			EvidenceRefs []string `json:"evidence_refs"`
		} `json:"draft"`
	}
	if json.Unmarshal([]byte(raw), &p) != nil {
		return
	}
	if epID != nil && *epID == "" && p.EpisodeID != nil {
		*epID = *p.EpisodeID
	}
	*obsRefs = append(*obsRefs, p.SourceObservationRefs...)
	*obsRefs = append(*obsRefs, p.EvidenceRefs...)
	*obsRefs = append(*obsRefs, p.SelectedDirectRefs...)
	*obsRefs = append(*obsRefs, p.Draft.EvidenceRefs...)
}

func isBackfillProvenanceBlocked(ctx context.Context, rx *store.ReadTx, doc store.SearchDoc) (bool, error) {
	conn := rx.Conn()
	objKind, candID, srcRef := derefString(doc.ObjectKind), derefString(doc.CandidateID), derefString(doc.SourceRef)
	var repos, wts, tasks, obsRefs, srcInsts []string

	var relArgs []any
	for _, s := range []string{doc.DocID, candID, srcRef} {
		if s != "" {
			relArgs = append(relArgs, s)
		}
	}
	if len(relArgs) > 0 {
		if err := sqlite.ForEach(conn,
			`SELECT DISTINCT target_id FROM relations `+
				`WHERE relation_kind = 'atom_from_source_observation' AND source_id IN (`+sqlite.Placeholders(len(relArgs))+`)`,
			func(stmt *sqlite3.Stmt) error { obsRefs = append(obsRefs, stmt.ColumnText(0)); return nil },
			relArgs...,
		); err != nil {
			return false, err
		}
	}

	var epID string
	payloadQuery := map[string]string{
		"atom_revision":      `SELECT payload_json FROM atoms WHERE revision_id = ? LIMIT 1`,
		"procedure_revision": `SELECT payload_json FROM procedures WHERE revision_id = ? LIMIT 1`,
		"work_episode":       `SELECT payload_json FROM work_episodes WHERE revision_id = ? LIMIT 1`,
	}
	if q, ok := payloadQuery[objKind]; ok {
		scanStr := func(s *sqlite3.Stmt) (string, error) { return s.ColumnText(0), nil }
		if p, err := sqlite.QueryOne(conn, q, scanStr, firstNonEmpty(candID, doc.DocID)); err == nil {
			extractPayloadRefs(p, &obsRefs, nil)
		} else if !errors.Is(err, sqlite.ErrNotFound) {
			return false, err
		}
	} else if objKind == "semantic_digest" {
		digID := firstNonEmpty(srcRef, firstNonEmpty(candID, doc.DocID))
		if err := sqlite.ForEach(conn,
			`SELECT episode_id, source_instance_id, payload_json FROM semantic_digests WHERE semantic_digest_id = ? LIMIT 1`,
			func(stmt *sqlite3.Stmt) error {
				if e := sqlite.ScanNullText(stmt, 0); e != nil && *e != "" {
					epID = *e
				}
				appendNullText(&srcInsts, stmt, 1)
				extractPayloadRefs(stmt.ColumnText(2), &obsRefs, &epID)
				return nil
			}, digID,
		); err != nil {
			return false, err
		}
	}

	if epID != "" {
		if err := sqlite.ForEach(conn,
			`SELECT repository_id, worktree_id, task_id, payload_json FROM work_episodes WHERE episode_id = ? AND is_current = 1 LIMIT 1`,
			func(stmt *sqlite3.Stmt) error {
				appendNullText(&repos, stmt, 0)
				appendNullText(&wts, stmt, 1)
				appendNullText(&tasks, stmt, 2)
				extractPayloadRefs(stmt.ColumnText(3), &obsRefs, nil)
				return nil
			}, epID,
		); err != nil {
			return false, err
		}
	}

	return isScopeOrSourceRefsBlocked(ctx, rx, repos, wts, tasks, obsRefs, srcInsts, nil)
}

const searchDocSelectCols = `
	SELECT doc_id, row_variant, candidate_id, source_ref, source_kind, object_kind,
	       currentness, lifecycle, epistemic, authority, instruction_authority,
	       source_role, content_trust, capture_completeness, task_id, repository_id,
	       worktree_id, event_time_us, recorded_at_us, source_sequence, time_domain,
	       retrieval_completeness, suppression_ref_hash, text, updated_seq
	FROM search_docs`

func scanSearchDocRow(stmt *sqlite3.Stmt) (store.SearchDoc, error) {
	return store.ScanSearchDoc(stmt, 0), nil
}

func listEmbeddingCandidatePage(conn *sqlite3.Conn, afterDocID string, limit int) ([]store.SearchDoc, error) {
	base := searchDocSelectCols + `
		WHERE object_kind IN ('work_episode', 'semantic_digest', 'atom_revision', 'procedure_revision')
		  AND currentness = 'current'`
	if afterDocID != "" {
		return sqlite.QueryAll(conn, base+` AND doc_id > ? ORDER BY doc_id ASC LIMIT ?`, scanSearchDocRow, afterDocID, int64(limit))
	}
	return sqlite.QueryAll(conn, base+` ORDER BY doc_id ASC LIMIT ?`, scanSearchDocRow, int64(limit))
}

func loadSearchDocsByIDs(conn *sqlite3.Conn, docIDs []string) ([]store.SearchDoc, error) {
	if len(docIDs) == 0 {
		return nil, nil
	}
	args := make([]any, len(docIDs))
	for i, id := range docIDs {
		args[i] = id
	}
	return sqlite.QueryAll(
		conn,
		searchDocSelectCols+` WHERE doc_id IN (`+sqlite.Placeholders(len(docIDs))+`) ORDER BY doc_id ASC`,
		scanSearchDocRow,
		args...,
	)
}

func derefString(p *string) string {
	if p == nil {
		return ""
	}
	return *p
}

func firstNonEmpty(a, b string) string {
	if a != "" {
		return a
	}
	return b
}
