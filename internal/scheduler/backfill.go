package scheduler

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"

	"github.com/ncruces/go-sqlite3"

	"evertrace/internal/config"
	"evertrace/internal/llm"
	"evertrace/internal/store"
	"evertrace/internal/vector"
)

// BackfillAuthorizer optionally applies additional host-trust/source checks
// on candidate search_docs rows (beyond SQLite object_deletions, suppression_hashes,
// scope_purges, and repositories.(user_disabled|trust_revoked)).
type BackfillAuthorizer func(ctx context.Context, rx *store.ReadTx, docs []store.SearchDoc) (blockedDocIDs map[string]struct{}, err error)

type cachedBackfillAuth struct {
	frontier         int64
	suppressedHashes map[string]struct{}
	deletedObjects   map[string]struct{}
	deletedRevisions map[string]struct{}
	purgedRepos      map[string]struct{}
	blockedRepos     map[string]struct{}
}

type embeddingSweepKey struct {
	frontier   int64
	model      string
	dimensions uint32
	reportTag  string
}

type backfillCandidate struct {
	docID       string
	contentHash string
	objectKind  string
	repoID      string
	wtID        string
	taskID      string
	text        string
}

// EmbeddingBackfillCoordinator incrementally backfills SQ8 vectors for eligible
// current search_docs (`work_episode`, `semantic_digest`, `atom_revision`,
// `procedure_revision`) with:
//   - Zero-snapshot clean-page fast path: checks ExistingVectorHashes BEFORE
//     loading authorization state so already-indexed pages incur 0 auth loads!
//   - Instant mid-sweep cursor reset on model or dimension change.
//   - No tail starvation across ordinary frontier advances (catch-up pass after tail).
//   - Dual batch caps: batch_size AND (512 KiB - 4 KiB = 508 KiB) request size.
//   - Post-HTTP re-authorization against deletions/purges/text mutations before
//     atomic SQLite vector upsert (prevents resurrecting deleted/purged rows!).
type EmbeddingBackfillCoordinator struct {
	mu             sync.Mutex
	dailyDay       int64
	dailyCalls     uint32
	cursor         string
	activeSweep    *embeddingSweepKey
	completedSweep *embeddingSweepKey
	authCache      *cachedBackfillAuth

	// Diagnostic counters (useful for clean-page fast-path & model-switch verification).
	authLoadCount atomic.Int64
	embedCallCnt  atomic.Int64
	// Optional test hook invoked immediately before outbound EmbedBatch HTTP.
	BeforeEmbedHook func(batchDocIDs []string)
}

// NewEmbeddingBackfillCoordinator constructs an idle backfill coordinator.
func NewEmbeddingBackfillCoordinator() *EmbeddingBackfillCoordinator {
	return &EmbeddingBackfillCoordinator{}
}

// AuthLoadCount returns how many times full authorization state was loaded from SQLite.
func (c *EmbeddingBackfillCoordinator) AuthLoadCount() int64 {
	return c.authLoadCount.Load()
}

// EmbedCallCount returns how many EmbedBatch calls were issued.
func (c *EmbeddingBackfillCoordinator) EmbedCallCount() int64 {
	return c.embedCallCnt.Load()
}

// Cursor returns the current forward doc_id cursor (empty at sweep start/end).
func (c *EmbeddingBackfillCoordinator) Cursor() string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.cursor
}

// IsEligibleEmbeddingRow reports whether doc qualifies for background vector backfill.
func IsEligibleEmbeddingRow(doc store.SearchDoc) bool {
	if doc.ObjectKind == nil || doc.Currentness == nil {
		return false
	}
	if *doc.Currentness != "current" || strings.TrimSpace(doc.Text) == "" {
		return false
	}
	switch *doc.ObjectKind {
	case "work_episode", "semantic_digest", "atom_revision", "procedure_revision":
		return true
	default:
		return false
	}
}

// EmbeddingContentHash computes SHA-256(model || 0x00 || dimensions_decimal || 0x00 || text)
// matching Rust jobs/embedding_backfill.rs:embedding_content_hash byte-for-byte.
func EmbeddingContentHash(model string, dimensions uint32, text string) string {
	dimStr := strconv.FormatUint(uint64(dimensions), 10)
	h := sha256.New()
	_, _ = h.Write([]byte(model))
	_, _ = h.Write([]byte{0})
	_, _ = h.Write([]byte(dimStr))
	_, _ = h.Write([]byte{0})
	_, _ = h.Write([]byte(text))
	return hex.EncodeToString(h.Sum(nil))
}

func (c *EmbeddingBackfillCoordinator) isDailyBudgetExhausted(utcDay int64, budget uint32) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.dailyDay == utcDay && c.dailyCalls >= budget
}

func (c *EmbeddingBackfillCoordinator) consumeDailyCall(utcDay int64, budget uint32) (uint32, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.dailyDay != utcDay {
		c.dailyDay = utcDay
		c.dailyCalls = 0
	}
	if c.dailyCalls >= budget {
		c.authCache = nil
		return 0, false
	}
	c.dailyCalls++
	return budget - c.dailyCalls, true
}

func (c *EmbeddingBackfillCoordinator) beginSweep(key embeddingSweepKey) (cursor string, run bool) {
	c.mu.Lock()
	defer c.mu.Unlock()

	if c.completedSweep != nil && *c.completedSweep == key {
		c.authCache = nil
		return "", false
	}
	modelChanged := c.activeSweep != nil && (c.activeSweep.model != key.model || c.activeSweep.dimensions != key.dimensions)
	if modelChanged {
		// Model or dimension switched mid-sweep: immediately reset cursor to row 0!
		c.cursor = ""
		c.completedSweep = nil
		cp := key
		c.activeSweep = &cp
		c.authCache = nil
	} else {
		// Preserve forward cursor progress across ordinary capture frontier advances so
		// late-sorting rows are never starved; track start generation for tail catch-up.
		c.completedSweep = nil
		if c.activeSweep == nil {
			cp := key
			c.activeSweep = &cp
		}
		if c.authCache != nil && c.authCache.frontier != key.frontier {
			c.authCache = nil
		}
	}
	return c.cursor, true
}

func (c *EmbeddingBackfillCoordinator) finishPage(
	nextCursor string,
	sweepKey embeddingSweepKey,
	catchupKey embeddingSweepKey,
	generationUnchanged bool,
	allowRetry bool,
) bool {
	c.mu.Lock()
	defer c.mu.Unlock()

	if nextCursor != "" {
		c.cursor = nextCursor
		if !generationUnchanged || !allowRetry {
			c.authCache = nil
		}
		return allowRetry
	}
	c.cursor = ""
	c.authCache = nil
	if generationUnchanged && c.activeSweep != nil && *c.activeSweep == sweepKey {
		c.activeSweep = nil
		cp := sweepKey
		c.completedSweep = &cp
		return false
	}
	// Frontier or report mutated mid-sweep: schedule one catch-up pass from row 0.
	cp := catchupKey
	c.activeSweep = &cp
	c.completedSweep = nil
	return allowRetry
}

func (c *EmbeddingBackfillCoordinator) resetOnStale() {
	c.mu.Lock()
	c.authCache = nil
	c.activeSweep = nil
	c.completedSweep = nil
	c.mu.Unlock()
}

func (c *EmbeddingBackfillCoordinator) clearAuthCache() {
	c.mu.Lock()
	c.authCache = nil
	c.mu.Unlock()
}

// RunOnce executes one bounded embedding backfill page tick.
func (c *EmbeddingBackfillCoordinator) RunOnce(
	ctx context.Context,
	cfg config.EmbeddingConfig,
	st *store.Store,
	client llm.EmbeddingClient,
	reportTagFn func() string,
	extraAuth BackfillAuthorizer,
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

	modelName := client.Model()
	dimensions := client.Dimensions()
	if modelName == "" || dimensions == 0 {
		return Progress{}, nil
	}

	reportBefore := ""
	if reportTagFn != nil {
		reportBefore = reportTagFn()
	}

	batchLimit := max(int(client.BatchSize()), 1)
	pageLimit := clampInt(batchLimit*4, 64, 256)

	var (
		currentFrontier int64
		page            []store.SearchDoc
		existingHashes  map[string]string
	)

	// Step 1: Read current frontier, bounded eligible doc page, and ExistingVectorHashes
	// WITHOUT loading any authorization/projection snapshot!
	if err := st.WithReadTx(ctx, func(rx *store.ReadTx) error {
		meta, err := rx.GetStoreMeta()
		if err != nil {
			return err
		}
		currentFrontier = meta.SeqCounter
		return nil
	}); err != nil {
		return Progress{}, err
	}

	sweepKey := embeddingSweepKey{
		frontier:   currentFrontier,
		model:      modelName,
		dimensions: dimensions,
		reportTag:  reportBefore,
	}
	cursor, shouldRun := c.beginSweep(sweepKey)
	if !shouldRun {
		return Progress{}, nil
	}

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
		if len(ids) > 0 {
			existingHashes, err = rx.ExistingVectorHashes(modelName, dimensions, ids)
			return err
		}
		return nil
	}); err != nil {
		return Progress{}, err
	}

	if len(page) == 0 {
		retryable := c.finishPage("", sweepKey, sweepKey, true, true)
		return Progress{Completed: 0, Retryable: retryable}, nil
	}

	pageFull := len(page) == pageLimit
	pageLastDocID := page[len(page)-1].DocID

	// Zero-snapshot clean-page fast path: check vector hashes BEFORE loading auth state!
	staleDocs := make([]store.SearchDoc, 0, len(page))
	staleHashes := make(map[string]string, len(page))
	for _, doc := range page {
		if !IsEligibleEmbeddingRow(doc) {
			continue
		}
		hash := EmbeddingContentHash(modelName, dimensions, doc.Text)
		if existingHashes[doc.DocID] != hash {
			staleDocs = append(staleDocs, doc)
			staleHashes[doc.DocID] = hash
		}
	}
	if len(staleDocs) == 0 {
		nextCur := ""
		if pageFull {
			nextCur = pageLastDocID
		}
		retryable := c.finishPage(nextCur, sweepKey, sweepKey, true, true)
		return Progress{Completed: 0, Retryable: retryable}, nil
	}

	// Step 2: Load cached authorization state ONLY when stale rows exist.
	authView, err := c.cachedAuth(ctx, st, currentFrontier)
	if err != nil {
		return Progress{}, err
	}
	authFrontier := authView.frontier
	candidates, err := c.authorizeDocs(ctx, st, staleDocs, staleHashes, authView, extraAuth)
	if err != nil {
		return Progress{}, err
	}
	if len(candidates) == 0 {
		nextCur := ""
		if pageFull {
			nextCur = pageLastDocID
		}
		catchup := embeddingSweepKey{
			frontier:   authFrontier,
			model:      modelName,
			dimensions: dimensions,
			reportTag:  reportBefore,
		}
		retryable := c.finishPage(nextCur, sweepKey, catchup, authFrontier == currentFrontier, true)
		return Progress{Completed: 0, Retryable: retryable}, nil
	}

	// Step 3: Build bounded HTTP batch (<= batchLimit AND <= 508 KiB).
	maxBatchBytes := llm.EmbeddingRequestMaxBytes - 4_096
	batch := make([]backfillCandidate, 0, min(batchLimit, len(candidates)))
	usedBytes := 256
	for _, cand := range candidates {
		if len(batch) >= batchLimit {
			break
		}
		encoded, mErr := json.Marshal(cand.text)
		itemBytes := len(cand.text) + 16
		if mErr == nil {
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

	if c.BeforeEmbedHook != nil {
		docIDs := make([]string, len(batch))
		for i := range batch {
			docIDs[i] = batch[i].docID
		}
		c.BeforeEmbedHook(docIDs)
	}

	texts := make([]string, len(batch))
	for i := range batch {
		texts[i] = batch[i].text
	}

	// Step 4: Outbound HTTP embedding call (ZERO DB tx held!).
	c.embedCallCnt.Add(1)
	vectors, err := client.EmbedBatch(ctx, texts)
	if err != nil || len(vectors) != len(batch) {
		// Transient embedding failure silently skips this tick without failing scheduler.
		c.clearAuthCache()
		return Progress{}, nil
	}

	// Step 5: Post-HTTP re-authorization and atomic frontier-guarded vector upsert.
	reportAfter := ""
	if reportTagFn != nil {
		reportAfter = reportTagFn()
	}

	var freshFrontier int64
	if err := st.WithReadTx(ctx, func(rx *store.ReadTx) error {
		meta, err := rx.GetStoreMeta()
		if err != nil {
			return err
		}
		freshFrontier = meta.SeqCounter
		return nil
	}); err != nil {
		return Progress{}, err
	}

	var (
		commitFrontier int64
		upsertEntries  []vector.UpsertEntry
	)

	if freshFrontier == authFrontier && reportAfter == reportBefore {
		commitFrontier = freshFrontier
		upsertEntries = make([]vector.UpsertEntry, len(batch))
		for i, cand := range batch {
			upsertEntries[i] = vector.UpsertEntry{
				DocID:       cand.docID,
				ContentHash: cand.contentHash,
				ObjectKind:  cand.objectKind,
				RepoID:      cand.repoID,
				WtID:        cand.wtID,
				TaskID:      cand.taskID,
				Embedding:   vectors[i],
			}
		}
	} else {
		// Frontier or report changed while HTTP was in flight: re-fetch exact doc IDs,
		// re-authorize against fresh tombstones/purges/blocks, and require exact content_hash match!
		freshAuth, err := c.cachedAuth(ctx, st, freshFrontier)
		if err != nil {
			return Progress{}, err
		}
		commitFrontier = freshAuth.frontier
		selectedIDs := make([]string, len(batch))
		for i := range batch {
			selectedIDs[i] = batch[i].docID
		}
		var freshDocs []store.SearchDoc
		if err := st.WithReadTx(ctx, func(rx *store.ReadTx) error {
			var rErr error
			freshDocs, rErr = loadSearchDocsByIDs(rx.Conn(), selectedIDs)
			return rErr
		}); err != nil {
			return Progress{}, err
		}
		freshHashes := make(map[string]string, len(freshDocs))
		for _, doc := range freshDocs {
			if IsEligibleEmbeddingRow(doc) {
				freshHashes[doc.DocID] = EmbeddingContentHash(modelName, dimensions, doc.Text)
			}
		}
		stillAuth, err := c.authorizeDocs(ctx, st, freshDocs, freshHashes, freshAuth, extraAuth)
		if err != nil {
			return Progress{}, err
		}
		stillByID := make(map[string]backfillCandidate, len(stillAuth))
		for _, cand := range stillAuth {
			stillByID[cand.docID] = cand
		}
		upsertEntries = make([]vector.UpsertEntry, 0, len(batch))
		for i, cand := range batch {
			cur, ok := stillByID[cand.docID]
			if !ok || cur.contentHash != cand.contentHash {
				continue
			}
			upsertEntries = append(upsertEntries, vector.UpsertEntry{
				DocID:       cur.docID,
				ContentHash: cur.contentHash,
				ObjectKind:  cur.objectKind,
				RepoID:      cur.repoID,
				WtID:        cur.wtID,
				TaskID:      cur.taskID,
				Embedding:   vectors[i],
			})
		}
	}

	written := 0
	if len(upsertEntries) > 0 {
		staleOnCommit := false
		if err := st.WithWriteTx(ctx, func(tx *store.Tx) error {
			// Verify no concurrent delete/purge/write advanced frontier since authorization.
			// Note: tx.Seq() == priorFrontier + 1.
			if tx.Seq()-1 != commitFrontier {
				staleOnCommit = true
				return nil
			}
			if err := tx.UpsertVectors(modelName, dimensions, upsertEntries, nowUS); err != nil {
				return err
			}
			written = len(upsertEntries)
			return nil
		}); err != nil {
			return Progress{}, err
		}
		if staleOnCommit {
			c.resetOnStale()
			return Progress{Completed: 0, Retryable: remainingBudget > 0}, nil
		}
	}

	sameGen := commitFrontier == currentFrontier && authFrontier == currentFrontier && reportAfter == reportBefore
	nextCur := ""
	if hasMoreInPage {
		nextCur = batchLastDocID
	} else if pageFull {
		nextCur = pageLastDocID
	}
	catchup := embeddingSweepKey{
		frontier:   commitFrontier,
		model:      modelName,
		dimensions: dimensions,
		reportTag:  reportAfter,
	}
	retryable := c.finishPage(nextCur, sweepKey, catchup, sameGen, remainingBudget > 0)
	completed := 0
	if written > 0 {
		completed = 1
	}
	return Progress{Completed: completed, Retryable: retryable}, nil
}

func (c *EmbeddingBackfillCoordinator) cachedAuth(
	ctx context.Context,
	st *store.Store,
	expectedFrontier int64,
) (*cachedBackfillAuth, error) {
	c.mu.Lock()
	if c.authCache != nil && c.authCache.frontier == expectedFrontier {
		cached := c.authCache
		c.mu.Unlock()
		return cached, nil
	}
	c.mu.Unlock()

	c.authLoadCount.Add(1)
	auth := &cachedBackfillAuth{
		suppressedHashes: make(map[string]struct{}),
		deletedObjects:   make(map[string]struct{}),
		deletedRevisions: make(map[string]struct{}),
		purgedRepos:      make(map[string]struct{}),
		blockedRepos:     make(map[string]struct{}),
	}
	err := st.WithReadTx(ctx, func(rx *store.ReadTx) error {
		meta, err := rx.GetStoreMeta()
		if err != nil {
			return err
		}
		auth.frontier = meta.SeqCounter
		conn := rx.Conn()

		// suppression_hashes
		if stmt, _, err := conn.Prepare(`SELECT ref_hash FROM suppression_hashes`); err != nil {
			return err
		} else {
			for stmt.Step() {
				auth.suppressedHashes[stmt.ColumnText(0)] = struct{}{}
			}
			stepErr := stmt.Err()
			stmt.Close()
			if stepErr != nil {
				return stepErr
			}
		}

		// object_deletions
		if stmt, _, err := conn.Prepare(`SELECT target_id, exact_revision_ids_json FROM object_deletions`); err != nil {
			return err
		} else {
			for stmt.Step() {
				auth.deletedObjects[stmt.ColumnText(0)] = struct{}{}
				var revs []string
				if json.Unmarshal([]byte(stmt.ColumnText(1)), &revs) == nil {
					for _, r := range revs {
						auth.deletedRevisions[r] = struct{}{}
					}
				}
			}
			stepErr := stmt.Err()
			stmt.Close()
			if stepErr != nil {
				return stepErr
			}
		}

		// scope_purges
		if stmt, _, err := conn.Prepare(`SELECT repository_id FROM scope_purges`); err != nil {
			return err
		} else {
			for stmt.Step() {
				auth.purgedRepos[stmt.ColumnText(0)] = struct{}{}
			}
			stepErr := stmt.Err()
			stmt.Close()
			if stepErr != nil {
				return stepErr
			}
		}

		// repositories user_disabled / trust_revoked
		if stmt, _, err := conn.Prepare(`SELECT repository_id FROM repositories WHERE user_disabled = 1 OR trust_revoked = 1`); err != nil {
			return err
		} else {
			for stmt.Step() {
				auth.blockedRepos[stmt.ColumnText(0)] = struct{}{}
			}
			stepErr := stmt.Err()
			stmt.Close()
			if stepErr != nil {
				return stepErr
			}
		}
		return nil
	})
	if err != nil {
		return nil, err
	}

	c.mu.Lock()
	c.authCache = auth
	c.mu.Unlock()
	return auth, nil
}

func (c *EmbeddingBackfillCoordinator) authorizeDocs(
	ctx context.Context,
	st *store.Store,
	docs []store.SearchDoc,
	hashes map[string]string,
	auth *cachedBackfillAuth,
	extraAuth BackfillAuthorizer,
) ([]backfillCandidate, error) {
	if len(docs) == 0 {
		return nil, nil
	}

	prelim := make([]store.SearchDoc, 0, len(docs))
	for _, doc := range docs {
		if !IsEligibleEmbeddingRow(doc) {
			continue
		}
		if doc.SuppressionRefHash != nil {
			if _, sup := auth.suppressedHashes[*doc.SuppressionRefHash]; sup {
				continue
			}
		}
		if doc.RepositoryID != nil {
			if _, purged := auth.purgedRepos[*doc.RepositoryID]; purged {
				continue
			}
			if _, blocked := auth.blockedRepos[*doc.RepositoryID]; blocked {
				continue
			}
		}
		if doc.SourceRef != nil {
			if _, del := auth.deletedObjects[*doc.SourceRef]; del {
				continue
			}
		}
		if doc.CandidateID != nil {
			if _, del := auth.deletedObjects[*doc.CandidateID]; del {
				continue
			}
			if _, del := auth.deletedRevisions[*doc.CandidateID]; del {
				continue
			}
		}
		if _, del := auth.deletedRevisions[doc.DocID]; del {
			continue
		}
		if _, del := auth.deletedObjects[doc.DocID]; del {
			continue
		}
		prelim = append(prelim, doc)
	}
	if len(prelim) == 0 {
		return nil, nil
	}

	var extraBlocked map[string]struct{}
	if extraAuth != nil {
		if err := st.WithReadTx(ctx, func(rx *store.ReadTx) error {
			var err error
			extraBlocked, err = extraAuth(ctx, rx, prelim)
			return err
		}); err != nil {
			return nil, err
		}
	}

	out := make([]backfillCandidate, 0, len(prelim))
	for _, doc := range prelim {
		if _, blocked := extraBlocked[doc.DocID]; blocked {
			continue
		}
		out = append(out, backfillCandidate{
			docID:       doc.DocID,
			contentHash: hashes[doc.DocID],
			objectKind:  derefString(doc.ObjectKind),
			repoID:      derefString(doc.RepositoryID),
			wtID:        derefString(doc.WorktreeID),
			taskID:      derefString(doc.TaskID),
			text:        doc.Text,
		})
	}
	return out, nil
}

func listEmbeddingCandidatePage(conn *sqlite3.Conn, afterDocID string, limit int) ([]store.SearchDoc, error) {
	var (
		stmt *sqlite3.Stmt
		err  error
	)
	if afterDocID != "" {
		stmt, _, err = conn.Prepare(`
			SELECT doc_id, row_variant, candidate_id, source_ref, source_kind, object_kind,
			       currentness, lifecycle, epistemic, authority, instruction_authority,
			       source_role, content_trust, capture_completeness, task_id, repository_id,
			       worktree_id, event_time_us, recorded_at_us, source_sequence, time_domain,
			       retrieval_completeness, suppression_ref_hash, text, updated_seq
			FROM search_docs
			WHERE object_kind IN ('work_episode', 'semantic_digest', 'atom_revision', 'procedure_revision')
			  AND currentness = 'current'
			  AND doc_id > ?
			ORDER BY doc_id ASC
			LIMIT ?
		`)
		if err != nil {
			return nil, err
		}
		stmt.BindText(1, afterDocID)
		stmt.BindInt64(2, int64(limit))
	} else {
		stmt, _, err = conn.Prepare(`
			SELECT doc_id, row_variant, candidate_id, source_ref, source_kind, object_kind,
			       currentness, lifecycle, epistemic, authority, instruction_authority,
			       source_role, content_trust, capture_completeness, task_id, repository_id,
			       worktree_id, event_time_us, recorded_at_us, source_sequence, time_domain,
			       retrieval_completeness, suppression_ref_hash, text, updated_seq
			FROM search_docs
			WHERE object_kind IN ('work_episode', 'semantic_digest', 'atom_revision', 'procedure_revision')
			  AND currentness = 'current'
			ORDER BY doc_id ASC
			LIMIT ?
		`)
		if err != nil {
			return nil, err
		}
		stmt.BindInt64(1, int64(limit))
	}
	defer stmt.Close()

	out := make([]store.SearchDoc, 0, min(limit, 64))
	for stmt.Step() {
		out = append(out, scanSearchDocRow(stmt))
	}
	return out, stmt.Err()
}

func loadSearchDocsByIDs(conn *sqlite3.Conn, docIDs []string) ([]store.SearchDoc, error) {
	if len(docIDs) == 0 {
		return nil, nil
	}
	ph := make([]string, len(docIDs))
	for i := range docIDs {
		ph[i] = "?"
	}
	stmt, _, err := conn.Prepare(`
		SELECT doc_id, row_variant, candidate_id, source_ref, source_kind, object_kind,
		       currentness, lifecycle, epistemic, authority, instruction_authority,
		       source_role, content_trust, capture_completeness, task_id, repository_id,
		       worktree_id, event_time_us, recorded_at_us, source_sequence, time_domain,
		       retrieval_completeness, suppression_ref_hash, text, updated_seq
		FROM search_docs
		WHERE doc_id IN (` + strings.Join(ph, ",") + `)
		ORDER BY doc_id ASC
	`)
	if err != nil {
		return nil, err
	}
	defer stmt.Close()
	for i, id := range docIDs {
		stmt.BindText(i+1, id)
	}
	out := make([]store.SearchDoc, 0, len(docIDs))
	for stmt.Step() {
		out = append(out, scanSearchDocRow(stmt))
	}
	return out, stmt.Err()
}

func scanSearchDocRow(stmt *sqlite3.Stmt) store.SearchDoc {
	return store.SearchDoc{
		DocID:                 stmt.ColumnText(0),
		RowVariant:            stmt.ColumnText(1),
		CandidateID:           scanNullText(stmt, 2),
		SourceRef:             scanNullText(stmt, 3),
		SourceKind:            scanNullText(stmt, 4),
		ObjectKind:            scanNullText(stmt, 5),
		Currentness:           scanNullText(stmt, 6),
		Lifecycle:             scanNullText(stmt, 7),
		Epistemic:             scanNullText(stmt, 8),
		Authority:             scanNullText(stmt, 9),
		InstructionAuthority:  stmt.ColumnText(10),
		SourceRole:            scanNullText(stmt, 11),
		ContentTrust:          scanNullText(stmt, 12),
		CaptureCompleteness:   scanNullText(stmt, 13),
		TaskID:                scanNullText(stmt, 14),
		RepositoryID:          scanNullText(stmt, 15),
		WorktreeID:            scanNullText(stmt, 16),
		EventTimeUS:           stmt.ColumnInt64(17),
		RecordedAtUS:          stmt.ColumnInt64(18),
		SourceSequence:        stmt.ColumnInt64(19),
		TimeDomain:            stmt.ColumnText(20),
		RetrievalCompleteness: stmt.ColumnText(21),
		SuppressionRefHash:    scanNullText(stmt, 22),
		Text:                  stmt.ColumnText(23),
		UpdatedSeq:            stmt.ColumnInt64(24),
	}
}

func scanNullText(stmt *sqlite3.Stmt, col int) *string {
	if stmt.ColumnType(col) == sqlite3.NULL {
		return nil
	}
	v := stmt.ColumnText(col)
	return &v
}

func derefString(p *string) string {
	if p == nil {
		return ""
	}
	return *p
}

func clampInt(v, lo, hi int) int {
	if v < lo {
		return lo
	}
	if v > hi {
		return hi
	}
	return v
}
