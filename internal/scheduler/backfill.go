package scheduler

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"

	"github.com/ncruces/go-sqlite3"

	"evertrace/internal/config"
	"evertrace/internal/llm"
	"evertrace/internal/model"
	"evertrace/internal/search"
	"evertrace/internal/store"
	"evertrace/internal/vector"
)

// BackfillAuthorizer optionally applies additional host-trust/source checks
// on candidate search_docs rows (beyond SQLite object_deletions, suppression_hashes,
// scope_purges, and repositories.(user_disabled|trust_revoked)).
type BackfillAuthorizer func(ctx context.Context, rx *store.ReadTx, docs []store.SearchDoc) (blockedDocIDs map[string]struct{}, err error)

type cachedBackfillAuth struct {
	frontier          int64
	suppressedHashes  map[string]struct{}
	suppressedTargets map[string]struct{}
	deletedObjects    map[string]struct{}
	deletedRevisions  map[string]struct{}
	purgedRepos       map[string]struct{}
	blockedRepos      map[string]struct{}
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
	mu               sync.Mutex
	dailyInitialized bool
	dailyDay         int64
	dailyCalls       uint32
	cursor           string
	activeSweep      *embeddingSweepKey
	completedSweep   *embeddingSweepKey
	authCache        *cachedBackfillAuth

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
	if budget == 0 {
		return true
	}
	if !c.dailyInitialized {
		return false
	}
	if utcDay < c.dailyDay {
		return true
	}
	if utcDay > c.dailyDay {
		return false
	}
	return c.dailyCalls >= budget
}

func (c *EmbeddingBackfillCoordinator) consumeDailyCall(utcDay int64, budget uint32) (uint32, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if budget == 0 {
		c.authCache = nil
		return 0, false
	}
	if !c.dailyInitialized {
		c.dailyInitialized = true
		c.dailyDay = utcDay
		c.dailyCalls = 0
	} else if utcDay < c.dailyDay {
		return 0, false
	} else if utcDay > c.dailyDay {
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
	candidates, authFrontier, err := c.authorizeDocs(
		ctx, st, staleDocs, staleHashes, authView, extraAuth,
	)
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

	if freshFrontier == currentFrontier && authFrontier == currentFrontier &&
		reportAfter == reportBefore {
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
		// Frontier or report changed while HTTP was in flight: atomically re-load
		// exact doc IDs + fresh auth + 6-table closure in ONE ReadTx and require
		// exact content_hash match before UpsertVectors.
		selectedIDs := make([]string, len(batch))
		for i := range batch {
			selectedIDs[i] = batch[i].docID
		}
		stillAuth, effFrontier, err := c.reauthorizeBatchPostHTTP(
			ctx, st, selectedIDs, modelName, dimensions, extraAuth,
		)
		if err != nil {
			return Progress{}, err
		}
		commitFrontier = effFrontier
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
	var auth *cachedBackfillAuth
	err := st.WithReadTx(ctx, func(rx *store.ReadTx) error {
		var lErr error
		auth, lErr = loadBackfillAuthTx(rx)
		return lErr
	})
	if err != nil {
		return nil, err
	}

	c.mu.Lock()
	c.authCache = auth
	c.mu.Unlock()
	return auth, nil
}

func loadBackfillAuthTx(rx *store.ReadTx) (*cachedBackfillAuth, error) {
	meta, err := rx.GetStoreMeta()
	if err != nil {
		return nil, err
	}
	auth := &cachedBackfillAuth{
		frontier:          meta.SeqCounter,
		suppressedHashes:  make(map[string]struct{}),
		suppressedTargets: make(map[string]struct{}),
		deletedObjects:    make(map[string]struct{}),
		deletedRevisions:  make(map[string]struct{}),
		purgedRepos:       make(map[string]struct{}),
		blockedRepos:      make(map[string]struct{}),
	}
	conn := rx.Conn()

	// suppression_hashes
	if stmt, _, err := conn.Prepare(
		`SELECT ref_hash, target_kind, target_id FROM suppression_hashes`,
	); err != nil {
		return nil, err
	} else {
		for stmt.Step() {
			auth.suppressedHashes[stmt.ColumnText(0)] = struct{}{}
			tKind := stmt.ColumnText(1)
			tID := stmt.ColumnText(2)
			if tKind != "" && tID != "" {
				auth.suppressedTargets[tKind+":"+tID] = struct{}{}
			}
		}
		stepErr := stmt.Err()
		stmt.Close()
		if stepErr != nil {
			return nil, stepErr
		}
	}

	// object_deletions
	if stmt, _, err := conn.Prepare(
		`SELECT target_id, exact_revision_ids_json FROM object_deletions`,
	); err != nil {
		return nil, err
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
			return nil, stepErr
		}
	}

	// scope_purges
	if stmt, _, err := conn.Prepare(`SELECT repository_id FROM scope_purges`); err != nil {
		return nil, err
	} else {
		for stmt.Step() {
			auth.purgedRepos[stmt.ColumnText(0)] = struct{}{}
		}
		stepErr := stmt.Err()
		stmt.Close()
		if stepErr != nil {
			return nil, stepErr
		}
	}

	// repositories user_disabled / trust_revoked
	if stmt, _, err := conn.Prepare(
		`SELECT repository_id FROM repositories WHERE user_disabled = 1 OR trust_revoked = 1`,
	); err != nil {
		return nil, err
	} else {
		for stmt.Step() {
			auth.blockedRepos[stmt.ColumnText(0)] = struct{}{}
		}
		stepErr := stmt.Err()
		stmt.Close()
		if stepErr != nil {
			return nil, stepErr
		}
	}
	return auth, nil
}

func (a *cachedBackfillAuth) blockedRepoIDSet() map[model.RepositoryID]struct{} {
	blocked := make(map[model.RepositoryID]struct{}, len(a.purgedRepos)+len(a.blockedRepos))
	for r := range a.purgedRepos {
		if rid, err := model.ParseRepositoryID(r); err == nil {
			blocked[rid] = struct{}{}
		}
	}
	for r := range a.blockedRepos {
		if rid, err := model.ParseRepositoryID(r); err == nil {
			blocked[rid] = struct{}{}
		}
	}
	return blocked
}

func (c *EmbeddingBackfillCoordinator) reauthorizeBatchPostHTTP(
	ctx context.Context,
	st *store.Store,
	docIDs []string,
	modelName string,
	dimensions uint32,
	extraAuth BackfillAuthorizer,
) ([]backfillCandidate, int64, error) {
	var (
		stillAuth   []backfillCandidate
		effFrontier int64
	)
	err := st.WithReadTx(ctx, func(rx *store.ReadTx) error {
		meta, err := rx.GetStoreMeta()
		if err != nil {
			return err
		}
		c.mu.Lock()
		auth := c.authCache
		c.mu.Unlock()
		if auth == nil || auth.frontier != meta.SeqCounter {
			c.authLoadCount.Add(1)
			auth, err = loadBackfillAuthTx(rx)
			if err != nil {
				return err
			}
			c.mu.Lock()
			c.authCache = auth
			c.mu.Unlock()
		}
		effFrontier = auth.frontier

		freshDocs, err := loadSearchDocsByIDs(rx.Conn(), docIDs)
		if err != nil {
			return err
		}
		freshHashes := make(map[string]string, len(freshDocs))
		for _, doc := range freshDocs {
			if IsEligibleEmbeddingRow(doc) {
				freshHashes[doc.DocID] = EmbeddingContentHash(modelName, dimensions, doc.Text)
			}
		}
		stillAuth, err = authorizeDocsTx(ctx, rx, freshDocs, freshHashes, auth, extraAuth)
		return err
	})
	return stillAuth, effFrontier, err
}

func (c *EmbeddingBackfillCoordinator) authorizeDocs(
	ctx context.Context,
	st *store.Store,
	docs []store.SearchDoc,
	hashes map[string]string,
	auth *cachedBackfillAuth,
	extraAuth BackfillAuthorizer,
) ([]backfillCandidate, int64, error) {
	if len(docs) == 0 {
		if auth != nil {
			return nil, auth.frontier, nil
		}
		return nil, 0, nil
	}
	var (
		out         []backfillCandidate
		effFrontier int64
	)
	err := st.WithReadTx(ctx, func(rx *store.ReadTx) error {
		meta, err := rx.GetStoreMeta()
		if err != nil {
			return err
		}
		activeAuth := auth
		if activeAuth == nil || meta.SeqCounter != activeAuth.frontier {
			c.authLoadCount.Add(1)
			activeAuth, err = loadBackfillAuthTx(rx)
			if err != nil {
				return err
			}
			c.mu.Lock()
			c.authCache = activeAuth
			c.mu.Unlock()
		}
		effFrontier = activeAuth.frontier
		out, err = authorizeDocsTx(ctx, rx, docs, hashes, activeAuth, extraAuth)
		return err
	})
	return out, effFrontier, err
}

func authorizeDocsTx(
	ctx context.Context,
	rx *store.ReadTx,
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
		if isBackfillDocDirectlyBlocked(doc, auth) {
			continue
		}
		prelim = append(prelim, doc)
	}
	if len(prelim) == 0 {
		return nil, nil
	}

	// Inspect authoritative object tables, relations, source_records, and sessions
	// to catch hidden tombstones, suppressed observations, revoked sessions, and
	// provenance-level repository/worktree/task scopes.
	provDocs := make([]store.SearchDoc, 0, len(prelim))
	provExtra := make([]backfillDocProvenance, 0, len(prelim))
	for _, doc := range prelim {
		prov, err := inspectBackfillDocProvenance(rx.Conn(), doc, auth)
		if err != nil {
			return nil, err
		}
		if prov.blocked {
			continue
		}
		provDocs = append(provDocs, doc)
		provExtra = append(provExtra, prov)
	}
	if len(provDocs) == 0 {
		return nil, nil
	}

	// Resolve full 6-table controlling repository closure (worktrees, workstreams,
	// work_episodes, work_attempts, work_bindings, tasks.payload_json.scope_memberships)
	// via internal/search/closure.go.
	searchCands := make([]search.SearchCandidate, len(provDocs))
	for i, doc := range provDocs {
		candID := derefString(doc.CandidateID)
		if candID == "" {
			candID = doc.DocID
		}
		searchCands[i] = search.SearchCandidate{
			CandidateID:        candID,
			DocID:              doc.DocID,
			SourceRef:          derefString(doc.SourceRef),
			RowVariant:         search.SearchCandidateVariant(doc.RowVariant),
			ObjectKind:         derefString(doc.ObjectKind),
			RepositoryID:       derefString(doc.RepositoryID),
			WorktreeID:         derefString(doc.WorktreeID),
			TaskID:             derefString(doc.TaskID),
			SuppressionRefHash: derefString(doc.SuppressionRefHash),
			Text:               doc.Text,
		}
	}
	closures, err := search.ResolveCandidateClosures(ctx, rx, searchCands)
	if err != nil {
		return nil, err
	}

	blockedRepoIDs := auth.blockedRepoIDSet()
	closureSurviving := make([]store.SearchDoc, 0, len(provDocs))
	for i, doc := range provDocs {
		cl := closures[i]
		extra := provExtra[i]
		if len(extra.extraRepos) > 0 || len(extra.extraWts) > 0 || len(extra.extraTasks) > 0 {
			extraCl, cErr := search.ResolveScopeClosure(
				ctx, rx, extra.extraRepos, extra.extraWts, extra.extraTasks,
			)
			if cErr != nil {
				return nil, cErr
			}
			cl = mergeScopeClosures(cl, extraCl)
		}
		if !search.ClosureAllowed(cl, nil, blockedRepoIDs) {
			continue
		}
		closureSurviving = append(closureSurviving, doc)
	}
	if len(closureSurviving) == 0 {
		return nil, nil
	}

	var extraBlocked map[string]struct{}
	if extraAuth != nil {
		extraBlocked, err = extraAuth(ctx, rx, closureSurviving)
		if err != nil {
			return nil, err
		}
	}

	out := make([]backfillCandidate, 0, len(closureSurviving))
	for _, doc := range closureSurviving {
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

func mergeScopeClosures(a, b search.ScopeClosure) search.ScopeClosure {
	out := a
	if b.InvalidRepo {
		out.InvalidRepo = true
	}
	if b.HasUnresolvedWorktree {
		out.HasUnresolvedWorktree = true
	}
	if len(b.DirectRepos) > 0 {
		if out.DirectRepos == nil {
			out.DirectRepos = make(map[model.RepositoryID]struct{}, len(b.DirectRepos))
		}
		for rid := range b.DirectRepos {
			out.DirectRepos[rid] = struct{}{}
		}
	}
	if len(b.AllRepos) > 0 {
		if out.AllRepos == nil {
			out.AllRepos = make(map[model.RepositoryID]struct{}, len(b.AllRepos))
		}
		for rid := range b.AllRepos {
			out.AllRepos[rid] = struct{}{}
		}
	}
	return out
}

func suppressionTargetKind(objectKind string) string {
	switch objectKind {
	case "atom_revision", "atom":
		return "atom"
	case "procedure_revision", "procedure":
		return "procedure"
	case "core_membership":
		return "core_membership"
	default:
		return objectKind
	}
}

func isRefDeletedOrSuppressed(targetKind, objID, revID string, auth *cachedBackfillAuth) bool {
	if objID != "" {
		if _, del := auth.deletedObjects[objID]; del {
			return true
		}
		if _, del := auth.deletedRevisions[objID]; del {
			return true
		}
		if _, sup := auth.suppressedHashes[objID]; sup {
			return true
		}
		if targetKind != "" {
			if _, sup := auth.suppressedTargets[targetKind+":"+objID]; sup {
				return true
			}
		}
	}
	if revID != "" {
		if _, del := auth.deletedRevisions[revID]; del {
			return true
		}
		if _, del := auth.deletedObjects[revID]; del {
			return true
		}
		if _, sup := auth.suppressedHashes[revID]; sup {
			return true
		}
	}
	return false
}

func isBackfillDocDirectlyBlocked(doc store.SearchDoc, auth *cachedBackfillAuth) bool {
	if doc.SuppressionRefHash != nil {
		if _, sup := auth.suppressedHashes[*doc.SuppressionRefHash]; sup {
			return true
		}
	}
	if doc.RepositoryID != nil && *doc.RepositoryID != "" {
		if _, purged := auth.purgedRepos[*doc.RepositoryID]; purged {
			return true
		}
		if _, blocked := auth.blockedRepos[*doc.RepositoryID]; blocked {
			return true
		}
	}
	tKind := suppressionTargetKind(derefString(doc.ObjectKind))
	if isRefDeletedOrSuppressed(tKind, derefString(doc.SourceRef), derefString(doc.CandidateID), auth) {
		return true
	}
	if isRefDeletedOrSuppressed(tKind, doc.DocID, doc.DocID, auth) {
		return true
	}
	return false
}

type backfillDocProvenance struct {
	blocked    bool
	extraRepos []string
	extraWts   []string
	extraTasks []string
}

func inspectBackfillDocProvenance(
	conn *sqlite3.Conn,
	doc store.SearchDoc,
	auth *cachedBackfillAuth,
) (backfillDocProvenance, error) {
	var out backfillDocProvenance
	objKind := derefString(doc.ObjectKind)
	tKind := suppressionTargetKind(objKind)
	candID := derefString(doc.CandidateID)
	srcRef := derefString(doc.SourceRef)

	repoSet := make(map[string]struct{})
	wtSet := make(map[string]struct{})
	taskSet := make(map[string]struct{})
	obsSet := make(map[string]struct{})
	srcInstSet := make(map[string]struct{})
	relSourceSet := make(map[string]struct{}, 4)

	addStr := func(dst map[string]struct{}, v string) {
		if v != "" {
			dst[v] = struct{}{}
		}
	}
	addPtr := func(dst map[string]struct{}, p *string) {
		if p != nil && *p != "" {
			dst[*p] = struct{}{}
		}
	}
	addObsRef := func(ref string) {
		if ref == "" {
			return
		}
		obsSet[ref] = struct{}{}
		if ev, err := model.ParseEvidenceCandidateRef(ref); err == nil {
			obsSet[ev.ObservationID.String()] = struct{}{}
		}
	}

	addStr(relSourceSet, doc.DocID)
	addStr(relSourceSet, candID)
	addStr(relSourceSet, srcRef)
	if strings.HasPrefix(srcRef, "obs:") || strings.HasPrefix(srcRef, "src:") {
		addObsRef(srcRef)
	}

	var episodeIDs []string
	var workstreamIDs []string

	switch objKind {
	case "atom_revision":
		row, err := lookupBackfillAtomRow(conn, candID, doc.DocID, srcRef)
		if err != nil {
			return out, err
		}
		if row != nil {
			if isRefDeletedOrSuppressed(tKind, row.objID, row.revID, auth) {
				out.blocked = true
				return out, nil
			}
			addStr(relSourceSet, row.objID)
			addStr(relSourceSet, row.revID)
			addPtr(repoSet, row.repoID)
			addPtr(wtSet, row.wtID)
			addPtr(taskSet, row.taskID)
			var ap struct {
				SourceObservationRefs []string `json:"source_observation_refs"`
				EvidenceRefs          []string `json:"evidence_refs"`
			}
			if json.Unmarshal([]byte(row.payloadJSON), &ap) == nil {
				for _, ref := range ap.SourceObservationRefs {
					addObsRef(ref)
				}
				for _, ref := range ap.EvidenceRefs {
					addObsRef(ref)
				}
			}
		}

	case "procedure_revision":
		row, err := lookupBackfillProcedureRow(conn, candID, doc.DocID, srcRef)
		if err != nil {
			return out, err
		}
		if row != nil {
			if isRefDeletedOrSuppressed(tKind, row.objID, row.revID, auth) {
				out.blocked = true
				return out, nil
			}
			addStr(relSourceSet, row.objID)
			addStr(relSourceSet, row.revID)
			addPtr(repoSet, row.repoID)
			addPtr(wtSet, row.wtID)
			var pp struct {
				Draft struct {
					EvidenceRefs []string `json:"evidence_refs"`
				} `json:"draft"`
				EvidenceRefs []string `json:"evidence_refs"`
			}
			if json.Unmarshal([]byte(row.payloadJSON), &pp) == nil {
				for _, ref := range pp.Draft.EvidenceRefs {
					addObsRef(ref)
				}
				for _, ref := range pp.EvidenceRefs {
					addObsRef(ref)
				}
			}
		}

	case "work_episode":
		row, err := lookupBackfillEpisodeRow(conn, candID, doc.DocID, srcRef)
		if err != nil {
			return out, err
		}
		if row != nil {
			if isRefDeletedOrSuppressed(tKind, row.objID, row.revID, auth) {
				out.blocked = true
				return out, nil
			}
			addStr(relSourceSet, row.objID)
			addStr(relSourceSet, row.revID)
			addPtr(repoSet, row.repoID)
			addPtr(wtSet, row.wtID)
			addPtr(taskSet, row.taskID)
			if row.workstreamID != "" {
				workstreamIDs = append(workstreamIDs, row.workstreamID)
			}
			var ep struct {
				SourceObservationRefs []string `json:"source_observation_refs"`
			}
			if json.Unmarshal([]byte(row.payloadJSON), &ep) == nil {
				for _, ref := range ep.SourceObservationRefs {
					addObsRef(ref)
				}
			}
		}

	case "semantic_digest":
		row, err := lookupBackfillDigestRow(conn, srcRef, candID, doc.DocID)
		if err != nil {
			return out, err
		}
		if row != nil {
			if isRefDeletedOrSuppressed(tKind, row.objID, row.objID, auth) {
				out.blocked = true
				return out, nil
			}
			addStr(relSourceSet, row.objID)
			addPtr(repoSet, row.repoID)
			addPtr(wtSet, row.wtID)
			addPtr(taskSet, row.taskID)
			addPtr(srcInstSet, row.sourceInstID)
			if row.episodeID != nil && *row.episodeID != "" {
				episodeIDs = append(episodeIDs, *row.episodeID)
			}
			var dp struct {
				EpisodeID          *string  `json:"episode_id"`
				SelectedDirectRefs []string `json:"selected_direct_refs"`
				SourceTarget       *struct {
					SourceInstanceID string `json:"source_instance_id"`
					RepositoryID     string `json:"repository_id"`
					WorktreeID       string `json:"worktree_id"`
				} `json:"source_target"`
			}
			if json.Unmarshal([]byte(row.payloadJSON), &dp) == nil {
				if dp.EpisodeID != nil && *dp.EpisodeID != "" {
					episodeIDs = append(episodeIDs, *dp.EpisodeID)
				}
				for _, ref := range dp.SelectedDirectRefs {
					addObsRef(ref)
				}
				if dp.SourceTarget != nil {
					addStr(srcInstSet, dp.SourceTarget.SourceInstanceID)
					addStr(repoSet, dp.SourceTarget.RepositoryID)
					addStr(wtSet, dp.SourceTarget.WorktreeID)
				}
			}
		}
	}

	// Follow semantic_digest -> work_episode provenance when linked.
	for _, epID := range dedupStrings(episodeIDs) {
		epRow, err := lookupBackfillEpisodeRow(conn, "", "", epID)
		if err != nil {
			return out, err
		}
		if epRow == nil {
			continue
		}
		if isRefDeletedOrSuppressed("work_episode", epRow.objID, epRow.revID, auth) {
			out.blocked = true
			return out, nil
		}
		addPtr(repoSet, epRow.repoID)
		addPtr(wtSet, epRow.wtID)
		addPtr(taskSet, epRow.taskID)
		if epRow.workstreamID != "" {
			workstreamIDs = append(workstreamIDs, epRow.workstreamID)
		}
		var ep struct {
			SourceObservationRefs []string `json:"source_observation_refs"`
		}
		if json.Unmarshal([]byte(epRow.payloadJSON), &ep) == nil {
			for _, ref := range ep.SourceObservationRefs {
				addObsRef(ref)
			}
		}
	}

	// Follow work_episode -> workstream controlling scope hints.
	for _, wsID := range dedupStrings(workstreamIDs) {
		stmt, _, err := conn.Prepare(
			`SELECT repository_id, worktree_id, task_id FROM workstreams WHERE workstream_id = ?`,
		)
		if err != nil {
			return out, err
		}
		stmt.BindText(1, wsID)
		for stmt.Step() {
			addPtr(repoSet, scanNullText(stmt, 0))
			addPtr(wtSet, scanNullText(stmt, 1))
			addPtr(taskSet, scanNullText(stmt, 2))
		}
		stepErr := stmt.Err()
		stmt.Close()
		if stepErr != nil {
			return out, stepErr
		}
	}

	// Check atom_from_source_observation relations for linked source observations.
	if len(relSourceSet) > 0 {
		relSources := sortedStringKeys(relSourceSet)
		ph := sqlPlaceholders(len(relSources))
		stmt, _, err := conn.Prepare(
			`SELECT DISTINCT target_id FROM relations ` +
				`WHERE relation_kind = 'atom_from_source_observation' AND source_id IN (` + ph + `)`,
		)
		if err != nil {
			return out, err
		}
		for i, id := range relSources {
			stmt.BindText(i+1, id)
		}
		for stmt.Step() {
			addObsRef(stmt.ColumnText(0))
		}
		stepErr := stmt.Err()
		stmt.Close()
		if stepErr != nil {
			return out, stepErr
		}
	}

	// Inspect linked source_records for suppression_hashes and controlling scopes.
	if len(obsSet) > 0 {
		obsIDs := sortedStringKeys(obsSet)
		for _, id := range obsIDs {
			if _, sup := auth.suppressedHashes[id]; sup {
				out.blocked = true
				return out, nil
			}
		}
		const batchSize = 64
		for start := 0; start < len(obsIDs); start += batchSize {
			chunk := obsIDs[start:min(start+batchSize, len(obsIDs))]
			ph := sqlPlaceholders(len(chunk))
			q := `SELECT source_instance_id, repository_id, worktree_id, task_id, suppression_ref_hash ` +
				`FROM source_records WHERE source_observation_id IN (` + ph + `) OR source_receipt_id IN (` + ph + `)`
			stmt, _, err := conn.Prepare(q)
			if err != nil {
				return out, err
			}
			for i, id := range chunk {
				stmt.BindText(i+1, id)
				stmt.BindText(len(chunk)+i+1, id)
			}
			for stmt.Step() {
				addStr(srcInstSet, stmt.ColumnText(0))
				addPtr(repoSet, scanNullText(stmt, 1))
				addPtr(wtSet, scanNullText(stmt, 2))
				addPtr(taskSet, scanNullText(stmt, 3))
				if supHash := scanNullText(stmt, 4); supHash != nil {
					if _, sup := auth.suppressedHashes[*supHash]; sup {
						stmt.Close()
						out.blocked = true
						return out, nil
					}
				}
			}
			stepErr := stmt.Err()
			stmt.Close()
			if stepErr != nil {
				return out, stepErr
			}
		}
	}

	// Inspect linked sessions for revoked/blocked import status and controlling scopes.
	if len(srcInstSet) > 0 {
		instIDs := sortedStringKeys(srcInstSet)
		const batchSize = 64
		for start := 0; start < len(instIDs); start += batchSize {
			chunk := instIDs[start:min(start+batchSize, len(instIDs))]
			ph := sqlPlaceholders(len(chunk))
			q := `SELECT body_state, access_decision, resolved_repository_id, resolved_worktree_id, ` +
				`prospective_repository_id, prospective_worktree_id FROM sessions ` +
				`WHERE source_key IN (` + ph + `) OR source_instance_id IN (` + ph + `)`
			stmt, _, err := conn.Prepare(q)
			if err != nil {
				return out, err
			}
			for i, id := range chunk {
				stmt.BindText(i+1, id)
				stmt.BindText(len(chunk)+i+1, id)
			}
			for stmt.Step() {
				bodyState := stmt.ColumnText(0)
				accDec := derefString(scanNullText(stmt, 1))
				if isBackfillSessionBlocked(bodyState, accDec) {
					stmt.Close()
					out.blocked = true
					return out, nil
				}
				addPtr(repoSet, scanNullText(stmt, 2))
				addPtr(wtSet, scanNullText(stmt, 3))
				addPtr(repoSet, scanNullText(stmt, 4))
				addPtr(wtSet, scanNullText(stmt, 5))
			}
			stepErr := stmt.Err()
			stmt.Close()
			if stepErr != nil {
				return out, stepErr
			}
		}
	}

	// Fast-reject if any provenance repo is directly in purgedRepos or blockedRepos.
	for r := range repoSet {
		if _, purged := auth.purgedRepos[r]; purged {
			out.blocked = true
			return out, nil
		}
		if _, blocked := auth.blockedRepos[r]; blocked {
			out.blocked = true
			return out, nil
		}
	}

	out.extraRepos = sortedStringKeys(repoSet)
	out.extraWts = sortedStringKeys(wtSet)
	out.extraTasks = sortedStringKeys(taskSet)
	return out, nil
}

func isBackfillSessionBlocked(bodyState, accessDecision string) bool {
	switch bodyState {
	case "blocked_untrusted", "blocked_unapproved", "blocked_scope_unresolved":
		return true
	}
	return accessDecision == "revoked"
}

type backfillObjectRow struct {
	objID        string
	revID        string
	repoID       *string
	wtID         *string
	taskID       *string
	workstreamID string
	episodeID    *string
	sourceInstID *string
	payloadJSON  string
}

func lookupBackfillAtomRow(conn *sqlite3.Conn, candID, docID, srcRef string) (*backfillObjectRow, error) {
	for _, rev := range dedupStrings([]string{candID, docID}) {
		row, err := queryBackfillObjectOne(
			conn,
			`SELECT atom_id, revision_id, repository_id, worktree_id, task_id, '', NULL, NULL, payload_json `+
				`FROM atoms WHERE revision_id = ? LIMIT 1`,
			rev,
		)
		if err != nil || row != nil {
			return row, err
		}
	}
	if srcRef != "" {
		return queryBackfillObjectOne(
			conn,
			`SELECT atom_id, revision_id, repository_id, worktree_id, task_id, '', NULL, NULL, payload_json `+
				`FROM atoms WHERE atom_id = ? AND is_current = 1 LIMIT 1`,
			srcRef,
		)
	}
	return nil, nil
}

func lookupBackfillProcedureRow(conn *sqlite3.Conn, candID, docID, srcRef string) (*backfillObjectRow, error) {
	for _, rev := range dedupStrings([]string{candID, docID}) {
		row, err := queryBackfillObjectOne(
			conn,
			`SELECT procedure_id, revision_id, repository_id, worktree_id, NULL, '', NULL, NULL, payload_json `+
				`FROM procedures WHERE revision_id = ? LIMIT 1`,
			rev,
		)
		if err != nil || row != nil {
			return row, err
		}
	}
	if srcRef != "" {
		return queryBackfillObjectOne(
			conn,
			`SELECT procedure_id, revision_id, repository_id, worktree_id, NULL, '', NULL, NULL, payload_json `+
				`FROM procedures WHERE procedure_id = ? AND is_current = 1 LIMIT 1`,
			srcRef,
		)
	}
	return nil, nil
}

func lookupBackfillEpisodeRow(conn *sqlite3.Conn, candID, docID, srcRef string) (*backfillObjectRow, error) {
	for _, rev := range dedupStrings([]string{candID, docID}) {
		row, err := queryBackfillObjectOne(
			conn,
			`SELECT episode_id, revision_id, repository_id, worktree_id, task_id, workstream_id, NULL, NULL, payload_json `+
				`FROM work_episodes WHERE revision_id = ? LIMIT 1`,
			rev,
		)
		if err != nil || row != nil {
			return row, err
		}
	}
	for _, epID := range dedupStrings([]string{srcRef, candID}) {
		row, err := queryBackfillObjectOne(
			conn,
			`SELECT episode_id, revision_id, repository_id, worktree_id, task_id, workstream_id, NULL, NULL, payload_json `+
				`FROM work_episodes WHERE episode_id = ? AND is_current = 1 LIMIT 1`,
			epID,
		)
		if err != nil || row != nil {
			return row, err
		}
	}
	return nil, nil
}

func lookupBackfillDigestRow(conn *sqlite3.Conn, srcRef, candID, docID string) (*backfillObjectRow, error) {
	for _, digID := range dedupStrings([]string{srcRef, candID, docID}) {
		row, err := queryBackfillObjectOne(
			conn,
			`SELECT semantic_digest_id, semantic_digest_id, repository_id, worktree_id, task_id, '', `+
				`episode_id, source_instance_id, payload_json `+
				`FROM semantic_digests WHERE semantic_digest_id = ? LIMIT 1`,
			digID,
		)
		if err != nil || row != nil {
			return row, err
		}
	}
	return nil, nil
}

func queryBackfillObjectOne(conn *sqlite3.Conn, q, arg string) (*backfillObjectRow, error) {
	stmt, _, err := conn.Prepare(q)
	if err != nil {
		return nil, err
	}
	defer stmt.Close()
	stmt.BindText(1, arg)
	if !stmt.Step() {
		return nil, stmt.Err()
	}
	return &backfillObjectRow{
		objID:        stmt.ColumnText(0),
		revID:        stmt.ColumnText(1),
		repoID:       scanNullText(stmt, 2),
		wtID:         scanNullText(stmt, 3),
		taskID:       scanNullText(stmt, 4),
		workstreamID: stmt.ColumnText(5),
		episodeID:    scanNullText(stmt, 6),
		sourceInstID: scanNullText(stmt, 7),
		payloadJSON:  stmt.ColumnText(8),
	}, stmt.Err()
}

func sqlPlaceholders(n int) string {
	if n <= 0 {
		return ""
	}
	return strings.Repeat("?,", n-1) + "?"
}

func dedupStrings(in []string) []string {
	if len(in) == 0 {
		return nil
	}
	seen := make(map[string]struct{}, len(in))
	out := make([]string, 0, len(in))
	for _, s := range in {
		if s == "" {
			continue
		}
		if _, dup := seen[s]; dup {
			continue
		}
		seen[s] = struct{}{}
		out = append(out, s)
	}
	return out
}

func sortedStringKeys(m map[string]struct{}) []string {
	if len(m) == 0 {
		return nil
	}
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	slices.Sort(out)
	return out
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
