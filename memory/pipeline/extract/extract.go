package extract

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"slices"
	"strings"
	"time"

	"evertrace/core/codec"
	"evertrace/core/config"
	"evertrace/core/model"
	"evertrace/memory/llm"
	"evertrace/storage/sqlite"
	"evertrace/storage/store"
	"evertrace/storage/vector"
	"github.com/ncruces/go-sqlite3"
)

const (
	// Kind is retained as the review_reason tag on single-hop reconciled atom proposals.
	Kind = "asset_extraction_v1"

	MaxOutputTokens          uint64 = 4_096
	ReconcileMaxOutputTokens uint64 = 1_536
	MaxAtomsPerEpisode              = 2
	MaxPrimaryTargets               = 16
	AdmissionChunkSize              = 64
	SemanticSearchTopK              = 16
	SemanticSearchTimeoutCap        = 6 * time.Second
)

var (
	ErrBaseConflict = errors.New("extract: base conflict or retryable failure")
	ErrLeaseExpired = fmt.Errorf("%w: job lease expired", ErrBaseConflict)
	ErrInvalidInput = errors.New("extract: invalid input or schema failure")
	errDecodeJSON   = errors.New("extract: decode payload_json")
)

type RefsAdmissionFunc func(ctx context.Context, refs []string) error

type CorroboratedProposal struct {
	ProposalID model.RevisionProposalID
	RevisionID model.RevisionID
}

// SingleHopPlan holds the pre-commit inputs for inline single-hop atom reconciliation inside synthesis.
type SingleHopPlan struct {
	Drafts          []PreparedDraft
	Offered         [][]RankedCandidate
	Ops             []llm.AssetReconcileOp
	ReconcileFailed bool
	EpisodeTimeUS   int64
	Usage           llm.Usage
}

func DigestBaseEligible(digest model.SemanticDigest, episode model.WorkEpisode) bool {
	return digest.Status == model.DigestStatusLLMEnriched &&
		episode.LifecycleStatus == model.EpisodeClosed &&
		episode.RepositoryInstanceID != nil &&
		len(digest.SelectedDirectRefs) > 0
}

func DigestHasDistillationSignal(digest model.SemanticDigest, episode model.WorkEpisode) bool {
	if !DigestBaseEligible(digest, episode) {
		return false
	}
	app := digest.Application
	var hasSignal bool
	switch {
	case app.HasExploration != nil && app.HasUserCorrection != nil:
		hasSignal = *app.HasExploration || *app.HasUserCorrection
	case app.HasExploration != nil:
		hasSignal = *app.HasExploration
	case app.HasUserCorrection != nil:
		hasSignal = *app.HasUserCorrection
	default:
		hasSignal = len(app.FailedRoutes) > 0 || len(app.DecisionDelta) > 0
	}
	if !hasSignal {
		return false
	}
	return nonEmptyPtr(app.Approach) ||
		nonEmptyPtr(app.KeyInsight) ||
		len(app.DecisionDelta) > 0 ||
		len(app.FailedRoutes) > 0 ||
		len(app.ResolvedItems) > 0
}

func isAtomCreateCandidate(cand model.SemanticCandidate) bool {
	return cand.Kind == model.CandidateKindAtomProposal &&
		cand.AtomPayload != nil &&
		cand.AtomPayload.Operation == model.ProposalOpCreate &&
		cand.AtomPayload.Draft != nil
}

func DigestEligibleForAtomReconcile(digest model.SemanticDigest, episode model.WorkEpisode) bool {
	if !DigestBaseEligible(digest, episode) {
		return false
	}
	return slices.ContainsFunc(digest.Application.Candidates, isAtomCreateCandidate)
}

func nonEmptyPtr(s *string) bool {
	return s != nil && strings.TrimSpace(*s) != ""
}

func CappedWallTimeMs(cfg config.LlmConfig, maxWallTime time.Duration) (uint64, error) {
	ms, err := llm.CappedWallTimeMs(cfg, maxWallTime)
	if err != nil {
		return 0, fmt.Errorf("%w: %v", ErrInvalidInput, err)
	}
	return ms, nil
}

func CheckRefsChunked(ctx context.Context, refs []string, admit RefsAdmissionFunc) error {
	return CheckRefsChunkedWithSize(ctx, refs, AdmissionChunkSize, admit)
}

func CheckRefsChunkedWithSize(ctx context.Context, refs []string, chunkSize int, admit RefsAdmissionFunc) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if admit == nil || len(refs) == 0 {
		return nil
	}
	if chunkSize <= 0 {
		chunkSize = AdmissionChunkSize
	}
	for start := 0; start < len(refs); start += chunkSize {
		if err := ctx.Err(); err != nil {
			return err
		}
		chunk := slices.Clone(refs[start:min(start+chunkSize, len(refs))])
		if err := admit(ctx, chunk); err != nil {
			return err
		}
	}
	return nil
}

func PrepareSingleHopDrafts(digest model.SemanticDigest) []PreparedDraft {
	prepared := make([]PreparedDraft, 0, MaxAtomsPerEpisode)
	for _, cand := range digest.Application.Candidates {
		if len(prepared) >= MaxAtomsPerEpisode {
			break
		}
		if !isAtomCreateCandidate(cand) {
			continue
		}
		if err := cand.AtomPayload.Draft.ValidateUnprivileged(); err != nil {
			continue
		}
		sourceRefs := SelectSupportingRefs(digest, cand.AtomPayload.Draft.EvidenceRefs)
		normalized := cand.AtomPayload.Draft.Clone()
		normalized.EvidenceRefs = codec.NonNilSlice[string](slices.Clone(sourceRefs))
		if err := normalized.ValidateUnprivileged(); err != nil {
			continue
		}
		prepared = append(prepared, PreparedDraft{Draft: normalized, SourceRefs: sourceRefs})
	}
	return prepared
}

func EpisodeEventTimeUS(r store.Reader, digest model.SemanticDigest, occurredAtUS int64) int64 {
	var obsIDs []string
	for _, ref := range digest.SelectedDirectRefs {
		if _, err := model.ParseSourceObservationID(ref); err == nil {
			obsIDs = append(obsIDs, ref)
		}
	}
	var maxTime int64
	found := false
	for start := 0; start < len(obsIDs); start += 64 {
		chunk := obsIDs[start:min(start+64, len(obsIDs))]
		val, err := sqlite.QueryOne(r.Conn(),
			`SELECT MAX(event_time_us) FROM source_records WHERE source_observation_id IN (`+sqlite.Placeholders(len(chunk))+`)`,
			func(stmt *sqlite3.Stmt) (*int64, error) { return sqlite.ScanNullInt64(stmt, 0), nil },
			StringsToAny(chunk)...,
		)
		if err == nil && val != nil && (!found || *val > maxTime) {
			maxTime = *val
			found = true
		}
	}
	if found {
		return maxTime
	}
	return min(digest.CreatedAtUS, occurredAtUS)
}

// PrepareSingleHopReconcile performs candidate collection, optional vector ranking, and LLM
// reconciliation for single-hop atom drafts emitted during episode synthesis.
func PrepareSingleHopReconcile(
	ctx context.Context,
	st *store.Store,
	client llm.SemanticClient,
	embClient llm.EmbeddingClient,
	embCfg config.EmbeddingConfig,
	episode model.WorkEpisode,
	digest model.SemanticDigest,
	repositoryName *string,
	maxOut uint64,
	occurredAtUS int64,
	admit RefsAdmissionFunc,
) (SingleHopPlan, error) {
	if !DigestEligibleForAtomReconcile(digest, episode) || episode.RepositoryInstanceID == nil {
		return SingleHopPlan{}, nil
	}
	drafts := PrepareSingleHopDrafts(digest)
	if len(drafts) == 0 {
		return SingleHopPlan{}, nil
	}

	repoID := *episode.RepositoryInstanceID
	baseAccess := DigestAccessInput(episode, digest)
	var (
		pool          []CandidateEntry
		episodeTimeUS int64
		blocked       bool
	)
	if err := st.WithReadTx(ctx, func(rx *store.ReadTx) error {
		var err error
		blocked, err = AccessBlockedInDB(rx, baseAccess)
		if err != nil || blocked {
			return err
		}
		episodeTimeUS = EpisodeEventTimeUS(rx, digest, occurredAtUS)
		pool, err = CollectRepoCandidates(rx, repoID)
		return err
	}); err != nil {
		return SingleHopPlan{}, err
	}
	if blocked {
		return SingleHopPlan{}, ErrBaseConflict
	}

	plan := SingleHopPlan{
		Drafts:        drafts,
		Offered:       make([][]RankedCandidate, len(drafts)),
		EpisodeTimeUS: episodeTimeUS,
	}
	if len(pool) == 0 || client == nil {
		return plan, nil
	}

	checkAll := func(callCtx context.Context) error {
		return CheckAccess(callCtx, st, baseAccess, admit)
	}
	semanticRankMaps, err := semanticCandidateRanks(ctx, st, embClient, embCfg, repoID, drafts, pool, checkAll)
	if err != nil {
		return plan, ClassifyGateError(ctx, err)
	}
	if err := ctx.Err(); err != nil {
		return plan, err
	}

	groups := make([]llm.AssetReconcileDraftGroup, 0, len(drafts))
	for idx, draft := range drafts {
		ranked := RankCandidates(draft, pool, semanticRankMaps[idx])
		plan.Offered[idx] = ranked
		if len(ranked) > 0 {
			cands := make([]llm.AssetReconcileCandidate, len(ranked))
			for i, rc := range ranked {
				cands[i] = rc.Entry.ToReconcileCandidate(episodeTimeUS)
			}
			groups = append(groups, llm.AssetReconcileDraftGroup{
				Draft:      draft.ToReconcileDraft(idx, episodeTimeUS),
				Candidates: cands,
			})
		}
	}
	if len(groups) == 0 {
		return plan, nil
	}

	reconcileAccess := extendAccessWithCandidates(baseAccess, plan.Offered)
	checkReconcile := func(callCtx context.Context) error {
		return CheckAccess(callCtx, st, reconcileAccess, admit)
	}
	if err := checkReconcile(ctx); err != nil {
		return plan, ClassifyGateError(ctx, err)
	}
	recMaxOut := min(maxOut, ReconcileMaxOutputTokens)
	if recMaxOut == 0 {
		recMaxOut = ReconcileMaxOutputTokens
	}
	recOut, recUsage, err := client.ReconcileAssets(ctx, llm.AssetReconcileInput{
		RepositoryName: repositoryName,
		Groups:         groups,
	}, recMaxOut, checkReconcile)
	if err != nil {
		if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
			return plan, err
		}
		if ctxErr := ctx.Err(); ctxErr != nil {
			return plan, ctxErr
		}
		if !errors.Is(err, llm.ErrSchema) {
			slog.Warn("asset reconcile failed with retryable error; aborting write to prevent duplicates",
				"digest", digest.SemanticDigestID, "error", err)
			return plan, WrapBaseConflict(err)
		}
		plan.ReconcileFailed = true
		slog.Warn("asset reconcile returned invalid schema; using conservative fallback",
			"digest", digest.SemanticDigestID, "error", err)
		return plan, nil
	}
	plan.Usage = recUsage
	plan.Ops = recOut.Ops
	return plan, nil
}

// ApplySingleHopReconcileTx writes reconciled atom proposals inside the synthesis commit transaction.
func ApplySingleHopReconcileTx(
	tx *store.Tx,
	digestID model.SemanticDigestID,
	plan SingleHopPlan,
	occurredAtUS int64,
) (ReconcilePlanResult, error) {
	if len(plan.Drafts) == 0 {
		return ReconcilePlanResult{}, nil
	}
	candRefSet := make(map[string]struct{})
	for _, d := range plan.Drafts {
		for _, r := range d.SourceRefs {
			candRefSet[r] = struct{}{}
		}
	}
	delAdmission, err := LoadDeletionAdmission(tx, slices.Sorted(maps.Keys(candRefSet)))
	if err != nil {
		return ReconcilePlanResult{}, err
	}
	emitter := NewProposalEmitter(tx, delAdmission, occurredAtUS, Kind, []string{digestID.String()})
	return ApplyReconcilePlan(emitter, plan.Drafts, plan.Offered, plan.Ops, plan.ReconcileFailed, plan.EpisodeTimeUS)
}

func extendAccessWithCandidates(base AccessCheckInput, offered [][]RankedCandidate) AccessCheckInput {
	refs := slices.Clone(base.DBRefs)
	for _, group := range offered {
		for _, rc := range group {
			refs = append(refs, CollectCandidateRefs(rc.Entry)...)
		}
	}
	return AccessCheckInput{
		RepoIDs:     base.RepoIDs,
		WorktreeIDs: base.WorktreeIDs,
		DBRefs:      SortedUniqueStrings(refs),
		AdmitRefs:   base.AdmitRefs,
	}
}

func WrapBaseConflict(err error) error {
	if errors.Is(err, ErrBaseConflict) {
		return err
	}
	return fmt.Errorf("%w: %w", ErrBaseConflict, err)
}

func ClassifyGateError(ctx context.Context, err error) error {
	if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		return err
	}
	if ctxErr := ctx.Err(); ctxErr != nil {
		return ctxErr
	}
	return WrapBaseConflict(err)
}

func UpsertSucceededJob(tx *store.Tx, job store.Job, occurredAtUS int64, resultRef string) error {
	terminal := store.MakeTerminalJob(job, "succeeded", "succeeded", "completed", &resultRef, nil)
	terminal.OccurredAtUS = occurredAtUS
	terminal.UpdatedSeq = tx.Seq()
	return tx.UpsertJob(terminal)
}

func CommitGuardedJob(
	ctx context.Context,
	st *store.Store,
	job store.Job,
	isCurrent func(store.Reader, store.Job) (bool, error),
	access AccessCheckInput,
	occurredAtUS int64,
	body func(*store.Tx) (string, error),
) error {
	return st.WithWriteTx(ctx, func(tx *store.Tx) error {
		leaseOK, err := tx.JobLeaseMatches(job)
		if err != nil {
			return err
		}
		if !leaseOK {
			return ErrLeaseExpired
		}
		stillCurrent, err := isCurrent(tx, job)
		if err != nil {
			return err
		}
		if !stillCurrent {
			return ErrBaseConflict
		}
		blocked, err := AccessBlockedInDB(tx, access)
		if err != nil {
			return err
		}
		if blocked {
			return ErrBaseConflict
		}
		resultRef, err := body(tx)
		if err != nil {
			return err
		}
		return UpsertSucceededJob(tx, job, occurredAtUS, resultRef)
	})
}

func NewQueuedJob(
	idempotencyKey, kind, targetRevision string,
	targetWatermark, targetGeneration, priority int64,
	modelID string,
	cfgHash [32]byte,
	budgetJSON string,
	nowUS int64,
) store.Job {
	mCopy := modelID
	return store.Job{
		JobID:             model.NewJobID().String(),
		IdempotencyKey:    idempotencyKey,
		Kind:              kind,
		TargetRevision:    targetRevision,
		TargetWatermark:   targetWatermark,
		TargetGeneration:  targetGeneration,
		AlgorithmRevision: kind,
		ModelID:           &mCopy,
		Priority:          priority,
		State:             "queued",
		Attempt:           1,
		ConfigHash:        cfgHash,
		BudgetJSON:        budgetJSON,
		OccurredAtUS:      nowUS,
	}
}

func semanticCandidateRanks(
	ctx context.Context,
	st *store.Store,
	embClient llm.EmbeddingClient,
	embCfg config.EmbeddingConfig,
	repoID model.RepositoryID,
	drafts []PreparedDraft,
	pool []CandidateEntry,
	checkAdmit func(context.Context) error,
) ([]map[string]int, error) {
	out := make([]map[string]int, len(drafts))
	if !embCfg.Enabled || embClient == nil || len(drafts) == 0 || len(pool) == 0 {
		return out, nil
	}
	if checkAdmit != nil {
		if err := checkAdmit(ctx); err != nil {
			return nil, err
		}
	}
	queryCount := min(len(drafts), max(int(embClient.BatchSize()), 1))
	queries := make([]string, queryCount)
	for i := range queryCount {
		queries[i] = drafts[i].SearchText()
	}

	budget := embCfg.Timeout.Duration()
	if budget <= 0 || budget > SemanticSearchTimeoutCap {
		budget = SemanticSearchTimeoutCap
	}
	embedCtx, cancel := context.WithTimeout(ctx, budget)
	vectors, err := embClient.EmbedBatch(embedCtx, queries)
	cancel()
	if err != nil || len(vectors) != queryCount {
		return out, nil
	}

	poolIDs := make(map[string]struct{}, len(pool))
	for _, c := range pool {
		poolIDs[c.CandidateID] = struct{}{}
	}
	_ = st.WithReadTx(ctx, func(rx *store.ReadTx) error {
		docToCandidate, err := loadRepoCandidateDocMap(rx, repoID)
		if err != nil {
			return err
		}
		filter := vector.ScopeFilter{RepoID: repoID.String()}
		embModel := embClient.Model()
		for idx, vec := range vectors {
			hits, err := rx.SearchVectors(ctx, embModel, vec, filter, SemanticSearchTopK)
			if err != nil {
				continue
			}
			ranks := make(map[string]int)
			for rank, hit := range hits {
				if hit.Score <= 0 {
					break
				}
				cid, ok := docToCandidate[hit.DocID]
				if !ok {
					if _, direct := poolIDs[hit.DocID]; direct {
						cid, ok = hit.DocID, true
					}
				}
				if ok {
					if _, exists := ranks[cid]; !exists {
						ranks[cid] = rank
					}
				}
			}
			if len(ranks) > 0 {
				out[idx] = ranks
			}
		}
		return nil
	})
	return out, nil
}

func loadRepoCandidateDocMap(r store.Reader, repoID model.RepositoryID) (map[string]string, error) {
	out := make(map[string]string)
	err := sqlite.ForEach(r.Conn(), `
		SELECT doc_id, source_ref, candidate_id
		FROM search_docs
		WHERE repository_id = ? AND object_kind IN ('atom_revision', 'revision_proposal_revision')
	`, func(stmt *sqlite3.Stmt) error {
		var cid string
		if s := sqlite.ScanNullText(stmt, 1); s != nil {
			cid = *s
		} else if c := sqlite.ScanNullText(stmt, 2); c != nil {
			cid = *c
		}
		if cid != "" {
			out[stmt.ColumnText(0)] = cid
		}
		return nil
	}, repoID.String())
	return out, err
}

type DigestWithSeq struct {
	Digest model.SemanticDigest
	Seq    uint64
}

func LoadAllowedEpisodes(r store.Reader, extraWhere string, args ...any) ([]model.WorkEpisode, error) {
	return loadJSONRows[model.WorkEpisode](r, `
		SELECT e.payload_json
		FROM work_episodes e
		WHERE e.is_current = 1
		  AND e.repository_id IS NOT NULL`+extraWhere+`
		  AND `+RepoAllowedSQL("e.repository_id")+`
		  AND `+NullableWorktreeAllowedSQL("e.worktree_id")+`
		ORDER BY e.episode_id ASC
	`, args...)
}

func LoadEnrichedDigestsWithSeq(r store.Reader, extraWhere string, args ...any) (map[model.SemanticDigestID]DigestWithSeq, error) {
	out := make(map[model.SemanticDigestID]DigestWithSeq)
	err := sqlite.ForEach(r.Conn(), `
		SELECT d.updated_seq, d.payload_json
		FROM semantic_digests d
		WHERE d.status = 'llm_enriched'`+extraWhere+`
		  AND `+NullableRepoAllowedSQL("d.repository_id"), func(stmt *sqlite3.Stmt) error {
		seq := uint64(max(stmt.ColumnInt64(0), 0))
		var d model.SemanticDigest
		if json.Unmarshal([]byte(stmt.ColumnText(1)), &d) == nil {
			out[d.SemanticDigestID] = DigestWithSeq{Digest: d, Seq: seq}
		}
		return nil
	}, args...)
	return out, err
}

func LoadCoveredJobKeys(r store.Reader, kind string, cfgHash [32]byte) (map[string]struct{}, error) {
	out := make(map[string]struct{})
	err := sqlite.ForEach(r.Conn(),
		`SELECT idempotency_key FROM jobs WHERE kind = ? AND config_hash = ?`,
		func(stmt *sqlite3.Stmt) error {
			out[stmt.ColumnText(0)] = struct{}{}
			return nil
		}, kind, cfgHash[:])
	return out, err
}

func loadJSONOne[T any](r store.Reader, query string, args ...any) (*T, error) {
	raw, err := sqlite.QueryOne(r.Conn(), query, func(stmt *sqlite3.Stmt) (string, error) {
		return stmt.ColumnText(0), nil
	}, args...)
	if err != nil {
		if errors.Is(err, sqlite.ErrNotFound) {
			return nil, nil
		}
		return nil, err
	}
	var out T
	if err := json.Unmarshal([]byte(raw), &out); err != nil {
		return nil, fmt.Errorf("%w: %v", errDecodeJSON, err)
	}
	return &out, nil
}

func loadJSONRows[T any](r store.Reader, query string, args ...any) ([]T, error) {
	out := make([]T, 0)
	err := sqlite.ForEach(r.Conn(), query, func(stmt *sqlite3.Stmt) error {
		var item T
		if json.Unmarshal([]byte(stmt.ColumnText(0)), &item) == nil {
			out = append(out, item)
		}
		return nil
	}, args...)
	return out, err
}

func SortedUniqueStrings(in []string) []string { return codec.DedupSortedStrings(in) }

func StringsToAny(in []string) []any {
	out := make([]any, len(in))
	for i, s := range in {
		out[i] = s
	}
	return out
}

func clonePtr[T any](p *T) *T {
	if p == nil {
		return nil
	}
	v := *p
	return &v
}
