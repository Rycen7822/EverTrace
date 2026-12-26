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
	"evertrace/memory/pipeline/textguard"
	"evertrace/storage/sqlite"
	"evertrace/storage/store"
	"evertrace/storage/vector"
	"github.com/ncruces/go-sqlite3"
)

const (
	Kind = llm.JobKindAssetExtraction

	Priority int64 = 2

	MaxJobBytes              uint64 = 128 * 1024
	MaxInputTokens           uint64 = 16_384
	MaxOutputTokens          uint64 = 4_096
	ReconcileMaxOutputTokens uint64 = 1_536
	MaxCalls                 uint32 = 2
	MaxAtomsPerEpisode              = 2
	MaxPrimaryTargets               = 16
	AdmissionChunkSize              = 64
	SemanticSearchTopK              = 16
	SemanticSearchTimeoutCap        = 6 * time.Second
)

var (
	ErrBaseConflict = errors.New("extract: base conflict or retryable failure")

	ErrInvalidInput = errors.New("extract: invalid input or schema failure")

	errDecodeJSON = errors.New("extract: decode payload_json")
)

type RefsAdmissionFunc func(ctx context.Context, refs []string) error

type CorroboratedProposal struct {
	ProposalID model.RevisionProposalID
	RevisionID model.RevisionID
}

type Outcome struct {
	Usage                 llm.Usage
	CreatedProposals      int
	CorroboratedAtoms     []model.AtomID
	CorroboratedProposals []CorroboratedProposal
	ResultRef             string
}

func DigestBaseEligible(digest model.SemanticDigest, episode model.WorkEpisode) bool {
	return digest.Status == model.DigestStatusLLMEnriched &&
		digest.SourceTarget == nil &&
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
	if digest.SchemaVersion >= model.SingleHopSchemaVersion {
		if !DigestBaseEligible(digest, episode) {
			return false
		}
		return slices.ContainsFunc(digest.Application.Candidates, isAtomCreateCandidate)
	}
	return DigestHasDistillationSignal(digest, episode)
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

func JobBudget(cfg config.LlmConfig, maxWallTime time.Duration) (llm.JobBudget, error) {
	budget, err := llm.BuildLLMJobBudget(
		cfg, maxWallTime, 1, MaxJobBytes, MaxInputTokens, MaxOutputTokens, MaxCalls,
	)
	if err != nil {
		return llm.JobBudget{}, fmt.Errorf("%w: %v", ErrInvalidInput, err)
	}
	return budget, nil
}

func IdempotencyKey(digestID model.SemanticDigestID) string {
	return Kind + ":" + digestID.String()
}

func ParseDigestID(job store.Job) (model.SemanticDigestID, bool) {
	tail, ok := strings.CutPrefix(job.IdempotencyKey, Kind+":")
	if !ok {
		return "", false
	}
	id, err := model.ParseSemanticDigestID(tail)
	if err != nil {
		return "", false
	}
	return id, true
}

func CheckRefsChunked(ctx context.Context, refs []string, admit RefsAdmissionFunc) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if admit == nil || len(refs) == 0 {
		return nil
	}
	for start := 0; start < len(refs); start += AdmissionChunkSize {
		if err := ctx.Err(); err != nil {
			return err
		}
		end := min(start+AdmissionChunkSize, len(refs))
		chunk := slices.Clone(refs[start:end])
		if err := admit(ctx, chunk); err != nil {
			return err
		}
	}
	return nil
}

func BuildExtractedAtomDraft(
	atom llm.ProviderExtractedAtom,
	scope model.Scope,
	itemRefs []string,
	occurredAtUS int64,
) (model.AtomDraft, bool) {
	val := atom.Value.ToModelAtomValue()
	textguard.NormalizeAtomValue(&val)
	appExpr := model.SanitizeLLMApplicability(atom.ApplicabilityExpr)

	epistemic := model.EpistemicUnverified
	if atom.AtomKind.IsNormative() {
		epistemic = model.EpistemicNotApplicable
	}
	refs := sortedUniqueStrings(itemRefs)
	draft := model.AtomDraft{
		Kind:              atom.AtomKind,
		EpistemicStatus:   epistemic,
		Value:             val,
		Scope:             scope,
		ApplicabilityExpr: appExpr,
		ValidityInterval: model.ValidityInterval{
			ValidFromUS: occurredAtUS,
		},
		Provenance:              codec.NonNilSlice[model.AtomProvenance]{model.ProvenanceLlmDerived},
		SourceObservationRefs:   codec.NonNilSlice[model.SourceObservationID]{},
		EvidenceRefs:            codec.NonNilSlice[string](refs),
		SupersedesRevisionRefs:  codec.NonNilSlice[model.RevisionID]{},
		SupportsRevisionRefs:    codec.NonNilSlice[model.RevisionID]{},
		ContradictsRevisionRefs: codec.NonNilSlice[model.RevisionID]{},
	}
	if err := draft.ValidateUnprivileged(); err != nil {
		return model.AtomDraft{}, false
	}
	return draft, true
}

func PrepareExtractedDrafts(
	out llm.AssetExtractionOutput,
	episode model.WorkEpisode,
	digest model.SemanticDigest,
	occurredAtUS int64,
) []PreparedDraft {
	scope := model.TaskScope(episode.TaskID)
	if episode.RepositoryInstanceID != nil {
		scope = model.RepositoryScope(*episode.RepositoryInstanceID)
	}
	limit := min(len(out.Atoms), MaxAtomsPerEpisode)
	prepared := make([]PreparedDraft, 0, limit)
	for _, atom := range out.Atoms[:limit] {
		itemRefs := SelectSupportingRefs(digest, atom.SupportingRefs)
		draft, ok := BuildExtractedAtomDraft(atom, scope, itemRefs, occurredAtUS)
		if !ok {
			slog.Warn("asset extraction dropped invalid atom draft", "digest", digest.SemanticDigestID)
			continue
		}
		prepared = append(prepared, PreparedDraft{
			Draft:      draft,
			SourceRefs: itemRefs,
		})
	}
	return prepared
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
		prepared = append(prepared, PreparedDraft{
			Draft:      normalized,
			SourceRefs: sourceRefs,
		})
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
		args := stringsToAny(chunk)
		val, err := sqlite.QueryOne(r.Conn(),
			`SELECT MAX(event_time_us) FROM source_records WHERE source_observation_id IN (`+sqlite.Placeholders(len(chunk))+`)`,
			func(stmt *sqlite3.Stmt) (*int64, error) { return sqlite.ScanNullInt64(stmt, 0), nil },
			args...,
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

type Service struct {
	store     *store.Store
	client    llm.SemanticClient
	embClient llm.EmbeddingClient
	clock     llm.Clock
}

func NewService(
	st *store.Store,
	client llm.SemanticClient,
	embClient llm.EmbeddingClient,
	clock llm.Clock,
) *Service {
	if clock == nil {
		clock = llm.SystemClock{}
	}
	return &Service{
		store:     st,
		client:    client,
		embClient: embClient,
		clock:     clock,
	}
}

func (s *Service) PlanJobs(
	ctx context.Context,
	cfg config.Config,
	effectiveConfigHash [32]byte,
	maxWallTime time.Duration,
	limit int,
	nowUS int64,
) ([]store.Job, error) {
	if limit <= 0 || !cfg.Llm.Enabled || s.client == nil {
		return nil, nil
	}
	var planned []store.Job
	err := s.store.WithReadTx(ctx, func(rx *store.ReadTx) error {
		var txErr error
		planned, txErr = PlanJobsTx(rx, cfg, effectiveConfigHash, maxWallTime, limit, nowUS)
		return txErr
	})
	return planned, err
}

func PlanJobsTx(
	r store.Reader,
	cfg config.Config,
	effectiveConfigHash [32]byte,
	maxWallTime time.Duration,
	limit int,
	nowUS int64,
) ([]store.Job, error) {
	if limit <= 0 || !cfg.Llm.Enabled {
		return nil, nil
	}
	budget, err := JobBudget(cfg.Llm, maxWallTime)
	if err != nil {
		return nil, nil
	}
	budgetBytes, err := json.Marshal(budget)
	if err != nil {
		return nil, err
	}
	budgetJSON := string(budgetBytes)

	episodes, err := loadCurrentClosedEpisodes(r)
	if err != nil {
		return nil, err
	}
	if len(episodes) == 0 {
		return nil, nil
	}
	digests, err := loadSemanticDigestsMap(r)
	if err != nil {
		return nil, err
	}
	covered, err := loadCoveredJobKeys(r, Kind, effectiveConfigHash)
	if err != nil {
		return nil, err
	}

	modelID := cfg.Llm.Model
	planned := make([]store.Job, 0, min(limit, len(episodes)))
	for _, ep := range episodes {
		if len(ep.SemanticDigestRefs) == 0 {
			continue
		}
		for _, digestRef := range ep.SemanticDigestRefs {
			digestID, err := model.ParseSemanticDigestID(digestRef)
			if err != nil {
				continue
			}
			digest, ok := digests[digestID]
			if !ok {
				continue
			}
			if !DigestEligibleForAtomReconcile(digest, ep) {
				continue
			}
			blocked, err := DigestBlockedInDB(r, ep, digest)
			if err != nil {
				return nil, err
			}
			if blocked {
				continue
			}
			key := IdempotencyKey(digestID)
			if _, exists := covered[key]; exists {
				continue
			}
			covered[key] = struct{}{}
			wm := ep.SourceWatermark
			if wm == 0 {
				wm = 1
			}
			mCopy := modelID
			planned = append(planned, store.Job{
				JobID:             model.NewJobID().String(),
				IdempotencyKey:    key,
				Kind:              Kind,
				TargetRevision:    ep.RevisionID.String(),
				TargetWatermark:   int64(wm),
				TargetGeneration:  int64(ep.RevisionGeneration),
				AlgorithmRevision: Kind,
				ModelID:           &mCopy,
				Priority:          Priority,
				State:             "queued",
				Attempt:           1,
				ConfigHash:        effectiveConfigHash,
				BudgetJSON:        budgetJSON,
				OccurredAtUS:      nowUS,
			})
			if len(planned) >= limit {
				return planned, nil
			}
		}
	}
	return planned, nil
}

func (s *Service) IsCurrent(ctx context.Context, job store.Job) (bool, error) {
	var cur bool
	err := s.store.WithReadTx(ctx, func(rx *store.ReadTx) error {
		var txErr error
		cur, txErr = IsCurrentTx(rx, job)
		return txErr
	})
	return cur, err
}

func IsCurrentTx(r store.Reader, job store.Job) (bool, error) {
	if job.Kind != Kind || job.AlgorithmRevision != Kind {
		return false, nil
	}
	_, _, _, ok, err := resolveTargetTx(r, job)
	return ok, err
}

func (s *Service) Execute(
	ctx context.Context,
	job store.Job,
	cfg config.Config,
	occurredAtUS int64,
	admit RefsAdmissionFunc,
) (Outcome, error) {
	if s.client == nil {
		return Outcome{}, ErrInvalidInput
	}
	if occurredAtUS == 0 {
		occurredAtUS = s.clock.NowUS()
	}

	var (
		digestID       model.SemanticDigestID
		episode        model.WorkEpisode
		digest         model.SemanticDigest
		episodeTimeUS  int64
		repositoryName *string
		found          bool
	)
	if err := s.store.WithReadTx(ctx, func(rx *store.ReadTx) error {
		var err error
		digestID, episode, digest, found, err = resolveTargetTx(rx, job)
		if err != nil || !found {
			return err
		}
		episodeTimeUS = EpisodeEventTimeUS(rx, digest, occurredAtUS)
		if episode.RepositoryInstanceID != nil {
			repositoryName = store.RepositoryDisplayName(rx, episode.RepositoryInstanceID.String())
		}
		return nil
	}); err != nil {
		return Outcome{}, err
	}
	if !found {
		return Outcome{}, ErrBaseConflict
	}

	baseAccess := DigestAccessInput(episode, digest)
	checkAll := func(callCtx context.Context) error {
		return CheckAccess(callCtx, s.store, baseAccess, admit)
	}
	maxOut := llm.BudgetMaxOutputTokens(job.BudgetJSON, MaxOutputTokens)

	var (
		totalUsage     llm.Usage
		preparedDrafts []PreparedDraft
	)
	if digest.SchemaVersion >= model.SingleHopSchemaVersion {
		preparedDrafts = PrepareSingleHopDrafts(digest)
	} else {
		if err := checkAll(ctx); err != nil {
			if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
				return Outcome{Usage: totalUsage}, err
			}
			if ctxErr := ctx.Err(); ctxErr != nil {
				return Outcome{Usage: totalUsage}, ctxErr
			}
			return Outcome{Usage: totalUsage}, wrapBaseConflict(err)
		}
		targets := episode.PhaseContract.PrimaryTargets
		if len(targets) > MaxPrimaryTargets {
			targets = targets[:MaxPrimaryTargets]
		}
		input := llm.AssetExtractionInput{
			RepositoryName: repositoryName,
			EpisodeLabel:   episode.PhaseContract.PhaseLabel,
			EpisodeGoal:    episode.PhaseContract.LocalGoal,
			PrimaryTargets: slices.Clone(targets),
			OutcomeScore:   digest.Application.OutcomeScore,
			KeyInsight:     digest.Application.KeyInsight,
			Approach:       digest.Application.Approach,
			DecisionDelta:  slices.Clone(digest.Application.DecisionDelta),
			FailedRoutes:   slices.Clone(digest.Application.FailedRoutes),
			OutcomeDelta:   slices.Clone(digest.Application.OutcomeDelta),
			ResolvedItems:  slices.Clone(digest.Application.ResolvedItems),
		}
		out, usage, err := s.client.ExtractAssets(ctx, input, maxOut, checkAll)
		if err != nil {
			if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
				return Outcome{Usage: totalUsage}, err
			}
			if ctxErr := ctx.Err(); ctxErr != nil {
				return Outcome{Usage: totalUsage}, ctxErr
			}
			slog.Warn("asset extraction provider call failed", "digest", digestID, "error", err)
			if errors.Is(err, llm.ErrSchema) {
				return Outcome{Usage: totalUsage}, fmt.Errorf("%w: %w", ErrInvalidInput, err)
			}
			return Outcome{Usage: totalUsage}, wrapBaseConflict(err)
		}
		totalUsage = llm.AddUsage(totalUsage, usage)
		preparedDrafts = PrepareExtractedDrafts(out, episode, digest, occurredAtUS)
	}

	var (
		offered         [][]RankedCandidate
		reconcileOps    []llm.AssetReconcileOp
		reconcileFailed bool
	)
	if len(preparedDrafts) > 0 && episode.RepositoryInstanceID != nil {
		repoID := *episode.RepositoryInstanceID

		var pool []CandidateEntry
		var blocked bool
		if err := s.store.WithReadTx(ctx, func(rx *store.ReadTx) error {
			var err error
			blocked, err = AccessBlockedInDB(rx, baseAccess)
			if err != nil || blocked {
				return err
			}
			pool, err = CollectRepoCandidates(rx, repoID)
			return err
		}); err != nil {
			return Outcome{Usage: totalUsage}, err
		}
		if blocked {
			return Outcome{Usage: totalUsage}, ErrBaseConflict
		}

		semanticRankMaps, err := s.semanticCandidateRanks(ctx, cfg.Embedding, repoID, preparedDrafts, pool, checkAll)
		if err != nil {
			if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
				return Outcome{Usage: totalUsage}, err
			}
			if ctxErr := ctx.Err(); ctxErr != nil {
				return Outcome{Usage: totalUsage}, ctxErr
			}
			return Outcome{Usage: totalUsage}, wrapBaseConflict(err)
		}
		if err := ctx.Err(); err != nil {
			return Outcome{Usage: totalUsage}, err
		}

		groups := make([]llm.AssetReconcileDraftGroup, 0, len(preparedDrafts))
		offered = make([][]RankedCandidate, len(preparedDrafts))
		for idx, draft := range preparedDrafts {
			ranked := RankCandidates(draft, pool, semanticRankMaps[idx])
			offered[idx] = ranked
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

		if len(groups) > 0 {
			reconcileAccess := extendAccessWithCandidates(baseAccess, offered)
			checkReconcile := func(callCtx context.Context) error {
				return CheckAccess(callCtx, s.store, reconcileAccess, admit)
			}
			if err := checkReconcile(ctx); err != nil {
				if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
					return Outcome{Usage: totalUsage}, err
				}
				if ctxErr := ctx.Err(); ctxErr != nil {
					return Outcome{Usage: totalUsage}, ctxErr
				}
				return Outcome{Usage: totalUsage}, wrapBaseConflict(err)
			}
			recMaxOut := min(maxOut, ReconcileMaxOutputTokens)
			recOut, recUsage, err := s.client.ReconcileAssets(ctx, llm.AssetReconcileInput{
				RepositoryName: repositoryName,
				Groups:         groups,
			}, recMaxOut, checkReconcile)
			if err != nil {
				if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
					return Outcome{Usage: totalUsage}, err
				}
				if ctxErr := ctx.Err(); ctxErr != nil {
					return Outcome{Usage: totalUsage}, ctxErr
				}
				if !errors.Is(err, llm.ErrSchema) {
					slog.Warn("asset reconcile failed with retryable error; aborting write to prevent duplicates",
						"digest", digestID, "error", err)
					return Outcome{Usage: totalUsage}, wrapBaseConflict(err)
				}
				reconcileFailed = true
				slog.Warn("asset reconcile returned invalid schema; using conservative fallback",
					"digest", digestID, "error", err)
			} else {
				totalUsage = llm.AddUsage(totalUsage, recUsage)
				reconcileOps = recOut.Ops
			}
		}
	}

	if err := ctx.Err(); err != nil {
		return Outcome{Usage: totalUsage}, err
	}
	if err := checkAll(ctx); err != nil {
		if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
			return Outcome{Usage: totalUsage}, err
		}
		if ctxErr := ctx.Err(); ctxErr != nil {
			return Outcome{Usage: totalUsage}, ctxErr
		}
		return Outcome{Usage: totalUsage}, wrapBaseConflict(err)
	}

	var (
		createdProposals      int
		corroboratedAtoms     []model.AtomID
		corroboratedProposals []CorroboratedProposal
		resultRef             string
	)
	if err := s.store.WithWriteTx(ctx, func(tx *store.Tx) error {
		leaseOK, err := tx.JobLeaseMatches(job)
		if err != nil {
			return err
		}
		if !leaseOK {
			return ErrBaseConflict
		}
		stillCurrent, err := IsCurrentTx(tx, job)
		if err != nil {
			return err
		}
		if !stillCurrent {
			return ErrBaseConflict
		}
		blocked, err := AccessBlockedInDB(tx, baseAccess)
		if err != nil {
			return err
		}
		if blocked {
			return ErrBaseConflict
		}

		if len(preparedDrafts) > 0 {
			candRefSet := make(map[string]struct{})
			for _, d := range preparedDrafts {
				for _, r := range d.SourceRefs {
					candRefSet[r] = struct{}{}
				}
			}
			candRefs := slices.Sorted(maps.Keys(candRefSet))
			delAdmission, err := LoadDeletionAdmission(tx, candRefs)
			if err != nil {
				return err
			}
			emitter := NewProposalEmitter(tx, delAdmission, occurredAtUS, Kind, []string{digestID.String()})
			planRes, err := ApplyReconcilePlan(emitter, preparedDrafts, offered, reconcileOps, reconcileFailed, episodeTimeUS)
			if err != nil {
				return err
			}
			createdProposals = planRes.AppliedCount
			corroboratedAtoms = planRes.CorroboratedAtoms
			corroboratedProposals = planRes.CorroboratedProposals
		}

		resultRef = fmt.Sprintf("%s:%d", digestID, createdProposals)
		terminal := store.MakeTerminalJob(job, "succeeded", "succeeded", "completed", &resultRef, nil)
		terminal.OccurredAtUS = occurredAtUS
		return tx.UpsertJob(terminal)
	}); err != nil {
		return Outcome{Usage: totalUsage}, err
	}

	return Outcome{
		Usage:                 totalUsage,
		CreatedProposals:      createdProposals,
		CorroboratedAtoms:     corroboratedAtoms,
		CorroboratedProposals: corroboratedProposals,
		ResultRef:             resultRef,
	}, nil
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
		DBRefs:      sortedUniqueStrings(refs),
		AdmitRefs:   base.AdmitRefs,
	}
}

func wrapBaseConflict(err error) error {
	if errors.Is(err, ErrBaseConflict) {
		return err
	}
	return fmt.Errorf("%w: %w", ErrBaseConflict, err)
}

func (s *Service) semanticCandidateRanks(
	ctx context.Context,
	embCfg config.EmbeddingConfig,
	repoID model.RepositoryID,
	drafts []PreparedDraft,
	pool []CandidateEntry,
	checkAdmit func(context.Context) error,
) ([]map[string]int, error) {
	out := make([]map[string]int, len(drafts))
	if !embCfg.Enabled || s.embClient == nil || len(drafts) == 0 || len(pool) == 0 {
		return out, nil
	}
	if checkAdmit != nil {
		if err := checkAdmit(ctx); err != nil {
			return nil, err
		}
	}
	batchCap := max(int(s.embClient.BatchSize()), 1)
	queryCount := min(len(drafts), batchCap)
	queries := make([]string, queryCount)
	for i := 0; i < queryCount; i++ {
		queries[i] = drafts[i].SearchText()
	}

	budget := embCfg.Timeout.Duration()
	if budget <= 0 || budget > SemanticSearchTimeoutCap {
		budget = SemanticSearchTimeoutCap
	}
	embedCtx, cancel := context.WithTimeout(ctx, budget)
	vectors, err := s.embClient.EmbedBatch(embedCtx, queries)
	cancel()
	if err != nil || len(vectors) != queryCount {
		return out, nil
	}

	poolIDs := make(map[string]struct{}, len(pool))
	for _, c := range pool {
		poolIDs[c.CandidateID] = struct{}{}
	}

	_ = s.store.WithReadTx(ctx, func(rx *store.ReadTx) error {
		docToCandidate, err := loadRepoCandidateDocMap(rx, repoID)
		if err != nil {
			return err
		}
		filter := vector.ScopeFilter{RepoID: repoID.String()}
		embModel := s.embClient.Model()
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
						cid = hit.DocID
						ok = true
					}
				}
				if !ok {
					continue
				}
				if _, exists := ranks[cid]; !exists {
					ranks[cid] = rank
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
		WHERE repository_id = ?
		  AND object_kind IN ('atom_revision', 'revision_proposal_revision')
	`, func(stmt *sqlite3.Stmt) error {
		docID := stmt.ColumnText(0)
		var cid string
		if s := sqlite.ScanNullText(stmt, 1); s != nil {
			cid = *s
		} else if c := sqlite.ScanNullText(stmt, 2); c != nil {
			cid = *c
		}
		if cid != "" {
			out[docID] = cid
		}
		return nil
	}, repoID.String())
	return out, err
}

func resolveTargetTx(r store.Reader, job store.Job) (model.SemanticDigestID, model.WorkEpisode, model.SemanticDigest, bool, error) {
	digestID, ok := ParseDigestID(job)
	if !ok {
		return "", model.WorkEpisode{}, model.SemanticDigest{}, false, nil
	}
	if _, err := model.ParseRevisionID(job.TargetRevision); err != nil {
		return "", model.WorkEpisode{}, model.SemanticDigest{}, false, nil
	}

	ep, err := loadJSONOne[model.WorkEpisode](r, `
		SELECT e.payload_json
		FROM work_episodes e
		WHERE e.revision_id = ? AND e.is_current = 1
		  AND (e.repository_id IS NULL OR (
		    NOT EXISTS (SELECT 1 FROM scope_purges sp WHERE sp.repository_id = e.repository_id)
		    AND NOT EXISTS (
		      SELECT 1 FROM repositories r
		      WHERE r.repository_id = e.repository_id
		        AND (r.user_disabled = 1 OR r.trust_revoked = 1)
		    )
		  ))
	`, job.TargetRevision)
	if err != nil {
		if errors.Is(err, errDecodeJSON) {
			return "", model.WorkEpisode{}, model.SemanticDigest{}, false, nil
		}
		return "", model.WorkEpisode{}, model.SemanticDigest{}, false, err
	}
	if ep == nil || int64(ep.RevisionGeneration) != job.TargetGeneration {
		return "", model.WorkEpisode{}, model.SemanticDigest{}, false, nil
	}

	digest, err := loadJSONOne[model.SemanticDigest](r, `
		SELECT d.payload_json
		FROM semantic_digests d
		WHERE d.semantic_digest_id = ?
		  AND (d.repository_id IS NULL OR (
		    NOT EXISTS (SELECT 1 FROM scope_purges sp WHERE sp.repository_id = d.repository_id)
		    AND NOT EXISTS (
		      SELECT 1 FROM repositories r
		      WHERE r.repository_id = d.repository_id
		        AND (r.user_disabled = 1 OR r.trust_revoked = 1)
		    )
		  ))
	`, digestID.String())
	if err != nil {
		if errors.Is(err, errDecodeJSON) {
			return "", model.WorkEpisode{}, model.SemanticDigest{}, false, nil
		}
		return "", model.WorkEpisode{}, model.SemanticDigest{}, false, err
	}
	if digest == nil || !DigestEligibleForAtomReconcile(*digest, *ep) {
		return "", model.WorkEpisode{}, model.SemanticDigest{}, false, nil
	}
	blocked, err := DigestBlockedInDB(r, *ep, *digest)
	if err != nil {
		return "", model.WorkEpisode{}, model.SemanticDigest{}, false, err
	}
	if blocked {
		return "", model.WorkEpisode{}, model.SemanticDigest{}, false, nil
	}
	return digestID, *ep, *digest, true, nil
}

func loadCurrentClosedEpisodes(r store.Reader) ([]model.WorkEpisode, error) {
	return loadJSONRows[model.WorkEpisode](r, `
		SELECT e.payload_json
		FROM work_episodes e
		WHERE e.is_current = 1
		  AND e.lifecycle_status = 'closed'
		  AND e.repository_id IS NOT NULL
		  AND NOT EXISTS (SELECT 1 FROM scope_purges sp WHERE sp.repository_id = e.repository_id)
		  AND NOT EXISTS (
		    SELECT 1 FROM repositories r
		    WHERE r.repository_id = e.repository_id
		      AND (r.user_disabled = 1 OR r.trust_revoked = 1)
		  )
		  AND (e.worktree_id IS NULL OR (
		    NOT EXISTS (
		      SELECT 1 FROM worktrees w
		      JOIN scope_purges sp ON sp.repository_id = w.repository_id
		      WHERE w.worktree_id = e.worktree_id
		    )
		    AND NOT EXISTS (
		      SELECT 1 FROM worktrees w
		      JOIN repositories r ON r.repository_id = w.repository_id
		      WHERE w.worktree_id = e.worktree_id
		        AND (r.user_disabled = 1 OR r.trust_revoked = 1)
		    )
		  ))
		ORDER BY e.episode_id ASC
	`)
}

func loadSemanticDigestsMap(r store.Reader) (map[model.SemanticDigestID]model.SemanticDigest, error) {
	rows, err := loadJSONRows[model.SemanticDigest](r, `
		SELECT d.payload_json
		FROM semantic_digests d
		WHERE d.status = 'llm_enriched'
		  AND (d.repository_id IS NULL
		   OR (
		     NOT EXISTS (SELECT 1 FROM scope_purges sp WHERE sp.repository_id = d.repository_id)
		     AND NOT EXISTS (
		       SELECT 1 FROM repositories r
		       WHERE r.repository_id = d.repository_id
		         AND (r.user_disabled = 1 OR r.trust_revoked = 1)
		     )
		   ))
	`)
	if err != nil {
		return nil, err
	}
	out := make(map[model.SemanticDigestID]model.SemanticDigest, len(rows))
	for _, d := range rows {
		out[d.SemanticDigestID] = d
	}
	return out, nil
}

func loadCoveredJobKeys(r store.Reader, kind string, cfgHash [32]byte) (map[string]struct{}, error) {
	out := make(map[string]struct{})
	err := sqlite.ForEach(r.Conn(),
		`SELECT idempotency_key FROM jobs WHERE kind = ? AND config_hash = ?`,
		func(stmt *sqlite3.Stmt) error {
			out[stmt.ColumnText(0)] = struct{}{}
			return nil
		},
		kind, cfgHash[:],
	)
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

func sortedUniqueStrings(in []string) []string {
	if len(in) == 0 {
		return []string{}
	}
	out := slices.Clone(in)
	slices.Sort(out)
	return slices.Compact(out)
}

func stringsToAny(in []string) []any {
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
