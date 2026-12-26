package distill

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"slices"
	"time"

	"evertrace/core/config"
	"evertrace/core/model"
	"evertrace/memory/llm"
	"evertrace/memory/pipeline/extract"
	"evertrace/storage/store"
)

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
	if limit <= 0 || !cfg.Llm.Enabled || s.client == nil ||
		cfg.Dreaming.ProcedureDistillationMode == config.ProcedureDistillationOff {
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

func (s *Service) IsCurrent(ctx context.Context, job store.Job) (bool, error) {
	var cur bool
	err := s.store.WithReadTx(ctx, func(rx *store.ReadTx) error {
		var txErr error
		cur, txErr = IsCurrentTx(rx, job)
		return txErr
	})
	return cur, err
}

func (s *Service) Execute(
	ctx context.Context,
	job store.Job,
	cfg config.Config,
	occurredAtUS int64,
	admit extract.RefsAdmissionFunc,
) (Outcome, error) {
	if occurredAtUS == 0 {
		occurredAtUS = s.clock.NowUS()
	}
	mode := cfg.Dreaming.ProcedureDistillationMode

	var (
		repoID      model.RepositoryID
		rawNewBatch []RepoDigestEntry
		history     []RepoDigestEntry
		allExisting []ExistingProcedureEntry
		found       bool
	)
	if err := s.store.WithReadTx(ctx, func(rx *store.ReadTx) error {
		var err error
		repoID, rawNewBatch, history, found, err = selectBatchAndHistory(rx, job)
		if err != nil || !found {
			return err
		}
		allExisting, err = CollectExistingProcedures(rx, repoID, true)
		return err
	}); err != nil {
		return Outcome{}, err
	}
	if !found {
		return Outcome{}, ErrBaseConflict
	}

	preEmbedAccess := buildClusterAccessInput(repoID, rawNewBatch, historyTail(history), existingHead(allExisting))
	checkPreEmbed := func(callCtx context.Context) error {
		return extract.CheckAccess(callCtx, s.store, preEmbedAccess, admit)
	}
	if err := checkPreEmbed(ctx); err != nil {
		if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
			return Outcome{}, err
		}
		if ctxErr := ctx.Err(); ctxErr != nil {
			return Outcome{}, ctxErr
		}
		return Outcome{}, wrapBaseConflict(err)
	}
	digestVecs, existingVecs, err := s.embedDistillationTexts(
		ctx, cfg.Embedding, rawNewBatch, history, allExisting, checkPreEmbed,
	)
	if err != nil {
		if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
			return Outcome{}, err
		}
		if ctxErr := ctx.Err(); ctxErr != nil {
			return Outcome{}, ctxErr
		}
		return Outcome{}, wrapBaseConflict(err)
	}
	if err := ctx.Err(); err != nil {
		return Outcome{}, err
	}
	cluster := SelectFocusedCluster(rawNewBatch, history, allExisting, mode, digestVecs, existingVecs)
	if cluster == nil {
		resultRef := fmt.Sprintf("%s:0", repoID)
		if err := s.commitTerminalJob(ctx, job, preEmbedAccess, occurredAtUS, resultRef); err != nil {
			return Outcome{}, err
		}
		return Outcome{
			Usage:          llm.Usage{},
			AppliedCount:   0,
			ZeroLLMAdvance: true,
			ResultRef:      resultRef,
		}, nil
	}

	if s.client == nil {
		return Outcome{}, ErrInvalidInput
	}

	newBatch := cluster.NewDigests
	supporting := cluster.SupportingDigests
	existingForPrompt := cluster.ExistingProcedures

	var (
		latestEpisodeTimeUS int64
		repositoryName      *string
	)
	if err := s.store.WithReadTx(ctx, func(rx *store.ReadTx) error {
		for i, entry := range newBatch {
			t := extract.EpisodeEventTimeUS(rx, entry.Digest, occurredAtUS)
			if i == 0 || t > latestEpisodeTimeUS {
				latestEpisodeTimeUS = t
			}
		}
		if len(newBatch) == 0 {
			latestEpisodeTimeUS = occurredAtUS
		}
		repositoryName = store.RepositoryDisplayName(rx, repoID.String())
		return nil
	}); err != nil {
		return Outcome{}, err
	}

	promptExisting := make([]llm.ProcedureDistillationExisting, len(existingForPrompt))
	for i, e := range existingForPrompt {
		promptExisting[i] = e.ToPromptExisting(latestEpisodeTimeUS)
	}
	promptNew := make([]llm.ProcedureDistillationDigest, len(newBatch))
	for i, e := range newBatch {
		promptNew[i] = e.ToPromptDigest()
	}
	promptSupport := make([]llm.ProcedureDistillationDigest, len(supporting))
	for i, e := range supporting {
		promptSupport[i] = e.ToPromptDigest()
	}

	input := llm.ProcedureDistillInput{
		RepositoryName:      repositoryName,
		LatestEpisodeTimeUS: latestEpisodeTimeUS,
		ExistingProcedures:  promptExisting,
		NewDigests:          promptNew,
		SupportingDigests:   promptSupport,
	}

	promptAccess := buildClusterAccessInput(repoID, newBatch, supporting, existingForPrompt)
	checkAll := func(callCtx context.Context) error {
		return extract.CheckAccess(callCtx, s.store, promptAccess, admit)
	}
	maxOut := llm.BudgetMaxOutputTokens(job.BudgetJSON, MaxOutputTokens)

	if err := checkAll(ctx); err != nil {
		if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
			return Outcome{}, err
		}
		if ctxErr := ctx.Err(); ctxErr != nil {
			return Outcome{}, ctxErr
		}
		return Outcome{}, wrapBaseConflict(err)
	}
	distillOut, usage, err := s.client.DistillProcedures(ctx, input, maxOut, checkAll)
	if err != nil {
		if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
			return Outcome{Usage: usage}, err
		}
		if ctxErr := ctx.Err(); ctxErr != nil {
			return Outcome{Usage: usage}, ctxErr
		}
		slog.Warn("procedure distillation provider call failed", "repo", repoID, "error", err)
		if errors.Is(err, llm.ErrSchema) {
			return Outcome{Usage: usage}, fmt.Errorf("%w: %w", ErrInvalidInput, err)
		}
		return Outcome{Usage: usage}, wrapBaseConflict(err)
	}

	if err := ctx.Err(); err != nil {
		return Outcome{Usage: usage}, err
	}
	if err := checkAll(ctx); err != nil {
		if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
			return Outcome{Usage: usage}, err
		}
		if ctxErr := ctx.Err(); ctxErr != nil {
			return Outcome{Usage: usage}, ctxErr
		}
		return Outcome{Usage: usage}, wrapBaseConflict(err)
	}

	ops := distillOut.Ops
	if len(ops) > MaxOpsPerCall {
		ops = ops[:MaxOpsPerCall]
	}

	var (
		applied      int
		corroborated []extract.CorroboratedProposal
		resultRef    string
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
		blocked, err := extract.AccessBlockedInDB(tx, promptAccess)
		if err != nil {
			return err
		}
		if blocked {
			return ErrBaseConflict
		}

		if len(ops) > 0 && mode != config.ProcedureDistillationOff {
			filteredOps := make([]llm.ProcedureDistillationOp, 0, len(ops))
			for _, op := range ops {
				if mode == config.ProcedureDistillationSeededOnly && op.Action == llm.DistillActionAdd {
					continue
				}
				filteredOps = append(filteredOps, op)
			}

			if len(filteredOps) > 0 {
				freshExisting, err := CollectExistingProcedures(tx, repoID, false)
				if err != nil {
					return err
				}
				existingMap := make(map[string]ExistingProcedureEntry, len(freshExisting))
				for _, e := range freshExisting {
					existingMap[e.CandidateID] = e
				}
				digestMap := make(map[string]*RepoDigestEntry, len(newBatch)+len(supporting))
				for i := range newBatch {
					digestMap[newBatch[i].DigestID.String()] = &newBatch[i]
				}
				for i := range supporting {
					digestMap[supporting[i].DigestID.String()] = &supporting[i]
				}
				newDigestIDs := make([]string, len(newBatch))
				for i, e := range newBatch {
					newDigestIDs[i] = e.DigestID.String()
				}

				candRefSet := make(map[string]struct{})
				for _, op := range filteredOps {
					for _, r := range CollectOpCandidateRefs(op, existingMap, digestMap, newDigestIDs) {
						candRefSet[r] = struct{}{}
					}
				}
				candRefs := slices.Sorted(maps.Keys(candRefSet))

				if len(candRefs) > 0 && len(candRefs) <= MaxDomainRefs {
					delAdmission, err := extract.LoadDeletionAdmission(tx, candRefs)
					if err != nil {
						return err
					}
					emitter := extract.NewProposalEmitter(tx, delAdmission, occurredAtUS, Kind, nil)
					applied, corroborated, err = ApplyDistillationOps(
						emitter, repoID, filteredOps, existingMap, digestMap, newDigestIDs, latestEpisodeTimeUS,
					)
					if err != nil {
						return err
					}
				} else if len(candRefs) > MaxDomainRefs {
					usedTargets := make(map[string]struct{})
					for _, op := range filteredOps {
						opRefs := CollectOpCandidateRefs(op, existingMap, digestMap, newDigestIDs)
						if len(opRefs) == 0 || len(opRefs) > MaxDomainRefs {
							continue
						}
						delAdmission, err := extract.LoadDeletionAdmission(tx, opRefs)
						if err != nil {
							return err
						}
						emitter := extract.NewProposalEmitter(tx, delAdmission, occurredAtUS, Kind, nil)
						opApplied, err := ApplyDistillationOpsWithTargets(
							emitter, repoID, []llm.ProcedureDistillationOp{op},
							existingMap, digestMap, newDigestIDs, latestEpisodeTimeUS,
							usedTargets, &corroborated,
						)
						if err != nil {
							return err
						}
						applied += opApplied
					}
				}
			}
		}

		resultRef = fmt.Sprintf("%s:%d", repoID, applied)
		return upsertSucceededJob(tx, job, occurredAtUS, resultRef)
	}); err != nil {
		return Outcome{Usage: usage}, err
	}

	return Outcome{
		Usage:                 usage,
		AppliedCount:          applied,
		ZeroLLMAdvance:        false,
		CorroboratedProposals: corroborated,
		ResultRef:             resultRef,
	}, nil
}

func (s *Service) commitTerminalJob(
	ctx context.Context,
	job store.Job,
	access extract.AccessCheckInput,
	occurredAtUS int64,
	resultRef string,
) error {
	return s.store.WithWriteTx(ctx, func(tx *store.Tx) error {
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
		blocked, err := extract.AccessBlockedInDB(tx, access)
		if err != nil {
			return err
		}
		if blocked {
			return ErrBaseConflict
		}
		return upsertSucceededJob(tx, job, occurredAtUS, resultRef)
	})
}

func historyTail(history []RepoDigestEntry) []RepoDigestEntry {
	if len(history) <= MaxClusterHistoryDigests {
		return history
	}
	return history[len(history)-MaxClusterHistoryDigests:]
}

func existingHead(existing []ExistingProcedureEntry) []ExistingProcedureEntry {
	if len(existing) <= MaxExistingProcedures {
		return existing
	}
	return existing[:MaxExistingProcedures]
}

func buildClusterAccessInput(
	repoID model.RepositoryID,
	newBatch []RepoDigestEntry,
	supporting []RepoDigestEntry,
	existing []ExistingProcedureEntry,
) extract.AccessCheckInput {
	repos := []model.RepositoryID{repoID}
	var wts []model.WorktreeID
	dbRefs := make([]string, 0, len(newBatch)*4+len(supporting)*4+len(existing)*2)
	admitRefs := make([]string, 0, len(newBatch)*4+len(supporting)*4)

	addEntries := func(entries []RepoDigestEntry) {
		for _, e := range entries {
			in := extract.DigestAccessInput(e.Episode, e.Digest)
			for _, r := range in.RepoIDs {
				if !slices.Contains(repos, r) {
					repos = append(repos, r)
				}
			}
			for _, wt := range in.WorktreeIDs {
				if !slices.Contains(wts, wt) {
					wts = append(wts, wt)
				}
			}
			dbRefs = append(dbRefs, in.DBRefs...)
			admitRefs = append(admitRefs, in.AdmitRefs...)
		}
	}
	addEntries(newBatch)
	addEntries(supporting)

	for _, ex := range existing {
		switch ex.TargetKind {
		case ExistingTargetActive:
			if ex.ActiveProc != nil {
				dbRefs = append(dbRefs, extract.CollectProcedureRefs(*ex.ActiveProc)...)
			}
		case ExistingTargetPending:
			if ex.PendingProp != nil {
				dbRefs = append(dbRefs, extract.CollectProposalRefs(*ex.PendingProp)...)
			}
		}
	}

	return extract.AccessCheckInput{
		RepoIDs:     repos,
		WorktreeIDs: wts,
		DBRefs:      sortedUniqueStrings(dbRefs),
		AdmitRefs:   sortedUniqueStrings(admitRefs),
	}
}

func wrapBaseConflict(err error) error {
	if errors.Is(err, ErrBaseConflict) {
		return err
	}
	return fmt.Errorf("%w: %w", ErrBaseConflict, err)
}

func upsertSucceededJob(tx *store.Tx, job store.Job, occurredAtUS int64, resultRef string) error {
	terminal := store.MakeTerminalJob(job, "succeeded", "succeeded", "completed", &resultRef, nil)
	terminal.OccurredAtUS = occurredAtUS
	return tx.UpsertJob(terminal)
}

func (s *Service) embedDistillationTexts(
	ctx context.Context,
	embCfg config.EmbeddingConfig,
	newBatch []RepoDigestEntry,
	history []RepoDigestEntry,
	existing []ExistingProcedureEntry,
	checkAdmit func(context.Context) error,
) (map[string][]float32, map[string][]float32, error) {
	digestVecs := make(map[string][]float32)
	existingVecs := make(map[string][]float32)
	if !embCfg.Enabled || s.embClient == nil {
		return digestVecs, existingVecs, nil
	}

	batchCap := max(int(s.embClient.BatchSize()), 1)
	histStart := 0
	if len(history) > MaxClusterHistoryDigests {
		histStart = len(history) - MaxClusterHistoryDigests
	}
	type embedItem struct {
		isDigest bool
		id       string
		text     string
	}
	items := make([]embedItem, 0, len(newBatch)+(len(history)-histStart)+min(len(existing), MaxExistingProcedures))
	for _, e := range newBatch {
		items = append(items, embedItem{isDigest: true, id: e.DigestID.String(), text: DigestSearchText(e.Episode, e.Digest)})
	}
	for _, e := range history[histStart:] {
		items = append(items, embedItem{isDigest: true, id: e.DigestID.String(), text: DigestSearchText(e.Episode, e.Digest)})
	}
	procLimit := min(len(existing), MaxExistingProcedures)
	for i := 0; i < procLimit; i++ {
		p := existing[i]
		items = append(items, embedItem{isDigest: false, id: p.CandidateID, text: p.Draft.Title + " " + p.Draft.Summary})
	}

	budget := embCfg.Timeout.Duration()
	if budget <= 0 || budget > EmbeddingTimeoutCap {
		budget = EmbeddingTimeoutCap
	}
	for start := 0; start < len(items); start += batchCap {
		if checkAdmit != nil {
			if err := checkAdmit(ctx); err != nil {
				return nil, nil, err
			}
		}
		end := min(start+batchCap, len(items))
		chunk := items[start:end]
		texts := make([]string, len(chunk))
		for i, it := range chunk {
			texts[i] = it.text
		}
		embedCtx, cancel := context.WithTimeout(ctx, budget)
		vecs, err := s.embClient.EmbedBatch(embedCtx, texts)
		cancel()
		if err != nil || len(vecs) != len(chunk) {
			break
		}
		for i, it := range chunk {
			if it.isDigest {
				digestVecs[it.id] = vecs[i]
			} else {
				existingVecs[it.id] = vecs[i]
			}
		}
	}
	return digestVecs, existingVecs, nil
}

func sortedUniqueStrings(in []string) []string {
	if len(in) == 0 {
		return []string{}
	}
	out := slices.Clone(in)
	slices.Sort(out)
	return slices.Compact(out)
}
