//go:build linux

package daemon

import (
	"context"
	"errors"
	"sync/atomic"
	"time"

	"evertrace/internal/config"
	"evertrace/internal/dream"
	"evertrace/internal/forgetting"
	"evertrace/internal/governance"
	"evertrace/internal/llm"
	"evertrace/internal/model"
	"evertrace/internal/recovery"
	"evertrace/internal/search"
	"evertrace/internal/store"
)

// --- Hot-Swappable LLM / Embedding / Rerank Client Wrappers ---

type dynamicSemanticClient struct {
	current atomic.Pointer[llm.HTTPSemanticClient]
	circuit *llm.CircuitBreaker
	sem     *llm.DynamicSemaphore
}

var _ llm.SemanticClient = (*dynamicSemanticClient)(nil)

func newDynamicSemanticClient(cfg config.LlmConfig, circuit *llm.CircuitBreaker, sem *llm.DynamicSemaphore, clk llm.Clock, lookupEnv func(string) (string, bool)) *dynamicSemanticClient {
	c := &dynamicSemanticClient{
		circuit: circuit,
		sem:     sem,
	}
	c.Reconfigure(cfg, clk, lookupEnv)
	return c
}

func (c *dynamicSemanticClient) Reconfigure(cfg config.LlmConfig, clk llm.Clock, lookupEnv func(string) (string, bool)) {
	if c.sem != nil && cfg.MaxConcurrency > 0 {
		c.sem.SetLimit(cfg.MaxConcurrency)
	}
	if !cfg.Enabled {
		c.current.Store(nil)
		return
	}
	client, err := llm.NewSemanticClient(
		cfg,
		llm.WithClock(clk),
		llm.WithCircuitBreaker(c.circuit),
		llm.WithSemaphore(c.sem),
		llm.WithEnvLookup(lookupEnv),
	)
	if err != nil {
		c.current.Store(nil)
		return
	}
	c.current.Store(client)
}

func (c *dynamicSemanticClient) DetectSessionBoundaries(ctx context.Context, in llm.BoundaryInput, maxOut uint64, admit llm.AdmissionFunc) (llm.BoundaryDecision, llm.Usage, error) {
	cur := c.current.Load()
	if cur == nil {
		return llm.BoundaryDecision{}, llm.Usage{}, llm.ErrDisabled
	}
	return cur.DetectSessionBoundaries(ctx, in, maxOut, admit)
}

func (c *dynamicSemanticClient) CompressToolChunk(ctx context.Context, items []llm.ToolPreCompressItem, admit llm.AdmissionFunc) ([]llm.CompressedToolItem, llm.Usage, error) {
	cur := c.current.Load()
	if cur == nil {
		return nil, llm.Usage{}, llm.ErrDisabled
	}
	return cur.CompressToolChunk(ctx, items, admit)
}

func (c *dynamicSemanticClient) DeriveEpisodeSummary(ctx context.Context, in llm.EpisodeTrajectoryInput, admit llm.AdmissionFunc) (llm.EpisodeSummary, llm.Usage, error) {
	cur := c.current.Load()
	if cur == nil {
		return llm.EpisodeSummary{}, llm.Usage{}, llm.ErrDisabled
	}
	return cur.DeriveEpisodeSummary(ctx, in, admit)
}

func (c *dynamicSemanticClient) ExtractAssets(ctx context.Context, in llm.AssetExtractionInput, maxOut uint64, admit llm.AdmissionFunc) (llm.AssetExtractionOutput, llm.Usage, error) {
	cur := c.current.Load()
	if cur == nil {
		return llm.AssetExtractionOutput{}, llm.Usage{}, llm.ErrDisabled
	}
	return cur.ExtractAssets(ctx, in, maxOut, admit)
}

func (c *dynamicSemanticClient) ReconcileAssets(ctx context.Context, in llm.AssetReconcileInput, maxOut uint64, admit llm.AdmissionFunc) (llm.AssetReconcileOutput, llm.Usage, error) {
	cur := c.current.Load()
	if cur == nil {
		return llm.AssetReconcileOutput{}, llm.Usage{}, llm.ErrDisabled
	}
	return cur.ReconcileAssets(ctx, in, maxOut, admit)
}

func (c *dynamicSemanticClient) DistillProcedures(ctx context.Context, in llm.ProcedureDistillInput, maxOut uint64, admit llm.AdmissionFunc) (llm.ProcedureDistillOutput, llm.Usage, error) {
	cur := c.current.Load()
	if cur == nil {
		return llm.ProcedureDistillOutput{}, llm.Usage{}, llm.ErrDisabled
	}
	return cur.DistillProcedures(ctx, in, maxOut, admit)
}

func (c *dynamicSemanticClient) CleanupDeepDream(ctx context.Context, in llm.DeepDreamCleanupInput, admit llm.AdmissionFunc) (llm.DeepDreamCleanupOutput, llm.Usage, error) {
	cur := c.current.Load()
	if cur == nil {
		return llm.DeepDreamCleanupOutput{}, llm.Usage{}, llm.ErrDisabled
	}
	return cur.CleanupDeepDream(ctx, in, admit)
}

func (c *dynamicSemanticClient) InspectDeepDreamActive(ctx context.Context, in llm.DeepDreamActiveInput, admit llm.AdmissionFunc) (llm.DeepDreamActiveOutput, llm.Usage, error) {
	cur := c.current.Load()
	if cur == nil {
		return llm.DeepDreamActiveOutput{}, llm.Usage{}, llm.ErrDisabled
	}
	return cur.InspectDeepDreamActive(ctx, in, admit)
}

func (c *dynamicSemanticClient) EvaluateDeepSearch(ctx context.Context, in llm.DeepSearchRewriteInput, maxOut uint64, admit llm.AdmissionFunc) (llm.DeepSearchRewriteDecision, llm.Usage, error) {
	cur := c.current.Load()
	if cur == nil {
		return llm.DeepSearchRewriteDecision{}, llm.Usage{}, llm.ErrDisabled
	}
	return cur.EvaluateDeepSearch(ctx, in, maxOut, admit)
}

func (c *dynamicSemanticClient) CooldownRemaining(endpoint string) time.Duration {
	if c.circuit != nil {
		if endpoint != "" {
			return c.circuit.CooldownRemaining(endpoint)
		}
		if cur := c.current.Load(); cur != nil {
			return c.circuit.CooldownRemaining(cur.Endpoint())
		}
	}
	if cur := c.current.Load(); cur != nil {
		return cur.CooldownRemaining(endpoint)
	}
	return 0
}

func (c *dynamicSemanticClient) ResetCircuitForReload(endpoints ...string) {
	if c.circuit != nil {
		c.circuit.Reset(endpoints...)
		return
	}
	if cur := c.current.Load(); cur != nil {
		cur.ResetCircuitForReload(endpoints...)
	}
}

func (c *dynamicSemanticClient) SetMaxConcurrency(limit uint8) {
	if limit == 0 {
		return
	}
	if c.sem != nil {
		c.sem.SetLimit(limit)
		return
	}
	if cur := c.current.Load(); cur != nil {
		cur.SetMaxConcurrency(limit)
	}
}

type dynamicEmbeddingClient struct {
	current atomic.Pointer[llm.HTTPEmbeddingClient]
}

var _ llm.EmbeddingClient = (*dynamicEmbeddingClient)(nil)

func newDynamicEmbeddingClient(cfg config.EmbeddingConfig, lookupEnv func(string) (string, bool)) *dynamicEmbeddingClient {
	c := &dynamicEmbeddingClient{}
	c.Reconfigure(cfg, lookupEnv)
	return c
}

func (c *dynamicEmbeddingClient) Reconfigure(cfg config.EmbeddingConfig, lookupEnv func(string) (string, bool)) {
	if !cfg.Enabled {
		c.current.Store(nil)
		return
	}
	client, err := llm.NewEmbeddingClient(cfg, llm.WithEnvLookup(lookupEnv))
	if err != nil {
		c.current.Store(nil)
		return
	}
	c.current.Store(client)
}

func (c *dynamicEmbeddingClient) EmbedBatch(ctx context.Context, texts []string) ([][]float32, error) {
	cur := c.current.Load()
	if cur == nil {
		return nil, llm.ErrDisabled
	}
	return cur.EmbedBatch(ctx, texts)
}

func (c *dynamicEmbeddingClient) Model() string {
	if cur := c.current.Load(); cur != nil {
		return cur.Model()
	}
	return ""
}

func (c *dynamicEmbeddingClient) Dimensions() uint32 {
	if cur := c.current.Load(); cur != nil {
		return cur.Dimensions()
	}
	return 0
}

func (c *dynamicEmbeddingClient) BatchSize() uint16 {
	if cur := c.current.Load(); cur != nil {
		return cur.BatchSize()
	}
	return 0
}

type dynamicRerankClient struct {
	current atomic.Pointer[llm.HTTPRerankClient]
}

var _ llm.RerankClient = (*dynamicRerankClient)(nil)

func newDynamicRerankClient(cfg config.RerankConfig, lookupEnv func(string) (string, bool)) *dynamicRerankClient {
	c := &dynamicRerankClient{}
	c.Reconfigure(cfg, lookupEnv)
	return c
}

func (c *dynamicRerankClient) Reconfigure(cfg config.RerankConfig, lookupEnv func(string) (string, bool)) {
	if !cfg.Enabled {
		c.current.Store(nil)
		return
	}
	client, err := llm.NewRerankClient(cfg, llm.WithEnvLookup(lookupEnv))
	if err != nil {
		c.current.Store(nil)
		return
	}
	c.current.Store(client)
}

func (c *dynamicRerankClient) Rerank(ctx context.Context, query string, docs []string, topN uint8) ([]llm.RerankScore, error) {
	cur := c.current.Load()
	if cur == nil {
		return nil, llm.ErrDisabled
	}
	return cur.Rerank(ctx, query, docs, topN)
}

func (c *dynamicRerankClient) TopN() uint8 {
	if cur := c.current.Load(); cur != nil {
		return cur.TopN()
	}
	return 0
}

// daemonVitalityOverlay bridges *forgetting.VitalityOverlay into search.VitalityOverlay
// for zero-SQL live vitality fade & dormancy checks during WebUI human search.
type daemonVitalityOverlay struct {
	overlay *forgetting.VitalityOverlay
}

var _ search.VitalityOverlay = (*daemonVitalityOverlay)(nil)

func (v *daemonVitalityOverlay) OverlaySnapshot() search.VitalityOverlaySnapshot {
	if v == nil || v.overlay == nil {
		return search.VitalityOverlaySnapshot{}
	}
	snap := v.overlay.Snapshot()
	return search.VitalityOverlaySnapshot{
		DormantIDs: snap.DormantIDs,
		FadeBps:    snap.FadeBps,
	}
}

// governanceRerankFunc bridges dynamicRerankClient into governance.RerankFunc
// strictly post-authorization using search.RerankAuthorizedCandidates so exact-ID
// pinning, 4096B UTF-8 truncation, 50ms tail reserve, and live reloaded rerank
// config match MCP search and Rust v1.
func governanceRerankFunc(
	rc *dynamicRerankClient,
	cfgMgr *config.Manager,
	clkFn func() time.Time,
) governance.RerankFunc {
	clk := funcClock{fn: clkFn}
	return func(
		ctx context.Context,
		protectedQuery string,
		authorized []governance.HumanSearchCandidate,
	) ([]governance.HumanSearchCandidate, error) {
		if rc == nil || rc.current.Load() == nil || len(authorized) < 2 {
			return authorized, nil
		}
		var rCfg config.RerankConfig
		if cfgMgr != nil {
			if eff := cfgMgr.Admit(); eff != nil {
				rCfg = eff.Config().Rerank
			}
		} else {
			rCfg = config.DefaultConfig().Rerank
			rCfg.Enabled = true
			rCfg.TopN = rc.TopN()
		}
		if !rCfg.Enabled {
			return authorized, nil
		}
		now := clk.Now()
		budget := 15 * time.Second
		if dl, ok := ctx.Deadline(); ok {
			if rem := time.Until(dl); rem < budget {
				budget = rem
			}
		}
		deadline := now.Add(budget)

		byID := make(map[string]governance.HumanSearchCandidate, len(authorized))
		sCands := make([]search.SearchCandidate, len(authorized))
		for i, c := range authorized {
			byID[c.CandidateID] = c
			origins := make(map[string]struct{}, len(c.RetrievalOrigins))
			for _, o := range c.RetrievalOrigins {
				origins[o] = struct{}{}
			}
			sCands[i] = search.SearchCandidate{
				CandidateID:      c.CandidateID,
				Text:             c.Text,
				RetrievalOrigins: origins,
			}
		}
		reranked := search.RerankAuthorizedCandidates(ctx, rc, rCfg, protectedQuery, sCands, deadline, clk)
		out := make([]governance.HumanSearchCandidate, 0, len(authorized))
		seen := make(map[string]struct{}, len(authorized))
		for _, sc := range reranked {
			if orig, ok := byID[sc.CandidateID]; ok {
				if _, dup := seen[sc.CandidateID]; !dup {
					seen[sc.CandidateID] = struct{}{}
					out = append(out, orig)
				}
			}
		}
		for _, orig := range authorized {
			if _, ok := seen[orig.CandidateID]; !ok {
				out = append(out, orig)
			}
		}
		return out, nil
	}
}

// --- Forgetting <-> Dream Bridge ---

type dreamForgettingBridge struct {
	engine *forgetting.Engine
}

var (
	_ dream.ForgettingBridge   = (*dreamForgettingBridge)(nil)
	_ dream.VitalityNotifyHook = (*dreamForgettingBridge)(nil)
)

func (b *dreamForgettingBridge) DormantIDs(_ context.Context) (map[string]struct{}, error) {
	if b == nil || b.engine == nil {
		return nil, nil
	}
	snap := b.engine.OverlaySnapshot()
	out := make(map[string]struct{}, len(snap.DormantIDs))
	for id := range snap.DormantIDs {
		out[id] = struct{}{}
	}
	return out, nil
}

func (b *dreamForgettingBridge) OnDreamCommitted(ctx context.Context, _ dream.ExecOutcome, _ int64) error {
	if b == nil || b.engine == nil {
		return nil
	}
	return b.engine.Sync(ctx)
}

// --- SQLite Recovery BundleStore Adapter ---

type sqliteBundleStore struct {
	store *store.Store
}

var _ recovery.BundleStore = (*sqliteBundleStore)(nil)

func recoveryRecordToStoreBundle(rec recovery.BundleRecord) store.RecoveryBundle {
	var fp *string
	if rec.FenceFingerprint != "" {
		v := rec.FenceFingerprint
		fp = &v
	}
	return store.RecoveryBundle{
		BundleID:         rec.BundleID.String(),
		RequestID:        rec.RequestID.String(),
		RepositoryID:     rec.RepositoryID.String(),
		WorktreeID:       rec.WorktreeID.String(),
		Status:           string(rec.Status),
		FenceFingerprint: fp,
		CreatedAtUS:      rec.CreatedAtUs,
		MetadataJSON:     rec.MetadataJSON,
		PayloadZstd:      rec.PayloadZstd,
	}
}

func (s *sqliteBundleStore) InsertPending(ctx context.Context, rec recovery.BundleRecord) error {
	b := recoveryRecordToStoreBundle(rec)
	return s.store.WithWriteTx(ctx, func(tx *store.Tx) error {
		return tx.InsertPendingRecoveryBundle(b)
	})
}

func (s *sqliteBundleStore) CompleteBundle(ctx context.Context, rec recovery.BundleRecord) error {
	b := recoveryRecordToStoreBundle(rec)
	return s.store.WithWriteTx(ctx, func(tx *store.Tx) error {
		return tx.UpsertRecoveryBundle(b)
	})
}

func (s *sqliteBundleStore) GetByRequestID(ctx context.Context, reqID model.RecoveryCaptureRequestID) (recovery.BundleRecord, bool, error) {
	var (
		out   recovery.BundleRecord
		found bool
	)
	err := s.store.WithReadTx(ctx, func(rx *store.ReadTx) error {
		b, err := rx.GetRecoveryBundleByRequest(reqID.String())
		if errors.Is(err, store.ErrNotFound) {
			return nil
		}
		if err != nil {
			return err
		}
		parsed, err := storeBundleToRecovery(b)
		if err != nil {
			return err
		}
		out = parsed
		found = true
		return nil
	})
	return out, found, err
}

func (s *sqliteBundleStore) GetBundle(ctx context.Context, bundleID model.RecoveryBundleID) (recovery.BundleRecord, bool, error) {
	var (
		out   recovery.BundleRecord
		found bool
	)
	err := s.store.WithReadTx(ctx, func(rx *store.ReadTx) error {
		b, err := rx.GetRecoveryBundle(bundleID.String())
		if errors.Is(err, store.ErrNotFound) {
			return nil
		}
		if err != nil {
			return err
		}
		parsed, err := storeBundleToRecovery(b)
		if err != nil {
			return err
		}
		out = parsed
		found = true
		return nil
	})
	return out, found, err
}

func (s *sqliteBundleStore) ReconcilePendingToTimedOut(ctx context.Context, _ int64) (int, error) {
	var n int
	err := s.store.WithWriteTx(ctx, func(tx *store.Tx) error {
		var err error
		n, err = tx.ReconcilePendingRecoveryBundles()
		return err
	})
	return n, err
}

func storeBundleToRecovery(b *store.RecoveryBundle) (recovery.BundleRecord, error) {
	bid, err := model.ParseRecoveryBundleID(b.BundleID)
	if err != nil {
		return recovery.BundleRecord{}, err
	}
	rid, err := model.ParseRecoveryCaptureRequestID(b.RequestID)
	if err != nil {
		return recovery.BundleRecord{}, err
	}
	repoID, err := model.ParseRepositoryID(b.RepositoryID)
	if err != nil {
		return recovery.BundleRecord{}, err
	}
	wtID, err := model.ParseWorktreeID(b.WorktreeID)
	if err != nil {
		return recovery.BundleRecord{}, err
	}
	var fp string
	if b.FenceFingerprint != nil {
		fp = *b.FenceFingerprint
	}
	return recovery.BundleRecord{
		BundleID:         bid,
		RequestID:        rid,
		RepositoryID:     repoID,
		WorktreeID:       wtID,
		Status:           recovery.BundleStatus(b.Status),
		FenceFingerprint: fp,
		CreatedAtUs:      b.CreatedAtUS,
		MetadataJSON:     b.MetadataJSON,
		PayloadZstd:      b.PayloadZstd,
	}, nil
}

// --- Function Clock Adapter ---

type funcClock struct {
	fn func() time.Time
}

func (c funcClock) Now() time.Time {
	if c.fn == nil {
		return time.Now()
	}
	return c.fn()
}

func (c funcClock) NowUS() int64 {
	return c.Now().UnixMicro()
}
