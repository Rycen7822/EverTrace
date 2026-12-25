//go:build linux

package daemon

import (
	"context"
	"errors"
	"fmt"
	"sync/atomic"
	"time"

	"evertrace/internal/config"
	"evertrace/internal/dream"
	"evertrace/internal/forgetting"
	"evertrace/internal/governance"
	"evertrace/internal/hostwire"
	"evertrace/internal/llm"
	"evertrace/internal/model"
	"evertrace/internal/recovery"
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
	}
	if cur := c.current.Load(); cur != nil {
		cur.ResetCircuitForReload(endpoints...)
	}
}

func (c *dynamicSemanticClient) SetMaxConcurrency(limit uint8) {
	if c.sem != nil && limit > 0 {
		c.sem.SetLimit(limit)
	}
	if cur := c.current.Load(); cur != nil && limit > 0 {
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

func (c *dynamicEmbeddingClient) DailyCallBudget() uint32 {
	if cur := c.current.Load(); cur != nil {
		return cur.DailyCallBudget()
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

// governanceRerankFunc bridges dynamicRerankClient into governance.RerankFunc
// strictly post-authorization.
func governanceRerankFunc(rc *dynamicRerankClient) governance.RerankFunc {
	return func(ctx context.Context, protectedQuery string, authorized []governance.HumanSearchCandidate) ([]governance.HumanSearchCandidate, error) {
		if rc == nil || rc.current.Load() == nil || len(authorized) < 2 {
			return authorized, nil
		}
		docs := make([]string, len(authorized))
		for i, c := range authorized {
			docs[i] = c.Text
		}
		scores, err := rc.Rerank(ctx, protectedQuery, docs, rc.TopN())
		if err != nil || len(scores) == 0 {
			return authorized, nil
		}
		reordered := make([]governance.HumanSearchCandidate, 0, len(authorized))
		seen := make(map[int]bool, len(authorized))
		for _, sc := range scores {
			if sc.Index >= 0 && sc.Index < len(authorized) && !seen[sc.Index] {
				seen[sc.Index] = true
				reordered = append(reordered, authorized[sc.Index])
			}
		}
		for i, c := range authorized {
			if !seen[i] {
				reordered = append(reordered, c)
			}
		}
		return reordered, nil
	}
}

// --- Forgetting <-> Dream Bridge ---

type dreamForgettingBridge struct {
	engine *forgetting.Engine
}

var (
	_ dream.ForgettingBridge  = (*dreamForgettingBridge)(nil)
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

func (s *sqliteBundleStore) InsertPending(ctx context.Context, rec recovery.BundleRecord) error {
	var fp *string
	if rec.FenceFingerprint != "" {
		v := rec.FenceFingerprint
		fp = &v
	}
	return s.store.WithWriteTx(ctx, func(tx *store.Tx) error {
		stmt, _, err := tx.Conn().Prepare(`DELETE FROM recovery_bundles WHERE request_id = ? AND status = 'pending' AND bundle_id <> ?`)
		if err != nil {
			return err
		}
		stmt.BindText(1, rec.RequestID.String())
		stmt.BindText(2, rec.BundleID.String())
		execErr := stmt.Exec()
		stmt.Close()
		if execErr != nil {
			return execErr
		}
		return tx.UpsertRecoveryBundle(store.RecoveryBundle{
			BundleID:         rec.BundleID.String(),
			RequestID:        rec.RequestID.String(),
			RepositoryID:     rec.RepositoryID.String(),
			WorktreeID:       rec.WorktreeID.String(),
			Status:           string(rec.Status),
			FenceFingerprint: fp,
			CreatedAtUS:      rec.CreatedAtUs,
			MetadataJSON:     rec.MetadataJSON,
			PayloadZstd:      rec.PayloadZstd,
		})
	})
}

func (s *sqliteBundleStore) CompleteBundle(ctx context.Context, rec recovery.BundleRecord) error {
	return s.upsert(ctx, rec)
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

func (s *sqliteBundleStore) upsert(ctx context.Context, rec recovery.BundleRecord) error {
	var fp *string
	if rec.FenceFingerprint != "" {
		v := rec.FenceFingerprint
		fp = &v
	}
	return s.store.WithWriteTx(ctx, func(tx *store.Tx) error {
		return tx.UpsertRecoveryBundle(store.RecoveryBundle{
			BundleID:         rec.BundleID.String(),
			RequestID:        rec.RequestID.String(),
			RepositoryID:     rec.RepositoryID.String(),
			WorktreeID:       rec.WorktreeID.String(),
			Status:           string(rec.Status),
			FenceFingerprint: fp,
			CreatedAtUS:      rec.CreatedAtUs,
			MetadataJSON:     rec.MetadataJSON,
			PayloadZstd:      rec.PayloadZstd,
		})
	})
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

// --- Runtime Snapshot Backup Sanitizer ---

// SanitizeRuntimeSnapshotForBackup decodes an ETRUN001 v4 runtime snapshot,
// clears transient recall cues via hostwire.RuntimeSnapshot.SanitizedForBackup,
// and re-encodes it for store.QuiesceForBackup.
func SanitizeRuntimeSnapshotForBackup(raw []byte) ([]byte, error) {
	snap, err := hostwire.DecodeSnapshot(raw)
	if err != nil {
		return nil, fmt.Errorf("daemon: decode runtime snapshot for backup: %w", err)
	}
	sanitized, err := snap.SanitizedForBackup()
	if err != nil {
		return nil, fmt.Errorf("daemon: sanitize runtime snapshot for backup: %w", err)
	}
	return sanitized.Encode()
}

// ValidateRuntimeSnapshotForBackup verifies that raw is a valid ETRUN001 v4 snapshot.
func ValidateRuntimeSnapshotForBackup(raw []byte) error {
	_, err := hostwire.DecodeSnapshot(raw)
	return err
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
