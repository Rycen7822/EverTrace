package pipetest

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"evertrace/core/codec"
	"evertrace/core/config"
	"evertrace/core/model"
	"evertrace/memory/llm"
	"evertrace/storage/sqlite"
	"evertrace/storage/store"
	"evertrace/tests/memtest"
)

func U8Ptr(v uint8) *uint8 { return &v }

func MustJSON(v any) string {
	b, _ := json.Marshal(v)
	return string(b)
}

func OpenStore(t *testing.T, opts ...store.Option) *store.Store {
	t.Helper()
	return memtest.OpenStore(t, filepath.Join(t.TempDir(), "data"), opts...)
}

func LeaseJob(t *testing.T, st *store.Store, job store.Job) store.Job {
	t.Helper()
	job.State = "leased"
	if err := st.WithWriteTx(context.Background(), func(tx *store.Tx) error { return tx.UpsertJob(job) }); err != nil {
		t.Fatalf("LeaseJob(%s): %v", job.JobID, err)
	}
	return job
}

func LeaseJobAt(t *testing.T, st *store.Store, job store.Job, attempt, leaseUntilUS int64) store.Job {
	t.Helper()
	job.State = "leased"
	if attempt > 0 {
		job.Attempt = attempt
	}
	job.LeaseUntilUS = &leaseUntilUS
	if err := st.WithWriteTx(context.Background(), func(tx *store.Tx) error { return tx.UpsertJob(job) }); err != nil {
		t.Fatalf("LeaseJobAt(%s): %v", job.JobID, err)
	}
	return job
}

func CountRows(t *testing.T, st *store.Store, table string) int {
	t.Helper()
	var n int64
	if err := st.WithReadTx(context.Background(), func(rx *store.ReadTx) error {
		var err error
		n, err = sqlite.QuerySingleInt64(rx.Conn(), `SELECT COUNT(*) FROM `+table)
		return err
	}); err != nil {
		t.Fatalf("CountRows(%s): %v", table, err)
	}
	return int(n)
}

type FixedClock int64

func (c FixedClock) Now() time.Time { return time.UnixMicro(int64(c)) }
func (c FixedClock) NowUS() int64   { return int64(c) }

type FakeClock struct {
	mu  sync.Mutex
	now time.Time
}

func NewFakeClock(t time.Time) *FakeClock { return &FakeClock{now: t.UTC()} }

func (c *FakeClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *FakeClock) NowUS() int64 { return c.Now().UnixMicro() }

func (c *FakeClock) Advance(d time.Duration) {
	c.mu.Lock()
	c.now = c.now.Add(d)
	c.mu.Unlock()
}

func (c *FakeClock) Set(t time.Time) {
	c.mu.Lock()
	c.now = t.UTC()
	c.mu.Unlock()
}

type FakeEmbeddingClient struct {
	ModelName string
	Dim       uint32
	Fn        func(ctx context.Context, texts []string) ([][]float32, error)
}

func (f *FakeEmbeddingClient) EmbedBatch(ctx context.Context, texts []string) ([][]float32, error) {
	return f.Fn(ctx, texts)
}
func (f *FakeEmbeddingClient) Model() string      { return f.ModelName }
func (f *FakeEmbeddingClient) Dimensions() uint32 { return f.Dim }
func (f *FakeEmbeddingClient) BatchSize() uint16  { return 16 }

func ConstEmbedder(calls *atomic.Int32, before func([]string)) *FakeEmbeddingClient {
	return &FakeEmbeddingClient{
		ModelName: "embed-test",
		Dim:       4,
		Fn: func(_ context.Context, texts []string) ([][]float32, error) {
			if calls != nil {
				calls.Add(1)
			}
			if before != nil {
				before(texts)
			}
			out := make([][]float32, len(texts))
			for i := range texts {
				out[i] = []float32{1, 0, 0, 0}
			}
			return out, nil
		},
	}
}

func NewMockLLMClient(t *testing.T, modelName string, handler http.HandlerFunc) (llm.SemanticClient, config.Config) {
	t.Helper()
	srv := httptest.NewServer(handler)
	t.Cleanup(srv.Close)

	cfg := config.DefaultConfig()
	cfg.Llm.Enabled = true
	cfg.Llm.Provider = "openai_compatible"
	cfg.Llm.BaseURL = memtest.MustBaseURL(t, srv.URL)
	cfg.Llm.Model = modelName
	cfg.Llm.APIKeyEnv = "MOCK_PIPE_KEY"
	cfg.Llm.MaxConcurrency = 4
	cfg.Llm.UnlimitedTokenBudget = true
	cfg.Llm.DailyCallBudget = 100

	client, err := llm.NewSemanticClient(cfg.Llm, llm.WithEnvLookup(func(k string) (string, bool) {
		if k == "MOCK_PIPE_KEY" {
			return "test-secret", true
		}
		return "", false
	}))
	if err != nil {
		t.Fatalf("NewSemanticClient: %v", err)
	}
	return client, cfg
}

func WriteChatJSON(w http.ResponseWriter, contentJSON string, inTok, outTok int) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{
		"choices": []map[string]any{{"finish_reason": "stop", "message": map[string]any{"role": "assistant", "content": contentJSON}}},
		"usage":   map[string]any{"prompt_tokens": inTok, "completion_tokens": outTok},
	})
}

func CodexUserJSON(text string) string {
	return MustJSON(map[string]any{"type": "event_msg", "payload": map[string]any{"type": "user_message", "message": text}})
}
func CodexAgentJSON(text string) string {
	return MustJSON(map[string]any{"type": "event_msg", "payload": map[string]any{"type": "agent_message", "message": text}})
}
func CodexToolCallJSON(name, args string) string {
	return MustJSON(map[string]any{"type": "response_item", "payload": map[string]any{
		"type": "function_call", "name": name, "arguments": args,
	}})
}
func CodexToolOutJSON(out string) string {
	return MustJSON(map[string]any{"type": "response_item", "payload": map[string]any{"type": "function_call_output", "output": out}})
}

func DeriveObsAndReceipt(t *testing.T, inst, rev, ident string) (model.SourceObservationID, model.SourceReceiptID) {
	t.Helper()
	obs, err := model.DeriveSourceObservationID(inst, rev, ident)
	if err != nil {
		t.Fatalf("DeriveSourceObservationID: %v", err)
	}
	src, err := model.DeriveSourceReceiptID(inst, rev, ident)
	if err != nil {
		t.Fatalf("DeriveSourceReceiptID: %v", err)
	}
	return obs, src
}

func SeedRepoTx(t *testing.T, tx *store.Tx, repo model.RepositoryID, path string, ino int64, disabled, revoked bool, nowUS int64) {
	t.Helper()
	if path == "" {
		path = "/workspace/repo-" + repo.String()
	}
	if err := tx.UpsertRepository(store.Repository{
		RepositoryID: repo.String(), RepositoryRevision: 1, ObjectFormat: "sha1",
		CommonDirDev: 1, CommonDirIno: ino, CurrentPath: path,
		UserDisabled: disabled, TrustRevoked: revoked, RecordedAtUS: nowUS, PayloadJSON: `{}`,
	}); err != nil {
		t.Fatalf("SeedRepoTx: %v", err)
	}
}

func SeedWorktreeTx(t *testing.T, tx *store.Tx, wtID model.WorktreeID, repoID model.RepositoryID, nowUS int64) {
	t.Helper()
	if err := tx.UpsertWorktree(store.Worktree{
		WorktreeID: wtID.String(), WorktreeRevision: 1, IsCurrent: true,
		RepositoryID: repoID.String(), Kind: "main", Lifecycle: "active", RecordedAtUS: nowUS, PayloadJSON: `{}`,
	}); err != nil {
		t.Fatalf("SeedWorktreeTx: %v", err)
	}
}

func SeedScopePurgeTx(t *testing.T, tx *store.Tx, repo model.RepositoryID, gen, nowUS int64) {
	t.Helper()
	jobID := fmt.Sprintf("purge-%d", gen)
	if err := sqlite.Exec(tx.Conn(), `
		INSERT OR REPLACE INTO scope_purges (
			repository_id, repository_revision, stage, confirmation_frontier,
			deletion_generation, next_ordinal, purge_job_id, terminal_audit_ref,
			recorded_at_us, updated_seq, payload_json
		) VALUES (?, 1, 'purged', 1, ?, 0, ?, ?, ?, ?, '{}')`,
		repo.String(), gen, jobID, jobID, nowUS, max(tx.Seq(), int64(1)),
	); err != nil {
		t.Fatalf("SeedScopePurgeTx: %v", err)
	}
}

func SeedSuppressionHashTx(t *testing.T, tx *store.Tx, refHash, targetKind, targetID string) {
	t.Helper()
	if err := sqlite.Exec(tx.Conn(),
		`INSERT OR IGNORE INTO suppression_hashes (ref_hash, target_kind, target_id) VALUES (?, ?, ?)`,
		refHash, targetKind, targetID,
	); err != nil {
		t.Fatalf("SeedSuppressionHashTx: %v", err)
	}
}

func SeedSourceSurfaceTx(
	t *testing.T, tx *store.Tx, obsID model.SourceObservationID, recID model.SourceReceiptID,
	repoID model.RepositoryID, eventTimeUS int64, text string, suppHash *string,
) {
	t.Helper()
	span, err := model.DeriveEvidenceSpanHash(obsID, 1, text)
	if err != nil {
		t.Fatalf("DeriveEvidenceSpanHash: %v", err)
	}
	spanHex := hex.EncodeToString(span[:])
	surf := model.EvidenceSurface{
		SourceObservationRef: obsID, CanonicalizationVersion: 1, ProjectionGeneration: 1,
		ContentTrust: model.ContentTrustUserStatement, InstructionAuthority: model.InstructionAuthorityNone,
		SourceSequence: 1, CaptureCompleteness: model.CaptureCompletenessComplete,
		EventTimeUS: eventTimeUS, RecordedAtUS: eventTimeUS, SpanHash: spanHex, ProtectedText: text,
	}
	surfBytes, err := codec.MarshalCanonical(surf)
	if err != nil {
		t.Fatalf("MarshalCanonical surface: %v", err)
	}
	surfJSON, repoStr := string(surfBytes), repoID.String()
	if err := tx.UpsertSourceRecord(store.SourceRecord{
		SourceObservationID: obsID.String(), SourceReceiptID: recID.String(), SourceInstanceID: "si-1",
		SourceRevision: "rev-1", SourceRecordIdentity: obsID.String(), SourceSessionRef: "sess-1",
		SourceKind: "codex_session_jsonl", ObservationRole: "message", ArchiveMode: "external_indexed",
		SourceSequence: 1, CasRef: "cas:0000000000000000000000000000000000000000000000000000000000000001",
		ProtectedLength: int64(len(text)), OriginalLength: int64(len(text)),
		EventTimeUS: eventTimeUS, RecordedAtUS: eventTimeUS, RepositoryID: &repoStr,
		SurfaceText: &text, SurfaceSpanHash: &spanHex, SuppressionRefHash: suppHash,
		ReceiptJSON: `{}`, ObservationJSON: `{}`, SurfaceJSON: &surfJSON,
	}); err != nil {
		t.Fatalf("SeedSourceSurfaceTx: %v", err)
	}
}

func SeedEpisodeAndDigestTx(t *testing.T, tx *store.Tx, ep model.WorkEpisode, digest model.SemanticDigest) {
	t.Helper()
	ep.SemanticDigestRefs = codec.NonNilSlice[string]{digest.SemanticDigestID.String()}
	epJSON, err := codec.MarshalCanonical(ep)
	if err != nil {
		t.Fatalf("MarshalCanonical episode: %v", err)
	}
	digJSON, err := codec.MarshalCanonical(digest)
	if err != nil {
		t.Fatalf("MarshalCanonical digest: %v", err)
	}
	var repoStr *string
	if ep.RepositoryInstanceID != nil {
		s := ep.RepositoryInstanceID.String()
		repoStr = &s
	}
	epIDStr, taskStr := ep.EpisodeID.String(), ep.TaskID.String()
	if err := tx.UpsertWorkEpisode(store.WorkEpisode{
		RevisionID: ep.RevisionID.String(), EpisodeID: epIDStr, IsCurrent: true,
		TaskID: taskStr, WorkstreamID: ep.WorkstreamID.String(), RepositoryID: repoStr,
		LifecycleStatus: string(ep.LifecycleStatus), BoundaryStatus: string(ep.BoundaryStatus),
		SourceWatermark: int64(ep.SourceWatermark), SemanticWatermark: int64(ep.SemanticWatermark),
		OccurredAtUS: digest.CreatedAtUS, IngestedAtUS: digest.CreatedAtUS, PayloadJSON: string(epJSON),
	}); err != nil {
		t.Fatalf("UpsertWorkEpisode: %v", err)
	}
	if err := tx.UpsertSemanticDigest(store.SemanticDigest{
		SemanticDigestID: digest.SemanticDigestID.String(), EpisodeID: &epIDStr,
		Status: string(digest.Status), TriggerKind: string(digest.Trigger),
		FromWatermark: int64(digest.FromWatermark), ToWatermark: int64(digest.ToWatermark),
		RepositoryID: repoStr, TaskID: &taskStr, CreatedAtUS: digest.CreatedAtUS,
		OccurredAtUS: digest.CreatedAtUS, IngestedAtUS: digest.CreatedAtUS, PayloadJSON: string(digJSON),
	}); err != nil {
		t.Fatalf("UpsertSemanticDigest: %v", err)
	}
}
