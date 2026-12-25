//go:build linux

package procedures_and_semantics_test

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"evertrace/internal/codec"
	"evertrace/internal/config"
	"evertrace/internal/llm"
	"evertrace/internal/model"
	"evertrace/internal/pipeline/distill"
	"evertrace/internal/pipeline/extract"
	"evertrace/internal/pipeline/synthesis"
	"evertrace/internal/store"
	"evertrace/internal/testkit"
	"evertrace/internal/textguard"
)

func mustBaseURL(t *testing.T, raw string) config.ValidatedBaseUrl {
	t.Helper()
	u, err := config.ParseBaseURL(raw)
	if err != nil {
		t.Fatalf("ParseBaseURL(%q): %v", raw, err)
	}
	return u
}

func TestThreeLLMWireProtocolsTruncationOversizeRedirectAndSanitization(t *testing.T) {
	ctx := context.Background()
	apiKey := "sk-live-wire-canary-9876543210"
	envLookup := func(k string) (string, bool) {
		if k == "TEST_LLM_KEY" {
			return apiKey, true
		}
		return "", false
	}

	validSummaryJSON := `{"approach":"Added wrap guard","key_insight":"LRU ring buffer overwrote slot 0","outcome_score":82,"has_exploration":true,"has_user_correction":false,"progress_delta":[],"decision_delta":[],"failed_routes":[],"resolved_items":[],"open_loops":[],"outcome_delta":[],"omissions":[],"completeness":"complete","atoms":[]}`
	wireInput := llm.EpisodeTrajectoryInput{
		EpisodeLabel:          strPtr("cache-fix"),
		ConversationStartTime: "2026-06-15T10:00:00Z",
		Messages:              []llm.EpisodeTrajectoryItem{{Idx: 0, Role: "user", Timestamp: "2026-06-15T10:00:01Z", Text: "fix cache"}},
	}

	// 1. OpenAI Compatible (/chat/completions): sends Bearer auth + temperature: 0.
	t.Run("openai_compatible", func(t *testing.T) {
		stub := testkit.NewProviderStub(t, testkit.OpenAIChatResponse(validSummaryJSON, 120, 45, 0))
		cfg := config.DefaultConfig().Llm
		cfg.Enabled = true
		cfg.Provider = "openai_compatible"
		cfg.BaseURL = mustBaseURL(t, stub.URL())
		cfg.Model = "gpt-test"
		cfg.APIKeyEnv = "TEST_LLM_KEY"

		client, err := llm.NewSemanticClient(cfg, llm.WithEnvLookup(envLookup))
		if err != nil {
			t.Fatalf("NewSemanticClient: %v", err)
		}
		_, usage, err := client.DeriveEpisodeSummary(ctx, wireInput, nil)
		if err != nil {
			t.Fatalf("DeriveEpisodeSummary: %v", err)
		}
		if usage.InputTokens != 120 || usage.OutputTokens != 45 {
			t.Fatalf("unexpected usage: %+v", usage)
		}
		reqs := stub.Requests()
		if len(reqs) != 1 || reqs[0].Path != "/chat/completions" {
			t.Fatalf("unexpected request: %+v", reqs)
		}
		if reqs[0].Header("Authorization") != "Bearer "+apiKey {
			t.Fatalf("missing Bearer auth header: %q", reqs[0].Header("Authorization"))
		}
		body := reqs[0].BodyJSON(t)
		if temp, ok := body["temperature"].(float64); !ok || temp != 0 {
			t.Fatalf("openai_compatible must send temperature=0, got %v", body["temperature"])
		}
	})

	// 2. OpenAI Responses (/responses): sends store: false, json_object, NO temperature!
	t.Run("openai_responses", func(t *testing.T) {
		stub := testkit.NewProviderStub(t, testkit.OpenAIResponsesResponse(validSummaryJSON, 150, 60, 10))
		cfg := config.DefaultConfig().Llm
		cfg.Enabled = true
		cfg.Provider = "openai_responses"
		cfg.BaseURL = mustBaseURL(t, stub.URL())
		cfg.Model = "o3-test"
		cfg.APIKeyEnv = "TEST_LLM_KEY"

		client, err := llm.NewSemanticClient(cfg, llm.WithEnvLookup(envLookup))
		if err != nil {
			t.Fatalf("NewSemanticClient: %v", err)
		}
		_, usage, err := client.DeriveEpisodeSummary(ctx, wireInput, nil)
		if err != nil {
			t.Fatalf("DeriveEpisodeSummary: %v", err)
		}
		// OpenAI Responses accounts visible output tokens = output_tokens (60) - reasoning_tokens (10) = 50!
		if usage.InputTokens != 150 || usage.OutputTokens != 50 {
			t.Fatalf("unexpected responses usage: %+v", usage)
		}
		req := stub.Requests()[0]
		if req.Path != "/responses" {
			t.Fatalf("want /responses, got %s", req.Path)
		}
		body := req.BodyJSON(t)
		if body["store"] != false {
			t.Fatalf("openai_responses must send store=false, got %v", body["store"])
		}
		if _, hasTemp := body["temperature"]; hasTemp {
			t.Fatalf("openai_responses MUST NOT send temperature, got %v", body["temperature"])
		}
	})

	// 3. Anthropic (/messages): x-api-key + anthropic-version: 2023-06-01, NO Authorization, NO temperature, sums cache tokens!
	t.Run("anthropic", func(t *testing.T) {
		stub := testkit.NewProviderStub(t, testkit.AnthropicMessagesResponse(validSummaryJSON, 100, 50, 25, 75))
		cfg := config.DefaultConfig().Llm
		cfg.Enabled = true
		cfg.Provider = "anthropic"
		cfg.BaseURL = mustBaseURL(t, stub.URL())
		cfg.Model = "claude-test"
		cfg.APIKeyEnv = "TEST_LLM_KEY"

		client, err := llm.NewSemanticClient(cfg, llm.WithEnvLookup(envLookup))
		if err != nil {
			t.Fatalf("NewSemanticClient: %v", err)
		}
		_, usage, err := client.DeriveEpisodeSummary(ctx, wireInput, nil)
		if err != nil {
			t.Fatalf("DeriveEpisodeSummary: %v", err)
		}
		// input_tokens (100) + cache_creation_input_tokens (25) + cache_read_input_tokens (75) = 200!
		if usage.InputTokens != 200 || usage.OutputTokens != 50 {
			t.Fatalf("anthropic must sum cache tokens into InputTokens (want 200), got %+v", usage)
		}
		req := stub.Requests()[0]
		if req.Path != "/messages" {
			t.Fatalf("want /messages, got %s", req.Path)
		}
		if req.Header("x-api-key") != apiKey || req.Header("anthropic-version") != "2023-06-01" {
			t.Fatalf("unexpected anthropic headers: x-api-key=%q ver=%q", req.Header("x-api-key"), req.Header("anthropic-version"))
		}
		if req.Header("Authorization") != "" {
			t.Fatalf("anthropic MUST NOT send Authorization header, got %q", req.Header("Authorization"))
		}
		body := req.BodyJSON(t)
		if _, hasTemp := body["temperature"]; hasTemp {
			t.Fatalf("anthropic MUST NOT send temperature, got %v", body["temperature"])
		}
	})

	// 4. Truncation (max_tokens / incomplete) -> ErrSchema; >512 KiB -> ErrResponseOversize; 302 redirect rejected without leaking API key!
	t.Run("truncation_oversize_redirect", func(t *testing.T) {
		var redirectTargetHit atomic.Int32
		redirectTarget := testkit.NewDynamicProviderStub(t, func(r testkit.CapturedRequest, _ <-chan struct{}) testkit.StubResponse {
			redirectTargetHit.Add(1)
			return testkit.OpenAIChatResponse(validSummaryJSON, 1, 1, 0)
		})

		stub := testkit.NewProviderStub(t,
			// 1) Anthropic stop_reason: "max_tokens" -> ErrSchema
			testkit.JSONResponse(http.StatusOK, `{"stop_reason":"max_tokens","content":[{"type":"text","text":"{\"approach\":\"cut"}],"usage":{"input_tokens":10,"output_tokens":10}}`),
			// 2) Oversize > 512 KiB -> ErrResponseOversize
			testkit.StubResponse{StatusCode: http.StatusOK, OversizeBytes: 600 * 1024},
			// 3) 302 redirect -> rejected without following!
			testkit.StubResponse{StatusCode: http.StatusFound, Headers: map[string]string{"Location": redirectTarget.URL() + "/steal"}},
		)

		cfg := config.DefaultConfig().Llm
		cfg.Enabled = true
		cfg.Provider = "anthropic"
		cfg.BaseURL = mustBaseURL(t, stub.URL())
		cfg.Model = "claude-test"
		cfg.APIKeyEnv = "TEST_LLM_KEY"
		client, err := llm.NewSemanticClient(cfg, llm.WithEnvLookup(envLookup))
		if err != nil {
			t.Fatalf("NewSemanticClient: %v", err)
		}

		if _, _, err := client.DeriveEpisodeSummary(ctx, wireInput, nil); !errors.Is(err, llm.ErrSchema) {
			t.Fatalf("max_tokens truncation must return ErrSchema, got %v", err)
		}
		if _, _, err := client.DeriveEpisodeSummary(ctx, wireInput, nil); !errors.Is(err, llm.ErrResponseOversize) {
			t.Fatalf(">512 KiB response must return ErrResponseOversize, got %v", err)
		}
		if _, _, err := client.DeriveEpisodeSummary(ctx, wireInput, nil); err == nil {
			t.Fatal("302 redirect must be rejected")
		} else if strings.Contains(err.Error(), apiKey) {
			t.Fatalf("redirect error leaked API key: %v", err)
		}
		if redirectTargetHit.Load() != 0 {
			t.Fatalf("302 redirect MUST NOT be followed (would leak API key), got %d hits", redirectTargetHit.Load())
		}
	})

	// 5. Lenient JSON normalization + ConstraintExpr LLM whitelist sanitization.
	t.Run("lenient_json_and_constraint_whitelist", func(t *testing.T) {
		raw := "```json\n" + `{
			"atoms": [{
				"atom_kind": "FACT",
				"value": {
					"subject": "sqlite_wal",
					"predicate": "checkpoint_mode",
					"text": "SQLite WAL uses TRUNCATE checkpoints during backup."
				},
				"applicability_expr": {"kind":"constraint","expr":{"op":"eq","field":"phase_kind","value":{"kind":"text","value":"implement"}}},
				"supporting_refs": ["obs:1"]
			}]
		}` + "\n```"
		parsed, err := llm.ParseAssetExtractionOutput(raw)
		if err != nil || len(parsed.Atoms) != 1 {
			t.Fatalf("ParseAssetExtractionOutput lenient markdown fence failed: parsed=%+v err=%v", parsed, err)
		}
		if parsed.Atoms[0].AtomKind != model.AtomKindFact {
			t.Fatalf("expected normalized AtomKindFact, got %s", parsed.Atoms[0].AtomKind)
		}

		// Non-whitelisted constraint field (e.g. arbitrary internal field) must be rejected/stripped by sanitizer.
		badExpr := model.ConstraintEq(model.ConstraintField("unwhitelisted_secret_field"), model.TextValue("admin"))
		if err := badExpr.Validate(); err == nil {
			t.Fatalf("unwhitelisted ConstraintField must fail Validate()")
		}
	})
}

func TestSynthesisSeparableCandidateFailureAndExtractReconcileGuards(t *testing.T) {
	h := newPSHarness(t)
	ctx := context.Background()
	t0 := h.clk.NowUS() - int64(2*time.Hour/time.Microsecond)
	repoScope := model.Scope{Kind: model.ScopeRepository, RepositoryID: h.repoID}

	// === PART 1: synthesis.ExecuteJob separable candidate failure ===
	// Seed a closed episode with substantive Codex-formatted user + assistant observations so CollectEpisode extracts them.
	userLine, _ := json.Marshal(map[string]any{
		"type": "response_item",
		"payload": map[string]any{
			"type": "message",
			"role": "user",
			"content": []map[string]any{
				{"type": "input_text", "text": "Please fix the backoff jitter in internal/scheduler/backoff.go so retries cap at 300s and verify with go test."},
			},
		},
	})
	asstLine, _ := json.Marshal(map[string]any{
		"type": "response_item",
		"payload": map[string]any{
			"type": "message",
			"role": "assistant",
			"content": []map[string]any{
				{"type": "output_text", "text": "Edited internal/scheduler/backoff.go to cap retry jitter at 300s and ran go test ./internal/scheduler PASS (12/12)."},
			},
		},
	})
	obsUser := h.seedObservation(h.repoID, "sess-synth", string(userLine), t0, model.SourceRoleUser, model.ContentTrustObserved, "")
	obsTool := h.seedObservation(h.repoID, "sess-synth", string(asstLine), t0+1000, model.SourceRoleTool, model.ContentTrustObserved, "")

	taskID := model.NewTaskID()
	wsID := model.NewWorkstreamID()
	epID := model.NewWorkEpisodeID()
	epRev := model.NewRevisionID()
	rid := h.repoID.String()

	ep := model.WorkEpisode{
		EpisodeID:            epID,
		RevisionID:           epRev,
		RevisionGeneration:   1,
		TaskID:               taskID,
		WorkstreamID:         wsID,
		RepositoryInstanceID: &h.repoID,
		PhaseContract: model.PhaseContract{
			LocalGoal:               "cap retry backoff jitter",
			PhaseKind:               model.PhaseImplement,
			PhaseLabel:              "backoff-fix",
			PrimaryTargets:          codec.NonNilSlice[string]{"internal/scheduler/backoff.go"},
			EntryConditions:         codec.NonNilSlice[string]{"open"},
			AcceptanceBoundary:      "tests pass",
			ExpectedStateTransition: "fixed",
		},
		LifecycleStatus:       model.EpisodeClosed,
		BoundaryStatus:        model.BoundaryConfirmed,
		SourceWatermark:       2,
		SemanticWatermark:     0,
		ConfirmationWatermark: 2,
		PendingSemanticDelta: &model.PendingSemanticInterval{
			AfterWatermark:   0,
			ThroughWatermark: 2,
		},
		SourceObservationRefs: codec.NonNilSlice[model.SourceObservationID]{obsUser.ObsID, obsTool.ObsID},
		CaptureSummary:        model.DefaultCaptureSummary(),
	}
	epJSON, _ := json.Marshal(ep)
	if err := h.st.WithWriteTx(ctx, func(tx *store.Tx) error {
		return tx.UpsertWorkEpisode(store.WorkEpisode{
			RevisionID:        epRev.String(),
			EpisodeID:         epID.String(),
			IsCurrent:         true,
			TaskID:            taskID.String(),
			WorkstreamID:      wsID.String(),
			RepositoryID:      &rid,
			LifecycleStatus:   string(model.EpisodeClosed),
			BoundaryStatus:    string(model.BoundaryConfirmed),
			SourceWatermark:   2,
			SemanticWatermark: 0,
			OccurredAtUS:      t0 + 2000,
			IngestedAtUS:      t0 + 2000,
			PayloadJSON:       string(epJSON),
		})
	}); err != nil {
		t.Fatalf("seed synthesis episode: %v", err)
	}

	// LLM returns 1 VALID candidate + 1 INVALID placeholder candidate ("todo")!
	// Separable candidate failure: invalid candidate MUST be dropped while valid candidate + digest + episode watermark commit atomically!
	synthPayload := `{
		"key_insight": "Scheduler backoff caps exponential jitter at 300s",
		"approach": "Clamped backoff duration in internal/scheduler/backoff.go and ran go test",
		"outcome_score": 88,
		"has_exploration": true,
		"has_user_correction": false,
		"progress_delta": [],
		"decision_delta": [{"label": "max_jitter", "value": "300s cap", "evidence_indices": [0, 1]}],
		"failed_routes": [],
		"resolved_items": [],
		"open_loops": [],
		"outcome_delta": [{"label": "tests", "value": "go test PASS", "evidence_indices": [1]}],
		"omissions": [],
		"completeness": "complete",
		"atoms": [
			{
				"atom_kind": "fact",
				"value": {
					"subject": "scheduler_backoff",
					"predicate": "max_jitter",
					"text": "Scheduler retry backoff in internal/scheduler/backoff.go caps jitter at 300s."
				},
				"applicability_expr": {"kind": "always"},
				"evidence_indices": [0, 1]
			},
			{
				"atom_kind": "not_a_real_kind",
				"value": {
					"subject": "todo",
					"predicate": "placeholder",
					"text": "todo"
				},
				"applicability_expr": {"kind": "always"},
				"evidence_indices": [99]
			}
		]
	}`
	synthStub := testkit.NewProviderStub(t, testkit.OpenAIChatResponse(synthPayload, 200, 100, 0))
	cfg := config.DefaultConfig()
	cfg.Llm.Enabled = true
	cfg.Llm.Provider = "openai_compatible"
	cfg.Llm.BaseURL = mustBaseURL(t, synthStub.URL())
	cfg.Llm.Model = "gpt-synth"
	cfg.Llm.APIKeyEnv = "SYNTH_KEY"
	effCfg, err := config.NewEffectiveConfig(cfg)
	if err != nil {
		t.Fatalf("NewEffectiveConfig: %v", err)
	}

	synthClient, err := llm.NewSemanticClient(cfg.Llm, llm.WithEnvLookup(func(string) (string, bool) { return "sk-synth", true }))
	if err != nil {
		t.Fatalf("NewSemanticClient: %v", err)
	}

	synthBudget, err := synthesis.SynthesisBudget(cfg.Llm, 30*time.Second)
	if err != nil {
		t.Fatalf("SynthesisBudget: %v", err)
	}
	synthBudgetJSON, _ := json.Marshal(synthBudget)
	leaseUntil := h.clk.NowUS() + int64(5*time.Minute/time.Microsecond)
	synthJob := store.Job{
		JobID:             model.NewJobID().String(),
		Kind:              synthesis.JobKind,
		TargetRevision:    epRev.String(),
		TargetWatermark:   2,
		TargetGeneration:  1,
		IdempotencyKey:    "synth:" + epRev.String(),
		Priority:          2,
		AlgorithmRevision: synthesis.JobKind,
		ModelID:           strPtr(cfg.Llm.Model),
		ConfigHash:        effCfg.Hash(),
		BudgetJSON:        string(synthBudgetJSON),
		State:             "leased",
		Attempt:           1,
		LeaseUntilUS:      &leaseUntil,
		OccurredAtUS:      h.clk.NowUS(),
	}
	if err := h.st.WithWriteTx(ctx, func(tx *store.Tx) error { return tx.UpsertJob(synthJob) }); err != nil {
		t.Fatalf("seed synthJob: %v", err)
	}

	synthOut, err := synthesis.ExecuteJob(ctx, h.st, synthClient, h.quota, nil, cfg, synthJob, effCfg.Hash(), 30*time.Second, h.clk.NowUS(), nil)
	if err != nil {
		t.Fatalf("synthesis.ExecuteJob: %v", err)
	}
	if synthOut.Digest == nil {
		t.Fatalf("expected committed SemanticDigest even when 1 candidate was invalid, got %+v", synthOut)
	}

	// Verify digest committed with ONLY the 1 valid candidate (placeholder dropped) AND episode semantic watermark advanced!
	var gotDigest model.SemanticDigest
	var gotEpWM int64
	if err := h.st.WithReadTx(ctx, func(rx *store.ReadTx) error {
		stmtD, _, err := rx.Conn().Prepare(`SELECT payload_json FROM semantic_digests WHERE semantic_digest_id = ?`)
		if err != nil {
			return err
		}
		stmtD.BindText(1, synthOut.Digest.SemanticDigestID.String())
		if !stmtD.Step() {
			stmtD.Close()
			return store.ErrNotFound
		}
		dPayload := stmtD.ColumnText(0)
		stmtD.Close()
		if err := json.Unmarshal([]byte(dPayload), &gotDigest); err != nil {
			return err
		}
		stmt, _, err := rx.Conn().Prepare(`SELECT semantic_watermark FROM work_episodes WHERE episode_id = ? AND is_current = 1`)
		if err != nil {
			return err
		}
		defer stmt.Close()
		stmt.BindText(1, epID.String())
		if stmt.Step() {
			gotEpWM = stmt.ColumnInt64(0)
		}
		return nil
	}); err != nil {
		t.Fatalf("inspect synth commit: %v", err)
	}
	if len(gotDigest.Application.Candidates) != 1 {
		t.Fatalf("separable candidate failure must drop ONLY the invalid placeholder candidate and keep the valid one, got %d candidates", len(gotDigest.Application.Candidates))
	}
	if gotEpWM != 2 {
		t.Fatalf("episode semantic_watermark must advance to 2, got %d", gotEpWM)
	}

	// === PART 2: extract reconcile guards (episode_time_us < created_at_us hard block + AtomRefineStripsAllAnchors) ===
	newerTime := t0 + int64(time.Hour/time.Microsecond)
	olderTime := t0 - int64(time.Hour/time.Microsecond)

	activeAtom := h.seedActiveAtom(
		makeAtomDraft(
			model.AtomKindFact,
			model.EpistemicUnverified,
			repoScope,
			"retry policy",
			"delay limit",
			"internal/scheduler/backoff.go caps exponential retry delay at 300s using jitter_seed_v2.",
			[]model.SourceObservationID{obsTool.ObsID},
			[]string{obsTool.ObsID.String()},
		),
		model.AuthorityAgentInferred,
		newerTime,
	)

	// Guard A: episode_time_us (olderTime) < existing.CreatedAtUS (newerTime) MUST hard-block update AND deprecate!
	var cands []extract.CandidateEntry
	if err := h.st.WithReadTx(ctx, func(rx *store.ReadTx) error {
		var err error
		cands, err = extract.CollectRepoCandidates(rx, h.repoID)
		return err
	}); err != nil {
		t.Fatalf("CollectRepoCandidates: %v", err)
	}
	draftUpdate := extract.PreparedDraft{
		Draft: makeAtomDraft(
			model.AtomKindFact,
			model.EpistemicUnverified,
			repoScope,
			"retry policy",
			"delay limit",
			"internal/scheduler/backoff.go caps exponential retry delay at 600s using jitter_seed_v2.",
			[]model.SourceObservationID{obsUser.ObsID},
			[]string{obsUser.ObsID.String()},
		),
		SourceRefs: []string{obsUser.ObsID.String()},
	}

	ranked := extract.RankCandidates(draftUpdate, cands, nil)
	if len(ranked) == 0 {
		t.Fatal("expected activeAtom in ranked candidates")
	}

	// Try update from olderTime (< activeAtom.CreatedAtUS = newerTime) -> MUST be blocked!
	if err := h.st.WithWriteTx(ctx, func(tx *store.Tx) error {
		da, err := extract.LoadDeletionAdmission(tx, []string{obsUser.ObsID.String()})
		if err != nil {
			return err
		}
		emitter := extract.NewProposalEmitter(tx, da, h.clk.NowUS(), extract.Kind, []string{obsUser.ObsID.String()})
		res, err := extract.ApplyReconcilePlan(
			emitter, []extract.PreparedDraft{draftUpdate}, [][]extract.RankedCandidate{ranked},
			[]llm.AssetReconcileOp{{
				DraftIdx: 0,
				Action:   llm.ReconcileActionUpdate,
				TargetID: strPtr(activeAtom.AtomID.String()),
			}},
			false, olderTime,
		)
		if err != nil {
			return err
		}
		if res.AppliedCount != 0 {
			t.Fatalf("episode_time_us < created_at_us MUST hard-block update, applied=%d", res.AppliedCount)
		}
		// Also test deprecate from olderTime -> MUST be blocked!
		resDep, err := extract.ApplyReconcilePlan(
			emitter, []extract.PreparedDraft{draftUpdate}, [][]extract.RankedCandidate{ranked},
			[]llm.AssetReconcileOp{{
				DraftIdx: 0,
				Action:   llm.ReconcileActionDeprecate,
				TargetID: strPtr(activeAtom.AtomID.String()),
				Reason:   strPtr("stale"),
			}},
			false, olderTime,
		)
		if err != nil {
			return err
		}
		if resDep.AppliedCount != 0 {
			t.Fatalf("episode_time_us < created_at_us MUST hard-block deprecate, applied=%d", resDep.AppliedCount)
		}
		return nil
	}); err != nil {
		t.Fatalf("time-order reconcile guard: %v", err)
	}

	// Guard B: textguard.AtomRefineStripsAllAnchors blocks anchor-stripping update even when episodeTime > createdAt!
	strippedVal := model.AtomValue{
		Subject:   "retry policy",
		Predicate: "delay limit",
		Text:      "The system uses a bounded delay policy for retries.",
	}
	if !textguard.AtomRefineStripsAllAnchors(activeAtom.Value, strippedVal) {
		t.Fatal("expected AtomRefineStripsAllAnchors to detect stripped anchors (internal/scheduler/backoff.go, 300s, jitter_seed_v2)")
	}
	strippedDraft := draftUpdate
	strippedDraft.Draft.Value = strippedVal
	if err := h.st.WithWriteTx(ctx, func(tx *store.Tx) error {
		da, err := extract.LoadDeletionAdmission(tx, []string{obsUser.ObsID.String()})
		if err != nil {
			return err
		}
		emitter := extract.NewProposalEmitter(tx, da, h.clk.NowUS(), extract.Kind, []string{obsUser.ObsID.String()})
		res, err := extract.ApplyReconcilePlan(
			emitter, []extract.PreparedDraft{strippedDraft}, [][]extract.RankedCandidate{ranked},
			[]llm.AssetReconcileOp{{
				DraftIdx: 0,
				Action:   llm.ReconcileActionUpdate,
				TargetID: strPtr(activeAtom.AtomID.String()),
			}},
			false, newerTime+5000,
		)
		if err != nil {
			return err
		}
		if res.AppliedCount != 0 {
			t.Fatalf("AtomRefineStripsAllAnchors MUST block anchor-stripping update, applied=%d", res.AppliedCount)
		}
		return nil
	}); err != nil {
		t.Fatalf("anchor-strip reconcile guard: %v", err)
	}
}

func TestDecoupledDistillationSignalAndSurgicalProcedurePatches(t *testing.T) {
	h := newPSHarness(t)
	ctx := context.Background()
	t0 := h.clk.NowUS() - int64(2*time.Hour/time.Microsecond)
	repoScope := model.Scope{Kind: model.ScopeRepository, RepositoryID: h.repoID}

	// 1. Verify Commit 24281f95 decoupling: v2 single-hop digest with ZERO Atom candidates
	//    has DigestEligibleForAtomReconcile == false, YET DigestHasDistillationSignal == true!
	obs1 := h.seedObservation(h.repoID, "s-dist-1", "Ran docker_build_v3.sh --cache-from=registry to speed up CI", t0, model.SourceRoleTool, model.ContentTrustObserved, "")
	obs2 := h.seedObservation(h.repoID, "s-dist-2", "Verified docker_build_v3.sh with --platform=linux/amd64 and buildx_check.sh", t0+1000, model.SourceRoleTool, model.ContentTrustObserved, "")
	obs3 := h.seedObservation(h.repoID, "s-dist-3", "Added --provenance=false to docker_build_v3.sh after manifest error", t0+2000, model.SourceRoleTool, model.ContentTrustObserved, "")

	d1 := h.seedRichDigest(h.repoID, "docker-ci", "speed up docker build", "Use docker_build_v3.sh --cache-from=registry", "tested cache-from flag", []string{obs1.ObsID.String()}, nil, t0+3000, model.DigestStatusLLMEnriched, model.SingleHopSchemaVersion, true, false, 85)
	d2 := h.seedRichDigest(h.repoID, "docker-ci", "verify docker build", "Run buildx_check.sh with --platform=linux/amd64", "validated multi-arch", []string{obs2.ObsID.String()}, nil, t0+4000, model.DigestStatusLLMEnriched, model.SingleHopSchemaVersion, true, false, 90)
	d3 := h.seedRichDigest(h.repoID, "docker-ci", "fix docker manifest", "Pass --provenance=false to docker_build_v3.sh", "avoided OCI index error", []string{obs3.ObsID.String()}, nil, t0+5000, model.DigestStatusLLMEnriched, model.SingleHopSchemaVersion, false, true, 88)

	var ep1 model.WorkEpisode
	if err := h.st.WithReadTx(ctx, func(rx *store.ReadTx) error {
		stmt, _, err := rx.Conn().Prepare(`SELECT payload_json FROM work_episodes WHERE revision_id = ?`)
		if err != nil {
			return err
		}
		defer stmt.Close()
		stmt.BindText(1, d1.EpisodeRevisionID.String())
		stmt.Step()
		return json.Unmarshal([]byte(stmt.ColumnText(0)), &ep1)
	}); err != nil {
		t.Fatalf("load ep1: %v", err)
	}
	if extract.DigestEligibleForAtomReconcile(d1, ep1) {
		t.Fatal("v2 digest with 0 Atom candidates must have DigestEligibleForAtomReconcile == false")
	}
	if !extract.DigestHasDistillationSignal(d1, ep1) {
		t.Fatal("24281f95 invariant: v2 digest with 0 Atom candidates and HasExploration=true MUST still have DigestHasDistillationSignal == true")
	}

	// 2. Seed an existing active procedure and run distill.Service with surgical ProcedurePatchOps
	//    AND verify ProcedureRewriteCollapsesContent blocks a collapsed full rewrite!
	existingDraft := makeProcedureDraft(
		repoScope,
		"Docker CI Build Workflow",
		"Builds CI images using docker_build_v3.sh --cache-from=registry",
		[]string{"docker ci build"},
		[]string{"run docker_build_v3.sh --cache-from=registry", "run buildx_check.sh --platform=linux/amd64"},
		[]string{"image manifest verified"},
		[]string{obs1.ObsID.String()},
	)
	existingDraft.StageAlignment = nil
	existingProc := h.seedActiveProcedure(
		existingDraft,
		model.ProcedureActiveStable,
		t0+500,
	)

	// Verify collapse guard directly on a stripped rewrite of existingProc.
	collapsedDraft := makeProcedureDraft(
		repoScope,
		"Docker Build",
		"Build docker image.",
		[]string{"docker"},
		[]string{"build"},
		[]string{"ok"},
		[]string{obs1.ObsID.String()},
	)
	if !textguard.ProcedureRewriteCollapsesContent(existingProc.Draft, collapsedDraft) {
		t.Fatal("ProcedureRewriteCollapsesContent must block collapsed rewrite dropping stages and anchors")
	}

	// Run real distill.Service with surgical patch ops via local ProviderStub!
	distillJSON := `{
		"ops": [{
			"action": "update",
			"target_id": "` + existingProc.ProcedureID.String() + `",
			"patch_ops": [
				{"op": "append_stage", "stage": "pass --provenance=false to docker_build_v3.sh"},
				{"op": "append_pitfall", "pitfall": "Omitting --provenance=false breaks legacy OCI registries"}
			],
			"supporting_digests": ["` + d1.SemanticDigestID.String() + `", "` + d2.SemanticDigestID.String() + `", "` + d3.SemanticDigestID.String() + `"]
		}]
	}`
	distStub := testkit.NewProviderStub(t, testkit.OpenAIChatResponse(distillJSON, 300, 120, 0))
	cfg := config.DefaultConfig()
	cfg.Llm.Enabled = true
	cfg.Llm.Provider = "openai_compatible"
	cfg.Llm.BaseURL = mustBaseURL(t, distStub.URL())
	cfg.Llm.Model = "gpt-distill"
	cfg.Llm.APIKeyEnv = "DIST_KEY"
	effCfg, err := config.NewEffectiveConfig(cfg)
	if err != nil {
		t.Fatalf("NewEffectiveConfig: %v", err)
	}
	distClient, err := llm.NewSemanticClient(cfg.Llm, llm.WithEnvLookup(func(string) (string, bool) { return "sk-dist", true }))
	if err != nil {
		t.Fatalf("NewSemanticClient: %v", err)
	}

	distSvc := distill.NewService(h.st, distClient, nil, h.clk)
	planned, err := distSvc.PlanJobs(ctx, cfg, effCfg.Hash(), 30*time.Second, 4, h.clk.NowUS())
	if err != nil || len(planned) != 1 {
		t.Fatalf("distill.PlanJobs expected 1 job for 3 zero-candidate v2 digests, got %d err=%v", len(planned), err)
	}
	job := planned[0]
	job.State = "leased"
	leaseUntil := h.clk.NowUS() + int64(5*time.Minute/time.Microsecond)
	job.LeaseUntilUS = &leaseUntil
	if err := h.st.WithWriteTx(ctx, func(tx *store.Tx) error { return tx.UpsertJob(job) }); err != nil {
		t.Fatalf("UpsertJob(distill): %v", err)
	}

	out, err := distSvc.Execute(ctx, job, cfg, h.clk.NowUS(), nil)
	if err != nil {
		t.Fatalf("distill.Execute: %v", err)
	}
	if out.AppliedCount != 1 {
		t.Fatalf("expected 1 surgical procedure update proposal applied, got %+v", out)
	}

	// Verify the emitted Replace procedure proposal contains the appended stage and pitfall while preserving existing stages!
	var foundPatch bool
	if err := h.st.WithReadTx(ctx, func(rx *store.ReadTx) error {
		stmt, _, err := rx.Conn().Prepare(`SELECT payload_json FROM proposals WHERE is_current = 1 AND target_kind = 'procedure'`)
		if err != nil {
			return err
		}
		defer stmt.Close()
		for stmt.Step() {
			var p model.RevisionProposal
			if err := json.Unmarshal([]byte(stmt.ColumnText(0)), &p); err != nil {
				return err
			}
			if p.Payload.Procedure != nil && p.Payload.Procedure.Draft != nil {
				d := p.Payload.Procedure.Draft
				if len(d.Actions.Stages) == 3 &&
					d.Actions.Stages[2] == "pass --provenance=false to docker_build_v3.sh" &&
					len(d.Pitfalls) == 1 &&
					strings.Contains(d.Pitfalls[0], "--provenance=false") {
					foundPatch = true
				}
			}
		}
		return nil
	}); err != nil {
		t.Fatalf("inspect distilled proposal: %v", err)
	}
	if !foundPatch {
		t.Fatal("surgical ProcedurePatchOps (append_stage + add_pitfall) did not materialize on procedure proposal")
	}
}
