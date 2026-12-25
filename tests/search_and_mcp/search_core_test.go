//go:build linux

package search_and_mcp_test

import (
	"context"
	"encoding/json"
	"slices"
	"strings"
	"testing"
	"time"

	"evertrace/internal/codec"
	"evertrace/internal/config"
	"evertrace/internal/forgetting"
	"evertrace/internal/model"
	"evertrace/internal/search"
	"evertrace/internal/store"
	"evertrace/internal/testkit"
)

// TestExactIDTierPrecedenceExceedsCandidateBudget mirrors Rust search.rs:297
// (T-33 / Trap #8): an exact/stable ID hit MUST occupy slot 0 even when 4
// lexically earlier weak hits exceed a 3-slot candidate budget.
func TestExactIDTierPrecedenceExceedsCandidateBudget(t *testing.T) {
	h := newSearchHarness(t)
	ctx := context.Background()
	nowUS := h.clk.NowUS()

	weakText := "needle " + strings.Repeat("background ", 24)
	weakIDs := make([]string, 0, 4)
	for i := 0; i < 4; i++ {
		_, revID, _ := h.seedRepoAtom(
			h.repoA, "weak", "records", weakText,
			model.AtomKindFact, model.AuthorityUserExplicit,
			nowUS+int64(i), nil,
		)
		weakIDs = append(weakIDs, revID.String())
	}
	strongText := strings.Repeat("needle ", 18)
	_, strongRev, _ := h.seedRepoAtom(
		h.repoA, "strong", "records", strongText,
		model.AtomKindFact, model.AuthorityUserExplicit,
		nowUS+10, nil,
	)
	strongID := strongRev.String()

	// Ensure strongID sorts lexicographically after the earlier weak IDs (UUIDv7 monotonicity).
	if !(weakIDs[0] < strongID) {
		t.Fatalf("expected weakID %s < strongID %s", weakIDs[0], strongID)
	}

	facets := search.DefaultQueryFacetSet()
	facets.ExactIdentifiers = []string{strongID}
	facets.QuantityConstraints = []search.QuantityConstraint{
		{Kind: search.QuantityResultLimit, Limit: 3},
	}

	engine := search.NewProductionSearch()
	engine.Clock = h.clk

	var res *search.EngineResult
	if err := h.st.WithReadTx(ctx, func(rx *store.ReadTx) error {
		var err error
		res, err = engine.Search(ctx, rx, search.SearchContext{
			Anchor: search.QueryAnchor{
				Strength:     search.BindingExactClaim,
				RepositoryID: &h.repoA,
			},
			Intent:         search.IntentStageAssistance,
			RawQuery:       "needle",
			ProtectedQuery: "needle",
			QueryFacets:    facets,
			RepositoryID:   &h.repoA,
			Suppression:    search.CurrentSuppression(0, nil),
			Budget: search.RetrievalBudget{
				CandidatesRemaining: 3,
				TokensRemaining:     1200,
				LatencyUSRemaining:  1_000_000,
				HopsRemaining:       0,
			},
		})
		return err
	}); err != nil {
		t.Fatalf("ProductionSearch.Search: %v", err)
	}

	if len(res.Candidates) != 3 {
		t.Fatalf("expected full 3-slot candidate budget, got %d", len(res.Candidates))
	}
	if res.Completeness != search.CompletenessComplete {
		t.Fatalf("expected Complete, got %s", res.Completeness)
	}
	if res.Candidates[0].CandidateID != strongID {
		t.Fatalf("exact ID %s must win slot 0 before weaker matches consume budget, got %s", strongID, res.Candidates[0].CandidateID)
	}
}

// TestCJKAsymmetricFTS5PreLimitSuppressionAndExternalRefExclusion mirrors Rust
// search.rs:437 (T-17 / T-33 / Trap #8):
//   - CJK substring ("检索" in "中文记忆检索"), single-char CJK, underscore phrase ("foo_bar_baz")
//   - WorkArtifact.external_reference canary NEVER enters FTS5
//   - Pre-LIMIT deletion-first suppression leaves 0 omitted_refs leakage
//   - UnavailableSuppression() fails closed to CompletenessUnknown with 0 hits
func TestCJKAsymmetricFTS5PreLimitSuppressionAndExternalRefExclusion(t *testing.T) {
	h := newSearchHarness(t)
	ctx := context.Background()
	nowUS := h.clk.NowUS()

	_, zhRev, _ := h.seedRepoAtom(h.repoA, "zh", "records", "中文记忆检索 stable-19", model.AtomKindFact, model.AuthorityUserExplicit, nowUS+1, nil)
	_, symRev, _ := h.seedRepoAtom(h.repoA, "sym", "records", "symbol foo_bar_baz exact match", model.AtomKindFact, model.AuthorityUserExplicit, nowUS+2, nil)
	_, decoyRev, _ := h.seedRepoAtom(h.repoA, "decoy", "records", "unrelated foo and bar and baz words", model.AtomKindFact, model.AuthorityUserExplicit, nowUS+3, nil)

	// Seed a suppressed atom whose text matches "检索" + a live atom matching "检索", then query with LIMIT=1:
	// pre-LIMIT suppression MUST prevent the suppressed doc from stealing slot 0 OR leaking into omitted_refs!
	suppHash := "supp-hash-prelimit-cjk"
	_, suppRev, _ := h.seedRepoAtom(h.repoA, "suppressed", "records", "检索 检索 检索 suppressed-secret-doc", model.AtomKindFact, model.AuthorityUserExplicit, nowUS+4, &suppHash)

	// Record a WorkArtifact with an external_reference canary — MUST NEVER be indexed into FTS5!
	const secretCanary = "S19_SECRET_CANARY_external_reference"
	artID := model.NewWorkArtifactID()
	artRev := model.NewRevisionID()
	repoStr := h.repoA.String()
	artPayload, _ := json.Marshal(map[string]any{
		"work_artifact_id":   artID.String(),
		"revision_id":        artRev.String(),
		"logical_name":       "safe-metrics.json",
		"external_reference": secretCanary,
	})
	if err := h.st.WithWriteTx(ctx, func(tx *store.Tx) error {
		if err := tx.UpsertWorkArtifact(store.WorkArtifact{
			RevisionID:     artRev.String(),
			WorkArtifactID: artID.String(),
			IsCurrent:      true,
			PayloadStatus:  "metadata_only",
			RepositoryID:   &repoStr,
			CreatedAtUS:    nowUS + 5,
			PayloadJSON:    string(artPayload),
		}); err != nil {
			return err
		}
		stmt, _, err := tx.Conn().Prepare(`INSERT INTO suppression_hashes (ref_hash, target_kind, target_id) VALUES (?, 'atom', 'atom:supp')`)
		if err != nil {
			return err
		}
		defer stmt.Close()
		stmt.BindText(1, suppHash)
		stmt.Step()
		return stmt.Err()
	}); err != nil {
		t.Fatalf("seed artifact & suppression: %v", err)
	}

	if err := h.st.WithReadTx(ctx, func(rx *store.ReadTx) error {
		// 1. CJK bigram substring query ("检索") matches "中文记忆检索" and respects pre-LIMIT suppression.
		hits, err := rx.SearchFTS(store.FTSSearchRequest{
			Query:               "检索",
			RepositoryID:        repoStr,
			ExcludeSuppressedDB: true,
			Limit:               1,
		})
		if err != nil {
			return err
		}
		if len(hits) != 1 || hits[0].Doc.CandidateID == nil || *hits[0].Doc.CandidateID != zhRev.String() {
			t.Fatalf("pre-LIMIT suppression + CJK bigram failed: got %+v (want %s, never %s)", hits, zhRev, suppRev)
		}

		// 2. Single-character CJK query ("检") works via unigram indexing.
		uniHits, err := rx.SearchFTS(store.FTSSearchRequest{
			Query:               "检",
			RepositoryID:        repoStr,
			ExcludeSuppressedDB: true,
			Limit:               5,
		})
		if err != nil {
			return err
		}
		if len(uniHits) != 1 || uniHits[0].Doc.CandidateID == nil || *uniHits[0].Doc.CandidateID != zhRev.String() {
			t.Fatalf("single-char CJK query failed: got %+v", uniHits)
		}

		// 3. Underscore symbol "foo_bar_baz" grouped as exact phrase (excludes scattered "foo and bar and baz").
		symHits, err := rx.SearchFTS(store.FTSSearchRequest{
			Query:               "foo_bar_baz",
			RepositoryID:        repoStr,
			ExcludeSuppressedDB: true,
			Limit:               5,
		})
		if err != nil {
			return err
		}
		if len(symHits) != 1 || symHits[0].Doc.CandidateID == nil || *symHits[0].Doc.CandidateID != symRev.String() {
			t.Fatalf("underscore phrase grouping failed: got %+v (want %s, not decoy %s)", symHits, symRev, decoyRev)
		}

		// 4. WorkArtifact.external_reference canary MUST NEVER appear in FTS5!
		canaryHits, err := rx.SearchFTS(store.FTSSearchRequest{
			Query: secretCanary,
			Limit: 10,
		})
		if err != nil {
			return err
		}
		if len(canaryHits) != 0 {
			t.Fatalf("WorkArtifact.external_reference leaked into FTS5: %+v", canaryHits)
		}

		// 5. ProductionSearch: suppressed ref never leaks into OmittedRefs, and UnavailableSuppression fails closed.
		engine := search.NewProductionSearch()
		engine.Clock = h.clk
		f := search.DefaultQueryFacetSet()
		f.QuantityConstraints = []search.QuantityConstraint{{Kind: search.QuantityResultLimit, Limit: 1}}
		res, err := engine.Search(ctx, rx, search.SearchContext{
			Anchor:         search.QueryAnchor{Strength: search.BindingExactClaim, RepositoryID: &h.repoA},
			Intent:         search.IntentStageAssistance,
			RawQuery:       "检索",
			ProtectedQuery: "检索",
			QueryFacets:    f,
			RepositoryID:   &h.repoA,
			Suppression:    search.CurrentSuppression(1, map[string]struct{}{suppHash: {}}),
			Budget:         search.RetrievalBudget{CandidatesRemaining: 1, TokensRemaining: 1200, LatencyUSRemaining: 1_000_000},
		})
		if err != nil {
			return err
		}
		if len(res.Candidates) != 1 || res.Candidates[0].CandidateID != zhRev.String() {
			t.Fatalf("expected live CJK candidate %s, got %+v", zhRev, res.Candidates)
		}
		if _, leaked := res.OmittedRefs[suppRev.String()]; leaked {
			t.Fatalf("SECURITY VIOLATION: suppressed candidate %s leaked into OmittedRefs", suppRev)
		}

		// Fail-closed on SuppressionSnapshot::Unavailable.
		unavail, err := engine.Search(ctx, rx, search.SearchContext{
			Anchor:         search.QueryAnchor{Strength: search.BindingExactClaim, RepositoryID: &h.repoA},
			Intent:         search.IntentStageAssistance,
			RawQuery:       "检索",
			ProtectedQuery: "检索",
			QueryFacets:    f,
			RepositoryID:   &h.repoA,
			Suppression:    search.UnavailableSuppression(),
			Budget:         search.RetrievalBudget{CandidatesRemaining: 5, TokensRemaining: 1200, LatencyUSRemaining: 1_000_000},
		})
		if err != nil {
			return err
		}
		if unavail.Completeness != search.CompletenessUnknown || len(unavail.Candidates) != 0 {
			t.Fatalf("UnavailableSuppression must fail closed to Unknown/empty, got %+v", unavail)
		}
		return nil
	}); err != nil {
		t.Fatalf("FTS5 / suppression verification: %v", err)
	}
}

// TestZeroHitOnlyDormantFallbackAndStrongGetWake verifies T-32 / T-33:
//   - Active search excludes dormant memories when an active match exists.
//   - Zero-hit active search triggers OnlyDormant fallback (<=3 items + "dormant_fallback_results").
//   - Strong Get wakes a dormant memory back to active vitality.
func TestZeroHitOnlyDormantFallbackAndStrongGetWake(t *testing.T) {
	h := newSearchHarness(t)
	ctx := context.Background()
	nowUS := h.clk.NowUS()

	// Seed 4 dormant atoms on topic "legacy-dormant-topic" and 1 active atom on topic "active-topic".
	dormantAtoms := make([]model.AtomID, 0, 4)
	dormantRevs := make([]model.RevisionID, 0, 4)
	for i := 0; i < 4; i++ {
		aid, rid, _ := h.seedRepoAtom(
			h.repoA, "dormant", "records",
			"legacy-dormant-topic historical archive entry",
			model.AtomKindFact, model.AuthorityAgentInferred,
			nowUS+int64(i), nil,
		)
		dormantAtoms = append(dormantAtoms, aid)
		dormantRevs = append(dormantRevs, rid)
	}
	_, activeRev, _ := h.seedRepoAtom(
		h.repoA, "active", "records",
		"shared-overlap-term live active memory",
		model.AtomKindFact, model.AuthorityUserExplicit,
		nowUS+10, nil,
	)
	dormantOverlapID, _, _ := h.seedRepoAtom(
		h.repoA, "dormant-overlap", "records",
		"shared-overlap-term dormant archived memory",
		model.AtomKindFact, model.AuthorityAgentInferred,
		nowUS+11, nil,
	)

	// Mark the 4 topic atoms + overlap atom dormant in memory_vitality.
	if err := h.st.WithWriteTx(ctx, func(tx *store.Tx) error {
		dormantAt := nowUS
		reason := "idle_timeout"
		for _, aid := range append(dormantAtoms, dormantOverlapID) {
			if err := tx.UpsertMemoryVitality(store.MemoryVitality{
				ObjectKind:        "atom",
				ObjectID:          aid.String(),
				State:             "dormant",
				LastStrongUseAtUS: nowUS - int64(20*24*time.Hour/time.Microsecond),
				DormantAtUS:       &dormantAt,
				DormantReason:     &reason,
				FadeMultiplierBPS: 5000,
				UpdatedAtUS:       nowUS,
			}); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		t.Fatalf("seed dormant vitality: %v", err)
	}
	if err := h.forg.Sync(ctx); err != nil {
		t.Fatalf("forgetting.Sync: %v", err)
	}

	cfg := config.DefaultConfig()
	svc := &search.Service{
		Store:            h.st,
		Config:           &cfg,
		DeviceKey:        h.key,
		Vitality:         &testVitalityAdapter{eng: h.forg},
		VitalityRecorder: &testVitalityAdapter{eng: h.forg},
		Authorizer:       &search.DefaultReadAuthorizer{Authority: h.auth},
		Clock:            h.clk,
	}

	// 1. Active hit suppresses dormant fallback (dormantOverlapID excluded).
	activeRes, err := svc.Search(ctx, search.SearchRequest{
		RequestID: model.NewRequestID().String(),
		Workspace: h.repoA.String(),
		Input:     "shared-overlap-term",
		Anchor:    search.QueryAnchor{Strength: search.BindingExactClaim, RepositoryID: &h.repoA},
	})
	if err != nil {
		t.Fatalf("active search: %v", err)
	}
	if len(activeRes.Items) != 1 || activeRes.Items[0].ObjectRevisionRef != activeRev.String() {
		t.Fatalf("active hit must exclude dormant overlap, got %+v", activeRes.Items)
	}
	if slices.Contains(activeRes.Warnings, "dormant_fallback_results") {
		t.Fatalf("active hit must not trigger dormant fallback warning: %v", activeRes.Warnings)
	}

	// 2. Zero active hits triggers OnlyDormant fallback capped at 3 items + warning.
	dormantRes, err := svc.Search(ctx, search.SearchRequest{
		RequestID: model.NewRequestID().String(),
		Workspace: h.repoA.String(),
		Input:     "legacy-dormant-topic",
		Anchor:    search.QueryAnchor{Strength: search.BindingExactClaim, RepositoryID: &h.repoA},
	})
	if err != nil {
		t.Fatalf("dormant fallback search: %v", err)
	}
	if len(dormantRes.Items) != search.DormantFallbackMaxItems {
		t.Fatalf("OnlyDormant fallback must cap at %d items (seeded 4), got %d", search.DormantFallbackMaxItems, len(dormantRes.Items))
	}
	if !slices.Contains(dormantRes.Warnings, "dormant_fallback_results") {
		t.Fatalf("expected dormant_fallback_results warning, got %v", dormantRes.Warnings)
	}
	for _, it := range dormantRes.Items {
		if it.Applicability != "dormant_fallback" {
			t.Fatalf("expected applicability=dormant_fallback, got %q", it.Applicability)
		}
	}

	// 3. Strong Get on dormant atom wakes it to active vitality!
	getRes, err := svc.Get(ctx, search.GetRequest{
		RequestID: model.NewRequestID().String(),
		Workspace: h.repoA.String(),
		Input:     dormantRevs[0].String(),
		Anchor:    search.QueryAnchor{Strength: search.BindingExactClaim, RepositoryID: &h.repoA},
	})
	if err != nil || getRes.Status != search.StatusOk {
		t.Fatalf("Get dormant atom failed: res=%+v err=%v", getRes, err)
	}
	if err := h.st.WithReadTx(ctx, func(rx *store.ReadTx) error {
		v, err := rx.GetMemoryVitality("atom", dormantAtoms[0].String())
		if err != nil {
			return err
		}
		if v.State != "active" {
			t.Fatalf("strong Get must wake dormant atom to active, got state=%q", v.State)
		}
		return nil
	}); err != nil {
		t.Fatalf("check woken vitality: %v", err)
	}
}

// TestHistoryFileCodeEvolutionChain verifies `history:<file>` via Get vs Search:
//   - Get("history:lock.rs") returns chronological successful edits, filters out failed edits,
//     redacts raw secret canaries, and honors suppression/repo authorization.
//   - Search("history:lock.rs") rejects with InvalidInput ("use_get_for_history").
func TestHistoryFileCodeEvolutionChain(t *testing.T) {
	h := newSearchHarness(t)
	ctx := context.Background()
	nowUS := h.clk.NowUS()

	secretCanary := "HIST_CANARY_TOKEN_999888777"
	scanner := testkit.NewCanaryScanner(secretCanary)

	obs1, _ := h.seedEvidenceSurface(&h.repoA, &h.wtA, "edit-1", 1,
		"edit_file internal/store/lock.rs: add mutex guard (api_key="+secretCanary+")", nowUS+10, nil)
	_, _ = h.seedEvidenceSurface(&h.repoA, &h.wtA, "edit-fail", 2,
		"apply_patch internal/store/lock.rs: patch failed exit code 1", nowUS+20, nil)
	obs3, _ := h.seedEvidenceSurface(&h.repoA, &h.wtA, "edit-3", 3,
		"*** Update File: internal/store/lock.rs\n+++ b/internal/store/lock.rs\n+canonical lock ordering", nowUS+30, nil)
	// Unauthorized edit in repoB must not appear in repoA history.
	_, _ = h.seedEvidenceSurface(&h.repoB, &h.wtB, "edit-other-repo", 4,
		"write_file internal/store/lock.rs: OTHER_REPO_EDIT", nowUS+40, nil)

	cfg := config.DefaultConfig()
	svc := &search.Service{
		Store:      h.st,
		Config:     &cfg,
		DeviceKey:  h.key,
		Authorizer: &search.DefaultReadAuthorizer{Authority: h.auth},
		Clock:      h.clk,
	}

	// 1. Search rejects history:<file> and directs caller to Get.
	sRes, err := svc.Search(ctx, search.SearchRequest{
		RequestID: model.NewRequestID().String(),
		Workspace: h.repoA.String(),
		Input:     "history:lock.rs",
		Anchor:    search.QueryAnchor{Strength: search.BindingExactClaim, RepositoryID: &h.repoA},
	})
	if err != nil {
		t.Fatalf("Search(history:): %v", err)
	}
	if sRes.Status != search.StatusInvalidInput || !slices.Contains(sRes.Warnings, "use_get_for_history") {
		t.Fatalf("expected InvalidInput(use_get_for_history), got %+v", sRes)
	}

	// 2. Get("history:lock.rs") returns exactly the 2 successful chronological edits for repoA, redacted.
	gRes, err := svc.Get(ctx, search.GetRequest{
		RequestID: model.NewRequestID().String(),
		Workspace: h.repoA.String(),
		Input:     "history:lock.rs",
		Anchor:    search.QueryAnchor{Strength: search.BindingExactClaim, RepositoryID: &h.repoA},
	})
	if err != nil {
		t.Fatalf("Get(history:lock.rs): %v", err)
	}
	if gRes.Status != search.StatusOk || len(gRes.Items) != 1 || gRes.Items[0].Kind != "code_evolution_chain" {
		t.Fatalf("expected Ok code_evolution_chain, got %+v", gRes)
	}
	scanner.AssertNoLeaksInStrings(t, map[string]string{"history_text": gRes.Items[0].Text})

	var chain struct {
		FileQuery string                     `json:"file_query"`
		StepCount int                        `json:"step_count"`
		Steps     []search.CodeEvolutionStep `json:"steps"`
	}
	if err := json.Unmarshal([]byte(gRes.Items[0].Text), &chain); err != nil {
		t.Fatalf("unmarshal code_evolution_chain: %v", err)
	}
	if chain.StepCount != 2 || len(chain.Steps) != 2 {
		t.Fatalf("expected 2 successful repoA edit steps (excluding failed patch & repoB), got %+v", chain)
	}
	if chain.Steps[0].ObsRef != obs1.String() || chain.Steps[1].ObsRef != obs3.String() {
		t.Fatalf("steps not in chronological order: got [%s, %s], want [%s, %s]",
			chain.Steps[0].ObsRef, chain.Steps[1].ObsRef, obs1, obs3)
	}
	if strings.Contains(gRes.Items[0].Text, "OTHER_REPO_EDIT") || strings.Contains(gRes.Items[0].Text, "patch failed") {
		t.Fatalf("failed edit or other-repo edit leaked into history chain: %s", gRes.Items[0].Text)
	}
}

// TestSearchBudgetDeadlineExhaustionIsVisibleAndIrreversible mirrors Rust search.rs:1022.
func TestSearchBudgetDeadlineExhaustionIsVisibleAndIrreversible(t *testing.T) {
	h := newSearchHarness(t)
	ctx := context.Background()
	nowUS := h.clk.NowUS()
	_, _, _ = h.seedRepoAtom(h.repoA, "budget", "records", "deadline budget test content", model.AtomKindFact, model.AuthorityUserExplicit, nowUS, nil)

	// Zero LatencyUSRemaining makes deadline exhaustion immediately visible & irreversible in EngineResult.
	engine := search.NewProductionSearch()
	engine.Clock = h.clk
	var res *search.EngineResult
	if err := h.st.WithReadTx(ctx, func(rx *store.ReadTx) error {
		var err error
		res, err = engine.Search(ctx, rx, search.SearchContext{
			Anchor:         search.QueryAnchor{Strength: search.BindingExactClaim, RepositoryID: &h.repoA},
			Intent:         search.IntentStageAssistance,
			RawQuery:       "deadline budget",
			ProtectedQuery: "deadline budget",
			QueryFacets:    search.DefaultQueryFacetSet(),
			RepositoryID:   &h.repoA,
			Suppression:    search.CurrentSuppression(0, nil),
			Budget: search.RetrievalBudget{
				CandidatesRemaining: 4,
				TokensRemaining:     1200,
				LatencyUSRemaining:  0,
				HopsRemaining:       1,
			},
		})
		return err
	}); err != nil {
		t.Fatalf("ProductionSearch zero latency: %v", err)
	}
	if res.Budget.LatencyUSRemaining != 0 {
		t.Fatalf("expected LatencyUSRemaining=0, got %d", res.Budget.LatencyUSRemaining)
	}
	if _, ok := res.DegradedReasons["search_deadline_exhausted"]; !ok {
		t.Fatalf("expected search_deadline_exhausted in DegradedReasons, got %v", res.DegradedReasons)
	}
	if res.Completeness == search.CompletenessComplete {
		t.Fatalf("deadline-exhausted search must never claim CompletenessComplete")
	}

	// Also verify Token budget consumption fails irreversibly when exceeded.
	b := search.RetrievalBudget{TokensRemaining: 2}
	if err := b.ConsumeCandidateText(400); err == nil {
		t.Fatalf("expected ErrDeadlineExhausted when candidate text exceeds token budget")
	}
}

type testVitalityAdapter struct {
	eng *forgetting.Engine
}

func (a *testVitalityAdapter) OverlaySnapshot() search.VitalityOverlaySnapshot {
	snap := a.eng.OverlaySnapshot()
	return search.VitalityOverlaySnapshot{
		DormantIDs: snap.DormantIDs,
		FadeBps:    snap.FadeBps,
	}
}

func (a *testVitalityAdapter) RecordWeakHits(ctx context.Context, objectKind string, objectIDs []string, nowUS int64) error {
	return a.eng.RecordWeakHits(ctx, objectKind, objectIDs, nowUS)
}

func (a *testVitalityAdapter) RecordStrongUse(ctx context.Context, objectKind, objectID string, incrementCount bool, nowUS int64) error {
	return a.eng.RecordStrongUse(ctx, objectKind, objectID, incrementCount, nowUS)
}

var _ codec.Opt[string]
