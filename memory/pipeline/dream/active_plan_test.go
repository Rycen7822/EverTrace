package dream

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"evertrace/app/governance"
	"evertrace/core/config"
	"evertrace/core/model"
	"evertrace/memory/llm"
	"evertrace/storage/store"
)

func TestStage2_TimeMonotonicity_ReplaceDeprecate_AndFailClosedDigests(t *testing.T) {
	h := newDreamHarness(t)
	tBase, rs := h.clk.NowUS()-int64(2*time.Hour/time.Microsecond), h.repoScope()

	obsOld := h.seedObservation(h.repoID, "s-old", "Old redis port 6379 config in redis.go",
		tBase-500_000, model.SourceRoleTool, model.ContentTrustObserved, "")
	obsNew := h.seedObservation(h.repoID, "s-new", "Updated redis port 6380 config in redis.go after migration",
		tBase+500_000, model.SourceRoleTool, model.ContentTrustObserved, "")
	dOld := h.seedDigest(h.repoID, "Redis port 6379 legacy config in redis.go", "inspected redis.go",
		[]string{obsOld.ObsID.String()}, tBase-400_000, model.DigestStatusLLMEnriched)
	h.seedDigest(h.repoID, "Redis port migrated to 6380 in redis.go", "updated redis.go",
		[]string{obsNew.ObsID.String()}, tBase+600_000, model.DigestStatusLLMEnriched)

	atomReplace := h.seedActiveAtom(makeAtomDraft(model.AtomKindClaim, model.EpistemicUnverified, rs,
		"redis_client", "port", "Redis client connects to port 6379 in redis.go.",
		[]model.SourceObservationID{obsOld.ObsID}, []string{obsOld.ObsID.String()}), model.AuthorityAgentInferred, tBase)
	atomDeprecate := h.seedActiveAtom(makeAtomDraft(model.AtomKindClaim, model.EpistemicUnverified, rs,
		"redis_client", "legacy_mode", "Redis client uses legacy RESP2 protocol in redis.go.",
		[]model.SourceObservationID{obsOld.ObsID}, []string{obsOld.ObsID.String()}), model.AuthorityAgentInferred, tBase)

	h.client.onActive = func(_ context.Context, _ llm.DeepDreamActiveInput, _ llm.AdmissionFunc) (
		llm.DeepDreamActiveOutput, llm.Usage, error,
	) {
		return llm.DeepDreamActiveOutput{Ops: []llm.DeepDreamActiveOp{
			{
				Action: llm.DreamActiveReplace, TargetID: atomReplace.AtomID.String(),
				SupportingDigests: []string{dOld.SemanticDigestID.String()},
				RefinedAtom:       refinedAtom(model.AtomKindClaim, "redis_client", "port", "Redis client connects to port 6380 in redis.go."),
			},
			{
				Action: llm.DreamActiveDeprecate, TargetID: atomDeprecate.AtomID.String(),
				SupportingDigests: []string{model.NewSemanticDigestID().String()}, Reason: strRef("legacy mode removed"),
			},
		}}, llm.Usage{InputTokens: 200, OutputTokens: 80, Calls: 1}, nil
	}
	if out1, err := h.svc.Execute(context.Background(), h.makeManualLeasedJob(h.repoID), h.cfg); err != nil ||
		out1.Applied != 0 || len(h.allCurrentProposals()) != 0 {
		t.Fatalf("stale/unresolvable citations MUST emit 0 proposals: out=%+v props=%d err=%v", out1, len(h.allCurrentProposals()), err)
	}

	h.clk.Advance(time.Minute)
	obsNew2 := h.seedObservation(h.repoID, "s-new2", "Redis client switched to RESP3 and port 6380 in redis.go",
		h.clk.NowUS()-1000, model.SourceRoleTool, model.ContentTrustObserved, "")
	dNew2 := h.seedDigest(h.repoID, "Redis client port 6380 and RESP3 in redis.go", "verified redis.go",
		[]string{obsNew2.ObsID.String()}, h.clk.NowUS()-500, model.DigestStatusLLMEnriched)
	h.client.onActive = func(_ context.Context, _ llm.DeepDreamActiveInput, _ llm.AdmissionFunc) (
		llm.DeepDreamActiveOutput, llm.Usage, error,
	) {
		return llm.DeepDreamActiveOutput{Ops: []llm.DeepDreamActiveOp{
			{
				Action: llm.DreamActiveReplace, TargetID: atomReplace.AtomID.String(),
				SupportingDigests: []string{dNew2.SemanticDigestID.String()},
				RefinedAtom:       refinedAtom(model.AtomKindClaim, "redis_client", "port", "Redis client connects to port 6380 in redis.go."),
			},
			{
				Action: llm.DreamActiveDeprecate, TargetID: atomDeprecate.AtomID.String(),
				SupportingDigests: []string{dNew2.SemanticDigestID.String()}, Reason: strRef("switched to RESP3 in redis.go"),
			},
		}}, llm.Usage{InputTokens: 200, OutputTokens: 80, Calls: 1}, nil
	}

	out2, err := h.svc.Execute(context.Background(), h.makeManualLeasedJob(h.repoID), h.cfg)
	if err != nil || out2.Applied != 2 {
		t.Fatalf("expected 2 Stage 2 proposals applied with newer evidence, got out=%+v err=%v", out2, err)
	}
	props := h.allCurrentProposals()
	if len(props) != 2 {
		t.Fatalf("expected 2 emitted proposals in DB, got %d", len(props))
	}
	for _, p := range props {
		if p.Eligibility != model.EligibilityManualRequired || p.Status != model.ProposalStatusPending ||
			(p.Operation != model.ProposalOpReplace && p.Operation != model.ProposalOpDeprecate) {
			t.Fatalf("unexpected Stage 2 emitted proposal: %+v", p)
		}
	}
}

func TestStage2_ActiveMerge_LossyNoNegativePairPollution_AndDormantSkip(t *testing.T) {
	bridge := &fakeForgettingBridge{dormant: make(map[string]struct{})}
	h := newDreamHarness(t, func(o *Options) { o.Forgetting = bridge })
	t0, rs := h.clk.NowUS()-int64(time.Hour/time.Microsecond), h.repoScope()

	obs1 := h.seedObservation(h.repoID, "s1", "Rate limiter sets burst 120 and refill 30 in limiter.go",
		t0, model.SourceRoleTool, model.ContentTrustObserved, "")
	a1 := h.seedActiveAtom(makeAtomDraft(model.AtomKindClaim, model.EpistemicUnverified, rs, "rate_limiter", "burst",
		"Rate limiter configures burst limit 120 requests in limiter.go.",
		[]model.SourceObservationID{obs1.ObsID}, []string{obs1.ObsID.String()}), model.AuthorityAgentInferred, t0+100)
	a2 := h.seedActiveAtom(makeAtomDraft(model.AtomKindClaim, model.EpistemicUnverified, rs, "rate_limiter", "refill",
		"Rate limiter configures refill rate 30 requests per second in limiter.go.",
		[]model.SourceObservationID{obs1.ObsID}, []string{obs1.ObsID.String()}), model.AuthorityAgentInferred, t0+200)
	aDormant := h.seedActiveAtom(makeAtomDraft(model.AtomKindClaim, model.EpistemicUnverified, rs, "rate_limiter", "dormant",
		"Rate limiter dormant item 99 in limiter.go.",
		[]model.SourceObservationID{obs1.ObsID}, []string{obs1.ObsID.String()}), model.AuthorityAgentInferred, t0+250)
	bridge.dormant[aDormant.AtomID.String()] = struct{}{}

	h.client.onActive = func(_ context.Context, in llm.DeepDreamActiveInput, _ llm.AdmissionFunc) (
		llm.DeepDreamActiveOutput, llm.Usage, error,
	) {
		for _, item := range in.Items {
			if item.ID == aDormant.AtomID.String() {
				t.Errorf("dormant atom %s must be skipped in Stage 2!", aDormant.AtomID)
			}
		}
		return llm.DeepDreamActiveOutput{Ops: []llm.DeepDreamActiveOp{{
			Action: llm.DreamActiveMerge, TargetID: a1.AtomID.String(), MergeTargetIDs: []string{a2.AtomID.String()},
			RefinedAtom: refinedAtom(model.AtomKindClaim, "rate_limiter", "limits", "Rate limiter controls request traffic."),
		}}}, llm.Usage{InputTokens: 180, OutputTokens: 60, Calls: 1}, nil
	}
	if out1, err := h.svc.Execute(context.Background(), h.makeManualLeasedJob(h.repoID), h.cfg); err != nil ||
		out1.Applied != 0 || h.countNegativePairs() != 0 || bridge.commitCalls != 1 {
		t.Fatalf("lossy Stage 2 merge mismatch: out=%+v pairs=%d bridgeCalls=%d err=%v", out1, h.countNegativePairs(), bridge.commitCalls, err)
	}

	h.clk.Advance(time.Minute)
	obs2 := h.seedObservation(h.repoID, "s2", "Unrelated subsystem log entry", h.clk.NowUS()-500, model.SourceRoleTool, model.ContentTrustObserved, "")
	h.seedDigest(h.repoID, "Unrelated logging update", "checked logs", []string{obs2.ObsID.String()}, h.clk.NowUS()-200, model.DigestStatusLLMEnriched)
	h.client.onActive = func(_ context.Context, _ llm.DeepDreamActiveInput, _ llm.AdmissionFunc) (
		llm.DeepDreamActiveOutput, llm.Usage, error,
	) {
		return llm.DeepDreamActiveOutput{Ops: []llm.DeepDreamActiveOp{{Action: llm.DreamActiveNoOp, TargetID: a1.AtomID.String()}}},
			llm.Usage{InputTokens: 150, OutputTokens: 30, Calls: 1}, nil
	}
	if out2, err := h.svc.Execute(context.Background(), h.makeManualLeasedJob(h.repoID), h.cfg); err != nil ||
		len(out2.NegativePairs) != 1 || h.countNegativePairs() != 1 {
		t.Fatalf("expected 1 active_atom negative pair: out=%+v db=%d err=%v", out2, h.countNegativePairs(), err)
	}

	h.clk.Advance(time.Minute)
	obs3 := h.seedObservation(h.repoID, "s3", "Another unrelated subsystem note",
		h.clk.NowUS()-500, model.SourceRoleTool, model.ContentTrustObserved, "")
	h.seedDigest(h.repoID, "Another unrelated note", "checked notes", []string{obs3.ObsID.String()}, h.clk.NowUS()-200, model.DigestStatusLLMEnriched)
	callsBeforeRun3 := h.client.ActiveCount()
	if out3, err := h.svc.Execute(context.Background(), h.makeManualLeasedJob(h.repoID), h.cfg); err != nil ||
		out3.Stage2Clusters != 0 || h.client.ActiveCount() != callsBeforeRun3 {
		t.Fatalf("negative pair must suppress re-clustering: out=%+v calls=%d (was %d) err=%v",
			out3, h.client.ActiveCount(), callsBeforeRun3, err)
	}

	h.clk.Advance(time.Minute)
	a2Next, parent := a2, a2.RevisionID
	a2Next.ParentRevisionID, a2Next.RevisionID = &parent, model.NewRevisionID()
	a2Next.Value.Text = "Rate limiter configures refill rate 40 requests per second in limiter.go."
	row, err := store.AtomRowFromModel(a2Next, true, h.clk.NowUS())
	if err != nil {
		t.Fatalf("AtomRowFromModel: %v", err)
	}
	if err := h.st.WithWriteTx(context.Background(), func(tx *store.Tx) error { return tx.UpsertAtom(row) }); err != nil {
		t.Fatalf("update a2 revision: %v", err)
	}
	if out4, err := h.svc.Execute(context.Background(), h.makeManualLeasedJob(h.repoID), h.cfg); err != nil ||
		out4.Stage2Clusters != 1 || h.client.ActiveCount() != callsBeforeRun3+1 {
		t.Fatalf("revision change must invalidate negative pair: out=%+v calls=%d err=%v", out4, h.client.ActiveCount(), err)
	}

	hNoBridge := newDreamHarness(t)
	obsX := hNoBridge.seedObservation(hNoBridge.repoID, "sx", "SQLite dormancy check", t0, model.SourceRoleTool, model.ContentTrustObserved, "")
	dAtom1 := hNoBridge.seedActiveAtom(makeAtomDraft(model.AtomKindClaim, model.EpistemicUnverified, hNoBridge.repoScope(),
		"cache", "size_a", "Cache size A is 100 in cache.go.", []model.SourceObservationID{obsX.ObsID}, []string{obsX.ObsID.String()}),
		model.AuthorityAgentInferred, t0+10)
	hNoBridge.seedActiveAtom(makeAtomDraft(model.AtomKindClaim, model.EpistemicUnverified, hNoBridge.repoScope(),
		"cache", "size_b", "Cache size B is 200 in cache.go.", []model.SourceObservationID{obsX.ObsID}, []string{obsX.ObsID.String()}),
		model.AuthorityAgentInferred, t0+20)
	if err := hNoBridge.st.WithWriteTx(context.Background(), func(tx *store.Tx) error {
		return tx.UpsertMemoryVitality(store.MemoryVitality{
			ObjectKind: "atom", ObjectID: dAtom1.AtomID.String(), State: "dormant",
			LastStrongUseAtUS: t0, DormantAtUS: &t0, FadeMultiplierBPS: 10_000, UpdatedAtUS: t0,
		})
	}); err != nil {
		t.Fatalf("UpsertMemoryVitality: %v", err)
	}
	if outDorm, err := hNoBridge.svc.Execute(context.Background(), hNoBridge.makeManualLeasedJob(hNoBridge.repoID), hNoBridge.cfg); err != nil ||
		outDorm.Stage2Clusters != 0 {
		t.Fatalf("expected 0 Stage 2 clusters with dormant atom in memory_vitality, got out=%+v err=%v", outDorm, err)
	}
}

func TestNegativePairs_UnifiedSQLite_RevisionInvalidation_AndCap4096(t *testing.T) {
	h := newDreamHarness(t)
	baseTS := h.clk.NowUS()
	const totalToInsert = MaxNegativePairs + 9
	if err := h.st.WithWriteTx(context.Background(), func(tx *store.Tx) error {
		for i := 0; i < totalToInsert; i++ {
			if err := tx.UpsertNegativePair("active_atom", fmt.Sprintf("atom:a-%05d", i), "rev:1",
				fmt.Sprintf("atom:b-%05d", i), "rev:1", baseTS+int64(i)); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		t.Fatalf("insert %d negative pairs: %v", totalToInsert, err)
	}
	if got := h.countNegativePairs(); got != MaxNegativePairs {
		t.Fatalf("expected exact cap %d rows, got %d", MaxNegativePairs, got)
	}

	if err := h.st.WithReadTx(context.Background(), func(rx *store.ReadTx) error {
		checks := []struct {
			name, l, lr, r, rr string
			want               bool
		}{
			{"evicted_oldest", "atom:a-00000", "rev:1", "atom:b-00000", "rev:1", false},
			{"retained_at_cap", "atom:a-00009", "rev:1", "atom:b-00009", "rev:1", true},
			{"symmetric_newest", "atom:b-04104", "rev:1", "atom:a-04104", "rev:1", true},
			{"stale_revision", "atom:a-04104", "rev:2", "atom:b-04104", "rev:1", false},
		}
		for _, tc := range checks {
			got, err := rx.HasMatchingNegativePair("active_atom", tc.l, tc.lr, tc.r, tc.rr)
			if err != nil || got != tc.want {
				t.Errorf("%s: got=%v want=%v err=%v", tc.name, got, tc.want, err)
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}

	_ = filepath.WalkDir(h.dataDir, func(p string, d os.DirEntry, walkErr error) error {
		if walkErr == nil && !d.IsDir() && d.Name() == "vitality.sqlite" {
			t.Errorf("found forbidden sidecar file %s", p)
		}
		return nil
	})
}

func TestPlanScheduled_AndManualBypass_WithDailyQuotaEnforcement(t *testing.T) {
	h := newDreamHarness(t)
	t0, rs := h.clk.NowUS()-int64(time.Hour/time.Microsecond), h.repoScope()

	obs1 := h.seedObservation(h.repoID, "s1", "Quota check obs 1", t0, model.SourceRoleTool, model.ContentTrustObserved, "")
	h.seedAtomProposal(makeAtomDraft(model.AtomKindClaim, model.EpistemicUnverified, rs, "quota_mod", "rule_1",
		"Quota test proposal one in quota.go.", []model.SourceObservationID{obs1.ObsID}, []string{obs1.ObsID.String()}),
		model.ProposalCreatedByAgent, model.ProposalStatusPending, []string{obs1.ObsID.String()}, []string{obs1.ObsID.String()}, t0+1000)

	cfgOff := h.cfg
	cfgOff.Dreaming.IdleEnabled, cfgOff.Dreaming.DeepEnabled, cfgOff.Dreaming.DeepMinDelta = false, false, 10
	if d, ok := config.DurationFromSeconds(86400); ok {
		cfgOff.Dreaming.DeepInterval = d
	}
	if schedJobs, err := h.svc.PlanScheduled(context.Background(), cfgOff, h.cfgHash, h.clk.NowUS(), 4); err != nil || len(schedJobs) != 0 {
		t.Fatalf("PlanScheduled must return 0 when deep_enabled=false: got %d err=%v", len(schedJobs), err)
	}

	cfgNoLLM := cfgOff
	cfgNoLLM.Llm.Enabled = false
	if noLLMOut, err := h.svc.TriggerManual(context.Background(), &h.repoID, model.NewRequestID(), cfgNoLLM, h.cfgHash); err != nil ||
		noLLMOut.Status != TriggerLLMUnavailable {
		t.Fatalf("expected TriggerLLMUnavailable, got status=%s err=%v", noLLMOut.Status, err)
	}

	cfgOff.Llm.DailyCallBudget = 1
	manOut1, err := h.svc.TriggerManual(context.Background(), &h.repoID, model.NewRequestID(), cfgOff, h.cfgHash)
	if err != nil || manOut1.Status != TriggerQueued || len(manOut1.Jobs) != 1 || !IsManualJob(manOut1.Jobs[0]) {
		t.Fatalf("manual trigger should bypass idle/deep/interval/min_delta gates: status=%s jobs=%d err=%v",
			manOut1.Status, len(manOut1.Jobs), err)
	}
	if dupOut, err := h.svc.TriggerManual(context.Background(), &h.repoID, model.NewRequestID(), cfgOff, h.cfgHash); err != nil ||
		dupOut.Status != TriggerAlreadyActive || len(dupOut.Jobs) != 0 {
		t.Fatalf("expected TriggerAlreadyActive, got status=%s jobs=%d err=%v", dupOut.Status, len(dupOut.Jobs), err)
	}

	h.keepAllCleanup(false)
	out1, err := h.svc.Execute(context.Background(), h.leaseJob(manOut1.Jobs[0]), cfgOff)
	if err != nil || out1.Usage.Calls != 1 || h.client.CleanupCount() != 1 {
		t.Fatalf("1st manual Execute mismatch: out=%+v count=%d err=%v", out1, h.client.CleanupCount(), err)
	}

	h.clk.Advance(time.Minute)
	h.seedAtomProposal(makeAtomDraft(model.AtomKindClaim, model.EpistemicUnverified, rs, "quota_mod", "rule_2",
		"Quota test proposal two in quota.go.", []model.SourceObservationID{obs1.ObsID}, []string{obs1.ObsID.String()}),
		model.ProposalCreatedByAgent, model.ProposalStatusPending, []string{obs1.ObsID.String()}, []string{obs1.ObsID.String()}, h.clk.NowUS()-500)

	manOut2, err := h.svc.TriggerManual(context.Background(), &h.repoID, model.NewRequestID(), cfgOff, h.cfgHash)
	if err != nil || manOut2.Status != TriggerQueued || len(manOut2.Jobs) != 1 {
		t.Fatalf("2nd manual trigger failed: status=%s err=%v", manOut2.Status, err)
	}
	job2 := h.leaseJob(manOut2.Jobs[0])
	out2, err := h.svc.Execute(context.Background(), job2, cfgOff)
	wantMidnight := llm.NextUTCMidnightUS(h.clk.NowUS())
	if !errors.Is(err, ErrBudgetExhausted) || !out2.DeferredBudget || h.client.CleanupCount() != 1 ||
		out2.BackoffUntilUS == nil || *out2.BackoffUntilUS != wantMidnight {
		t.Fatalf("2nd manual budget enforcement mismatch: out=%+v err=%v calls=%d", out2, err, h.client.CleanupCount())
	}
	if err := h.st.WithReadTx(context.Background(), func(rx *store.ReadTx) error {
		parkedJob, err := rx.GetJob(job2.JobID)
		if err != nil || parkedJob.State != "queued" || parkedJob.LeaseUntilUS != nil ||
			parkedJob.BackoffUntilUS == nil || *parkedJob.BackoffUntilUS != wantMidnight {
			t.Fatalf("parked job2 unexpected state: %+v err=%v", parkedJob, err)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}

	otherModel, otherLease := "test-model-v1", h.clk.NowUS()+int64(5*time.Minute/time.Microsecond)
	if err := h.st.WithWriteTx(context.Background(), func(tx *store.Tx) error {
		return tx.UpsertJob(store.Job{
			JobID: model.NewJobID().String(), IdempotencyKey: "asset_extraction_v1:other-test",
			Kind: llm.JobKindAssetExtraction, TargetRevision: h.repoID.String(), TargetWatermark: 1, TargetGeneration: 1,
			AlgorithmRevision: llm.JobKindAssetExtraction, ModelID: &otherModel, Priority: 3, State: "leased", Attempt: 1,
			ConfigHash: h.cfgHash, BudgetJSON: `{"max_calls":1,"max_wall_time_ms":60000}`,
			LeaseUntilUS: &otherLease, OccurredAtUS: h.clk.NowUS(),
		})
	}); err != nil {
		t.Fatalf("insert other leased LLM job: %v", err)
	}
	job2.BackoffUntilUS = nil
	job2 = h.leaseJob(job2)
	if out2b, err := h.svc.Execute(context.Background(), job2, cfgOff); !errors.Is(err, ErrBudgetExhausted) || out2b.BackoffUntilUS != nil {
		t.Fatalf("MUST NOT write midnight backoff when another LLM job is leased: out=%+v err=%v", out2b, err)
	}

	h.cfg.Dreaming.DeepEnabled, h.cfg.Dreaming.DeepMinDelta = true, 1
	if d, ok := config.DurationFromSeconds(3600); ok {
		h.cfg.Dreaming.DeepInterval = d
	}
	if err := h.st.WithWriteTx(context.Background(), func(tx *store.Tx) error {
		j := job2
		j.State, j.LeaseUntilUS = "failed", nil
		return tx.UpsertJob(j)
	}); err != nil {
		t.Fatalf("clear job2: %v", err)
	}
	if schedCooling, err := h.svc.PlanScheduled(context.Background(), h.cfg, h.cfgHash, h.clk.NowUS(), 4); err != nil || len(schedCooling) != 0 {
		t.Fatalf("expected 0 scheduled jobs during cooldown, got %d err=%v", len(schedCooling), err)
	}
	h.clk.Advance(2 * time.Hour)
	if schedReady, err := h.svc.PlanScheduled(context.Background(), h.cfg, h.cfgHash, h.clk.NowUS(), 4); err != nil ||
		len(schedReady) != 1 || IsManualJob(schedReady[0]) {
		t.Fatalf("expected 1 scheduled job after cooldown, got %+v err=%v", schedReady, err)
	}
}

func TestExecute_MidFlightAdmissionAbort_AndLeaseExpiry(t *testing.T) {
	h := newDreamHarness(t)
	t0 := h.clk.NowUS() - int64(time.Hour/time.Microsecond)

	supHash := sha256Hex("midflight-revoked-obs")
	obs1 := h.seedObservation(h.repoID, "s-mf", "Mid-flight obs about retry policy", t0, model.SourceRoleTool, model.ContentTrustObserved, supHash)
	prop := h.seedAtomProposal(
		makeAtomDraft(model.AtomKindClaim, model.EpistemicUnverified, h.repoScope(), "midflight", "rule",
			"Mid-flight proposal text.", []model.SourceObservationID{obs1.ObsID}, []string{obs1.ObsID.String()}),
		model.ProposalCreatedByAgent, model.ProposalStatusPending, []string{obs1.ObsID.String()}, []string{obs1.ObsID.String()}, t0+1000,
	)
	h.client.onCleanup = func(_ context.Context, _ llm.DeepDreamCleanupInput, _ llm.AdmissionFunc) (
		llm.DeepDreamCleanupOutput, llm.Usage, error,
	) {
		h.seedSuppressionHash(supHash, "atom", "atom:midflight")
		return llm.DeepDreamCleanupOutput{Decisions: []llm.DeepDreamCleanupDecision{{
			ProposalID: prop.ProposalID.String(), Action: llm.DreamCleanupReject, Reason: strRef("rejected"),
		}}}, llm.Usage{InputTokens: 100, OutputTokens: 30, Calls: 1}, nil
	}
	if _, err := h.svc.Execute(context.Background(), h.makeManualLeasedJob(h.repoID), h.cfg); !errors.Is(err, ErrBaseConflict) ||
		h.currentProposal(prop.ProposalID).Status != model.ProposalStatusPending {
		t.Fatalf("mid-flight suppression must abort with ErrBaseConflict and leave proposal pending, err=%v", err)
	}

	h2 := newDreamHarness(t)
	obs2 := h2.seedObservation(h2.repoID, "s-exp", "Lease expiry obs text", t0, model.SourceRoleTool, model.ContentTrustObserved, "")
	prop2 := h2.seedAtomProposal(
		makeAtomDraft(model.AtomKindClaim, model.EpistemicUnverified, h2.repoScope(), "lease_exp", "rule",
			"Lease expiry test text.", []model.SourceObservationID{obs2.ObsID}, []string{obs2.ObsID.String()}),
		model.ProposalCreatedByAgent, model.ProposalStatusPending, []string{obs2.ObsID.String()}, []string{obs2.ObsID.String()}, t0+1000,
	)
	h2.client.onCleanup = func(_ context.Context, _ llm.DeepDreamCleanupInput, _ llm.AdmissionFunc) (
		llm.DeepDreamCleanupOutput, llm.Usage, error,
	) {
		h2.clk.Advance(10 * time.Minute)
		return llm.DeepDreamCleanupOutput{Decisions: []llm.DeepDreamCleanupDecision{{
			ProposalID: prop2.ProposalID.String(), Action: llm.DreamCleanupReject, Reason: strRef("rejected"),
		}}}, llm.Usage{InputTokens: 100, OutputTokens: 30, Calls: 1}, nil
	}
	if _, err := h2.svc.Execute(context.Background(), h2.makeManualLeasedJob(h2.repoID), h2.cfg); !errors.Is(err, ErrLeaseExpired) ||
		h2.currentProposal(prop2.ProposalID).Status != model.ProposalStatusPending {
		t.Fatalf("lease expiry must abort with ErrLeaseExpired and leave proposal pending, err=%v", err)
	}
}

func TestExecute_ConcurrentReadSafety_Race(t *testing.T) {
	h := newDreamHarness(t)
	t0 := h.clk.NowUS() - int64(time.Hour/time.Microsecond)

	obs1 := h.seedObservation(h.repoID, "s-race-1", "Concurrent race safety observation", t0, model.SourceRoleTool, model.ContentTrustObserved, "")
	d1 := h.seedDigest(h.repoID, "Race test digest", "checked concurrency", []string{obs1.ObsID.String()}, t0+1000, model.DigestStatusLLMEnriched)
	prop := h.seedAtomProposal(
		makeAtomDraft(model.AtomKindClaim, model.EpistemicUnverified, h.repoScope(), "race_mod", "safety",
			"Concurrent readers and AutoDream writer share evertrace.sqlite safely.",
			[]model.SourceObservationID{obs1.ObsID}, []string{d1.SemanticDigestID.String()}),
		model.ProposalCreatedByAgent, model.ProposalStatusPending, []string{d1.SemanticDigestID.String()}, []string{obs1.ObsID.String()}, t0+2000,
	)
	h.client.onCleanup = func(_ context.Context, _ llm.DeepDreamCleanupInput, _ llm.AdmissionFunc) (
		llm.DeepDreamCleanupOutput, llm.Usage, error,
	) {
		time.Sleep(15 * time.Millisecond)
		return llm.DeepDreamCleanupOutput{Decisions: []llm.DeepDreamCleanupDecision{{
			ProposalID: prop.ProposalID.String(), Action: llm.DreamCleanupKeep,
		}}}, llm.Usage{InputTokens: 100, OutputTokens: 30, Calls: 1}, nil
	}

	job := h.makeManualLeasedJob(h.repoID)
	var wg sync.WaitGroup
	errs := make(chan error, 8)
	wg.Add(1)
	go func() {
		defer wg.Done()
		if _, err := h.svc.Execute(context.Background(), job, h.cfg); err != nil {
			errs <- fmt.Errorf("Execute: %w", err)
		}
	}()
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 5; j++ {
				if _, err := h.svc.PlanScheduled(context.Background(), h.cfg, h.cfgHash, h.clk.NowUS(), 4); err != nil {
					errs <- fmt.Errorf("PlanScheduled: %w", err)
					return
				}
				if _, err := h.svc.PlanManual(context.Background(), &h.repoID, model.NewRequestID(), h.cfg, h.cfgHash); err != nil {
					errs <- fmt.Errorf("PlanManual: %w", err)
					return
				}
				if _, err := h.svc.IsCurrent(context.Background(), job); err != nil {
					errs <- fmt.Errorf("IsCurrent: %w", err)
					return
				}
				if _, _, _, err := h.svc.TargetRepositoryAndRefs(context.Background(), job); err != nil {
					errs <- fmt.Errorf("TargetRepositoryAndRefs: %w", err)
					return
				}
			}
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatal(err)
	}
}

func TestStage2_ActiveProcedureMerge_AndCollapseGuard(t *testing.T) {
	h := newDreamHarness(t)
	t0, rs := h.clk.NowUS()-int64(2*time.Hour/time.Microsecond), h.repoScope()

	obs1 := h.seedObservation(h.repoID, "s-pm-1", "Run database migration script migrate_v2.sh with --dry-run and --timeout=300",
		t0, model.SourceRoleTool, model.ContentTrustObserved, "")
	obs2 := h.seedObservation(h.repoID, "s-pm-2", "Verify schema version via sqlite3_check.sh after migrate_v2.sh",
		t0+1000, model.SourceRoleTool, model.ContentTrustObserved, "")
	procA := h.seedActiveProcedure(makeProcedureDraft(rs, "Database Migration Dry Run",
		"Runs migrate_v2.sh dry run with --timeout=300 before production rollout",
		[]string{"database migration dry run"}, []string{"run migrate_v2.sh --dry-run --timeout=300", "inspect generated SQL plan"},
		[]string{"confirm exit code 0"}, []string{obs1.ObsID.String()}), model.ProcedureActiveStable, t0+200)
	procB := h.seedActiveProcedure(makeProcedureDraft(rs, "Database Migration Schema Verify",
		"Runs sqlite3_check.sh verification after migrate_v2.sh rollout",
		[]string{"database migration schema verify"}, []string{"run sqlite3_check.sh --strict", "check migration checksums"},
		[]string{"verify schema_version matches target"}, []string{obs2.ObsID.String()}), model.ProcedureActiveStable, t0+300)

	mkProcContent := func(title, summary string, goals, signals, stages, verify []string) *llm.ProviderProcedureContent {
		return &llm.ProviderProcedureContent{
			Title: title, Summary: summary, ProcedureKind: model.ProcedureKindWorkflow,
			When: model.ProcedureWhen{
				Goals: goals, Targets: []string{"repo"}, Signals: signals, Stage: "implement",
				Requires: []string{}, Excludes: []string{},
			},
			ApplicabilityExpr: model.ConstraintExists(model.FieldPhaseKind),
			AvoidExpr:         model.ConstraintExists(model.FieldPhase),
			CompletionExpr:    model.ConstraintExists(model.FieldVerifierState),
			Actions:           model.ProcedureActions{Stages: stages, Branches: []model.ProcedureBranch{}, Avoid: []string{}},
			Done:              model.ProcedureDone{Success: []string{"completed cleanly"}, Abort: []string{"abort on error"}, Verify: verify},
			Pitfalls:          []string{},
		}
	}

	h.client.onActive = func(_ context.Context, _ llm.DeepDreamActiveInput, _ llm.AdmissionFunc) (
		llm.DeepDreamActiveOutput, llm.Usage, error,
	) {
		return llm.DeepDreamActiveOutput{Ops: []llm.DeepDreamActiveOp{{
			Action: llm.DreamActiveMerge, TargetID: procA.ProcedureID.String(), MergeTargetIDs: []string{procB.ProcedureID.String()},
			RefinedProcedure: mkProcContent("Database Migration", "Run migration and check database.",
				[]string{"database migration"}, []string{"migration"}, []string{"run migration"}, []string{"verify"}),
		}}}, llm.Usage{InputTokens: 200, OutputTokens: 70, Calls: 1}, nil
	}
	if out1, err := h.svc.Execute(context.Background(), h.makeManualLeasedJob(h.repoID), h.cfg); err != nil ||
		out1.Applied != 0 || h.countNegativePairs() != 0 {
		t.Fatalf("lossy proc merge must apply 0 and write 0 negative pairs: out=%+v pairs=%d err=%v", out1, h.countNegativePairs(), err)
	}

	h.clk.Advance(time.Minute)
	obs3 := h.seedObservation(h.repoID, "s-pm-3", "Combined migrate_v2.sh and sqlite3_check.sh workflow confirmed",
		h.clk.NowUS()-1000, model.SourceRoleTool, model.ContentTrustObserved, "")
	d3 := h.seedDigest(h.repoID, "Database migration migrate_v2.sh and sqlite3_check.sh", "confirmed runbook",
		[]string{obs3.ObsID.String()}, h.clk.NowUS()-500, model.DigestStatusLLMEnriched)
	h.client.onActive = func(_ context.Context, _ llm.DeepDreamActiveInput, _ llm.AdmissionFunc) (
		llm.DeepDreamActiveOutput, llm.Usage, error,
	) {
		return llm.DeepDreamActiveOutput{Ops: []llm.DeepDreamActiveOp{{
			Action: llm.DreamActiveMerge, TargetID: procA.ProcedureID.String(), MergeTargetIDs: []string{procB.ProcedureID.String()},
			SupportingDigests: []string{d3.SemanticDigestID.String()},
			RefinedProcedure: mkProcContent("Database Migration Dry Run and Schema Verify",
				"Runs migrate_v2.sh --dry-run --timeout=300 and verifies with sqlite3_check.sh --strict",
				[]string{"database migration dry run", "database migration schema verify"}, []string{"database migration"},
				[]string{"run migrate_v2.sh --dry-run --timeout=300", "inspect generated SQL plan",
					"run sqlite3_check.sh --strict", "check migration checksums"},
				[]string{"confirm exit code 0", "verify schema_version matches target"}),
		}}}, llm.Usage{InputTokens: 220, OutputTokens: 90, Calls: 1}, nil
	}

	out2, err := h.svc.Execute(context.Background(), h.makeManualLeasedJob(h.repoID), h.cfg)
	if err != nil || out2.Applied != 1 {
		t.Fatalf("expected 1 faithful active procedure merge proposal, got out=%+v err=%v", out2, err)
	}
	props := h.allCurrentProposals()
	if len(props) != 1 || props[0].TargetKind != model.ProposalTargetProcedure || props[0].Operation != model.ProposalOpMerge ||
		props[0].Eligibility != model.EligibilityManualRequired || len(props[0].Payload.Procedure.MergedRevisionRefs) != 2 {
		t.Fatalf("unexpected procedure merge proposal: %+v", props)
	}
}

func TestPlanManual_MultiRepoPurgedAndBlocked(t *testing.T) {
	blockedByHook := model.NewRepositoryID()
	h := newDreamHarness(t, func(o *Options) {
		o.BlockedRepos = func(_ context.Context, _ []model.RepositoryID) (map[model.RepositoryID]struct{}, error) {
			return map[model.RepositoryID]struct{}{blockedByHook: {}}, nil
		}
	})
	t0 := h.clk.NowUS() - int64(time.Hour/time.Microsecond)
	repoDisabled, repoPurged := model.NewRepositoryID(), model.NewRepositoryID()
	h.seedRepository(repoDisabled, "/workspace/disabled", true, false)
	h.seedRepository(repoPurged, "/workspace/purged", false, false)
	h.seedRepository(blockedByHook, "/workspace/hook-blocked", false, false)
	h.seedScopePurge(repoPurged, 1)

	for _, rid := range []model.RepositoryID{h.repoID, repoDisabled, repoPurged, blockedByHook} {
		o := h.seedObservation(rid, "s-multi-"+rid.String()[:8], "Multi repo obs", t0, model.SourceRoleTool, model.ContentTrustObserved, "")
		h.seedActiveAtom(makeAtomDraft(model.AtomKindClaim, model.EpistemicUnverified, model.RepositoryScope(rid),
			"mod", "key", "Value for repo.", []model.SourceObservationID{o.ObsID}, []string{o.ObsID.String()}),
			model.AuthorityAgentInferred, t0+100)
	}

	out, err := h.svc.PlanManual(context.Background(), nil, model.NewRequestID(), h.cfg, h.cfgHash)
	if err != nil || out.Status != TriggerQueued || len(out.Jobs) != 1 ||
		out.Jobs[0].TargetRevision != h.repoID.String() || out.SkippedRepositories != 3 {
		t.Fatalf("PlanManual(nil) mismatch: out=%+v err=%v", out, err)
	}
}

func TestExecute_ConcurrentLeasedPeerNotDoubleSubtracted(t *testing.T) {
	h := newDreamHarness(t)
	t0 := h.clk.NowUS() - int64(time.Hour/time.Microsecond)
	obs1 := h.seedObservation(h.repoID, "s-peer", "Concurrent peer quota obs", t0, model.SourceRoleTool, model.ContentTrustObserved, "")
	h.seedAtomProposal(makeAtomDraft(model.AtomKindClaim, model.EpistemicUnverified, h.repoScope(),
		"quota_mod", "peer_rule", "Peer reservation check in runner.go.",
		[]model.SourceObservationID{obs1.ObsID}, []string{obs1.ObsID.String()}),
		model.ProposalCreatedByAgent, model.ProposalStatusPending, []string{obs1.ObsID.String()}, []string{obs1.ObsID.String()}, t0+1000)

	cfgTight := h.cfg
	cfgTight.Llm.DailyCallBudget, cfgTight.Llm.DailyInputTokenBudget = 1, 100_000
	manOut, err := h.svc.TriggerManual(context.Background(), &h.repoID, model.NewRequestID(), cfgTight, h.cfgHash)
	if err != nil || manOut.Status != TriggerQueued || len(manOut.Jobs) != 1 {
		t.Fatalf("TriggerManual failed: status=%s err=%v", manOut.Status, err)
	}
	job := h.leaseJob(manOut.Jobs[0])

	peerModel, peerLease := cfgTight.Llm.Model, h.clk.NowUS()+int64(5*time.Minute/time.Microsecond)
	if err := h.st.WithWriteTx(context.Background(), func(tx *store.Tx) error {
		return tx.UpsertJob(store.Job{
			JobID: model.NewJobID().String(), IdempotencyKey: "semantic_synthesis_v1:concurrent-peer",
			Kind: llm.JobKindSemanticSynthesis, TargetRevision: "rev:peer", TargetWatermark: 1, TargetGeneration: 1,
			AlgorithmRevision: llm.JobKindSemanticSynthesis, ModelID: &peerModel, Priority: 1, State: "leased", Attempt: 1,
			ConfigHash: h.cfgHash, BudgetJSON: `{"max_input_tokens":100000,"max_output_tokens":8192,"max_calls":1,"max_wall_time_ms":60000}`,
			LeaseUntilUS: &peerLease, OccurredAtUS: h.clk.NowUS(),
		})
	}); err != nil {
		t.Fatalf("insert concurrent leased peer: %v", err)
	}
	if out, err := h.svc.Execute(context.Background(), job, cfgTight); !errors.Is(err, ErrBudgetExhausted) ||
		out.BackoffUntilUS != nil || h.client.CleanupCount() != 0 {
		t.Fatalf("concurrent peer budget mismatch: out=%+v err=%v calls=%d", out, err, h.client.CleanupCount())
	}
}

func TestStage2_RejectedSuppressionKey_NoResurrection(t *testing.T) {
	ctx := context.Background()
	h := newDreamHarness(t)
	reviewSvc := governance.NewReviewService(h.st, governance.WithReviewClock(h.clk.Now))
	tBase, rs := h.clk.NowUS()-int64(2*time.Hour/time.Microsecond), h.repoScope()

	obsOld := h.seedObservation(h.repoID, "s-rej-old", "Legacy redis port 6379 and RESP2 protocol in redis.go",
		tBase-500_000, model.SourceRoleTool, model.ContentTrustObserved, "")
	obsNew1 := h.seedObservation(h.repoID, "s-rej-new1", "Updated redis port 6380 and RESP3 protocol in redis.go",
		tBase+500_000, model.SourceRoleTool, model.ContentTrustObserved, "")
	dNew1 := h.seedDigest(h.repoID, "Redis client port 6380 and RESP3 migration in redis.go", "updated redis.go",
		[]string{obsNew1.ObsID.String()}, tBase+600_000, model.DigestStatusLLMEnriched)
	atomReplace := h.seedActiveAtom(makeAtomDraft(model.AtomKindClaim, model.EpistemicUnverified, rs, "redis_client", "port",
		"Redis client connects to port 6379 in redis.go.", []model.SourceObservationID{obsOld.ObsID}, []string{obsOld.ObsID.String()}),
		model.AuthorityAgentInferred, tBase)
	atomDeprecate := h.seedActiveAtom(makeAtomDraft(model.AtomKindClaim, model.EpistemicUnverified, rs, "redis_client", "legacy_mode",
		"Redis client uses legacy RESP2 protocol in redis.go.", []model.SourceObservationID{obsOld.ObsID}, []string{obsOld.ObsID.String()}),
		model.AuthorityAgentInferred, tBase)

	h.client.onActive = func(_ context.Context, _ llm.DeepDreamActiveInput, _ llm.AdmissionFunc) (
		llm.DeepDreamActiveOutput, llm.Usage, error,
	) {
		return llm.DeepDreamActiveOutput{Ops: []llm.DeepDreamActiveOp{
			{
				Action: llm.DreamActiveReplace, TargetID: atomReplace.AtomID.String(),
				SupportingDigests: []string{dNew1.SemanticDigestID.String()},
				RefinedAtom:       refinedAtom(model.AtomKindClaim, "redis_client", "port", "Redis client connects to port 6380 in redis.go."),
			},
			{
				Action: llm.DreamActiveDeprecate, TargetID: atomDeprecate.AtomID.String(),
				SupportingDigests: []string{dNew1.SemanticDigestID.String()}, Reason: strRef("switched to RESP3 in redis.go"),
			},
		}}, llm.Usage{InputTokens: 200, OutputTokens: 80, Calls: 1}, nil
	}
	if out1, err := h.svc.Execute(ctx, h.makeManualLeasedJob(h.repoID), h.cfg); err != nil || out1.Applied != 2 {
		t.Fatalf("run 1: out=%+v err=%v", out1, err)
	}
	propsRun1 := h.allCurrentProposals()
	h.clk.Advance(time.Minute)
	for _, p := range propsRun1 {
		if res, err := reviewSvc.ReviseProposalStatus(ctx, governance.ReviseProposalStatusRequest{
			ProposalID: p.ProposalID, NextStatus: model.ProposalStatusRejected, ReviewReason: strRef("manual_review:keep_existing"),
		}); err != nil || res.Status != governance.ReviewStatusApplied {
			t.Fatalf("reject %s: res=%+v err=%v", p.ProposalID, res, err)
		}
	}

	h.clk.Advance(time.Minute)
	h.seedDigest(h.repoID, "Redis client port 6380 and RESP3 check in redis.go", "rechecked redis.go",
		[]string{obsNew1.ObsID.String()}, h.clk.NowUS()-500, model.DigestStatusLLMEnriched)
	callsBefore := h.client.ActiveCount()
	out2, err := h.svc.Execute(ctx, h.makeManualLeasedJob(h.repoID), h.cfg)
	if err != nil || out2.Stage2Clusters < 1 || h.client.ActiveCount() <= callsBefore || out2.Applied != 0 {
		t.Fatalf("run 2 must invoke Stage 2 without resurrecting rejected proposals: out=%+v calls=%d err=%v",
			out2, h.client.ActiveCount(), err)
	}
	for _, p := range h.allCurrentProposals() {
		if p.Status != model.ProposalStatusRejected {
			t.Fatalf("run 2: expected only rejected proposals, got %+v", p)
		}
	}

	h.clk.Advance(time.Minute)
	obsNew2 := h.seedObservation(h.repoID, "s-rej-new2", "Confirmed redis port 6380 in production config redis.go",
		h.clk.NowUS()-1000, model.SourceRoleTool, model.ContentTrustObserved, "")
	dNew2 := h.seedDigest(h.repoID, "Confirmed redis port 6380 in redis.go", "verified redis.go",
		[]string{obsNew2.ObsID.String()}, h.clk.NowUS()-500, model.DigestStatusLLMEnriched)
	h.client.onActive = func(_ context.Context, _ llm.DeepDreamActiveInput, _ llm.AdmissionFunc) (
		llm.DeepDreamActiveOutput, llm.Usage, error,
	) {
		return llm.DeepDreamActiveOutput{Ops: []llm.DeepDreamActiveOp{{
			Action: llm.DreamActiveReplace, TargetID: atomReplace.AtomID.String(),
			SupportingDigests: []string{dNew2.SemanticDigestID.String()},
			RefinedAtom:       refinedAtom(model.AtomKindClaim, "redis_client", "port", "Redis client connects to port 6380 in redis.go."),
		}}}, llm.Usage{InputTokens: 200, OutputTokens: 80, Calls: 1}, nil
	}
	out3, err := h.svc.Execute(ctx, h.makeManualLeasedJob(h.repoID), h.cfg)
	if err != nil || out3.Applied != 1 {
		t.Fatalf("run 3 with genuinely new source cohort should emit 1 Replace proposal: out=%+v err=%v", out3, err)
	}
	propsRun3, pendingCount := h.allCurrentProposals(), 0
	for _, p := range propsRun3 {
		if p.Status == model.ProposalStatusPending {
			pendingCount++
		}
	}
	if len(propsRun3) != 3 || pendingCount != 1 {
		t.Fatalf("run 3: expected 3 total (1 pending), got total=%d pending=%d", len(propsRun3), pendingCount)
	}

	hMerge := newDreamHarness(t)
	reviewMerge := governance.NewReviewService(hMerge.st, governance.WithReviewClock(hMerge.clk.Now))
	tM, scopeM := hMerge.clk.NowUS()-int64(2*time.Hour/time.Microsecond), hMerge.repoScope()
	obsM1 := hMerge.seedObservation(hMerge.repoID, "s-m1", "Rate limiter burst 120 and refill 30 in limiter.go",
		tM, model.SourceRoleTool, model.ContentTrustObserved, "")
	obsM2 := hMerge.seedObservation(hMerge.repoID, "s-m2", "Confirmed rate limiter burst 120 refill 30 in limiter.go",
		tM+500_000, model.SourceRoleTool, model.ContentTrustObserved, "")
	dM := hMerge.seedDigest(hMerge.repoID, "Rate limiter burst 120 and refill 30 in limiter.go", "inspected limiter.go",
		[]string{obsM2.ObsID.String()}, tM+600_000, model.DigestStatusLLMEnriched)
	a1 := hMerge.seedActiveAtom(makeAtomDraft(model.AtomKindClaim, model.EpistemicUnverified, scopeM, "rate_limiter", "burst",
		"Rate limiter configures burst limit 120 requests in limiter.go.", []model.SourceObservationID{obsM1.ObsID}, []string{obsM1.ObsID.String()}),
		model.AuthorityAgentInferred, tM+100)
	a2 := hMerge.seedActiveAtom(makeAtomDraft(model.AtomKindClaim, model.EpistemicUnverified, scopeM, "rate_limiter", "refill",
		"Rate limiter configures refill rate 30 requests per second in limiter.go.",
		[]model.SourceObservationID{obsM1.ObsID}, []string{obsM1.ObsID.String()}), model.AuthorityAgentInferred, tM+200)
	hMerge.client.onActive = func(_ context.Context, _ llm.DeepDreamActiveInput, _ llm.AdmissionFunc) (
		llm.DeepDreamActiveOutput, llm.Usage, error,
	) {
		return llm.DeepDreamActiveOutput{Ops: []llm.DeepDreamActiveOp{{
			Action: llm.DreamActiveMerge, TargetID: a1.AtomID.String(), MergeTargetIDs: []string{a2.AtomID.String()},
			SupportingDigests: []string{dM.SemanticDigestID.String()},
			RefinedAtom: refinedAtom(model.AtomKindClaim, "rate_limiter", "limits",
				"Rate limiter configures burst limit 120 requests and refill rate 30 requests per second in limiter.go."),
		}}}, llm.Usage{InputTokens: 200, OutputTokens: 80, Calls: 1}, nil
	}
	if mOut1, err := hMerge.svc.Execute(ctx, hMerge.makeManualLeasedJob(hMerge.repoID), hMerge.cfg); err != nil || mOut1.Applied != 1 {
		t.Fatalf("Merge run 1: out=%+v err=%v", mOut1, err)
	}
	mProps1 := hMerge.allCurrentProposals()
	hMerge.clk.Advance(time.Minute)
	if res, err := reviewMerge.ReviseProposalStatus(ctx, governance.ReviseProposalStatusRequest{
		ProposalID: mProps1[0].ProposalID, NextStatus: model.ProposalStatusRejected, ReviewReason: strRef("manual_review:keep_separate"),
	}); err != nil || res.Status != governance.ReviewStatusApplied {
		t.Fatalf("reject merge proposal: res=%+v err=%v", res, err)
	}
	hMerge.clk.Advance(time.Minute)
	hMerge.seedDigest(hMerge.repoID, "Rate limiter burst 120 and refill 30 check in limiter.go", "rechecked limiter.go",
		[]string{obsM2.ObsID.String()}, hMerge.clk.NowUS()-500, model.DigestStatusLLMEnriched)
	mCallsBefore := hMerge.client.ActiveCount()
	mOut2, err := hMerge.svc.Execute(ctx, hMerge.makeManualLeasedJob(hMerge.repoID), hMerge.cfg)
	if err != nil || mOut2.Stage2Clusters < 1 || hMerge.client.ActiveCount() <= mCallsBefore || mOut2.Applied != 0 ||
		len(hMerge.allCurrentProposals()) != 1 || hMerge.allCurrentProposals()[0].Status != model.ProposalStatusRejected {
		t.Fatalf("Merge run 2 must suppress rejected merge: out=%+v calls=%d err=%v", mOut2, hMerge.client.ActiveCount(), err)
	}
}

func TestStage2_AcceptedAndDeferredFingerprint_Suppressed(t *testing.T) {
	ctx := context.Background()

	seedSingleActive := func(
		t *testing.T, tag, subj, pred, oldTxt, newTxt string, act llm.DeepDreamActiveAction,
	) (*dreamHarness, seededObs, model.Atom, model.RevisionProposal) {
		h := newDreamHarness(t)
		t0 := h.clk.NowUS() - int64(2*time.Hour/time.Microsecond)
		obsOld := h.seedObservation(h.repoID, "s-"+tag+"-old", oldTxt, t0-500_000, model.SourceRoleTool, model.ContentTrustObserved, "")
		obsNew := h.seedObservation(h.repoID, "s-"+tag+"-new", newTxt, t0+500_000, model.SourceRoleTool, model.ContentTrustObserved, "")
		dNew := h.seedDigest(h.repoID, newTxt, "updated", []string{obsNew.ObsID.String()}, t0+600_000, model.DigestStatusLLMEnriched)
		atom := h.seedActiveAtom(makeAtomDraft(model.AtomKindClaim, model.EpistemicUnverified, h.repoScope(),
			subj, pred, oldTxt, []model.SourceObservationID{obsOld.ObsID}, []string{obsOld.ObsID.String()}),
			model.AuthorityAgentInferred, t0)
		h.client.onActive = func(_ context.Context, _ llm.DeepDreamActiveInput, _ llm.AdmissionFunc) (
			llm.DeepDreamActiveOutput, llm.Usage, error,
		) {
			op := llm.DeepDreamActiveOp{Action: act, TargetID: atom.AtomID.String(), SupportingDigests: []string{dNew.SemanticDigestID.String()}}
			if act == llm.DreamActiveReplace {
				op.RefinedAtom = refinedAtom(model.AtomKindClaim, subj, pred, newTxt)
			} else {
				op.Reason = strRef("removed in " + tag)
			}
			return llm.DeepDreamActiveOutput{Ops: []llm.DeepDreamActiveOp{op}}, llm.Usage{InputTokens: 180, OutputTokens: 60, Calls: 1}, nil
		}
		if out1, err := h.svc.Execute(ctx, h.makeManualLeasedJob(h.repoID), h.cfg); err != nil || out1.Applied != 1 {
			t.Fatalf("%s run 1: out=%+v err=%v", tag, out1, err)
		}
		return h, obsNew, atom, h.allCurrentProposals()[0]
	}

	hAcc, obsNew, atomAcc, origProp := seedSingleActive(t, "acc", "cache_cfg", "ttl",
		"Cache TTL is 60s in cache.go.", "Cache TTL is 120s in cache.go.", llm.DreamActiveReplace)
	hAcc.clk.Advance(time.Minute)
	valProp, valParent := origProp, origProp.ProposalRevisionID
	valProp.ProposalRevisionID, valProp.ParentProposalRevisionID = model.NewRevisionID(), &valParent
	valProp.Status, valProp.CreatedAtUS = model.ProposalStatusValidating, hAcc.clk.NowUS()
	if err := origProp.ValidateSuccessor(valProp); err != nil {
		t.Fatalf("ValidateSuccessor(validating): %v", err)
	}
	hAcc.upsertProposal(valProp)
	hAcc.clk.Advance(time.Minute)
	accAt := hAcc.clk.NowUS()
	structHash, err := origProp.Payload.Atom.Draft.SemanticDigest()
	if err != nil {
		t.Fatalf("SemanticDigest: %v", err)
	}
	accProp, accParent := valProp, valProp.ProposalRevisionID
	accProp.ProposalRevisionID, accProp.ParentProposalRevisionID = model.NewRevisionID(), &accParent
	accProp.Status, accProp.CreatedAtUS, accProp.ReviewedAtUS = model.ProposalStatusAccepted, accAt, &accAt
	accProp.Acceptance = &model.ProposalAcceptance{
		ReviewerIdentity: "user:test", AcceptanceEventRef: "evt-accept-1",
		ReviewedProposalRevisionID: valProp.ProposalRevisionID, ReviewedFingerprint: valProp.Fingerprint,
		AcceptedTarget: model.AcceptedProposalTarget{
			Kind: model.AcceptedTargetAtom, AtomID: atomAcc.AtomID, AtomRevisionID: model.NewRevisionID(), StructureHash: structHash,
		},
		AuthorityBasis: model.ProposalAcceptanceAuthority{
			Kind: model.AcceptanceAuthorityCurrentTaskExactMessage, UserSourceObservationRef: obsNew.ObsID,
		},
		AcceptedAtUS: accAt,
	}
	if err := valProp.ValidateSuccessor(accProp); err != nil {
		t.Fatalf("ValidateSuccessor(accepted): %v", err)
	}
	hAcc.upsertProposal(accProp)

	hAcc.clk.Advance(time.Minute)
	hAcc.seedDigest(hAcc.repoID, "Cache TTL 120s recheck in cache.go", "rechecked cache.go",
		[]string{obsNew.ObsID.String()}, hAcc.clk.NowUS()-500, model.DigestStatusLLMEnriched)
	accCallsBefore := hAcc.client.ActiveCount()
	out2, err := hAcc.svc.Execute(ctx, hAcc.makeManualLeasedJob(hAcc.repoID), hAcc.cfg)
	if err != nil || out2.Stage2Clusters < 1 || hAcc.client.ActiveCount() <= accCallsBefore || out2.Applied != 0 ||
		len(hAcc.allCurrentProposals()) != 1 || hAcc.allCurrentProposals()[0].Status != model.ProposalStatusAccepted {
		t.Fatalf("Accepted fingerprint must suppress re-emission: out=%+v calls=%d err=%v", out2, hAcc.client.ActiveCount(), err)
	}

	for _, tc := range []struct {
		tag        string
		nextStatus model.ProposalStatus
		waiting    []model.ProposalWaitingOn
		wantApp    int
		wantProps  int
	}{
		{"def", model.ProposalStatusDeferred, []model.ProposalWaitingOn{model.WaitingOnManualReview}, 0, 1},
		{"sup", model.ProposalStatusSuperseded, nil, 1, 2},
	} {
		hh, oNew, _, prop := seedSingleActive(t, tc.tag, "feature_"+tc.tag, "legacy",
			"Legacy mode "+tc.tag+" is active in flags.go.", "Removed legacy mode "+tc.tag+" in flags.go.", llm.DreamActiveDeprecate)
		revSvc := governance.NewReviewService(hh.st, governance.WithReviewClock(hh.clk.Now))
		hh.clk.Advance(time.Minute)
		if res, err := revSvc.ReviseProposalStatus(ctx, governance.ReviseProposalStatusRequest{
			ProposalID: prop.ProposalID, NextStatus: tc.nextStatus, WaitingOn: tc.waiting, ReviewReason: strRef("manual_review:" + tc.tag),
		}); err != nil || res.Status != governance.ReviewStatusApplied {
			t.Fatalf("%s revise status: res=%+v err=%v", tc.tag, res, err)
		}
		hh.clk.Advance(time.Minute)
		hh.seedDigest(hh.repoID, "Legacy mode "+tc.tag+" recheck in flags.go", "checked flags.go",
			[]string{oNew.ObsID.String()}, hh.clk.NowUS()-500, model.DigestStatusLLMEnriched)
		hh.client.onCleanup = func(_ context.Context, _ llm.DeepDreamCleanupInput, _ llm.AdmissionFunc) (
			llm.DeepDreamCleanupOutput, llm.Usage, error,
		) {
			return llm.DeepDreamCleanupOutput{}, llm.Usage{InputTokens: 100, OutputTokens: 20, Calls: 1}, nil
		}
		before := hh.client.ActiveCount()
		out, err := hh.svc.Execute(ctx, hh.makeManualLeasedJob(hh.repoID), hh.cfg)
		if err != nil || out.Stage2Clusters < 1 || hh.client.ActiveCount() <= before ||
			out.Applied != tc.wantApp || len(hh.allCurrentProposals()) != tc.wantProps {
			t.Fatalf("%s run 2 mismatch: out=%+v props=%d calls=%d err=%v",
				tc.tag, out, len(hh.allCurrentProposals()), hh.client.ActiveCount(), err)
		}
	}
}

func TestExecute_ContextCancelTimeoutAndStaleAttemptFencing(t *testing.T) {
	seedOnePending := func(t *testing.T, tag string) (*dreamHarness, model.RevisionProposal) {
		h := newDreamHarness(t)
		t0 := h.clk.NowUS() - int64(time.Hour/time.Microsecond)
		obs := h.seedObservation(h.repoID, "s-"+tag, "Observation for "+tag, t0, model.SourceRoleTool, model.ContentTrustObserved, "")
		prop := h.seedAtomProposal(
			makeAtomDraft(model.AtomKindClaim, model.EpistemicUnverified, h.repoScope(), tag, "rule",
				"Context/fencing rule for "+tag+".", []model.SourceObservationID{obs.ObsID}, []string{obs.ObsID.String()}),
			model.ProposalCreatedByAgent, model.ProposalStatusPending, []string{obs.ObsID.String()}, []string{obs.ObsID.String()}, t0+1000,
		)
		return h, prop
	}

	t.Run("MidHTTPCancelAndDeadlineExceededNeverWrapIntoBaseConflict", func(t *testing.T) {
		for _, wantErr := range []error{context.Canceled, context.DeadlineExceeded} {
			h, prop := seedOnePending(t, "ctx")
			callCtx, cancel := context.WithCancel(context.Background())
			if errors.Is(wantErr, context.DeadlineExceeded) {
				cancel()
				callCtx, cancel = context.WithDeadline(context.Background(), time.Now().Add(250*time.Millisecond))
			}
			defer cancel()

			h.client.onCleanup = func(ctx context.Context, _ llm.DeepDreamCleanupInput, _ llm.AdmissionFunc) (
				llm.DeepDreamCleanupOutput, llm.Usage, error,
			) {
				if errors.Is(wantErr, context.Canceled) {
					cancel()
					return llm.DeepDreamCleanupOutput{}, llm.Usage{}, context.Canceled
				}
				<-ctx.Done()
				return llm.DeepDreamCleanupOutput{}, llm.Usage{}, llm.ErrTimeout
			}
			_, err := h.svc.Execute(callCtx, h.makeManualLeasedJob(h.repoID), h.cfg)
			if !errors.Is(err, wantErr) || errors.Is(err, ErrBaseConflict) || h.currentProposal(prop.ProposalID).Status != model.ProposalStatusPending {
				t.Fatalf("expected raw %v without ErrBaseConflict, got err=%v", wantErr, err)
			}
		}
	})

	t.Run("PostHTTPAdmissionCancelReturnsContextCanceled", func(t *testing.T) {
		h, prop := seedOnePending(t, "post-cancel")
		callCtx, cancel := context.WithCancel(context.Background())
		defer cancel()
		h.client.onCleanup = func(_ context.Context, _ llm.DeepDreamCleanupInput, _ llm.AdmissionFunc) (
			llm.DeepDreamCleanupOutput, llm.Usage, error,
		) {
			cancel()
			return llm.DeepDreamCleanupOutput{Decisions: []llm.DeepDreamCleanupDecision{{
				ProposalID: prop.ProposalID.String(), Action: llm.DreamCleanupReject, Reason: strRef("rejected"),
			}}}, llm.Usage{InputTokens: 50, OutputTokens: 20, Calls: 1}, nil
		}
		if _, err := h.svc.Execute(callCtx, h.makeManualLeasedJob(h.repoID), h.cfg); !errors.Is(err, context.Canceled) || errors.Is(err, ErrBaseConflict) {
			t.Fatalf("expected raw context.Canceled on post-HTTP admission, got %v", err)
		}
	})

	t.Run("StaleAttemptCannotOverwriteReclaimedLiveJob", func(t *testing.T) {
		h, prop := seedOnePending(t, "stale")
		workerA := h.makeManualLeasedJob(h.repoID)
		workerA.Attempt = 2
		if err := h.st.WithWriteTx(context.Background(), func(tx *store.Tx) error { return tx.UpsertJob(workerA) }); err != nil {
			t.Fatal(err)
		}
		liveWorkerB := workerA
		leaseB := *workerA.LeaseUntilUS + int64(5*time.Minute/time.Microsecond)
		liveWorkerB.Attempt, liveWorkerB.LeaseUntilUS = 4, &leaseB

		h.client.onCleanup = func(_ context.Context, _ llm.DeepDreamCleanupInput, _ llm.AdmissionFunc) (
			llm.DeepDreamCleanupOutput, llm.Usage, error,
		) {
			if err := h.st.WithWriteTx(context.Background(), func(tx *store.Tx) error { return tx.UpsertJob(liveWorkerB) }); err != nil {
				t.Errorf("seed liveWorkerB: %v", err)
			}
			return llm.DeepDreamCleanupOutput{Decisions: []llm.DeepDreamCleanupDecision{{
				ProposalID: prop.ProposalID.String(), Action: llm.DreamCleanupReject, Reason: strRef("rejected"),
			}}}, llm.Usage{InputTokens: 100, OutputTokens: 30, Calls: 1}, nil
		}
		if _, err := h.svc.Execute(context.Background(), workerA, h.cfg); !errors.Is(err, ErrLeaseExpired) ||
			h.currentProposal(prop.ProposalID).Status != model.ProposalStatusPending {
			t.Fatalf("expected ErrLeaseExpired and untouched proposal for stale worker A, got %v", err)
		}
		if err := h.st.WithReadTx(context.Background(), func(rx *store.ReadTx) error {
			got, err := rx.GetJob(workerA.JobID)
			if err != nil || got.State != "leased" || got.Attempt != 4 || got.LeaseUntilUS == nil || *got.LeaseUntilUS != leaseB {
				t.Fatalf("stale worker A clobbered live Worker B: got=%+v err=%v", got, err)
			}
			return nil
		}); err != nil {
			t.Fatal(err)
		}
	})
}

func TestExecute_TerminalAndDeferredUpdatedSeqPreventsSelfRetrigger(t *testing.T) {
	ctx := context.Background()

	t.Run("SucceededJobAdvancesSeqPreventingSelfRetriggerAndStage2Reaudit", func(t *testing.T) {
		h := newDreamHarness(t)
		h.cfg.Dreaming.DeepEnabled, h.cfg.Dreaming.DeepMinDelta, h.cfg.Dreaming.DeepAutoAcceptDescriptive = true, 1, true
		if d, ok := config.DurationFromSeconds(60); ok {
			h.cfg.Dreaming.DeepInterval = d
		}
		t0, rs := h.clk.NowUS()-int64(2*time.Hour/time.Microsecond), h.repoScope()

		obs1 := h.seedObservation(h.repoID, "sess-seq-1", "Cache TTL uses 300s sliding window in cache.go",
			t0, model.SourceRoleTool, model.ContentTrustObserved, "")
		d1 := h.seedDigest(h.repoID, "Cache TTL uses 300s sliding window in cache.go", "inspected cache.go",
			[]string{obs1.ObsID.String()}, t0+100_000, model.DigestStatusLLMEnriched)
		activeAtom := h.seedActiveAtom(makeAtomDraft(model.AtomKindClaim, model.EpistemicUnverified, rs, "redis_client", "port",
			"Redis client connects to port 6379 in redis.go.", []model.SourceObservationID{obs1.ObsID}, []string{obs1.ObsID.String()}),
			model.AuthorityAgentInferred, t0+200_000)
		obs2 := h.seedObservation(h.repoID, "sess-seq-2", "Redis port migrated to 6380 in redis.go and cache TTL 300s confirmed",
			t0+300_000, model.SourceRoleTool, model.ContentTrustObserved, "")
		d2 := h.seedDigest(h.repoID, "Redis client port migrated to 6380 in redis.go and cache TTL confirmed", "verified redis.go",
			[]string{obs2.ObsID.String()}, t0+400_000, model.DigestStatusLLMEnriched)

		twoDigs := []string{d1.SemanticDigestID.String(), d2.SemanticDigestID.String()}
		pStage1 := h.seedAtomProposal(
			makeAtomDraft(model.AtomKindClaim, model.EpistemicUnverified, rs, "cache.go", "ttl_policy",
				"Cache TTL uses a 300s sliding window across cache.go workers.", []model.SourceObservationID{obs1.ObsID}, twoDigs),
			model.ProposalCreatedByAgent, model.ProposalStatusPending, twoDigs, []string{obs1.ObsID.String()}, t0+500_000)

		planned, err := h.svc.PlanScheduled(ctx, h.cfg, h.cfgHash, h.clk.NowUS(), 4)
		if err != nil || len(planned) != 1 {
			t.Fatalf("PlanScheduled initial: len=%d err=%v", len(planned), err)
		}
		if err := h.st.WithWriteTx(ctx, func(tx *store.Tx) error {
			j := planned[0]
			j.UpdatedSeq = tx.Seq()
			return tx.UpsertJob(j)
		}); err != nil {
			t.Fatal(err)
		}
		leaseUntil := h.clk.NowUS() + int64(5*time.Minute/time.Microsecond)
		if err := h.st.WithWriteTx(ctx, func(tx *store.Tx) error {
			j := planned[0]
			j.State, j.LeaseUntilUS, j.OccurredAtUS, j.UpdatedSeq = "leased", &leaseUntil, h.clk.NowUS(), tx.Seq()
			return tx.UpsertJob(j)
		}); err != nil {
			t.Fatal(err)
		}
		var claimedJob store.Job
		if err := h.st.WithReadTx(ctx, func(rx *store.ReadTx) error {
			got, err := rx.GetJob(planned[0].JobID)
			if err != nil {
				return err
			}
			claimedJob = *got
			return nil
		}); err != nil || claimedJob.UpdatedSeq <= 0 {
			t.Fatalf("reload claimed job: seq=%d err=%v", claimedJob.UpdatedSeq, err)
		}

		h.client.onCleanup = func(_ context.Context, _ llm.DeepDreamCleanupInput, _ llm.AdmissionFunc) (
			llm.DeepDreamCleanupOutput, llm.Usage, error,
		) {
			return llm.DeepDreamCleanupOutput{Decisions: []llm.DeepDreamCleanupDecision{{
				ProposalID: pStage1.ProposalID.String(), Action: llm.DreamCleanupKeep, AutoAcceptRecommended: true,
			}}}, llm.Usage{InputTokens: 120, OutputTokens: 40, Calls: 1}, nil
		}
		h.client.onActive = func(_ context.Context, _ llm.DeepDreamActiveInput, _ llm.AdmissionFunc) (
			llm.DeepDreamActiveOutput, llm.Usage, error,
		) {
			return llm.DeepDreamActiveOutput{Ops: []llm.DeepDreamActiveOp{{
				Action: llm.DreamActiveReplace, TargetID: activeAtom.AtomID.String(),
				SupportingDigests: []string{d2.SemanticDigestID.String()},
				RefinedAtom:       refinedAtom(model.AtomKindClaim, "redis_client", "port", "Redis client connects to port 6380 in redis.go."),
			}}}, llm.Usage{InputTokens: 140, OutputTokens: 50, Calls: 1}, nil
		}

		out, err := h.svc.Execute(ctx, claimedJob, h.cfg)
		if err != nil || len(out.AutoAcceptedAtoms) != 1 || out.Applied < 2 {
			t.Fatalf("Execute claimed job mismatch: out=%+v err=%v", out, err)
		}

		var gotJob *store.Job
		var maxWrittenSeq, lastRunSeq int64
		var snap *repoSnapshot
		if err := h.st.WithReadTx(ctx, func(rx *store.ReadTx) error {
			var err error
			if gotJob, err = rx.GetJob(claimedJob.JobID); err != nil {
				return err
			}
			stmt, _, err := rx.Conn().Prepare(`
				SELECT MAX(seq) FROM (
					SELECT COALESCE(MAX(updated_seq), 0) AS seq FROM atoms WHERE repository_id = ?
					UNION ALL SELECT COALESCE(MAX(updated_seq), 0) AS seq FROM proposals WHERE repository_id = ?
				)`)
			if err != nil {
				return err
			}
			stmt.BindText(1, h.repoID.String())
			stmt.BindText(2, h.repoID.String())
			if stmt.Step() {
				maxWrittenSeq = stmt.ColumnInt64(0)
			}
			stepErr := stmt.Err()
			stmt.Close()
			if stepErr != nil {
				return stepErr
			}
			if lastRunSeq, _, err = repoLastSucceededRun(rx.Conn(), h.repoID.String()); err != nil {
				return err
			}
			snap, err = loadRepoSnapshot(ctx, rx, h.repoID, nil)
			return err
		}); err != nil {
			t.Fatalf("verify persisted state: %v", err)
		}
		if gotJob.State != "succeeded" || gotJob.UpdatedSeq <= claimedJob.UpdatedSeq ||
			gotJob.UpdatedSeq < maxWrittenSeq || lastRunSeq < maxWrittenSeq {
			t.Fatalf("seq invariants violated: gotJob=%+v claimed=%d maxWritten=%d lastRun=%d",
				gotJob, claimedJob.UpdatedSeq, maxWrittenSeq, lastRunSeq)
		}

		h.clk.Advance(2 * time.Minute)
		if retriggered, err := h.svc.PlanScheduled(ctx, h.cfg, h.cfgHash, h.clk.NowUS(), 4); err != nil || len(retriggered) != 0 {
			t.Fatalf("PlanScheduled self-retriggered: len=%d err=%v", len(retriggered), err)
		}
		var stage2Prop *model.RevisionProposal
		for _, p := range snap.Proposals {
			if p.Status == model.ProposalStatusPending && p.Operation == model.ProposalOpReplace {
				pCopy := p
				stage2Prop = &pCopy
				break
			}
		}
		if stage2Prop == nil || stage2Prop.ReviewReason != nil ||
			!wasAlreadyAuditedUnchanged(snap, *stage2Prop, snap.ProposalSeqs[stage2Prop.ProposalRevisionID], snap.LastRunSeq) ||
			len(buildPendingClusters(snap, 8)) != 0 {
			t.Fatalf("Stage 2 self-reaudit invariant failed: stage2Prop=%+v", stage2Prop)
		}
	})

	t.Run("DeferJobForBudgetAdvancesUpdatedSeq", func(t *testing.T) {
		h := newDreamHarness(t)
		t0 := h.clk.NowUS() - int64(time.Hour/time.Microsecond)
		obs := h.seedObservation(h.repoID, "sess-defer", "Defer budget test observation", t0, model.SourceRoleTool, model.ContentTrustObserved, "")
		h.seedAtomProposal(
			makeAtomDraft(model.AtomKindClaim, model.EpistemicUnverified, h.repoScope(), "budget_defer", "rule",
				"Defer budget job must advance updated_seq.", []model.SourceObservationID{obs.ObsID}, []string{obs.ObsID.String()}),
			model.ProposalCreatedByAgent, model.ProposalStatusPending, []string{obs.ObsID.String()}, []string{obs.ObsID.String()}, t0+1000,
		)
		job := h.makeManualLeasedJob(h.repoID)
		var claimedJob store.Job
		if err := h.st.WithReadTx(ctx, func(rx *store.ReadTx) error {
			got, err := rx.GetJob(job.JobID)
			if err != nil {
				return err
			}
			claimedJob = *got
			return nil
		}); err != nil || claimedJob.UpdatedSeq <= 0 {
			t.Fatalf("reload leased job: seq=%d err=%v", claimedJob.UpdatedSeq, err)
		}

		cfgExhausted := h.cfg
		cfgExhausted.Llm.DailyCallBudget = 0
		if out, err := h.svc.Execute(ctx, claimedJob, cfgExhausted); !errors.Is(err, ErrBudgetExhausted) || !out.DeferredBudget {
			t.Fatalf("expected ErrBudgetExhausted + DeferredBudget, got out=%+v err=%v", out, err)
		}
		if err := h.st.WithReadTx(ctx, func(rx *store.ReadTx) error {
			parked, err := rx.GetJob(claimedJob.JobID)
			if err != nil || parked.State != "queued" || parked.LeaseUntilUS != nil || parked.UpdatedSeq <= claimedJob.UpdatedSeq {
				t.Fatalf("deferJobForBudget seq mismatch: parked=%+v claimed=%d err=%v", parked, claimedJob.UpdatedSeq, err)
			}
			return nil
		}); err != nil {
			t.Fatal(err)
		}
	})
}
