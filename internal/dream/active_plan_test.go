package dream

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"evertrace/internal/config"
	"evertrace/internal/governance"
	"evertrace/internal/llm"
	"evertrace/internal/model"
	"evertrace/internal/store"
)

// TestStage2_UnhealthyProcedurePriority_AndUsageFeedback verifies that an
// unhealthy active procedure with new negative feedback surfaces at top
// priority in Stage 2 with populated ProcedureUsageFeedback (even with 0 digests),
// and stops resurfacing once lastRunSeq >= latestNegativeSeq!
func TestStage2_UnhealthyProcedurePriority_AndUsageFeedback(t *testing.T) {
	h := newDreamHarness(t)
	t0 := h.clk.NowUS() - int64(2*time.Hour/time.Microsecond)
	repoScope := model.Scope{Kind: model.ScopeRepository, RepositoryID: h.repoID}

	obs1 := h.seedObservation(h.repoID, "s-proc-1", "Deploy procedure failed on k8s manifest validation", t0, model.SourceRoleTool, model.ContentTrustObserved, "")

	proc := h.seedActiveProcedure(
		makeProcedureDraft(
			repoScope,
			"Deploy Staging Manifests",
			"Applies staging manifests with kubectl apply",
			[]string{"deploy staging"},
			[]string{"run kubectl apply -f staging.yaml"},
			[]string{"check rollout status"},
			[]string{obs1.ObsID.String()},
		),
		model.ProcedureActiveProbationary,
		t0+100,
	)

	// Record procedure_usages + procedure_negative_evidence (pending + upheld + localized quarantine).
	repoStr := h.repoID.String()
	usagePayload, err := json.Marshal(map[string]any{
		"stage": model.UsageStageAction,
	})
	if err != nil {
		t.Fatalf("marshal usagePayload: %v", err)
	}
	repoCopy := h.repoID
	localCtx := &model.ProcedureLocalContext{
		RepositoryID:     &repoCopy,
		Phase:            model.UsagePhaseInProgress,
		FailureSignature: strRef("kubectl-apply-schema-err"),
	}
	negPayload, err := json.Marshal(map[string]any{
		"attribution_basis": model.AttributionResolvedLocalized,
		"local_context":     localCtx,
	})
	if err != nil {
		t.Fatalf("marshal negPayload: %v", err)
	}

	err = h.st.WithWriteTx(context.Background(), func(tx *store.Tx) error {
		if err := tx.UpsertProcedureUsage(store.ProcedureUsage{
			UsageRevisionID:     model.NewRevisionID().String(),
			ProcedureUsageID:    model.NewProcedureUsageID().String(),
			ProcedureRevisionID: proc.RevisionID.String(),
			IsCurrent:           true,
			TaskID:              model.NewTaskID().String(),
			WorkstreamID:        model.NewWorkstreamID().String(),
			RepositoryID:        &repoStr,
			OutcomeSupported:    string(model.ProcTruthFalse),
			PayloadJSON:         string(usagePayload),
		}); err != nil {
			return err
		}
		if err := tx.UpsertProcedureNegativeEvidence(store.ProcedureNegativeEvidence{
			NegativeEvidenceID:  model.NewProcedureNegativeEvidenceID().String(),
			ProcedureRevisionID: proc.RevisionID.String(),
			TaskID:              model.NewTaskID().String(),
			RepositoryID:        &repoStr,
			Level:               string(model.ProcNegativeSuspectedHarm),
			ReviewStatus:        string(model.ProcNegReviewPending),
			PayloadJSON:         string(negPayload),
		}); err != nil {
			return err
		}
		return tx.UpsertProcedureNegativeEvidence(store.ProcedureNegativeEvidence{
			NegativeEvidenceID:  model.NewProcedureNegativeEvidenceID().String(),
			ProcedureRevisionID: proc.RevisionID.String(),
			TaskID:              model.NewTaskID().String(),
			RepositoryID:        &repoStr,
			Level:               string(model.ProcNegativeIneffective),
			ReviewStatus:        string(model.ProcNegReviewUpheld),
			PayloadJSON:         "{}",
		})
	})
	if err != nil {
		t.Fatalf("seed procedure telemetry: %v", err)
	}

	var capturedInput llm.DeepDreamActiveInput
	h.client.onActive = func(_ context.Context, in llm.DeepDreamActiveInput, _ llm.AdmissionFunc) (llm.DeepDreamActiveOutput, llm.Usage, error) {
		capturedInput = in
		return llm.DeepDreamActiveOutput{
			Ops: []llm.DeepDreamActiveOp{{
				Action:   llm.DreamActiveNoOp,
				TargetID: proc.ProcedureID.String(),
			}},
		}, llm.Usage{InputTokens: 200, OutputTokens: 50, Calls: 1}, nil
	}

	// Run 1: Even with 0 digests, unhealthy procedure surfaces at top priority!
	h.cfg.Dreaming.DeepMaxClustersPerRun = 1
	job1 := h.makeManualLeasedJob(h.repoID)
	out1, err := h.svc.Execute(context.Background(), job1, h.cfg)
	if err != nil {
		t.Fatalf("Execute run 1: %v", err)
	}
	if out1.Stage2Clusters != 1 || h.client.ActiveCount() != 1 {
		t.Fatalf("expected unhealthy procedure to trigger 1 Stage 2 cluster, got clusters=%d calls=%d",
			out1.Stage2Clusters, h.client.ActiveCount())
	}
	if capturedInput.TargetKind != "procedure" || len(capturedInput.Items) != 1 {
		t.Fatalf("unexpected Stage 2 input: %+v", capturedInput)
	}
	fb := capturedInput.Items[0].Usage
	if fb == nil {
		t.Fatal("expected non-nil UsageFeedback for unhealthy procedure")
	}
	if fb.RoutedCount != 1 || fb.ExecutedCount != 1 || fb.NegativePendingCount != 1 ||
		fb.NegativeUpheldCount != 1 || fb.HarmfulCount != 1 || fb.IneffectiveCount != 1 ||
		fb.QuarantinedContexts != 1 {
		t.Fatalf("unexpected UsageFeedback telemetry: %+v", *fb)
	}

	// Run 2 (no new negative evidence): unhealthy procedure MUST NOT resurface!
	h.clk.Advance(time.Minute)
	job2 := h.makeManualLeasedJob(h.repoID)
	out2, err := h.svc.Execute(context.Background(), job2, h.cfg)
	if err != nil {
		t.Fatalf("Execute run 2: %v", err)
	}
	if out2.Stage2Clusters != 0 || h.client.ActiveCount() != 1 {
		t.Fatalf("already-audited unhealthy procedure must not resurface without new negative seq: clusters=%d calls=%d",
			out2.Stage2Clusters, h.client.ActiveCount())
	}
}

// TestStage2_TimeMonotonicity_ReplaceDeprecate_AndFailClosedDigests verifies:
//  1. replace & deprecate blocked when cited digest event_time_us < live.CreatedAtUS.
//  2. replace & deprecate blocked when supporting_digests contains only unresolvable IDs (fail closed).
//  3. replace & deprecate succeed with newer digest and emit ManualRequired proposals.
func TestStage2_TimeMonotonicity_ReplaceDeprecate_AndFailClosedDigests(t *testing.T) {
	h := newDreamHarness(t)
	tBase := h.clk.NowUS() - int64(2*time.Hour/time.Microsecond)
	repoScope := model.Scope{Kind: model.ScopeRepository, RepositoryID: h.repoID}

	obsOld := h.seedObservation(h.repoID, "s-old", "Old redis port 6379 config in redis.go", tBase-500_000, model.SourceRoleTool, model.ContentTrustObserved, "")
	obsNew := h.seedObservation(h.repoID, "s-new", "Updated redis port 6380 config in redis.go after migration", tBase+500_000, model.SourceRoleTool, model.ContentTrustObserved, "")

	dOld := h.seedDigest(h.repoID, "Redis port 6379 legacy config in redis.go", "inspected redis.go", []string{obsOld.ObsID.String()}, tBase-400_000, model.DigestStatusLLMEnriched)
	dNew := h.seedDigest(h.repoID, "Redis port migrated to 6380 in redis.go", "updated redis.go", []string{obsNew.ObsID.String()}, tBase+600_000, model.DigestStatusLLMEnriched)

	// Active atoms created at tBase (newer than dOld, older than dNew!).
	atomReplace := h.seedActiveAtom(
		makeAtomDraft(model.AtomKindClaim, model.EpistemicUnverified, repoScope, "redis_client", "port", "Redis client connects to port 6379 in redis.go.", []model.SourceObservationID{obsOld.ObsID}, []string{obsOld.ObsID.String()}),
		model.AuthorityAgentInferred,
		tBase,
	)
	atomDeprecate := h.seedActiveAtom(
		makeAtomDraft(model.AtomKindClaim, model.EpistemicUnverified, repoScope, "redis_client", "legacy_mode", "Redis client uses legacy RESP2 protocol in redis.go.", []model.SourceObservationID{obsOld.ObsID}, []string{obsOld.ObsID.String()}),
		model.AuthorityAgentInferred,
		tBase,
	)

	// Run 1: LLM cites ONLY older digest dOld + unresolvable digest ID -> MUST reject both ops!
	h.client.onActive = func(_ context.Context, in llm.DeepDreamActiveInput, _ llm.AdmissionFunc) (llm.DeepDreamActiveOutput, llm.Usage, error) {
		return llm.DeepDreamActiveOutput{
			Ops: []llm.DeepDreamActiveOp{
				{
					Action:            llm.DreamActiveReplace,
					TargetID:          atomReplace.AtomID.String(),
					SupportingDigests: []string{dOld.SemanticDigestID.String()},
					RefinedAtom:       refinedAtom(model.AtomKindClaim, "redis_client", "port", "Redis client connects to port 6380 in redis.go."),
				},
				{
					Action:            llm.DreamActiveDeprecate,
					TargetID:          atomDeprecate.AtomID.String(),
					SupportingDigests: []string{model.NewSemanticDigestID().String()}, // unresolvable!
					Reason:            strRef("legacy mode removed"),
				},
			},
		}, llm.Usage{InputTokens: 200, OutputTokens: 80, Calls: 1}, nil
	}

	job1 := h.makeManualLeasedJob(h.repoID)
	out1, err := h.svc.Execute(context.Background(), job1, h.cfg)
	if err != nil {
		t.Fatalf("Execute run 1: %v", err)
	}
	if out1.Applied != 0 || len(h.allCurrentProposals()) != 0 {
		t.Fatalf("stale/unresolvable citations MUST emit 0 proposals: applied=%d props=%d", out1.Applied, len(h.allCurrentProposals()))
	}

	// Run 2: New digest arrives (bumps seq past lastRunSeq) and LLM cites newer dNew -> both ops SUCCEED!
	h.clk.Advance(time.Minute)
	obsNew2 := h.seedObservation(h.repoID, "s-new2", "Redis client switched to RESP3 and port 6380 in redis.go", h.clk.NowUS()-1000, model.SourceRoleTool, model.ContentTrustObserved, "")
	dNew2 := h.seedDigest(h.repoID, "Redis client port 6380 and RESP3 in redis.go", "verified redis.go", []string{obsNew2.ObsID.String()}, h.clk.NowUS()-500, model.DigestStatusLLMEnriched)
	_ = dNew

	h.client.onActive = func(_ context.Context, in llm.DeepDreamActiveInput, _ llm.AdmissionFunc) (llm.DeepDreamActiveOutput, llm.Usage, error) {
		return llm.DeepDreamActiveOutput{
			Ops: []llm.DeepDreamActiveOp{
				{
					Action:            llm.DreamActiveReplace,
					TargetID:          atomReplace.AtomID.String(),
					SupportingDigests: []string{dNew2.SemanticDigestID.String()},
					RefinedAtom:       refinedAtom(model.AtomKindClaim, "redis_client", "port", "Redis client connects to port 6380 in redis.go."),
				},
				{
					Action:            llm.DreamActiveDeprecate,
					TargetID:          atomDeprecate.AtomID.String(),
					SupportingDigests: []string{dNew2.SemanticDigestID.String()},
					Reason:            strRef("switched to RESP3 in redis.go"),
				},
			},
		}, llm.Usage{InputTokens: 200, OutputTokens: 80, Calls: 1}, nil
	}

	job2 := h.makeManualLeasedJob(h.repoID)
	out2, err := h.svc.Execute(context.Background(), job2, h.cfg)
	if err != nil {
		t.Fatalf("Execute run 2: %v", err)
	}
	if out2.Applied != 2 {
		t.Fatalf("expected 2 Stage 2 proposals applied with newer evidence, got %d", out2.Applied)
	}
	props := h.allCurrentProposals()
	if len(props) != 2 {
		t.Fatalf("expected 2 emitted proposals in DB, got %d", len(props))
	}
	for _, p := range props {
		if p.Eligibility != model.EligibilityManualRequired || p.Status != model.ProposalStatusPending {
			t.Fatalf("Stage 2 emitted proposal must be Pending + ManualRequired: %+v", p)
		}
		if p.Operation != model.ProposalOpReplace && p.Operation != model.ProposalOpDeprecate {
			t.Fatalf("unexpected operation: %s", p.Operation)
		}
	}
}

// TestStage2_ActiveMerge_LossyNoNegativePairPollution_AndDormantSkip verifies:
//  1. Corrupted/lossy Stage 2 active atom merge writes ZERO rows to deep_dream_negative_pairs.
//  2. Dormant active items (via SQLite memory_vitality OR ForgettingBridge) are skipped in Stage 2.
//  3. Untouched overlapping active atoms record revision-pinned "active_atom" negative pairs,
//     suppress re-clustering on next run, and invalidate automatically when revision changes!
func TestStage2_ActiveMerge_LossyNoNegativePairPollution_AndDormantSkip(t *testing.T) {
	bridge := &fakeForgettingBridge{dormant: make(map[string]struct{})}
	h := newDreamHarness(t, func(o *Options) { o.Forgetting = bridge })
	t0 := h.clk.NowUS() - int64(time.Hour/time.Microsecond)
	repoScope := model.Scope{Kind: model.ScopeRepository, RepositoryID: h.repoID}

	obs1 := h.seedObservation(h.repoID, "s1", "Rate limiter sets burst 120 and refill 30 in limiter.go", t0, model.SourceRoleTool, model.ContentTrustObserved, "")

	a1 := h.seedActiveAtom(
		makeAtomDraft(model.AtomKindClaim, model.EpistemicUnverified, repoScope, "rate_limiter", "burst", "Rate limiter configures burst limit 120 requests in limiter.go.", []model.SourceObservationID{obs1.ObsID}, []string{obs1.ObsID.String()}),
		model.AuthorityAgentInferred, t0+100,
	)
	a2 := h.seedActiveAtom(
		makeAtomDraft(model.AtomKindClaim, model.EpistemicUnverified, repoScope, "rate_limiter", "refill", "Rate limiter configures refill rate 30 requests per second in limiter.go.", []model.SourceObservationID{obs1.ObsID}, []string{obs1.ObsID.String()}),
		model.AuthorityAgentInferred, t0+200,
	)
	aDormant := h.seedActiveAtom(
		makeAtomDraft(model.AtomKindClaim, model.EpistemicUnverified, repoScope, "rate_limiter", "dormant", "Rate limiter dormant item 99 in limiter.go.", []model.SourceObservationID{obs1.ObsID}, []string{obs1.ObsID.String()}),
		model.AuthorityAgentInferred, t0+250,
	)
	bridge.dormant[aDormant.AtomID.String()] = struct{}{}

	// Run 1: LLM attempts LOSSY merge of a1 + a2 (drops 120, 30, limiter.go) -> rejected + ZERO negative pairs!
	h.client.onActive = func(_ context.Context, in llm.DeepDreamActiveInput, _ llm.AdmissionFunc) (llm.DeepDreamActiveOutput, llm.Usage, error) {
		for _, item := range in.Items {
			if item.ID == aDormant.AtomID.String() {
				t.Errorf("dormant atom %s must be skipped in Stage 2!", aDormant.AtomID)
			}
		}
		return llm.DeepDreamActiveOutput{
			Ops: []llm.DeepDreamActiveOp{{
				Action:         llm.DreamActiveMerge,
				TargetID:       a1.AtomID.String(),
				MergeTargetIDs: []string{a2.AtomID.String()},
				RefinedAtom:    refinedAtom(model.AtomKindClaim, "rate_limiter", "limits", "Rate limiter controls request traffic."),
			}},
		}, llm.Usage{InputTokens: 180, OutputTokens: 60, Calls: 1}, nil
	}

	job1 := h.makeManualLeasedJob(h.repoID)
	out1, err := h.svc.Execute(context.Background(), job1, h.cfg)
	if err != nil {
		t.Fatalf("Execute run 1: %v", err)
	}
	if out1.Applied != 0 || h.countNegativePairs() != 0 {
		t.Fatalf("lossy Stage 2 merge must apply 0 and write 0 negative pairs: applied=%d pairs=%d", out1.Applied, h.countNegativePairs())
	}
	if bridge.commitCalls != 1 {
		t.Fatalf("expected VitalityNotifyHook called once, got %d", bridge.commitCalls)
	}

	// Run 2: New unrelated digest arrives so Stage 2 checks active overlap; because Run 1 did NOT
	// pollute negative pairs, (a1, a2) re-enters Stage 2! LLM returns no_op -> records revision-pinned "active_atom" negative pair!
	h.clk.Advance(time.Minute)
	obs2 := h.seedObservation(h.repoID, "s2", "Unrelated subsystem log entry", h.clk.NowUS()-500, model.SourceRoleTool, model.ContentTrustObserved, "")
	_ = h.seedDigest(h.repoID, "Unrelated logging update", "checked logs", []string{obs2.ObsID.String()}, h.clk.NowUS()-200, model.DigestStatusLLMEnriched)
	h.client.onActive = func(_ context.Context, in llm.DeepDreamActiveInput, _ llm.AdmissionFunc) (llm.DeepDreamActiveOutput, llm.Usage, error) {
		return llm.DeepDreamActiveOutput{
			Ops: []llm.DeepDreamActiveOp{{Action: llm.DreamActiveNoOp, TargetID: a1.AtomID.String()}},
		}, llm.Usage{InputTokens: 150, OutputTokens: 30, Calls: 1}, nil
	}
	job2 := h.makeManualLeasedJob(h.repoID)
	out2, err := h.svc.Execute(context.Background(), job2, h.cfg)
	if err != nil {
		t.Fatalf("Execute run 2: %v", err)
	}
	if len(out2.NegativePairs) != 1 || h.countNegativePairs() != 1 {
		t.Fatalf("expected 1 recorded active_atom negative pair, got out=%d db=%d", len(out2.NegativePairs), h.countNegativePairs())
	}

	// Run 3: Even with ANOTHER new digest, (a1@rev1, a2@rev1) is a matching negative pair so Stage 2 skips the cluster (0 new LLM calls)!
	h.clk.Advance(time.Minute)
	obs3 := h.seedObservation(h.repoID, "s3", "Another unrelated subsystem note", h.clk.NowUS()-500, model.SourceRoleTool, model.ContentTrustObserved, "")
	_ = h.seedDigest(h.repoID, "Another unrelated note", "checked notes", []string{obs3.ObsID.String()}, h.clk.NowUS()-200, model.DigestStatusLLMEnriched)
	callsBeforeRun3 := h.client.ActiveCount()
	job3 := h.makeManualLeasedJob(h.repoID)
	out3, err := h.svc.Execute(context.Background(), job3, h.cfg)
	if err != nil {
		t.Fatalf("Execute run 3: %v", err)
	}
	if out3.Stage2Clusters != 0 || h.client.ActiveCount() != callsBeforeRun3 {
		t.Fatalf("negative pair must suppress re-clustering: clusters=%d calls=%d (was %d)", out3.Stage2Clusters, h.client.ActiveCount(), callsBeforeRun3)
	}

	// Run 4: Revision of a2 changes -> negative pair is AUTOMATICALLY INVALIDATED, so (a1, a2') clusters again!
	h.clk.Advance(time.Minute)
	a2Next := a2
	parent := a2.RevisionID
	a2Next.ParentRevisionID = &parent
	a2Next.RevisionID = model.NewRevisionID()
	a2Next.Value.Text = "Rate limiter configures refill rate 40 requests per second in limiter.go."
	row, err := store.AtomRowFromModel(a2Next, true, h.clk.NowUS())
	if err != nil {
		t.Fatalf("AtomRowFromModel: %v", err)
	}
	if err := h.st.WithWriteTx(context.Background(), func(tx *store.Tx) error {
		return tx.UpsertAtom(row)
	}); err != nil {
		t.Fatalf("update a2 revision: %v", err)
	}

	job4 := h.makeManualLeasedJob(h.repoID)
	out4, err := h.svc.Execute(context.Background(), job4, h.cfg)
	if err != nil {
		t.Fatalf("Execute run 4: %v", err)
	}
	if out4.Stage2Clusters != 1 || h.client.ActiveCount() != callsBeforeRun3+1 {
		t.Fatalf("revision change must invalidate negative pair and re-cluster: clusters=%d calls=%d", out4.Stage2Clusters, h.client.ActiveCount())
	}

	// Verify SQLite-backed dormancy works too when ForgettingBridge is nil!
	hNoBridge := newDreamHarness(t)
	obsX := hNoBridge.seedObservation(hNoBridge.repoID, "sx", "SQLite dormancy check", t0, model.SourceRoleTool, model.ContentTrustObserved, "")
	sRepo := model.Scope{Kind: model.ScopeRepository, RepositoryID: hNoBridge.repoID}
	dAtom1 := hNoBridge.seedActiveAtom(
		makeAtomDraft(model.AtomKindClaim, model.EpistemicUnverified, sRepo, "cache", "size_a", "Cache size A is 100 in cache.go.", []model.SourceObservationID{obsX.ObsID}, []string{obsX.ObsID.String()}),
		model.AuthorityAgentInferred, t0+10,
	)
	_ = hNoBridge.seedActiveAtom(
		makeAtomDraft(model.AtomKindClaim, model.EpistemicUnverified, sRepo, "cache", "size_b", "Cache size B is 200 in cache.go.", []model.SourceObservationID{obsX.ObsID}, []string{obsX.ObsID.String()}),
		model.AuthorityAgentInferred, t0+20,
	)
	if err := hNoBridge.st.WithWriteTx(context.Background(), func(tx *store.Tx) error {
		return tx.UpsertMemoryVitality(store.MemoryVitality{
			ObjectKind:        "atom",
			ObjectID:          dAtom1.AtomID.String(),
			State:             "dormant",
			LastStrongUseAtUS: t0,
			DormantAtUS:       &t0,
			FadeMultiplierBPS: 10_000,
			UpdatedAtUS:       t0,
		})
	}); err != nil {
		t.Fatalf("UpsertMemoryVitality: %v", err)
	}
	jobDorm := hNoBridge.makeManualLeasedJob(hNoBridge.repoID)
	outDorm, err := hNoBridge.svc.Execute(context.Background(), jobDorm, hNoBridge.cfg)
	if err != nil {
		t.Fatalf("Execute dormant SQLite test: %v", err)
	}
	if outDorm.Stage2Clusters != 0 {
		t.Fatalf("expected 0 Stage 2 clusters when one of the two overlapping atoms is dormant in memory_vitality, got %d", outDorm.Stage2Clusters)
	}
}

// TestNegativePairs_UnifiedSQLite_RevisionInvalidation_AndCap4096 verifies
// Decision D8: ALL negative pairs live in unified evertrace.sqlite (ZERO
// vitality.sqlite sidecar file!), enforce exact cap 4096 with oldest-first
// eviction, and invalidate on revision mismatch.
func TestNegativePairs_UnifiedSQLite_RevisionInvalidation_AndCap4096(t *testing.T) {
	h := newDreamHarness(t)
	baseTS := h.clk.NowUS()

	const totalToInsert = MaxNegativePairs + 9 // 4105 > 4096
	err := h.st.WithWriteTx(context.Background(), func(tx *store.Tx) error {
		for i := 0; i < totalToInsert; i++ {
			left := fmt.Sprintf("atom:a-%05d", i)
			right := fmt.Sprintf("atom:b-%05d", i)
			if err := tx.UpsertNegativePair("active_atom", left, "rev:1", right, "rev:1", baseTS+int64(i)); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		t.Fatalf("insert %d negative pairs: %v", totalToInsert, err)
	}

	if got := h.countNegativePairs(); got != MaxNegativePairs {
		t.Fatalf("expected exact cap %d rows in deep_dream_negative_pairs, got %d", MaxNegativePairs, got)
	}

	// Verify oldest 9 (0..8) were evicted, newest (9..4104) retained, and revision invalidation works!
	err = h.st.WithReadTx(context.Background(), func(rx *store.ReadTx) error {
		evicted, err := rx.HasMatchingNegativePair("active_atom", "atom:a-00000", "rev:1", "atom:b-00000", "rev:1")
		if err != nil {
			return err
		}
		if evicted {
			t.Errorf("oldest pair #0 should have been evicted beyond cap %d", MaxNegativePairs)
		}
		kept, err := rx.HasMatchingNegativePair("active_atom", "atom:a-00009", "rev:1", "atom:b-00009", "rev:1")
		if err != nil {
			return err
		}
		if !kept {
			t.Errorf("pair #9 should still be retained at cap %d", MaxNegativePairs)
		}
		// Symmetric check (right, left) matches; different revision invalidates!
		sym, err := rx.HasMatchingNegativePair("active_atom", "atom:b-04104", "rev:1", "atom:a-04104", "rev:1")
		if err != nil || !sym {
			t.Errorf("newest pair symmetric lookup failed: sym=%v err=%v", sym, err)
		}
		staleRev, err := rx.HasMatchingNegativePair("active_atom", "atom:a-04104", "rev:2", "atom:b-04104", "rev:1")
		if err != nil || staleRev {
			t.Errorf("mismatched revision must invalidate negative pair: staleRev=%v err=%v", staleRev, err)
		}
		return nil
	})
	if err != nil {
		t.Fatalf("verify cap 4096: %v", err)
	}

	// Decision D8 verification: ZERO vitality.sqlite file anywhere under dataDir!
	_ = filepath.WalkDir(h.dataDir, func(p string, d os.DirEntry, walkErr error) error {
		if walkErr == nil && !d.IsDir() && d.Name() == "vitality.sqlite" {
			t.Errorf("Decision D8 violated: found forbidden sidecar file %s", p)
		}
		return nil
	})
}

// TestPlanScheduled_AndManualBypass_WithDailyQuotaEnforcement verifies:
//  1. PlanScheduled honors deep_enabled, deep_interval, deep_min_delta, blocked repos, and active dedup.
//  2. PlanManual / TriggerManual bypasses idle_enabled=false, deep_enabled=false, deep_interval, deep_min_delta;
//     returns TriggerLLMUnavailable when llm.enabled=false; deduplicates TriggerAlreadyActive.
//  3. Manual execution STILL enforces daily_call_budget:
//     - 1st manual run succeeds & records usage in FileQuotaLedger.
//     - 2nd manual run on same UTC day returns ErrBudgetExhausted, makes 0 LLM calls, and parks job queued
//     with backoff_until_us = NextUTCMidnightUS when NO other LLM job is leased!
//     - When another LLM job IS leased, defers WITHOUT setting midnight backoff (Commit 800d3a56)!
func TestPlanScheduled_AndManualBypass_WithDailyQuotaEnforcement(t *testing.T) {
	h := newDreamHarness(t)
	t0 := h.clk.NowUS() - int64(time.Hour/time.Microsecond)
	repoScope := model.Scope{Kind: model.ScopeRepository, RepositoryID: h.repoID}

	obs1 := h.seedObservation(h.repoID, "s1", "Quota check obs 1", t0, model.SourceRoleTool, model.ContentTrustObserved, "")
	_ = h.seedAtomProposal(
		makeAtomDraft(model.AtomKindClaim, model.EpistemicUnverified, repoScope, "quota_mod", "rule_1", "Quota test proposal one in quota.go.", []model.SourceObservationID{obs1.ObsID}, []string{obs1.ObsID.String()}),
		model.ProposalCreatedByAgent, model.ProposalStatusPending, []string{obs1.ObsID.String()}, []string{obs1.ObsID.String()}, t0+1000,
	)

	// 1. Scheduled planner blocked when deep_enabled=false or deep_min_delta unmet.
	cfgOff := h.cfg
	cfgOff.Dreaming.IdleEnabled = false
	cfgOff.Dreaming.DeepEnabled = false
	cfgOff.Dreaming.DeepMinDelta = 10
	if d, ok := config.DurationFromSeconds(86400); ok {
		cfgOff.Dreaming.DeepInterval = d
	}
	schedJobs, err := h.svc.PlanScheduled(context.Background(), cfgOff, h.cfgHash, h.clk.NowUS(), 4)
	if err != nil || len(schedJobs) != 0 {
		t.Fatalf("PlanScheduled must return 0 when deep_enabled=false: got %d err=%v", len(schedJobs), err)
	}

	// LLM disabled -> TriggerLLMUnavailable even for manual trigger!
	cfgNoLLM := cfgOff
	cfgNoLLM.Llm.Enabled = false
	noLLMOut, err := h.svc.TriggerManual(context.Background(), &h.repoID, model.NewRequestID(), cfgNoLLM, h.cfgHash)
	if err != nil || noLLMOut.Status != TriggerLLMUnavailable {
		t.Fatalf("expected TriggerLLMUnavailable when llm.enabled=false, got status=%s err=%v", noLLMOut.Status, err)
	}

	// 2. Manual trigger bypasses idle_enabled=false, deep_enabled=false, deep_interval, deep_min_delta!
	cfgOff.Llm.DailyCallBudget = 1
	manOut1, err := h.svc.TriggerManual(context.Background(), &h.repoID, model.NewRequestID(), cfgOff, h.cfgHash)
	if err != nil || manOut1.Status != TriggerQueued || len(manOut1.Jobs) != 1 || !IsManualJob(manOut1.Jobs[0]) {
		t.Fatalf("manual trigger should bypass idle/deep/interval/min_delta gates: status=%s jobs=%d err=%v", manOut1.Status, len(manOut1.Jobs), err)
	}

	// Deduplication: triggering again while job 1 is queued returns TriggerAlreadyActive!
	dupOut, err := h.svc.TriggerManual(context.Background(), &h.repoID, model.NewRequestID(), cfgOff, h.cfgHash)
	if err != nil || dupOut.Status != TriggerAlreadyActive || len(dupOut.Jobs) != 0 {
		t.Fatalf("expected TriggerAlreadyActive while active job exists, got status=%s jobs=%d err=%v", dupOut.Status, len(dupOut.Jobs), err)
	}

	// 3. Execute 1st manual run (consumes daily_call_budget=1).
	h.client.onCleanup = func(_ context.Context, in llm.DeepDreamCleanupInput, _ llm.AdmissionFunc) (llm.DeepDreamCleanupOutput, llm.Usage, error) {
		return llm.DeepDreamCleanupOutput{
			Decisions: []llm.DeepDreamCleanupDecision{{
				ProposalID: in.Proposals[0].ProposalID,
				Action:     llm.DreamCleanupKeep,
			}},
		}, llm.Usage{InputTokens: 150, OutputTokens: 40, Calls: 1, WallTimeUS: 5_000}, nil
	}
	job1 := h.leaseJob(manOut1.Jobs[0])
	out1, err := h.svc.Execute(context.Background(), job1, cfgOff)
	if err != nil {
		t.Fatalf("1st manual Execute failed: %v", err)
	}
	if out1.Usage.Calls != 1 || h.client.CleanupCount() != 1 {
		t.Fatalf("expected 1 LLM call in 1st manual run, got usage=%+v count=%d", out1.Usage, h.client.CleanupCount())
	}

	// Seed a 2nd new proposal so run 2 would have work, then trigger & execute manual job 2 on SAME UTC day!
	h.clk.Advance(time.Minute)
	_ = h.seedAtomProposal(
		makeAtomDraft(model.AtomKindClaim, model.EpistemicUnverified, repoScope, "quota_mod", "rule_2", "Quota test proposal two in quota.go.", []model.SourceObservationID{obs1.ObsID}, []string{obs1.ObsID.String()}),
		model.ProposalCreatedByAgent, model.ProposalStatusPending, []string{obs1.ObsID.String()}, []string{obs1.ObsID.String()}, h.clk.NowUS()-500,
	)

	manOut2, err := h.svc.TriggerManual(context.Background(), &h.repoID, model.NewRequestID(), cfgOff, h.cfgHash)
	if err != nil || manOut2.Status != TriggerQueued || len(manOut2.Jobs) != 1 {
		t.Fatalf("2nd manual trigger failed: status=%s err=%v", manOut2.Status, err)
	}
	job2 := h.leaseJob(manOut2.Jobs[0])

	// 2a. With NO other LLM job leased -> ErrBudgetExhausted + 0 LLM calls + midnight backoff!
	out2, err := h.svc.Execute(context.Background(), job2, cfgOff)
	if !errors.Is(err, ErrBudgetExhausted) {
		t.Fatalf("2nd manual Execute MUST honor daily_call_budget and return ErrBudgetExhausted, got err=%v", err)
	}
	if !out2.DeferredBudget || h.client.CleanupCount() != 1 {
		t.Fatalf("expected DeferredBudget=true and 0 new LLM calls, got out=%+v calls=%d", out2, h.client.CleanupCount())
	}
	wantMidnight := llm.NextUTCMidnightUS(h.clk.NowUS())
	if out2.BackoffUntilUS == nil || *out2.BackoffUntilUS != wantMidnight {
		t.Fatalf("expected midnight backoff %d when no other LLM job leased, got %v", wantMidnight, out2.BackoffUntilUS)
	}
	var parkedJob *store.Job
	if err := h.st.WithReadTx(context.Background(), func(rx *store.ReadTx) error {
		var err error
		parkedJob, err = rx.GetJob(job2.JobID)
		return err
	}); err != nil {
		t.Fatalf("GetJob(job2): %v", err)
	}
	if parkedJob.State != "queued" || parkedJob.LeaseUntilUS != nil || parkedJob.BackoffUntilUS == nil || *parkedJob.BackoffUntilUS != wantMidnight {
		t.Fatalf("parked job2 unexpected state: %+v", parkedJob)
	}

	// 2b. With ANOTHER LLM job currently leased -> ErrBudgetExhausted WITHOUT setting midnight backoff!
	otherModel := "test-model-v1"
	otherLease := h.clk.NowUS() + int64(5*time.Minute/time.Microsecond)
	otherJob := store.Job{
		JobID:             model.NewJobID().String(),
		IdempotencyKey:    "asset_extraction_v1:other-test",
		Kind:              llm.JobKindAssetExtraction,
		TargetRevision:    h.repoID.String(),
		TargetWatermark:   1,
		TargetGeneration:  1,
		AlgorithmRevision: llm.JobKindAssetExtraction,
		ModelID:           &otherModel,
		Priority:          3,
		State:             "leased",
		Attempt:           1,
		ConfigHash:        h.cfgHash,
		BudgetJSON:        `{"max_calls":1,"max_wall_time_ms":60000}`,
		LeaseUntilUS:      &otherLease,
		OccurredAtUS:      h.clk.NowUS(),
	}
	if err := h.st.WithWriteTx(context.Background(), func(tx *store.Tx) error {
		return tx.UpsertJob(otherJob)
	}); err != nil {
		t.Fatalf("insert other leased LLM job: %v", err)
	}
	// Reset job2 back to leased with cleared backoff to re-test deferral when other LLM job is leased.
	job2.BackoffUntilUS = nil
	job2 = h.leaseJob(job2)
	out2b, err := h.svc.Execute(context.Background(), job2, cfgOff)
	if !errors.Is(err, ErrBudgetExhausted) {
		t.Fatalf("expected ErrBudgetExhausted with other leased job, got %v", err)
	}
	if out2b.BackoffUntilUS != nil {
		t.Fatalf("MUST NOT write midnight backoff when another LLM job is leased (800d3a56), got %d", *out2b.BackoffUntilUS)
	}

	// Verify scheduled planner honors deep_interval cooldown after run 1 succeeded!
	h.cfg.Dreaming.DeepEnabled = true
	h.cfg.Dreaming.DeepMinDelta = 1
	if d, ok := config.DurationFromSeconds(3600); ok {
		h.cfg.Dreaming.DeepInterval = d
	}
	// Mark job2 succeeded/failed so active-job dedup doesn't mask cooldown check.
	if err := h.st.WithWriteTx(context.Background(), func(tx *store.Tx) error {
		j := job2
		j.State = "failed"
		j.LeaseUntilUS = nil
		return tx.UpsertJob(j)
	}); err != nil {
		t.Fatalf("clear job2: %v", err)
	}
	// Within 1h cooldown -> 0 scheduled jobs.
	schedCooling, err := h.svc.PlanScheduled(context.Background(), h.cfg, h.cfgHash, h.clk.NowUS(), 4)
	if err != nil || len(schedCooling) != 0 {
		t.Fatalf("expected 0 scheduled jobs during deep_interval cooldown, got %d err=%v", len(schedCooling), err)
	}
	// After advancing past deep_interval -> scheduled job planned!
	h.clk.Advance(2 * time.Hour)
	schedReady, err := h.svc.PlanScheduled(context.Background(), h.cfg, h.cfgHash, h.clk.NowUS(), 4)
	if err != nil || len(schedReady) != 1 || IsManualJob(schedReady[0]) {
		t.Fatalf("expected 1 scheduled job after cooldown, got %d err=%v", len(schedReady), err)
	}
}

// TestExecute_MidFlightAdmissionAbort_AndLeaseExpiry verifies that:
//  1. Mid-flight observation suppression during Phase 2 HTTP call aborts Phase 3 with ErrBaseConflict.
//  2. Expired LeaseUntilUS aborts Phase 3 with ErrLeaseExpired and writes 0 mutations.
func TestExecute_MidFlightAdmissionAbort_AndLeaseExpiry(t *testing.T) {
	h := newDreamHarness(t)
	t0 := h.clk.NowUS() - int64(time.Hour/time.Microsecond)
	repoScope := model.Scope{Kind: model.ScopeRepository, RepositoryID: h.repoID}

	supHash := sha256Hex("midflight-revoked-obs")
	obs1 := h.seedObservation(h.repoID, "s-mf", "Mid-flight obs about retry policy", t0, model.SourceRoleTool, model.ContentTrustObserved, supHash)
	prop := h.seedAtomProposal(
		makeAtomDraft(model.AtomKindClaim, model.EpistemicUnverified, repoScope, "midflight", "rule", "Mid-flight proposal text.", []model.SourceObservationID{obs1.ObsID}, []string{obs1.ObsID.String()}),
		model.ProposalCreatedByAgent, model.ProposalStatusPending, []string{obs1.ObsID.String()}, []string{obs1.ObsID.String()}, t0+1000,
	)

	// 1. Mid-flight suppression during LLM HTTP call!
	h.client.onCleanup = func(_ context.Context, in llm.DeepDreamCleanupInput, _ llm.AdmissionFunc) (llm.DeepDreamCleanupOutput, llm.Usage, error) {
		// Suppress obs1 while HTTP request is in flight!
		if err := h.st.WithWriteTx(context.Background(), func(tx *store.Tx) error {
			return tx.Conn().Exec(`INSERT OR IGNORE INTO suppression_hashes(ref_hash, target_kind, target_id) VALUES ('` + supHash + `', 'atom', 'atom:midflight')`)
		}); err != nil {
			t.Errorf("mid-flight insert suppression_hash: %v", err)
		}
		return llm.DeepDreamCleanupOutput{
			Decisions: []llm.DeepDreamCleanupDecision{{
				ProposalID: prop.ProposalID.String(),
				Action:     llm.DreamCleanupReject,
				Reason:     strRef("rejected"),
			}},
		}, llm.Usage{InputTokens: 100, OutputTokens: 30, Calls: 1}, nil
	}

	job1 := h.makeManualLeasedJob(h.repoID)
	_, err := h.svc.Execute(context.Background(), job1, h.cfg)
	if !errors.Is(err, ErrBaseConflict) {
		t.Fatalf("expected ErrBaseConflict on mid-flight suppression, got %v", err)
	}
	if got := h.currentProposal(prop.ProposalID); got.Status != model.ProposalStatusPending {
		t.Fatalf("aborted mid-flight run must leave proposal untouched, got %s", got.Status)
	}

	// 2. Lease expiry during Phase 2 HTTP call!
	h2 := newDreamHarness(t)
	obs2 := h2.seedObservation(h2.repoID, "s-exp", "Lease expiry obs text", t0, model.SourceRoleTool, model.ContentTrustObserved, "")
	prop2 := h2.seedAtomProposal(
		makeAtomDraft(model.AtomKindClaim, model.EpistemicUnverified, model.Scope{Kind: model.ScopeRepository, RepositoryID: h2.repoID}, "lease_exp", "rule", "Lease expiry test text.", []model.SourceObservationID{obs2.ObsID}, []string{obs2.ObsID.String()}),
		model.ProposalCreatedByAgent, model.ProposalStatusPending, []string{obs2.ObsID.String()}, []string{obs2.ObsID.String()}, t0+1000,
	)
	h2.client.onCleanup = func(_ context.Context, in llm.DeepDreamCleanupInput, _ llm.AdmissionFunc) (llm.DeepDreamCleanupOutput, llm.Usage, error) {
		// Advance clock past the 5-minute lease while LLM call is running!
		h2.clk.Advance(10 * time.Minute)
		return llm.DeepDreamCleanupOutput{
			Decisions: []llm.DeepDreamCleanupDecision{{
				ProposalID: prop2.ProposalID.String(),
				Action:     llm.DreamCleanupReject,
				Reason:     strRef("rejected"),
			}},
		}, llm.Usage{InputTokens: 100, OutputTokens: 30, Calls: 1}, nil
	}
	job2 := h2.makeManualLeasedJob(h2.repoID)
	_, err = h2.svc.Execute(context.Background(), job2, h2.cfg)
	if !errors.Is(err, ErrLeaseExpired) {
		t.Fatalf("expected ErrLeaseExpired when lease expires before Phase 3 commit, got %v", err)
	}
	if got := h2.currentProposal(prop2.ProposalID); got.Status != model.ProposalStatusPending {
		t.Fatalf("lease-expired run must leave proposal untouched, got %s", got.Status)
	}
}

// TestExecute_ConcurrentReadSafety_Race runs PlanScheduled, PlanManual,
// IsCurrent, TargetRepositoryAndRefs, and Execute concurrently under -race.
func TestExecute_ConcurrentReadSafety_Race(t *testing.T) {
	h := newDreamHarness(t)
	t0 := h.clk.NowUS() - int64(time.Hour/time.Microsecond)
	repoScope := model.Scope{Kind: model.ScopeRepository, RepositoryID: h.repoID}

	obs1 := h.seedObservation(h.repoID, "s-race-1", "Concurrent race safety observation", t0, model.SourceRoleTool, model.ContentTrustObserved, "")
	d1 := h.seedDigest(h.repoID, "Race test digest", "checked concurrency", []string{obs1.ObsID.String()}, t0+1000, model.DigestStatusLLMEnriched)
	prop := h.seedAtomProposal(
		makeAtomDraft(model.AtomKindClaim, model.EpistemicUnverified, repoScope, "race_mod", "safety", "Concurrent readers and AutoDream writer share evertrace.sqlite safely.", []model.SourceObservationID{obs1.ObsID}, []string{d1.SemanticDigestID.String()}),
		model.ProposalCreatedByAgent, model.ProposalStatusPending, []string{d1.SemanticDigestID.String()}, []string{obs1.ObsID.String()}, t0+2000,
	)

	h.client.onCleanup = func(_ context.Context, in llm.DeepDreamCleanupInput, _ llm.AdmissionFunc) (llm.DeepDreamCleanupOutput, llm.Usage, error) {
		time.Sleep(15 * time.Millisecond)
		return llm.DeepDreamCleanupOutput{
			Decisions: []llm.DeepDreamCleanupDecision{{
				ProposalID: prop.ProposalID.String(),
				Action:     llm.DreamCleanupKeep,
			}},
		}, llm.Usage{InputTokens: 100, OutputTokens: 30, Calls: 1}, nil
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

// TestStage2_ActiveProcedureMerge_AndCollapseGuard verifies Stage 2 active
// procedure merge (lossy merge writes 0 negative pairs; faithful merge emits a
// ManualRequired Merge proposal with both MergedRevisionRefs) and
// ProcedureRewriteCollapsesContent protection on active procedure replace!
func TestStage2_ActiveProcedureMerge_AndCollapseGuard(t *testing.T) {
	h := newDreamHarness(t)
	t0 := h.clk.NowUS() - int64(2*time.Hour/time.Microsecond)
	repoScope := model.Scope{Kind: model.ScopeRepository, RepositoryID: h.repoID}

	obs1 := h.seedObservation(h.repoID, "s-pm-1", "Run database migration script migrate_v2.sh with --dry-run and --timeout=300", t0, model.SourceRoleTool, model.ContentTrustObserved, "")
	obs2 := h.seedObservation(h.repoID, "s-pm-2", "Verify schema version via sqlite3_check.sh after migrate_v2.sh", t0+1000, model.SourceRoleTool, model.ContentTrustObserved, "")

	procA := h.seedActiveProcedure(
		makeProcedureDraft(
			repoScope,
			"Database Migration Dry Run",
			"Runs migrate_v2.sh dry run with --timeout=300 before production rollout",
			[]string{"database migration dry run"},
			[]string{"run migrate_v2.sh --dry-run --timeout=300", "inspect generated SQL plan"},
			[]string{"confirm exit code 0"},
			[]string{obs1.ObsID.String()},
		),
		model.ProcedureActiveStable,
		t0+200,
	)
	procB := h.seedActiveProcedure(
		makeProcedureDraft(
			repoScope,
			"Database Migration Schema Verify",
			"Runs sqlite3_check.sh verification after migrate_v2.sh rollout",
			[]string{"database migration schema verify"},
			[]string{"run sqlite3_check.sh --strict", "check migration checksums"},
			[]string{"verify schema_version matches target"},
			[]string{obs2.ObsID.String()},
		),
		model.ProcedureActiveStable,
		t0+300,
	)

	// Run 1: Lossy merge (drops migrate_v2.sh, sqlite3_check.sh, 300) -> rejected + ZERO negative pairs!
	h.client.onActive = func(_ context.Context, in llm.DeepDreamActiveInput, _ llm.AdmissionFunc) (llm.DeepDreamActiveOutput, llm.Usage, error) {
		return llm.DeepDreamActiveOutput{
			Ops: []llm.DeepDreamActiveOp{{
				Action:         llm.DreamActiveMerge,
				TargetID:       procA.ProcedureID.String(),
				MergeTargetIDs: []string{procB.ProcedureID.String()},
				RefinedProcedure: &llm.ProviderProcedureContent{
					Title:         "Database Migration",
					Summary:       "Run migration and check database.",
					ProcedureKind: model.ProcedureKindWorkflow,
					When: model.ProcedureWhen{
						Goals:    []string{"database migration"},
						Targets:  []string{"repo"},
						Signals:  []string{"migration"},
						Stage:    "implement",
						Requires: []string{},
						Excludes: []string{},
					},
					ApplicabilityExpr: model.ConstraintExists(model.FieldTaskKind),
					AvoidExpr:         model.ConstraintExists(model.FieldFailureSignature),
					CompletionExpr:    model.ConstraintExists(model.FieldVerifierState),
					Actions: model.ProcedureActions{
						Stages:   []string{"run migration"},
						Branches: []model.ProcedureBranch{},
						Avoid:    []string{},
					},
					Done: model.ProcedureDone{
						Success: []string{"done"},
						Abort:   []string{"abort"},
						Verify:  []string{"verify"},
					},
					Pitfalls: []string{},
				},
			}},
		}, llm.Usage{InputTokens: 200, OutputTokens: 70, Calls: 1}, nil
	}

	job1 := h.makeManualLeasedJob(h.repoID)
	out1, err := h.svc.Execute(context.Background(), job1, h.cfg)
	if err != nil {
		t.Fatalf("Execute lossy proc merge: %v", err)
	}
	if out1.Applied != 0 || h.countNegativePairs() != 0 {
		t.Fatalf("lossy procedure merge must apply 0 and write 0 negative pairs: applied=%d pairs=%d", out1.Applied, h.countNegativePairs())
	}

	// Run 2: New digest arrives + faithful union merge preserving migrate_v2.sh, --timeout=300, sqlite3_check.sh!
	h.clk.Advance(time.Minute)
	obs3 := h.seedObservation(h.repoID, "s-pm-3", "Combined migrate_v2.sh and sqlite3_check.sh workflow confirmed", h.clk.NowUS()-1000, model.SourceRoleTool, model.ContentTrustObserved, "")
	d3 := h.seedDigest(h.repoID, "Database migration migrate_v2.sh and sqlite3_check.sh", "confirmed runbook", []string{obs3.ObsID.String()}, h.clk.NowUS()-500, model.DigestStatusLLMEnriched)

	h.client.onActive = func(_ context.Context, in llm.DeepDreamActiveInput, _ llm.AdmissionFunc) (llm.DeepDreamActiveOutput, llm.Usage, error) {
		return llm.DeepDreamActiveOutput{
			Ops: []llm.DeepDreamActiveOp{{
				Action:            llm.DreamActiveMerge,
				TargetID:          procA.ProcedureID.String(),
				MergeTargetIDs:    []string{procB.ProcedureID.String()},
				SupportingDigests: []string{d3.SemanticDigestID.String()},
				RefinedProcedure: &llm.ProviderProcedureContent{
					Title:         "Database Migration Dry Run and Schema Verify",
					Summary:       "Runs migrate_v2.sh --dry-run --timeout=300 and verifies with sqlite3_check.sh --strict",
					ProcedureKind: model.ProcedureKindWorkflow,
					When: model.ProcedureWhen{
						Goals:    []string{"database migration dry run", "database migration schema verify"},
						Targets:  []string{"repo"},
						Signals:  []string{"database migration"},
						Stage:    "implement",
						Requires: []string{},
						Excludes: []string{},
					},
					ApplicabilityExpr: model.ConstraintExists(model.FieldTaskKind),
					AvoidExpr:         model.ConstraintExists(model.FieldFailureSignature),
					CompletionExpr:    model.ConstraintExists(model.FieldVerifierState),
					Actions: model.ProcedureActions{
						Stages: []string{
							"run migrate_v2.sh --dry-run --timeout=300",
							"inspect generated SQL plan",
							"run sqlite3_check.sh --strict",
							"check migration checksums",
						},
						Branches: []model.ProcedureBranch{},
						Avoid:    []string{},
					},
					Done: model.ProcedureDone{
						Success: []string{"completed cleanly"},
						Abort:   []string{"abort on error"},
						Verify:  []string{"confirm exit code 0", "verify schema_version matches target"},
					},
					Pitfalls: []string{},
				},
			}},
		}, llm.Usage{InputTokens: 220, OutputTokens: 90, Calls: 1}, nil
	}

	job2 := h.makeManualLeasedJob(h.repoID)
	out2, err := h.svc.Execute(context.Background(), job2, h.cfg)
	if err != nil {
		t.Fatalf("Execute faithful proc merge: %v", err)
	}
	if out2.Applied != 1 {
		t.Fatalf("expected 1 faithful active procedure merge proposal, got %d", out2.Applied)
	}
	props := h.allCurrentProposals()
	if len(props) != 1 || props[0].TargetKind != model.ProposalTargetProcedure ||
		props[0].Operation != model.ProposalOpMerge ||
		props[0].Eligibility != model.EligibilityManualRequired ||
		len(props[0].Payload.Procedure.MergedRevisionRefs) != 2 {
		t.Fatalf("unexpected procedure merge proposal: %+v", props)
	}
}

// TestPlanManual_MultiRepoPurgedAndBlocked verifies that global manual triggers
// (repoID == nil) skip purged, disabled, trust-revoked, and BlockedReposFunc
// repositories while still queuing eligible repositories.
func TestPlanManual_MultiRepoPurgedAndBlocked(t *testing.T) {
	blockedByHook := model.NewRepositoryID()
	h := newDreamHarness(t, func(o *Options) {
		o.BlockedRepos = func(_ context.Context, ids []model.RepositoryID) (map[model.RepositoryID]struct{}, error) {
			return map[model.RepositoryID]struct{}{blockedByHook: {}}, nil
		}
	})
	t0 := h.clk.NowUS() - int64(time.Hour/time.Microsecond)

	repoDisabled := model.NewRepositoryID()
	repoPurged := model.NewRepositoryID()
	h.seedRepository(repoDisabled, "/workspace/disabled", true, false)
	h.seedRepository(repoPurged, "/workspace/purged", false, false)
	h.seedRepository(blockedByHook, "/workspace/hook-blocked", false, false)

	// Give every repo an active atom so all 4 have activity.
	for _, rid := range []model.RepositoryID{h.repoID, repoDisabled, repoPurged, blockedByHook} {
		o := h.seedObservation(rid, "s-multi-"+rid.String()[:8], "Multi repo obs", t0, model.SourceRoleTool, model.ContentTrustObserved, "")
		h.seedActiveAtom(
			makeAtomDraft(model.AtomKindClaim, model.EpistemicUnverified, model.Scope{Kind: model.ScopeRepository, RepositoryID: rid}, "mod", "key", "Value for repo.", []model.SourceObservationID{o.ObsID}, []string{o.ObsID.String()}),
			model.AuthorityAgentInferred, t0+100,
		)
	}

	// Purge repoPurged via scope_purges!
	if err := h.st.WithWriteTx(context.Background(), func(tx *store.Tx) error {
		return tx.Conn().Exec(`INSERT INTO scope_purges(repository_id, repository_revision, stage, confirmation_frontier, deletion_generation, purge_job_id, recorded_at_us, updated_seq, payload_json) VALUES ('` + repoPurged.String() + `', 1, 'purged', 1, 1, 'purge-1', 100, 1, '{}')`)
	}); err != nil {
		t.Fatalf("insert scope_purge: %v", err)
	}

	out, err := h.svc.PlanManual(context.Background(), nil, model.NewRequestID(), h.cfg, h.cfgHash)
	if err != nil {
		t.Fatalf("PlanManual(nil): %v", err)
	}
	if out.Status != TriggerQueued || len(out.Jobs) != 1 || out.Jobs[0].TargetRevision != h.repoID.String() {
		t.Fatalf("expected only eligible h.repoID queued, got status=%s jobs=%+v", out.Status, out.Jobs)
	}
	if out.SkippedRepositories != 3 {
		t.Fatalf("expected 3 skipped repos (disabled+purged+hook-blocked), got %d", out.SkippedRepositories)
	}
}

// TestExecute_ConcurrentLeasedPeerNotDoubleSubtracted verifies that after ReadDailyLLMUsage
// excludes excludeJobID's own leased reservation, dream/runner.go does NOT double-subtract
// selfReserved against a concurrent leased peer job's reservation.
func TestExecute_ConcurrentLeasedPeerNotDoubleSubtracted(t *testing.T) {
	h := newDreamHarness(t)
	t0 := h.clk.NowUS() - int64(time.Hour/time.Microsecond)
	repoScope := model.Scope{Kind: model.ScopeRepository, RepositoryID: h.repoID}

	obs1 := h.seedObservation(h.repoID, "s-peer", "Concurrent peer quota obs", t0, model.SourceRoleTool, model.ContentTrustObserved, "")
	_ = h.seedAtomProposal(
		makeAtomDraft(
			model.AtomKindClaim, model.EpistemicUnverified, repoScope,
			"quota_mod", "peer_rule", "Peer reservation check in runner.go.",
			[]model.SourceObservationID{obs1.ObsID}, []string{obs1.ObsID.String()},
		),
		model.ProposalCreatedByAgent, model.ProposalStatusPending, []string{obs1.ObsID.String()}, []string{obs1.ObsID.String()}, t0+1000,
	)

	cfgTight := h.cfg
	cfgTight.Llm.DailyCallBudget = 1
	cfgTight.Llm.DailyInputTokenBudget = 100_000

	manOut, err := h.svc.TriggerManual(context.Background(), &h.repoID, model.NewRequestID(), cfgTight, h.cfgHash)
	if err != nil || manOut.Status != TriggerQueued || len(manOut.Jobs) != 1 {
		t.Fatalf("TriggerManual failed: status=%s err=%v", manOut.Status, err)
	}
	job := h.leaseJob(manOut.Jobs[0])

	// Seed a SECOND concurrent leased LLM job holding the 1-call / 100k-token daily budget,
	// with ZERO prior completed usage in sidecar ledger or derivation_runs!
	peerModel := cfgTight.Llm.Model
	peerLease := h.clk.NowUS() + int64(5*time.Minute/time.Microsecond)
	peerJob := store.Job{
		JobID:             model.NewJobID().String(),
		IdempotencyKey:    "semantic_synthesis_v1:concurrent-peer",
		Kind:              llm.JobKindSemanticSynthesis,
		TargetRevision:    "rev:peer",
		TargetWatermark:   1,
		TargetGeneration:  1,
		AlgorithmRevision: llm.JobKindSemanticSynthesis,
		ModelID:           &peerModel,
		Priority:          1,
		State:             "leased",
		Attempt:           1,
		ConfigHash:        h.cfgHash,
		BudgetJSON:        `{"max_input_tokens":100000,"max_output_tokens":8192,"max_calls":1,"max_wall_time_ms":60000}`,
		LeaseUntilUS:      &peerLease,
		OccurredAtUS:      h.clk.NowUS(),
	}
	if err := h.st.WithWriteTx(context.Background(), func(tx *store.Tx) error {
		return tx.UpsertJob(peerJob)
	}); err != nil {
		t.Fatalf("insert concurrent leased peer: %v", err)
	}

	out, err := h.svc.Execute(context.Background(), job, cfgTight)
	if !errors.Is(err, ErrBudgetExhausted) {
		t.Fatalf("expected ErrBudgetExhausted when concurrent leased peer holds daily budget, got err=%v out=%+v", err, out)
	}
	if out.BackoffUntilUS != nil {
		t.Fatalf("expected nil backoff when another LLM job is leased (800d3a56), got %d", *out.BackoffUntilUS)
	}
	if h.client.CleanupCount() != 0 {
		t.Fatalf("expected 0 LLM calls when concurrent peer holds budget, got %d", h.client.CleanupCount())
	}
}

// TestStage2_RejectedSuppressionKey_NoResurrection verifies BUG-056:
// When a user rejects an AutoDream Stage 2 active-inspection proposal (Replace,
// Deprecate, or Merge), subsequent AutoDream runs MUST NOT resurrect the rejected
// proposal with an identical suppression key (fingerprint, source_cohort_hash,
// base_revision_id), while genuinely new source evidence (different
// source_cohort_hash) remains eligible to emit a fresh proposal.
func TestStage2_RejectedSuppressionKey_NoResurrection(t *testing.T) {
	ctx := context.Background()

	// Part 1: Replace & Deprecate rejection suppression + new-evidence non-over-suppression.
	h := newDreamHarness(t)
	reviewSvc := governance.NewReviewService(h.st, governance.WithReviewClock(h.clk.Now))
	tBase := h.clk.NowUS() - int64(2*time.Hour/time.Microsecond)
	repoScope := model.Scope{Kind: model.ScopeRepository, RepositoryID: h.repoID}

	obsOld := h.seedObservation(
		h.repoID, "s-rej-old", "Legacy redis port 6379 and RESP2 protocol in redis.go",
		tBase-500_000, model.SourceRoleTool, model.ContentTrustObserved, "",
	)
	obsNew1 := h.seedObservation(
		h.repoID, "s-rej-new1", "Updated redis port 6380 and RESP3 protocol in redis.go",
		tBase+500_000, model.SourceRoleTool, model.ContentTrustObserved, "",
	)
	dNew1 := h.seedDigest(
		h.repoID, "Redis client port 6380 and RESP3 migration in redis.go", "updated redis.go",
		[]string{obsNew1.ObsID.String()}, tBase+600_000, model.DigestStatusLLMEnriched,
	)

	atomReplace := h.seedActiveAtom(
		makeAtomDraft(
			model.AtomKindClaim, model.EpistemicUnverified, repoScope,
			"redis_client", "port", "Redis client connects to port 6379 in redis.go.",
			[]model.SourceObservationID{obsOld.ObsID}, []string{obsOld.ObsID.String()},
		),
		model.AuthorityAgentInferred,
		tBase,
	)
	atomDeprecate := h.seedActiveAtom(
		makeAtomDraft(
			model.AtomKindClaim, model.EpistemicUnverified, repoScope,
			"redis_client", "legacy_mode", "Redis client uses legacy RESP2 protocol in redis.go.",
			[]model.SourceObservationID{obsOld.ObsID}, []string{obsOld.ObsID.String()},
		),
		model.AuthorityAgentInferred,
		tBase,
	)

	h.client.onActive = func(_ context.Context, _ llm.DeepDreamActiveInput, _ llm.AdmissionFunc) (llm.DeepDreamActiveOutput, llm.Usage, error) {
		return llm.DeepDreamActiveOutput{
			Ops: []llm.DeepDreamActiveOp{
				{
					Action:            llm.DreamActiveReplace,
					TargetID:          atomReplace.AtomID.String(),
					SupportingDigests: []string{dNew1.SemanticDigestID.String()},
					RefinedAtom:       refinedAtom(model.AtomKindClaim, "redis_client", "port", "Redis client connects to port 6380 in redis.go."),
				},
				{
					Action:            llm.DreamActiveDeprecate,
					TargetID:          atomDeprecate.AtomID.String(),
					SupportingDigests: []string{dNew1.SemanticDigestID.String()},
					Reason:            strRef("switched to RESP3 in redis.go"),
				},
			},
		}, llm.Usage{InputTokens: 200, OutputTokens: 80, Calls: 1}, nil
	}

	// Run 1: Stage 2 emits Replace + Deprecate proposals.
	job1 := h.makeManualLeasedJob(h.repoID)
	out1, err := h.svc.Execute(ctx, job1, h.cfg)
	if err != nil {
		t.Fatalf("Execute run 1: %v", err)
	}
	if out1.Applied != 2 {
		t.Fatalf("run 1: expected 2 applied Stage 2 proposals, got %d", out1.Applied)
	}
	propsRun1 := h.allCurrentProposals()
	if len(propsRun1) != 2 {
		t.Fatalf("run 1: expected 2 current proposals, got %d", len(propsRun1))
	}

	// User explicitly rejects both Stage 2 proposals via ReviewService.
	h.clk.Advance(time.Minute)
	for _, p := range propsRun1 {
		res, err := reviewSvc.ReviseProposalStatus(ctx, governance.ReviseProposalStatusRequest{
			ProposalID:   p.ProposalID,
			NextStatus:   model.ProposalStatusRejected,
			ReviewReason: strRef("manual_review:keep_existing"),
		})
		if err != nil || res.Status != governance.ReviewStatusApplied {
			t.Fatalf("ReviseProposalStatus(reject %s): res=%+v err=%v", p.ProposalID, res, err)
		}
	}

	// Run 2: A new digest bumps seq past lastRunSeq so Stage 2 inspects both active atoms again,
	// and the LLM proposes the exact same Replace & Deprecate backed by dNew1 (same source cohort).
	h.clk.Advance(time.Minute)
	_ = h.seedDigest(
		h.repoID, "Redis client port 6380 and RESP3 check in redis.go", "rechecked redis.go",
		[]string{obsNew1.ObsID.String()}, h.clk.NowUS()-500, model.DigestStatusLLMEnriched,
	)

	activeCallsBeforeRun2 := h.client.ActiveCount()
	job2 := h.makeManualLeasedJob(h.repoID)
	out2, err := h.svc.Execute(ctx, job2, h.cfg)
	if err != nil {
		t.Fatalf("Execute run 2: %v", err)
	}
	if out2.Stage2Clusters < 1 || h.client.ActiveCount() <= activeCallsBeforeRun2 {
		t.Fatalf(
			"run 2 must invoke Stage 2 inspection: clusters=%d calls=%d (before=%d)",
			out2.Stage2Clusters, h.client.ActiveCount(), activeCallsBeforeRun2,
		)
	}
	if out2.Applied != 0 {
		t.Fatalf("run 2 MUST NOT resurrect user-rejected Replace/Deprecate proposals: applied=%d", out2.Applied)
	}
	propsRun2 := h.allCurrentProposals()
	if len(propsRun2) != 2 {
		t.Fatalf("run 2: expected still 2 proposals (no resurrected pending proposals), got %d", len(propsRun2))
	}
	for _, p := range propsRun2 {
		if p.Status != model.ProposalStatusRejected {
			t.Fatalf("run 2: expected only rejected proposals to remain, got status=%s op=%s", p.Status, p.Operation)
		}
	}

	// Run 3: Genuinely new source observation arrives -> new source_cohort_hash -> distinct suppression key -> allowed!
	h.clk.Advance(time.Minute)
	obsNew2 := h.seedObservation(
		h.repoID, "s-rej-new2", "Confirmed redis port 6380 in production config redis.go",
		h.clk.NowUS()-1000, model.SourceRoleTool, model.ContentTrustObserved, "",
	)
	dNew2 := h.seedDigest(
		h.repoID, "Confirmed redis port 6380 in redis.go", "verified redis.go",
		[]string{obsNew2.ObsID.String()}, h.clk.NowUS()-500, model.DigestStatusLLMEnriched,
	)
	h.client.onActive = func(_ context.Context, _ llm.DeepDreamActiveInput, _ llm.AdmissionFunc) (llm.DeepDreamActiveOutput, llm.Usage, error) {
		return llm.DeepDreamActiveOutput{
			Ops: []llm.DeepDreamActiveOp{{
				Action:            llm.DreamActiveReplace,
				TargetID:          atomReplace.AtomID.String(),
				SupportingDigests: []string{dNew2.SemanticDigestID.String()},
				RefinedAtom:       refinedAtom(model.AtomKindClaim, "redis_client", "port", "Redis client connects to port 6380 in redis.go."),
			}},
		}, llm.Usage{InputTokens: 200, OutputTokens: 80, Calls: 1}, nil
	}
	job3 := h.makeManualLeasedJob(h.repoID)
	out3, err := h.svc.Execute(ctx, job3, h.cfg)
	if err != nil {
		t.Fatalf("Execute run 3: %v", err)
	}
	if out3.Applied != 1 {
		t.Fatalf("run 3 with genuinely new source cohort should emit 1 Replace proposal, got applied=%d", out3.Applied)
	}
	propsRun3 := h.allCurrentProposals()
	pendingCount := 0
	for _, p := range propsRun3 {
		if p.Status == model.ProposalStatusPending {
			pendingCount++
		}
	}
	if len(propsRun3) != 3 || pendingCount != 1 {
		t.Fatalf("run 3: expected 3 total proposals (2 rejected + 1 pending), got total=%d pending=%d", len(propsRun3), pendingCount)
	}

	// Part 2: Stage 2 Merge rejection suppression (overlapping active atoms).
	hMerge := newDreamHarness(t)
	reviewMerge := governance.NewReviewService(hMerge.st, governance.WithReviewClock(hMerge.clk.Now))
	tM := hMerge.clk.NowUS() - int64(2*time.Hour/time.Microsecond)
	scopeM := model.Scope{Kind: model.ScopeRepository, RepositoryID: hMerge.repoID}

	obsM1 := hMerge.seedObservation(
		hMerge.repoID, "s-m1", "Rate limiter burst 120 and refill 30 in limiter.go",
		tM, model.SourceRoleTool, model.ContentTrustObserved, "",
	)
	obsM2 := hMerge.seedObservation(
		hMerge.repoID, "s-m2", "Confirmed rate limiter burst 120 refill 30 in limiter.go",
		tM+500_000, model.SourceRoleTool, model.ContentTrustObserved, "",
	)
	dM := hMerge.seedDigest(
		hMerge.repoID, "Rate limiter burst 120 and refill 30 in limiter.go", "inspected limiter.go",
		[]string{obsM2.ObsID.String()}, tM+600_000, model.DigestStatusLLMEnriched,
	)

	a1 := hMerge.seedActiveAtom(
		makeAtomDraft(
			model.AtomKindClaim, model.EpistemicUnverified, scopeM,
			"rate_limiter", "burst", "Rate limiter configures burst limit 120 requests in limiter.go.",
			[]model.SourceObservationID{obsM1.ObsID}, []string{obsM1.ObsID.String()},
		),
		model.AuthorityAgentInferred, tM+100,
	)
	a2 := hMerge.seedActiveAtom(
		makeAtomDraft(
			model.AtomKindClaim, model.EpistemicUnverified, scopeM,
			"rate_limiter", "refill", "Rate limiter configures refill rate 30 requests per second in limiter.go.",
			[]model.SourceObservationID{obsM1.ObsID}, []string{obsM1.ObsID.String()},
		),
		model.AuthorityAgentInferred, tM+200,
	)

	mergedText := "Rate limiter configures burst limit 120 requests and refill rate 30 requests per second in limiter.go."
	hMerge.client.onActive = func(_ context.Context, _ llm.DeepDreamActiveInput, _ llm.AdmissionFunc) (llm.DeepDreamActiveOutput, llm.Usage, error) {
		return llm.DeepDreamActiveOutput{
			Ops: []llm.DeepDreamActiveOp{{
				Action:            llm.DreamActiveMerge,
				TargetID:          a1.AtomID.String(),
				MergeTargetIDs:    []string{a2.AtomID.String()},
				SupportingDigests: []string{dM.SemanticDigestID.String()},
				RefinedAtom:       refinedAtom(model.AtomKindClaim, "rate_limiter", "limits", mergedText),
			}},
		}, llm.Usage{InputTokens: 200, OutputTokens: 80, Calls: 1}, nil
	}

	mJob1 := hMerge.makeManualLeasedJob(hMerge.repoID)
	mOut1, err := hMerge.svc.Execute(ctx, mJob1, hMerge.cfg)
	if err != nil {
		t.Fatalf("Merge run 1: %v", err)
	}
	if mOut1.Applied != 1 {
		t.Fatalf("Merge run 1: expected 1 applied Merge proposal, got %d", mOut1.Applied)
	}
	mProps1 := hMerge.allCurrentProposals()
	if len(mProps1) != 1 || mProps1[0].Operation != model.ProposalOpMerge {
		t.Fatalf("Merge run 1: expected 1 Merge proposal, got %+v", mProps1)
	}

	// User rejects the Merge proposal.
	hMerge.clk.Advance(time.Minute)
	if res, err := reviewMerge.ReviseProposalStatus(ctx, governance.ReviseProposalStatusRequest{
		ProposalID:   mProps1[0].ProposalID,
		NextStatus:   model.ProposalStatusRejected,
		ReviewReason: strRef("manual_review:keep_separate"),
	}); err != nil || res.Status != governance.ReviewStatusApplied {
		t.Fatalf("reject merge proposal: res=%+v err=%v", res, err)
	}

	// Run 2: New digest triggers re-inspection; exact same Merge MUST be suppressed!
	hMerge.clk.Advance(time.Minute)
	_ = hMerge.seedDigest(
		hMerge.repoID, "Rate limiter burst 120 and refill 30 check in limiter.go", "rechecked limiter.go",
		[]string{obsM2.ObsID.String()}, hMerge.clk.NowUS()-500, model.DigestStatusLLMEnriched,
	)

	mCallsBefore := hMerge.client.ActiveCount()
	mJob2 := hMerge.makeManualLeasedJob(hMerge.repoID)
	mOut2, err := hMerge.svc.Execute(ctx, mJob2, hMerge.cfg)
	if err != nil {
		t.Fatalf("Merge run 2: %v", err)
	}
	if mOut2.Stage2Clusters < 1 || hMerge.client.ActiveCount() <= mCallsBefore {
		t.Fatalf("Merge run 2 must invoke Stage 2: clusters=%d calls=%d (before=%d)", mOut2.Stage2Clusters, hMerge.client.ActiveCount(), mCallsBefore)
	}
	if mOut2.Applied != 0 {
		t.Fatalf("Merge run 2 MUST NOT resurrect rejected Merge proposal: applied=%d", mOut2.Applied)
	}
	mProps2 := hMerge.allCurrentProposals()
	if len(mProps2) != 1 || mProps2[0].Status != model.ProposalStatusRejected {
		t.Fatalf("Merge run 2: expected only original rejected proposal, got %+v", mProps2)
	}
}

// TestStage2_AcceptedAndDeferredFingerprint_Suppressed verifies that Stage 2
// emitActiveProposal suppresses candidates matching an already-Accepted or
// Deferred proposal fingerprint (matching extract/emit.go), while allowing
// re-emission when only a Superseded proposal shares the fingerprint.
func TestStage2_AcceptedAndDeferredFingerprint_Suppressed(t *testing.T) {
	ctx := context.Background()

	// 1. Accepted proposal fingerprint suppresses re-emission.
	hAcc := newDreamHarness(t)
	t0 := hAcc.clk.NowUS() - int64(2*time.Hour/time.Microsecond)
	scopeAcc := model.Scope{Kind: model.ScopeRepository, RepositoryID: hAcc.repoID}

	obsOld := hAcc.seedObservation(
		hAcc.repoID, "s-acc-old", "Cache TTL 60s in cache.go",
		t0-500_000, model.SourceRoleTool, model.ContentTrustObserved, "",
	)
	obsNew := hAcc.seedObservation(
		hAcc.repoID, "s-acc-new", "Cache TTL updated to 120s in cache.go",
		t0+500_000, model.SourceRoleTool, model.ContentTrustObserved, "",
	)
	dNew := hAcc.seedDigest(
		hAcc.repoID, "Cache TTL updated to 120s in cache.go", "updated cache.go",
		[]string{obsNew.ObsID.String()}, t0+600_000, model.DigestStatusLLMEnriched,
	)
	atomAcc := hAcc.seedActiveAtom(
		makeAtomDraft(
			model.AtomKindClaim, model.EpistemicUnverified, scopeAcc,
			"cache_cfg", "ttl", "Cache TTL is 60s in cache.go.",
			[]model.SourceObservationID{obsOld.ObsID}, []string{obsOld.ObsID.String()},
		),
		model.AuthorityAgentInferred, t0,
	)

	hAcc.client.onActive = func(_ context.Context, _ llm.DeepDreamActiveInput, _ llm.AdmissionFunc) (llm.DeepDreamActiveOutput, llm.Usage, error) {
		return llm.DeepDreamActiveOutput{
			Ops: []llm.DeepDreamActiveOp{{
				Action:            llm.DreamActiveReplace,
				TargetID:          atomAcc.AtomID.String(),
				SupportingDigests: []string{dNew.SemanticDigestID.String()},
				RefinedAtom:       refinedAtom(model.AtomKindClaim, "cache_cfg", "ttl", "Cache TTL is 120s in cache.go."),
			}},
		}, llm.Usage{InputTokens: 180, OutputTokens: 60, Calls: 1}, nil
	}

	job1 := hAcc.makeManualLeasedJob(hAcc.repoID)
	out1, err := hAcc.svc.Execute(ctx, job1, hAcc.cfg)
	if err != nil || out1.Applied != 1 {
		t.Fatalf("Accepted test run 1: applied=%d err=%v", out1.Applied, err)
	}
	origProp := hAcc.allCurrentProposals()[0]

	// Transition origProp Pending -> Validating -> Accepted while keeping atomAcc at its
	// original revision so Stage 2 reaches emitActiveProposal with the identical fingerprint.
	hAcc.clk.Advance(time.Minute)
	valProp := origProp
	valParent := origProp.ProposalRevisionID
	valProp.ProposalRevisionID = model.NewRevisionID()
	valProp.ParentProposalRevisionID = &valParent
	valProp.Status = model.ProposalStatusValidating
	valProp.CreatedAtUS = hAcc.clk.NowUS()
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
	accProp := valProp
	accParent := valProp.ProposalRevisionID
	accProp.ProposalRevisionID = model.NewRevisionID()
	accProp.ParentProposalRevisionID = &accParent
	accProp.Status = model.ProposalStatusAccepted
	accProp.CreatedAtUS = accAt
	accProp.ReviewedAtUS = &accAt
	accProp.Acceptance = &model.ProposalAcceptance{
		ReviewerIdentity:           "user:test",
		AcceptanceEventRef:         "evt-accept-1",
		ReviewedProposalRevisionID: valProp.ProposalRevisionID,
		ReviewedFingerprint:        valProp.Fingerprint,
		AcceptedTarget: model.AcceptedProposalTarget{
			Kind:           model.AcceptedTargetAtom,
			AtomID:         atomAcc.AtomID,
			AtomRevisionID: model.NewRevisionID(),
			StructureHash:  structHash,
		},
		AuthorityBasis: model.ProposalAcceptanceAuthority{
			Kind:                     model.AcceptanceAuthorityCurrentTaskExactMessage,
			UserSourceObservationRef: obsNew.ObsID,
		},
		AcceptedAtUS: accAt,
	}
	if err := valProp.ValidateSuccessor(accProp); err != nil {
		t.Fatalf("ValidateSuccessor(accepted): %v", err)
	}
	hAcc.upsertProposal(accProp)

	// Run 2: New digest triggers Stage 2; identical accepted fingerprint MUST be suppressed!
	hAcc.clk.Advance(time.Minute)
	_ = hAcc.seedDigest(
		hAcc.repoID, "Cache TTL 120s recheck in cache.go", "rechecked cache.go",
		[]string{obsNew.ObsID.String()}, hAcc.clk.NowUS()-500, model.DigestStatusLLMEnriched,
	)
	accCallsBefore := hAcc.client.ActiveCount()
	job2 := hAcc.makeManualLeasedJob(hAcc.repoID)
	out2, err := hAcc.svc.Execute(ctx, job2, hAcc.cfg)
	if err != nil {
		t.Fatalf("Accepted test run 2: %v", err)
	}
	if out2.Stage2Clusters < 1 || hAcc.client.ActiveCount() <= accCallsBefore {
		t.Fatalf("Accepted test run 2 must invoke Stage 2: clusters=%d calls=%d", out2.Stage2Clusters, hAcc.client.ActiveCount())
	}
	if out2.Applied != 0 {
		t.Fatalf("Accepted test run 2 MUST NOT re-emit already-accepted fingerprint: applied=%d", out2.Applied)
	}
	propsAfterAcc := hAcc.allCurrentProposals()
	if len(propsAfterAcc) != 1 || propsAfterAcc[0].Status != model.ProposalStatusAccepted {
		t.Fatalf("expected only original accepted proposal, got %+v", propsAfterAcc)
	}

	// 2. Deferred proposal fingerprint suppresses duplicate emission, while Superseded does NOT.
	hDef := newDreamHarness(t)
	reviewDef := governance.NewReviewService(hDef.st, governance.WithReviewClock(hDef.clk.Now))
	tD := hDef.clk.NowUS() - int64(2*time.Hour/time.Microsecond)
	scopeDef := model.Scope{Kind: model.ScopeRepository, RepositoryID: hDef.repoID}

	obsDOld := hDef.seedObservation(
		hDef.repoID, "s-def-old", "Legacy feature flag alpha in flags.go",
		tD-500_000, model.SourceRoleTool, model.ContentTrustObserved, "",
	)
	obsDNew := hDef.seedObservation(
		hDef.repoID, "s-def-new", "Removed legacy feature flag alpha in flags.go",
		tD+500_000, model.SourceRoleTool, model.ContentTrustObserved, "",
	)
	dDNew := hDef.seedDigest(
		hDef.repoID, "Removed legacy feature flag alpha in flags.go", "updated flags.go",
		[]string{obsDNew.ObsID.String()}, tD+600_000, model.DigestStatusLLMEnriched,
	)
	atomDef := hDef.seedActiveAtom(
		makeAtomDraft(
			model.AtomKindClaim, model.EpistemicUnverified, scopeDef,
			"feature_flags", "alpha", "Legacy feature flag alpha is enabled in flags.go.",
			[]model.SourceObservationID{obsDOld.ObsID}, []string{obsDOld.ObsID.String()},
		),
		model.AuthorityAgentInferred, tD,
	)

	hDef.client.onActive = func(_ context.Context, _ llm.DeepDreamActiveInput, _ llm.AdmissionFunc) (llm.DeepDreamActiveOutput, llm.Usage, error) {
		return llm.DeepDreamActiveOutput{
			Ops: []llm.DeepDreamActiveOp{{
				Action:            llm.DreamActiveDeprecate,
				TargetID:          atomDef.AtomID.String(),
				SupportingDigests: []string{dDNew.SemanticDigestID.String()},
				Reason:            strRef("flag alpha removed in flags.go"),
			}},
		}, llm.Usage{InputTokens: 180, OutputTokens: 60, Calls: 1}, nil
	}

	defJob1 := hDef.makeManualLeasedJob(hDef.repoID)
	defOut1, err := hDef.svc.Execute(ctx, defJob1, hDef.cfg)
	if err != nil || defOut1.Applied != 1 {
		t.Fatalf("Deferred test run 1: applied=%d err=%v", defOut1.Applied, err)
	}
	defProp := hDef.allCurrentProposals()[0]

	hDef.clk.Advance(time.Minute)
	if res, err := reviewDef.ReviseProposalStatus(ctx, governance.ReviseProposalStatusRequest{
		ProposalID:   defProp.ProposalID,
		NextStatus:   model.ProposalStatusDeferred,
		WaitingOn:    []model.ProposalWaitingOn{model.WaitingOnManualReview},
		ReviewReason: strRef("manual_review:wait"),
	}); err != nil || res.Status != governance.ReviewStatusApplied {
		t.Fatalf("defer proposal: res=%+v err=%v", res, err)
	}

	// Run 2: Keep Stage 1 no-op on deferred proposal so it remains Deferred, and verify Stage 2 does not duplicate it.
	hDef.clk.Advance(time.Minute)
	_ = hDef.seedDigest(
		hDef.repoID, "Legacy feature flag alpha check in flags.go", "checked flags.go",
		[]string{obsDNew.ObsID.String()}, hDef.clk.NowUS()-500, model.DigestStatusLLMEnriched,
	)
	hDef.client.onCleanup = func(_ context.Context, _ llm.DeepDreamCleanupInput, _ llm.AdmissionFunc) (llm.DeepDreamCleanupOutput, llm.Usage, error) {
		return llm.DeepDreamCleanupOutput{}, llm.Usage{InputTokens: 100, OutputTokens: 20, Calls: 1}, nil
	}
	defCallsBefore := hDef.client.ActiveCount()
	defJob2 := hDef.makeManualLeasedJob(hDef.repoID)
	defOut2, err := hDef.svc.Execute(ctx, defJob2, hDef.cfg)
	if err != nil {
		t.Fatalf("Deferred test run 2: %v", err)
	}
	if defOut2.Stage2Clusters < 1 || hDef.client.ActiveCount() <= defCallsBefore {
		t.Fatalf("Deferred test run 2 must invoke Stage 2: clusters=%d calls=%d", defOut2.Stage2Clusters, hDef.client.ActiveCount())
	}
	if defOut2.Applied != 0 || len(hDef.allCurrentProposals()) != 1 {
		t.Fatalf("Deferred fingerprint MUST suppress duplicate Stage 2 proposal: applied=%d props=%d", defOut2.Applied, len(hDef.allCurrentProposals()))
	}

	// Verify Superseded proposal does NOT suppress emitActiveProposal (matching extract/emit.go).
	hSup := newDreamHarness(t)
	reviewSup := governance.NewReviewService(hSup.st, governance.WithReviewClock(hSup.clk.Now))
	tS := hSup.clk.NowUS() - int64(2*time.Hour/time.Microsecond)
	scopeSup := model.Scope{Kind: model.ScopeRepository, RepositoryID: hSup.repoID}

	obsSOld := hSup.seedObservation(
		hSup.repoID, "s-sup-old", "Legacy worker mode in worker.go",
		tS-500_000, model.SourceRoleTool, model.ContentTrustObserved, "",
	)
	obsSNew := hSup.seedObservation(
		hSup.repoID, "s-sup-new", "Removed legacy worker mode in worker.go",
		tS+500_000, model.SourceRoleTool, model.ContentTrustObserved, "",
	)
	dSNew := hSup.seedDigest(
		hSup.repoID, "Removed legacy worker mode in worker.go", "updated worker.go",
		[]string{obsSNew.ObsID.String()}, tS+600_000, model.DigestStatusLLMEnriched,
	)
	atomSup := hSup.seedActiveAtom(
		makeAtomDraft(
			model.AtomKindClaim, model.EpistemicUnverified, scopeSup,
			"worker_mode", "legacy", "Legacy worker mode is active in worker.go.",
			[]model.SourceObservationID{obsSOld.ObsID}, []string{obsSOld.ObsID.String()},
		),
		model.AuthorityAgentInferred, tS,
	)
	hSup.client.onActive = func(_ context.Context, _ llm.DeepDreamActiveInput, _ llm.AdmissionFunc) (llm.DeepDreamActiveOutput, llm.Usage, error) {
		return llm.DeepDreamActiveOutput{
			Ops: []llm.DeepDreamActiveOp{{
				Action:            llm.DreamActiveDeprecate,
				TargetID:          atomSup.AtomID.String(),
				SupportingDigests: []string{dSNew.SemanticDigestID.String()},
				Reason:            strRef("legacy worker mode removed"),
			}},
		}, llm.Usage{InputTokens: 180, OutputTokens: 60, Calls: 1}, nil
	}

	supJob1 := hSup.makeManualLeasedJob(hSup.repoID)
	supOut1, err := hSup.svc.Execute(ctx, supJob1, hSup.cfg)
	if err != nil || supOut1.Applied != 1 {
		t.Fatalf("Superseded test run 1: applied=%d err=%v", supOut1.Applied, err)
	}
	supProp := hSup.allCurrentProposals()[0]
	hSup.clk.Advance(time.Minute)
	if res, err := reviewSup.ReviseProposalStatus(ctx, governance.ReviseProposalStatusRequest{
		ProposalID:   supProp.ProposalID,
		NextStatus:   model.ProposalStatusSuperseded,
		ReviewReason: strRef("manual_review:superseded"),
	}); err != nil || res.Status != governance.ReviewStatusApplied {
		t.Fatalf("supersede proposal: res=%+v err=%v", res, err)
	}

	hSup.clk.Advance(time.Minute)
	_ = hSup.seedDigest(
		hSup.repoID, "Legacy worker mode recheck in worker.go", "rechecked worker.go",
		[]string{obsSNew.ObsID.String()}, hSup.clk.NowUS()-500, model.DigestStatusLLMEnriched,
	)
	supJob2 := hSup.makeManualLeasedJob(hSup.repoID)
	supOut2, err := hSup.svc.Execute(ctx, supJob2, hSup.cfg)
	if err != nil {
		t.Fatalf("Superseded test run 2: %v", err)
	}
	if supOut2.Applied != 1 || len(hSup.allCurrentProposals()) != 2 {
		t.Fatalf("Superseded proposal MUST NOT suppress re-emission: applied=%d props=%d", supOut2.Applied, len(hSup.allCurrentProposals()))
	}
}

func TestExecute_ContextCancelTimeoutAndStaleAttemptFencing(t *testing.T) {
	t.Run("MidHTTPCancelAndDeadlineExceededNeverWrapIntoBaseConflict", func(t *testing.T) {
		for _, wantErr := range []error{context.Canceled, context.DeadlineExceeded} {
			h := newDreamHarness(t)
			t0 := h.clk.NowUS() - int64(time.Hour/time.Microsecond)
			obs := h.seedObservation(
				h.repoID, "s-ctx", "Context cancel/timeout observation",
				t0, model.SourceRoleTool, model.ContentTrustObserved, "",
			)
			draft := makeAtomDraft(
				model.AtomKindClaim, model.EpistemicUnverified,
				model.Scope{Kind: model.ScopeRepository, RepositoryID: h.repoID},
				"ctx_mod", "rule", "Preserve context errors.",
				[]model.SourceObservationID{obs.ObsID}, []string{obs.ObsID.String()},
			)
			prop := h.seedAtomProposal(
				draft, model.ProposalCreatedByAgent, model.ProposalStatusPending,
				[]string{obs.ObsID.String()}, []string{obs.ObsID.String()}, t0+1000,
			)

			callCtx, cancel := context.WithCancel(context.Background())
			if errors.Is(wantErr, context.DeadlineExceeded) {
				cancel()
				var dCancel context.CancelFunc
				callCtx, dCancel = context.WithDeadline(context.Background(), time.Now().Add(250*time.Millisecond))
				defer dCancel()
			} else {
				defer cancel()
			}

			h.client.onCleanup = func(ctx context.Context, _ llm.DeepDreamCleanupInput, _ llm.AdmissionFunc) (llm.DeepDreamCleanupOutput, llm.Usage, error) {
				if errors.Is(wantErr, context.Canceled) {
					cancel()
					return llm.DeepDreamCleanupOutput{}, llm.Usage{}, context.Canceled
				}
				<-ctx.Done()
				return llm.DeepDreamCleanupOutput{}, llm.Usage{}, llm.ErrTimeout
			}

			job := h.makeManualLeasedJob(h.repoID)
			_, err := h.svc.Execute(callCtx, job, h.cfg)
			if !errors.Is(err, wantErr) {
				t.Fatalf("expected %v, got %v", wantErr, err)
			}
			if errors.Is(err, ErrBaseConflict) {
				t.Fatalf("%v must NOT be swallowed into ErrBaseConflict: %v", wantErr, err)
			}
			if got := h.currentProposal(prop.ProposalID); got.Status != model.ProposalStatusPending {
				t.Fatalf("aborted run must leave proposal pending, got %s", got.Status)
			}
		}
	})

	t.Run("PostHTTPAdmissionCancelReturnsContextCanceled", func(t *testing.T) {
		h := newDreamHarness(t)
		t0 := h.clk.NowUS() - int64(time.Hour/time.Microsecond)
		obs := h.seedObservation(
			h.repoID, "s-post-cancel", "Post HTTP cancel observation",
			t0, model.SourceRoleTool, model.ContentTrustObserved, "",
		)
		draft := makeAtomDraft(
			model.AtomKindClaim, model.EpistemicUnverified,
			model.Scope{Kind: model.ScopeRepository, RepositoryID: h.repoID},
			"post_ctx", "rule", "Check ctx before post-HTTP admission.",
			[]model.SourceObservationID{obs.ObsID}, []string{obs.ObsID.String()},
		)
		prop := h.seedAtomProposal(
			draft, model.ProposalCreatedByAgent, model.ProposalStatusPending,
			[]string{obs.ObsID.String()}, []string{obs.ObsID.String()}, t0+1000,
		)

		callCtx, cancel := context.WithCancel(context.Background())
		defer cancel()

		h.client.onCleanup = func(_ context.Context, _ llm.DeepDreamCleanupInput, _ llm.AdmissionFunc) (llm.DeepDreamCleanupOutput, llm.Usage, error) {
			cancel()
			return llm.DeepDreamCleanupOutput{
				Decisions: []llm.DeepDreamCleanupDecision{{
					ProposalID: prop.ProposalID.String(),
					Action:     llm.DreamCleanupReject,
					Reason:     strRef("rejected"),
				}},
			}, llm.Usage{InputTokens: 50, OutputTokens: 20, Calls: 1}, nil
		}

		job := h.makeManualLeasedJob(h.repoID)
		_, err := h.svc.Execute(callCtx, job, h.cfg)
		if !errors.Is(err, context.Canceled) || errors.Is(err, ErrBaseConflict) {
			t.Fatalf("expected raw context.Canceled on post-HTTP admission, got %v", err)
		}
	})

	t.Run("StaleAttemptCannotOverwriteReclaimedLiveJob", func(t *testing.T) {
		h := newDreamHarness(t)
		t0 := h.clk.NowUS() - int64(time.Hour/time.Microsecond)
		obs := h.seedObservation(
			h.repoID, "s-stale", "Stale attempt fencing observation",
			t0, model.SourceRoleTool, model.ContentTrustObserved, "",
		)
		draft := makeAtomDraft(
			model.AtomKindClaim, model.EpistemicUnverified,
			model.Scope{Kind: model.ScopeRepository, RepositoryID: h.repoID},
			"stale_fence", "rule", "Stale worker must not commit.",
			[]model.SourceObservationID{obs.ObsID}, []string{obs.ObsID.String()},
		)
		prop := h.seedAtomProposal(
			draft, model.ProposalCreatedByAgent, model.ProposalStatusPending,
			[]string{obs.ObsID.String()}, []string{obs.ObsID.String()}, t0+1000,
		)

		workerA := h.makeManualLeasedJob(h.repoID)
		workerA.Attempt = 2
		if err := h.st.WithWriteTx(context.Background(), func(tx *store.Tx) error {
			return tx.UpsertJob(workerA)
		}); err != nil {
			t.Fatal(err)
		}

		liveWorkerB := workerA
		liveWorkerB.Attempt = 4
		leaseB := *workerA.LeaseUntilUS + int64(5*time.Minute/time.Microsecond)
		liveWorkerB.LeaseUntilUS = &leaseB

		h.client.onCleanup = func(_ context.Context, _ llm.DeepDreamCleanupInput, _ llm.AdmissionFunc) (llm.DeepDreamCleanupOutput, llm.Usage, error) {
			// Worker B reclaims and leases attempt=4 while Worker A's LeaseUntilUS is still in the future.
			if err := h.st.WithWriteTx(context.Background(), func(tx *store.Tx) error {
				return tx.UpsertJob(liveWorkerB)
			}); err != nil {
				t.Errorf("seed liveWorkerB: %v", err)
			}
			return llm.DeepDreamCleanupOutput{
				Decisions: []llm.DeepDreamCleanupDecision{{
					ProposalID: prop.ProposalID.String(),
					Action:     llm.DreamCleanupReject,
					Reason:     strRef("rejected"),
				}},
			}, llm.Usage{InputTokens: 100, OutputTokens: 30, Calls: 1}, nil
		}

		_, err := h.svc.Execute(context.Background(), workerA, h.cfg)
		if !errors.Is(err, ErrLeaseExpired) {
			t.Fatalf("expected ErrLeaseExpired for stale worker A, got %v", err)
		}
		if got := h.currentProposal(prop.ProposalID); got.Status != model.ProposalStatusPending {
			t.Fatalf("stale worker A must leave proposal untouched, got %s", got.Status)
		}
		if err := h.st.WithReadTx(context.Background(), func(rx *store.ReadTx) error {
			got, err := rx.GetJob(workerA.JobID)
			if err != nil {
				return err
			}
			if got.State != "leased" || got.Attempt != 4 || got.LeaseUntilUS == nil || *got.LeaseUntilUS != leaseB {
				t.Fatalf("stale worker A clobbered live Worker B: state=%q attempt=%d lease=%v", got.State, got.Attempt, got.LeaseUntilUS)
			}
			return nil
		}); err != nil {
			t.Fatal(err)
		}
	})
}

// TestExecute_TerminalAndDeferredUpdatedSeqPreventsSelfRetrigger verifies R2-BUG-019:
//  1. Phase 3 stamps terminalJob.UpdatedSeq = tx.Seq() (>= max written atom/proposal seq)
//     even when job.UpdatedSeq carries a prior ClaimJob sequence.
//  2. PlanScheduled does NOT self-retrigger on AutoDream's own Stage 1/Stage 2 outputs
//     with zero new user activity.
//  3. wasAlreadyAuditedUnchanged and buildPendingClusters treat Stage 2 emitted proposals
//     (review_reason == nil) as already audited unchanged.
//  4. deferJobForBudget also stamps cur.UpdatedSeq = tx.Seq() instead of keeping stale seq.
func TestExecute_TerminalAndDeferredUpdatedSeqPreventsSelfRetrigger(t *testing.T) {
	ctx := context.Background()

	t.Run("SucceededJobAdvancesSeqPreventingSelfRetriggerAndStage2Reaudit", func(t *testing.T) {
		h := newDreamHarness(t)
		h.cfg.Dreaming.DeepEnabled = true
		h.cfg.Dreaming.DeepMinDelta = 1
		h.cfg.Dreaming.DeepAutoAcceptDescriptive = true
		if d, ok := config.DurationFromSeconds(60); ok {
			h.cfg.Dreaming.DeepInterval = d
		}

		t0 := h.clk.NowUS() - int64(2*time.Hour/time.Microsecond)
		repoScope := model.Scope{Kind: model.ScopeRepository, RepositoryID: h.repoID}

		obs1 := h.seedObservation(
			h.repoID, "sess-seq-1", "Cache TTL uses 300s sliding window in cache.go",
			t0, model.SourceRoleTool, model.ContentTrustObserved, "",
		)
		d1 := h.seedDigest(
			h.repoID, "Cache TTL uses 300s sliding window in cache.go", "inspected cache.go",
			[]string{obs1.ObsID.String()}, t0+100_000, model.DigestStatusLLMEnriched,
		)

		// Active atom older than obs2/d2 so Stage 2 replace passes time monotonicity (review_reason == nil).
		activeAtom := h.seedActiveAtom(
			makeAtomDraft(
				model.AtomKindClaim, model.EpistemicUnverified, repoScope,
				"redis_client", "port", "Redis client connects to port 6379 in redis.go.",
				[]model.SourceObservationID{obs1.ObsID}, []string{obs1.ObsID.String()},
			),
			model.AuthorityAgentInferred,
			t0+200_000,
		)
		obs2 := h.seedObservation(
			h.repoID, "sess-seq-2", "Redis port migrated to 6380 in redis.go and cache TTL 300s confirmed",
			t0+300_000, model.SourceRoleTool, model.ContentTrustObserved, "",
		)
		d2 := h.seedDigest(
			h.repoID, "Redis client port migrated to 6380 in redis.go and cache TTL confirmed", "verified redis.go",
			[]string{obs2.ObsID.String()}, t0+400_000, model.DigestStatusLLMEnriched,
		)

		// Pending Stage 1 proposal backed by >=2 repo digests so Stage 1 auto-accepts an atom!
		claimDraft := makeAtomDraft(
			model.AtomKindClaim, model.EpistemicUnverified, repoScope,
			"cache.go", "ttl_policy", "Cache TTL uses a 300s sliding window across cache.go workers.",
			[]model.SourceObservationID{obs1.ObsID},
			[]string{d1.SemanticDigestID.String(), d2.SemanticDigestID.String()},
		)
		pStage1 := h.seedAtomProposal(
			claimDraft, model.ProposalCreatedByAgent, model.ProposalStatusPending,
			[]string{d1.SemanticDigestID.String(), d2.SemanticDigestID.String()},
			[]string{obs1.ObsID.String()}, t0+500_000,
		)

		// Plan scheduled job, persist queued, then claim/lease & reload from SQLite so UpdatedSeq > 0.
		planned, err := h.svc.PlanScheduled(ctx, h.cfg, h.cfgHash, h.clk.NowUS(), 4)
		if err != nil || len(planned) != 1 {
			t.Fatalf("PlanScheduled initial: len=%d err=%v", len(planned), err)
		}
		if err := h.st.WithWriteTx(ctx, func(tx *store.Tx) error {
			j := planned[0]
			j.UpdatedSeq = tx.Seq()
			return tx.UpsertJob(j)
		}); err != nil {
			t.Fatalf("persist queued job: %v", err)
		}
		leaseUntil := h.clk.NowUS() + int64(5*time.Minute/time.Microsecond)
		if err := h.st.WithWriteTx(ctx, func(tx *store.Tx) error {
			j := planned[0]
			j.State = "leased"
			j.LeaseUntilUS = &leaseUntil
			j.OccurredAtUS = h.clk.NowUS()
			j.UpdatedSeq = tx.Seq()
			return tx.UpsertJob(j)
		}); err != nil {
			t.Fatalf("claim/lease job: %v", err)
		}
		var claimedJob store.Job
		if err := h.st.WithReadTx(ctx, func(rx *store.ReadTx) error {
			got, err := rx.GetJob(planned[0].JobID)
			if err != nil {
				return err
			}
			claimedJob = *got
			return nil
		}); err != nil {
			t.Fatalf("reload claimed job: %v", err)
		}
		if claimedJob.UpdatedSeq <= 0 {
			t.Fatalf("expected non-zero claimed UpdatedSeq, got %d", claimedJob.UpdatedSeq)
		}

		h.client.onCleanup = func(
			_ context.Context, _ llm.DeepDreamCleanupInput, _ llm.AdmissionFunc,
		) (llm.DeepDreamCleanupOutput, llm.Usage, error) {
			return llm.DeepDreamCleanupOutput{
				Decisions: []llm.DeepDreamCleanupDecision{{
					ProposalID:            pStage1.ProposalID.String(),
					Action:                llm.DreamCleanupKeep,
					AutoAcceptRecommended: true,
				}},
			}, llm.Usage{InputTokens: 120, OutputTokens: 40, Calls: 1}, nil
		}
		h.client.onActive = func(
			_ context.Context, _ llm.DeepDreamActiveInput, _ llm.AdmissionFunc,
		) (llm.DeepDreamActiveOutput, llm.Usage, error) {
			return llm.DeepDreamActiveOutput{
				Ops: []llm.DeepDreamActiveOp{{
					Action:            llm.DreamActiveReplace,
					TargetID:          activeAtom.AtomID.String(),
					SupportingDigests: []string{d2.SemanticDigestID.String()},
					RefinedAtom: refinedAtom(
						model.AtomKindClaim, "redis_client", "port",
						"Redis client connects to port 6380 in redis.go.",
					),
				}},
			}, llm.Usage{InputTokens: 140, OutputTokens: 50, Calls: 1}, nil
		}

		out, err := h.svc.Execute(ctx, claimedJob, h.cfg)
		if err != nil {
			t.Fatalf("Execute claimed job: %v", err)
		}
		if len(out.AutoAcceptedAtoms) != 1 || out.Applied < 2 {
			t.Fatalf("expected Stage 1 auto-accept + Stage 2 replace applied, got out=%+v", out)
		}

		// Verify terminal job updated_seq >= max(written_seq) and > claimedSeq.
		var (
			gotJob        *store.Job
			maxWrittenSeq int64
			lastRunSeq    int64
			snap          *repoSnapshot
		)
		if err := h.st.WithReadTx(ctx, func(rx *store.ReadTx) error {
			var err error
			gotJob, err = rx.GetJob(claimedJob.JobID)
			if err != nil {
				return err
			}
			stmt, _, err := rx.Conn().Prepare(`
				SELECT MAX(seq) FROM (
					SELECT COALESCE(MAX(updated_seq), 0) AS seq FROM atoms WHERE repository_id = ?
					UNION ALL
					SELECT COALESCE(MAX(updated_seq), 0) AS seq FROM proposals WHERE repository_id = ?
				)
			`)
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
			lastRunSeq, _, err = repoLastSucceededRun(rx.Conn(), h.repoID.String())
			if err != nil {
				return err
			}
			snap, err = loadRepoSnapshot(ctx, rx, h.repoID, nil)
			return err
		}); err != nil {
			t.Fatalf("verify persisted state: %v", err)
		}
		if gotJob.State != "succeeded" {
			t.Fatalf("expected succeeded job state, got %q", gotJob.State)
		}
		if gotJob.UpdatedSeq <= claimedJob.UpdatedSeq {
			t.Fatalf("terminal job retained stale updated_seq=%d <= claimed_seq=%d",
				gotJob.UpdatedSeq, claimedJob.UpdatedSeq)
		}
		if gotJob.UpdatedSeq < maxWrittenSeq {
			t.Fatalf("terminal job updated_seq=%d < max_written_seq=%d", gotJob.UpdatedSeq, maxWrittenSeq)
		}
		if lastRunSeq < maxWrittenSeq {
			t.Fatalf("repoLastSucceededRun=%d < max_written_seq=%d", lastRunSeq, maxWrittenSeq)
		}

		// With zero new user activity and cooldown elapsed, PlanScheduled MUST NOT self-retrigger!
		h.clk.Advance(2 * time.Minute)
		retriggered, err := h.svc.PlanScheduled(ctx, h.cfg, h.cfgHash, h.clk.NowUS(), 4)
		if err != nil {
			t.Fatalf("PlanScheduled after run: %v", err)
		}
		if len(retriggered) != 0 {
			t.Fatalf("PlanScheduled self-retriggered on AutoDream's own outputs: got %d jobs (%+v)",
				len(retriggered), retriggered)
		}

		// Stage 2 emitted proposal (review_reason == nil) MUST be treated as audited unchanged!
		var stage2Prop *model.RevisionProposal
		for _, p := range snap.Proposals {
			if p.Status == model.ProposalStatusPending && p.Operation == model.ProposalOpReplace {
				pCopy := p
				stage2Prop = &pCopy
				break
			}
		}
		if stage2Prop == nil {
			t.Fatal("expected Stage 2 emitted pending replace proposal in snapshot")
		}
		if stage2Prop.ReviewReason != nil {
			t.Fatalf("expected Stage 2 emitted proposal review_reason == nil, got %q", *stage2Prop.ReviewReason)
		}
		propSeq := snap.ProposalSeqs[stage2Prop.ProposalRevisionID]
		if !wasAlreadyAuditedUnchanged(snap, *stage2Prop, propSeq, snap.LastRunSeq) {
			t.Fatalf("Stage 2 proposal (seq=%d, lastRunSeq=%d) must be treated as already audited unchanged",
				propSeq, snap.LastRunSeq)
		}
		if clusters := buildPendingClusters(snap, 8); len(clusters) != 0 {
			t.Fatalf("expected 0 Stage 1 pending clusters after Stage 2 emission, got %d", len(clusters))
		}
	})

	t.Run("DeferJobForBudgetAdvancesUpdatedSeq", func(t *testing.T) {
		h := newDreamHarness(t)
		t0 := h.clk.NowUS() - int64(time.Hour/time.Microsecond)
		obs := h.seedObservation(
			h.repoID, "sess-defer", "Defer budget test observation",
			t0, model.SourceRoleTool, model.ContentTrustObserved, "",
		)
		draft := makeAtomDraft(
			model.AtomKindClaim, model.EpistemicUnverified,
			model.Scope{Kind: model.ScopeRepository, RepositoryID: h.repoID},
			"budget_defer", "rule", "Defer budget job must advance updated_seq.",
			[]model.SourceObservationID{obs.ObsID}, []string{obs.ObsID.String()},
		)
		_ = h.seedAtomProposal(
			draft, model.ProposalCreatedByAgent, model.ProposalStatusPending,
			[]string{obs.ObsID.String()}, []string{obs.ObsID.String()}, t0+1000,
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
		}); err != nil {
			t.Fatalf("reload leased job: %v", err)
		}
		if claimedJob.UpdatedSeq <= 0 {
			t.Fatalf("expected non-zero claimed UpdatedSeq, got %d", claimedJob.UpdatedSeq)
		}

		cfgExhausted := h.cfg
		cfgExhausted.Llm.DailyCallBudget = 0
		out, err := h.svc.Execute(ctx, claimedJob, cfgExhausted)
		if !errors.Is(err, ErrBudgetExhausted) || !out.DeferredBudget {
			t.Fatalf("expected ErrBudgetExhausted + DeferredBudget, got out=%+v err=%v", out, err)
		}

		var parked *store.Job
		if err := h.st.WithReadTx(ctx, func(rx *store.ReadTx) error {
			var err error
			parked, err = rx.GetJob(claimedJob.JobID)
			return err
		}); err != nil {
			t.Fatalf("GetJob after budget deferral: %v", err)
		}
		if parked.State != "queued" || parked.LeaseUntilUS != nil {
			t.Fatalf("expected queued deferred job, got %+v", parked)
		}
		if parked.UpdatedSeq <= claimedJob.UpdatedSeq {
			t.Fatalf("deferJobForBudget retained stale updated_seq=%d <= claimed_seq=%d",
				parked.UpdatedSeq, claimedJob.UpdatedSeq)
		}
	})
}
