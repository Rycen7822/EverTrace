package dream

import (
	"context"
	"strings"
	"testing"
	"time"

	"evertrace/internal/llm"
	"evertrace/internal/model"
	"evertrace/internal/pipeline/extract"
)

// TestStage1_ClusterMergeRefineRejectDefer_AndAntiThrashing verifies Union-Find
// clustering, merge/refine/reject/defer transitions, and anti-thrashing skip of
// unchanged audited clusters (0 LLM calls even on manual trigger!).
func TestStage1_ClusterMergeRefineRejectDefer_AndAntiThrashing(t *testing.T) {
	h := newDreamHarness(t)
	t0 := h.clk.NowUS() - int64(time.Hour/time.Microsecond)

	obs1 := h.seedObservation(h.repoID, "s1", "HTTP client uses 30s timeout and retries status 429", t0, model.SourceRoleTool, model.ContentTrustObserved, "")
	d1 := h.seedDigest(h.repoID, "HTTP client timeout and retry rules", "checked client.go", []string{obs1.ObsID.String()}, t0+1000, model.DigestStatusLLMEnriched)
	repoScope := model.Scope{Kind: model.ScopeRepository, RepositoryID: h.repoID}

	// Two overlapping proposals -> Union-Find clusters them together for merge.
	pKeeper := h.seedAtomProposal(
		makeAtomDraft(model.AtomKindClaim, model.EpistemicUnverified, repoScope, "http_client", "timeout", "HTTP client sets 30s timeout in client.go.", []model.SourceObservationID{obs1.ObsID}, []string{d1.SemanticDigestID.String()}),
		model.ProposalCreatedByAgent, model.ProposalStatusPending, []string{d1.SemanticDigestID.String()}, []string{obs1.ObsID.String()}, t0+2000,
	)
	pLoser := h.seedAtomProposal(
		makeAtomDraft(model.AtomKindClaim, model.EpistemicUnverified, repoScope, "http_client", "retry", "HTTP client retries 429 responses in client.go.", []model.SourceObservationID{obs1.ObsID}, []string{d1.SemanticDigestID.String()}),
		model.ProposalCreatedByAgent, model.ProposalStatusPending, []string{d1.SemanticDigestID.String()}, []string{obs1.ObsID.String()}, t0+2100,
	)

	// Separate proposal to refine.
	obs2 := h.seedObservation(h.repoID, "s2", "Vector arena stores SQ8 quantized int8 embeddings", t0+500, model.SourceRoleTool, model.ContentTrustObserved, "")
	pRefine := h.seedAtomProposal(
		makeAtomDraft(model.AtomKindClaim, model.EpistemicUnverified, repoScope, "vector_arena", "format", "Vector arena uses SQ8 quantized embeddings in arena.go.", []model.SourceObservationID{obs2.ObsID}, []string{obs2.ObsID.String()}),
		model.ProposalCreatedByAgent, model.ProposalStatusPending, []string{obs2.ObsID.String()}, []string{obs2.ObsID.String()}, t0+2200,
	)

	// Separate proposal to reject.
	obs3 := h.seedObservation(h.repoID, "s3", "Temporary debug flag ignored", t0+600, model.SourceRoleAssistant, model.ContentTrustObserved, "")
	pReject := h.seedAtomProposal(
		makeAtomDraft(model.AtomKindClaim, model.EpistemicUnverified, repoScope, "debug_tmp", "flag", "Temporary scratch debug flag enabled locally.", []model.SourceObservationID{obs3.ObsID}, []string{obs3.ObsID.String()}),
		model.ProposalCreatedByAgent, model.ProposalStatusPending, []string{obs3.ObsID.String()}, []string{obs3.ObsID.String()}, t0+2300,
	)

	// Separate proposal to defer.
	obs4 := h.seedObservation(h.repoID, "s4", "Sharding partition count tentative", t0+700, model.SourceRoleAssistant, model.ContentTrustObserved, "")
	pDefer := h.seedAtomProposal(
		makeAtomDraft(model.AtomKindClaim, model.EpistemicUnverified, repoScope, "shard_ring", "partitions", "Shard ring might migrate to 16 partitions later.", []model.SourceObservationID{obs4.ObsID}, []string{obs4.ObsID.String()}),
		model.ProposalCreatedByAgent, model.ProposalStatusPending, []string{obs4.ObsID.String()}, []string{obs4.ObsID.String()}, t0+2400,
	)

	h.client.onCleanup = func(_ context.Context, in llm.DeepDreamCleanupInput, _ llm.AdmissionFunc) (llm.DeepDreamCleanupOutput, llm.Usage, error) {
		var decisions []llm.DeepDreamCleanupDecision
		for _, p := range in.Proposals {
			switch p.ProposalID {
			case pKeeper.ProposalID.String():
				decisions = append(decisions, llm.DeepDreamCleanupDecision{
					ProposalID:        pKeeper.ProposalID.String(),
					Action:            llm.DreamCleanupMerge,
					MergedProposalIDs: []string{pLoser.ProposalID.String()},
					RefinedAtom:       refinedAtom(model.AtomKindClaim, "http_client", "timeout_and_retry", "HTTP client sets 30s timeout and retries 429 responses in client.go."),
				})
			case pRefine.ProposalID.String():
				decisions = append(decisions, llm.DeepDreamCleanupDecision{
					ProposalID:  pRefine.ProposalID.String(),
					Action:      llm.DreamCleanupRefine,
					RefinedAtom: refinedAtom(model.AtomKindClaim, "vector_arena", "quantization_format", "Vector arena stores SQ8 int8 quantized embeddings in arena.go."),
				})
			case pReject.ProposalID.String():
				decisions = append(decisions, llm.DeepDreamCleanupDecision{
					ProposalID: pReject.ProposalID.String(),
					Action:     llm.DreamCleanupReject,
					Reason:     strRef("transient local debug scratch"),
				})
			case pDefer.ProposalID.String():
				w := llm.DreamDeferNewEvidence
				decisions = append(decisions, llm.DeepDreamCleanupDecision{
					ProposalID:     pDefer.ProposalID.String(),
					Action:         llm.DreamCleanupDefer,
					DeferWaitingOn: &w,
					Reason:         strRef("needs confirmation"),
				})
			}
		}
		return llm.DeepDreamCleanupOutput{Decisions: decisions}, llm.Usage{InputTokens: 200, OutputTokens: 80, Calls: 1}, nil
	}

	// Run 1: applies merge + refine + reject + defer.
	job1 := h.makeManualLeasedJob(h.repoID)
	out1, err := h.svc.Execute(context.Background(), job1, h.cfg)
	if err != nil {
		t.Fatalf("Execute run 1: %v", err)
	}
	if out1.Applied != 4 {
		t.Fatalf("want 4 applied cleanup decisions, got %d", out1.Applied)
	}
	callsAfterRun1 := h.client.CleanupCount()
	if callsAfterRun1 == 0 {
		t.Fatalf("expected >0 Stage 1 LLM calls in run 1")
	}

	gotKeeper := h.currentProposal(pKeeper.ProposalID)
	if gotKeeper.Status != model.ProposalStatusPending || gotKeeper.ReviewReason == nil || *gotKeeper.ReviewReason != Kind {
		t.Fatalf("keeper unexpected state: %+v", gotKeeper)
	}
	if !strings.Contains(gotKeeper.Payload.Atom.Draft.Value.Text, "30s") || !strings.Contains(gotKeeper.Payload.Atom.Draft.Value.Text, "429") {
		t.Fatalf("keeper merged text lost details: %s", gotKeeper.Payload.Atom.Draft.Value.Text)
	}

	gotLoser := h.currentProposal(pLoser.ProposalID)
	if gotLoser.Status != model.ProposalStatusSuperseded || gotLoser.ReviewReason == nil || *gotLoser.ReviewReason != ReviewReasonMerged {
		t.Fatalf("loser should be Superseded with %s, got status=%s reason=%v", ReviewReasonMerged, gotLoser.Status, gotLoser.ReviewReason)
	}

	gotRefine := h.currentProposal(pRefine.ProposalID)
	if gotRefine.Status != model.ProposalStatusPending || gotRefine.Payload.Atom.Draft.Value.Predicate != "quantization_format" {
		t.Fatalf("refined proposal unexpected: %+v", gotRefine)
	}

	gotReject := h.currentProposal(pReject.ProposalID)
	if gotReject.Status != model.ProposalStatusRejected || gotReject.ReviewReason == nil || !strings.HasPrefix(*gotReject.ReviewReason, "deep_dream_v1:") {
		t.Fatalf("rejected proposal unexpected: status=%s reason=%v", gotReject.Status, gotReject.ReviewReason)
	}

	gotDefer := h.currentProposal(pDefer.ProposalID)
	if gotDefer.Status != model.ProposalStatusDeferred || len(gotDefer.WaitingOn) != 1 || gotDefer.WaitingOn[0] != model.WaitingOnNewEvidence {
		t.Fatalf("deferred proposal unexpected: status=%s waiting=%v", gotDefer.Status, gotDefer.WaitingOn)
	}

	// Run 2 (manual trigger, NO new evidence): anti-thrashing MUST make 0 LLM calls!
	h.clk.Advance(time.Minute)
	job2 := h.makeManualLeasedJob(h.repoID)
	out2, err := h.svc.Execute(context.Background(), job2, h.cfg)
	if err != nil {
		t.Fatalf("Execute run 2: %v", err)
	}
	if h.client.CleanupCount() != callsAfterRun1 || out2.Stage1Clusters != 0 || out2.Applied != 0 {
		t.Fatalf("anti-thrashing failed: run2 Stage1Clusters=%d Applied=%d totalCalls=%d (was %d)",
			out2.Stage1Clusters, out2.Applied, h.client.CleanupCount(), callsAfterRun1)
	}
}

// TestStage1_DeferredRecurrenceWake_AndProposalAudit verifies that a Deferred
// proposal wakes up when a matching new digest arrives (sim >= 0.20), revives
// to Pending with merged evidence_refs and cleared waiting_on, and increments
// recurrence_count in unified SQLite proposal_audits.
func TestStage1_DeferredRecurrenceWake_AndProposalAudit(t *testing.T) {
	h := newDreamHarness(t)
	t0 := h.clk.NowUS() - int64(2*time.Hour/time.Microsecond)
	repoScope := model.Scope{Kind: model.ScopeRepository, RepositoryID: h.repoID}

	obs1 := h.seedObservation(h.repoID, "s1", "GraphQL gateway enforces 64KB query payload cap", t0, model.SourceRoleTool, model.ContentTrustObserved, "")
	pDef := h.seedAtomProposal(
		makeAtomDraft(model.AtomKindClaim, model.EpistemicUnverified, repoScope, "graphql_gateway", "payload_cap", "GraphQL gateway enforces a 64KB query payload cap in gateway.go.", []model.SourceObservationID{obs1.ObsID}, []string{obs1.ObsID.String()}),
		model.ProposalCreatedByAgent,
		model.ProposalStatusDeferred,
		[]string{obs1.ObsID.String()},
		[]string{obs1.ObsID.String()},
		t0+1000,
	)

	// Run 1 with no new digest: Deferred proposal stays asleep (0 LLM calls).
	job1 := h.makeManualLeasedJob(h.repoID)
	out1, err := h.svc.Execute(context.Background(), job1, h.cfg)
	if err != nil {
		t.Fatalf("Execute run 1: %v", err)
	}
	if out1.Stage1Clusters != 0 || h.client.CleanupCount() != 0 {
		t.Fatalf("deferred proposal should stay asleep without matching digest, got clusters=%d calls=%d", out1.Stage1Clusters, h.client.CleanupCount())
	}

	// New matching digest arrives AFTER run 1 watermark!
	h.clk.Advance(time.Minute)
	obs2 := h.seedObservation(h.repoID, "s2", "Confirmed GraphQL gateway 64KB query payload cap in gateway.go", h.clk.NowUS()-5000, model.SourceRoleTool, model.ContentTrustObserved, "")
	dNew := h.seedDigest(
		h.repoID,
		"GraphQL gateway enforces 64KB query payload cap in gateway.go",
		"re-verified gateway.go middleware",
		[]string{obs2.ObsID.String()},
		h.clk.NowUS()-1000,
		model.DigestStatusLLMEnriched,
	)

	h.client.onCleanup = func(_ context.Context, in llm.DeepDreamCleanupInput, _ llm.AdmissionFunc) (llm.DeepDreamCleanupOutput, llm.Usage, error) {
		if len(in.Proposals) != 1 || in.Proposals[0].ProposalID != pDef.ProposalID.String() {
			t.Errorf("unexpected cleanup prompt proposals: %+v", in.Proposals)
		}
		if in.Proposals[0].RecurrenceCount != 1 {
			t.Errorf("expected deferred proposal with recurrence_count=1 in prompt, got rec=%d",
				in.Proposals[0].RecurrenceCount)
		}
		return llm.DeepDreamCleanupOutput{
			Decisions: []llm.DeepDreamCleanupDecision{{
				ProposalID: pDef.ProposalID.String(),
				Action:     llm.DreamCleanupKeep,
			}},
		}, llm.Usage{InputTokens: 140, OutputTokens: 40, Calls: 1}, nil
	}

	job2 := h.makeManualLeasedJob(h.repoID)
	out2, err := h.svc.Execute(context.Background(), job2, h.cfg)
	if err != nil {
		t.Fatalf("Execute run 2: %v", err)
	}
	if out2.Applied != 1 || len(out2.RevivedProposals) != 1 {
		t.Fatalf("expected 1 revived proposal, got applied=%d revived=%d", out2.Applied, len(out2.RevivedProposals))
	}

	got := h.currentProposal(pDef.ProposalID)
	if got.Status != model.ProposalStatusPending || len(got.WaitingOn) != 0 || got.ReviewedAtUS != nil {
		t.Fatalf("revived proposal invalid state: status=%s waiting=%v reviewed=%v", got.Status, got.WaitingOn, got.ReviewedAtUS)
	}
	foundDigest := false
	for _, r := range got.EvidenceRefs {
		if r == dNew.SemanticDigestID.String() {
			foundDigest = true
			break
		}
	}
	if !foundDigest {
		t.Fatalf("revived proposal missing recurred digest ref %s in %v", dNew.SemanticDigestID, got.EvidenceRefs)
	}

	audit, ok := h.proposalAudit(pDef.ProposalID)
	if !ok || audit.RecurrenceCount != 1 {
		t.Fatalf("expected proposal_audits recurrence_count=1 in unified SQLite, got ok=%v audit=%+v", ok, audit)
	}
}

// TestStage1_UserProposalAbsoluteImmunity proves that ProposalCreatedBy::User
// proposals NEVER enter Stage 1 prompts AND cannot be rejected, deferred,
// refined, superseded, or auto-accepted even if the LLM hallucinates their ID!
func TestStage1_UserProposalAbsoluteImmunity(t *testing.T) {
	h := newDreamHarness(t)
	t0 := h.clk.NowUS() - int64(time.Hour/time.Microsecond)
	repoScope := model.Scope{Kind: model.ScopeRepository, RepositoryID: h.repoID}

	obs1 := h.seedObservation(h.repoID, "s1", "Billing service uses Stripe webhook secret signing", t0, model.SourceRoleTool, model.ContentTrustObserved, "")
	d1 := h.seedDigest(h.repoID, "Billing service Stripe webhook signing", "audited billing.go", []string{obs1.ObsID.String()}, t0+1000, model.DigestStatusLLMEnriched)

	// Two User proposals (Pending + Deferred) + one overlapping Agent proposal.
	pUserPending := h.seedAtomProposal(
		makeAtomDraft(model.AtomKindClaim, model.EpistemicUnverified, repoScope, "billing", "webhook_signing", "Billing service verifies Stripe webhook signatures in billing.go.", []model.SourceObservationID{obs1.ObsID}, []string{d1.SemanticDigestID.String()}),
		model.ProposalCreatedByUser, model.ProposalStatusPending, []string{d1.SemanticDigestID.String()}, []string{obs1.ObsID.String()}, t0+2000,
	)
	pUserDeferred := h.seedAtomProposal(
		makeAtomDraft(model.AtomKindClaim, model.EpistemicUnverified, repoScope, "billing", "webhook_retry", "Billing service retries Stripe webhook handling.", []model.SourceObservationID{obs1.ObsID}, []string{d1.SemanticDigestID.String()}),
		model.ProposalCreatedByUser, model.ProposalStatusDeferred, []string{d1.SemanticDigestID.String()}, []string{obs1.ObsID.String()}, t0+2100,
	)
	pAgent := h.seedAtomProposal(
		makeAtomDraft(model.AtomKindClaim, model.EpistemicUnverified, repoScope, "billing", "webhook_signing", "Billing service verifies Stripe webhook HMAC headers in billing.go.", []model.SourceObservationID{obs1.ObsID}, []string{d1.SemanticDigestID.String()}),
		model.ProposalCreatedByAgent, model.ProposalStatusPending, []string{d1.SemanticDigestID.String()}, []string{obs1.ObsID.String()}, t0+2200,
	)

	h.client.onCleanup = func(_ context.Context, in llm.DeepDreamCleanupInput, _ llm.AdmissionFunc) (llm.DeepDreamCleanupOutput, llm.Usage, error) {
		for _, p := range in.Proposals {
			if p.ProposalID == pUserPending.ProposalID.String() || p.ProposalID == pUserDeferred.ProposalID.String() {
				t.Errorf("User proposal %s leaked into Stage 1 prompt!", p.ProposalID)
			}
		}
		// Hostile LLM tries to reject, defer, and merge-supersede User proposals!
		return llm.DeepDreamCleanupOutput{
			Decisions: []llm.DeepDreamCleanupDecision{
				{
					ProposalID: pUserPending.ProposalID.String(),
					Action:     llm.DreamCleanupReject,
					Reason:     strRef("should be ignored"),
				},
				{
					ProposalID: pUserDeferred.ProposalID.String(),
					Action:     llm.DreamCleanupDefer,
					Reason:     strRef("should be ignored"),
				},
				{
					ProposalID:        pAgent.ProposalID.String(),
					Action:            llm.DreamCleanupMerge,
					MergedProposalIDs: []string{pUserPending.ProposalID.String()},
					RefinedAtom:       refinedAtom(model.AtomKindClaim, "billing", "webhook_signing", "Billing service verifies Stripe webhook signatures and HMAC headers in billing.go."),
				},
			},
		}, llm.Usage{InputTokens: 150, OutputTokens: 50, Calls: 1}, nil
	}

	job := h.makeManualLeasedJob(h.repoID)
	if _, err := h.svc.Execute(context.Background(), job, h.cfg); err != nil {
		t.Fatalf("Execute: %v", err)
	}

	gotUP := h.currentProposal(pUserPending.ProposalID)
	if gotUP.ProposalRevisionID != pUserPending.ProposalRevisionID || gotUP.Status != model.ProposalStatusPending {
		t.Fatalf("User Pending proposal was mutated! before=%s after=%+v", pUserPending.ProposalRevisionID, gotUP)
	}
	gotUD := h.currentProposal(pUserDeferred.ProposalID)
	if gotUD.ProposalRevisionID != pUserDeferred.ProposalRevisionID || gotUD.Status != model.ProposalStatusDeferred {
		t.Fatalf("User Deferred proposal was mutated! before=%s after=%+v", pUserDeferred.ProposalRevisionID, gotUD)
	}

	// Direct guard verification: buildStatusTransition & buildPendingReconcileSuccessor refuse User proposals.
	if _, ok := buildStatusTransition(pUserPending, model.ProposalStatusRejected, nil, "deep_dream_v1:test", h.clk.NowUS()); ok {
		t.Fatal("buildStatusTransition must reject ProposalCreatedByUser")
	}
	if _, ok := extract.BuildPendingReconcileSuccessor(pUserPending, nil, []string{d1.SemanticDigestID.String()}, nil, h.clk.NowUS(), Kind); ok {
		t.Fatal("BuildPendingReconcileSuccessor must reject ProposalCreatedByUser")
	}
}

// TestStage1_LossyMerge_NoNegativePairPollution_AndGuards verifies:
//  1. Corrupted/lossy Stage 1 merge (textguard.MissingMergeSpecifics) is rejected
//     with 0 mutations AND writes ZERO rows to deep_dream_negative_pairs (even if
//     the LLM also emitted a redundant keep decision for one of the proposals!).
//  2. Faithful union merge preserving specifics succeeds!
//  3. Normative-to-descriptive downgrade and anchor-stripping refine are rejected!
func TestStage1_LossyMerge_NoNegativePairPollution_AndGuards(t *testing.T) {
	h := newDreamHarness(t)
	t0 := h.clk.NowUS() - int64(time.Hour/time.Microsecond)
	repoScope := model.Scope{Kind: model.ScopeRepository, RepositoryID: h.repoID}

	obs1 := h.seedObservation(h.repoID, "s1", "Provider cooldown triggers on HTTP 402 for 1800 seconds in provider_cooldown.go", t0, model.SourceRoleTool, model.ContentTrustObserved, "")
	d1 := h.seedDigest(h.repoID, "Provider cooldown 402 and 1800s backoff", "read provider_cooldown.go", []string{obs1.ObsID.String()}, t0+1000, model.DigestStatusLLMEnriched)

	pA := h.seedAtomProposal(
		makeAtomDraft(model.AtomKindClaim, model.EpistemicUnverified, repoScope, "provider_cooldown", "status_402", "Provider cooldown pauses endpoint on HTTP 402 for 1800 seconds in provider_cooldown.go.", []model.SourceObservationID{obs1.ObsID}, []string{d1.SemanticDigestID.String()}),
		model.ProposalCreatedByAgent, model.ProposalStatusPending, []string{d1.SemanticDigestID.String()}, []string{obs1.ObsID.String()}, t0+2000,
	)
	pB := h.seedAtomProposal(
		makeAtomDraft(model.AtomKindClaim, model.EpistemicUnverified, repoScope, "provider_cooldown", "status_429", "Provider cooldown pauses endpoint on HTTP 429 for 600 seconds in provider_cooldown.go.", []model.SourceObservationID{obs1.ObsID}, []string{d1.SemanticDigestID.String()}),
		model.ProposalCreatedByAgent, model.ProposalStatusPending, []string{d1.SemanticDigestID.String()}, []string{obs1.ObsID.String()}, t0+2100,
	)

	// Separate normative Constraint proposal to test normative downgrade + anchor stripping rejection.
	obs2 := h.seedObservation(h.repoID, "s2", "Never disable fsync on sqlite_wal.go journal", t0+500, model.SourceRoleTool, model.ContentTrustObserved, "")
	pNorm := h.seedAtomProposal(
		makeAtomDraft(model.AtomKindConstraint, model.EpistemicNotApplicable, repoScope, "sqlite_wal", "fsync_guard", "Never disable fsync on sqlite_wal.go journal writes.", []model.SourceObservationID{obs2.ObsID}, []string{obs2.ObsID.String()}),
		model.ProposalCreatedByAgent, model.ProposalStatusPending, []string{obs2.ObsID.String()}, []string{obs2.ObsID.String()}, t0+2200,
	)

	h.client.onCleanup = func(_ context.Context, in llm.DeepDreamCleanupInput, _ llm.AdmissionFunc) (llm.DeepDreamCleanupOutput, llm.Usage, error) {
		var decisions []llm.DeepDreamCleanupDecision
		for _, p := range in.Proposals {
			switch p.ProposalID {
			case pA.ProposalID.String():
				// LOSSY MERGE: drops 402, 429, 1800, 600, provider_cooldown.go!
				decisions = append(decisions, llm.DeepDreamCleanupDecision{
					ProposalID:        pA.ProposalID.String(),
					Action:            llm.DreamCleanupMerge,
					MergedProposalIDs: []string{pB.ProposalID.String()},
					RefinedAtom:       refinedAtom(model.AtomKindClaim, "provider_cooldown", "backoff", "Provider cooldown pauses failing endpoints temporarily."),
				})
				// Even a redundant keep for pB in the same response must NOT pollute negative pairs!
				decisions = append(decisions, llm.DeepDreamCleanupDecision{
					ProposalID: pB.ProposalID.String(),
					Action:     llm.DreamCleanupKeep,
				})
			case pNorm.ProposalID.String():
				// Illegal normative-to-descriptive downgrade!
				decisions = append(decisions, llm.DeepDreamCleanupDecision{
					ProposalID:  pNorm.ProposalID.String(),
					Action:      llm.DreamCleanupRefine,
					RefinedAtom: refinedAtom(model.AtomKindClaim, "sqlite_wal", "fsync_guard", "Never disable fsync on sqlite_wal.go journal writes."),
				})
			}
		}
		return llm.DeepDreamCleanupOutput{Decisions: decisions}, llm.Usage{InputTokens: 200, OutputTokens: 70, Calls: 1}, nil
	}

	job1 := h.makeManualLeasedJob(h.repoID)
	out1, err := h.svc.Execute(context.Background(), job1, h.cfg)
	if err != nil {
		t.Fatalf("Execute lossy merge run: %v", err)
	}
	if out1.Applied != 0 {
		t.Fatalf("lossy merge & normative downgrade must apply 0 mutations, got %d", out1.Applied)
	}
	if h.countNegativePairs() != 0 || len(out1.NegativePairs) != 0 {
		t.Fatalf("corrupted/lossy merge MUST NOT pollute deep_dream_negative_pairs! db=%d out=%d",
			h.countNegativePairs(), len(out1.NegativePairs))
	}
	if got := h.currentProposal(pA.ProposalID); got.ProposalRevisionID != pA.ProposalRevisionID {
		t.Fatalf("pA should remain unchanged after rejected lossy merge")
	}
	if got := h.currentProposal(pB.ProposalID); got.ProposalRevisionID != pB.ProposalRevisionID {
		t.Fatalf("pB should remain unchanged after rejected lossy merge")
	}
	if got := h.currentProposal(pNorm.ProposalID); got.ProposalRevisionID != pNorm.ProposalRevisionID {
		t.Fatalf("normative proposal should remain unchanged after rejected downgrade")
	}

	// Verify anchor-stripping refine rejection directly on a new fresh proposal (stripped sqlite_wal.go + 402 + 1800).
	h.clk.Advance(time.Minute)
	pStrip := h.seedAtomProposal(
		makeAtomDraft(model.AtomKindClaim, model.EpistemicUnverified, repoScope, "circuit_breaker", "http_402", "Circuit breaker opens on HTTP 402 for 1800s in circuit_breaker.go.", []model.SourceObservationID{obs1.ObsID}, []string{obs1.ObsID.String()}),
		model.ProposalCreatedByAgent, model.ProposalStatusPending, []string{obs1.ObsID.String()}, []string{obs1.ObsID.String()}, h.clk.NowUS()-500,
	)
	h.client.onCleanup = func(_ context.Context, in llm.DeepDreamCleanupInput, _ llm.AdmissionFunc) (llm.DeepDreamCleanupOutput, llm.Usage, error) {
		return llm.DeepDreamCleanupOutput{
			Decisions: []llm.DeepDreamCleanupDecision{{
				ProposalID:  pStrip.ProposalID.String(),
				Action:      llm.DreamCleanupRefine,
				RefinedAtom: refinedAtom(model.AtomKindClaim, "provider", "behavior", "Component opens temporarily when provider errors happen."),
			}},
		}, llm.Usage{InputTokens: 100, OutputTokens: 30, Calls: 1}, nil
	}
	job2 := h.makeManualLeasedJob(h.repoID)
	out2, err := h.svc.Execute(context.Background(), job2, h.cfg)
	if err != nil {
		t.Fatalf("Execute anchor-strip run: %v", err)
	}
	if out2.Applied != 0 {
		t.Fatalf("anchor-stripping refine must be rejected (applied=0), got %d", out2.Applied)
	}
	if got := h.currentProposal(pStrip.ProposalID); got.ProposalRevisionID != pStrip.ProposalRevisionID {
		t.Fatalf("pStrip should remain unchanged after anchor-stripping refine")
	}
}

// TestStage1_ProposalNegativePair_AndIgnoredAudit verifies that two overlapping
// Stage 1 proposals both decided as "keep" record ignored_count in proposal_audits
// AND record a revision-pinned "proposal" negative pair in unified evertrace.sqlite
// that stops them from re-clustering until a revision changes!
func TestStage1_ProposalNegativePair_AndIgnoredAudit(t *testing.T) {
	h := newDreamHarness(t)
	t0 := h.clk.NowUS() - int64(time.Hour/time.Microsecond)
	repoScope := model.Scope{Kind: model.ScopeRepository, RepositoryID: h.repoID}

	obs1 := h.seedObservation(h.repoID, "s-np-1", "Telemetry exporter uses port 4317 for gRPC and port 4318 for HTTP", t0, model.SourceRoleTool, model.ContentTrustObserved, "")
	d1 := h.seedDigest(h.repoID, "Telemetry exporter ports 4317 and 4318", "checked otel.go", []string{obs1.ObsID.String()}, t0+1000, model.DigestStatusLLMEnriched)

	p1 := h.seedAtomProposal(
		makeAtomDraft(model.AtomKindClaim, model.EpistemicUnverified, repoScope, "telemetry_exporter", "grpc_port", "Telemetry exporter listens on gRPC port 4317 in otel.go.", []model.SourceObservationID{obs1.ObsID}, []string{d1.SemanticDigestID.String()}),
		model.ProposalCreatedByAgent, model.ProposalStatusPending, []string{d1.SemanticDigestID.String()}, []string{obs1.ObsID.String()}, t0+2000,
	)
	p2 := h.seedAtomProposal(
		makeAtomDraft(model.AtomKindClaim, model.EpistemicUnverified, repoScope, "telemetry_exporter", "http_port", "Telemetry exporter listens on HTTP port 4318 in otel.go.", []model.SourceObservationID{obs1.ObsID}, []string{d1.SemanticDigestID.String()}),
		model.ProposalCreatedByAgent, model.ProposalStatusPending, []string{d1.SemanticDigestID.String()}, []string{obs1.ObsID.String()}, t0+2100,
	)

	h.client.onCleanup = func(_ context.Context, in llm.DeepDreamCleanupInput, _ llm.AdmissionFunc) (llm.DeepDreamCleanupOutput, llm.Usage, error) {
		var decs []llm.DeepDreamCleanupDecision
		for _, p := range in.Proposals {
			decs = append(decs, llm.DeepDreamCleanupDecision{
				ProposalID: p.ProposalID,
				Action:     llm.DreamCleanupKeep,
			})
		}
		return llm.DeepDreamCleanupOutput{Decisions: decs}, llm.Usage{InputTokens: 120, OutputTokens: 40, Calls: 1}, nil
	}

	job1 := h.makeManualLeasedJob(h.repoID)
	out1, err := h.svc.Execute(context.Background(), job1, h.cfg)
	if err != nil {
		t.Fatalf("Execute: %v", err)
	}
	if len(out1.IgnoredProposals) != 2 || len(out1.NegativePairs) != 1 || h.countNegativePairs() != 1 {
		t.Fatalf("expected 2 ignored proposals and 1 proposal negative pair, got ignored=%d pairs=%d db=%d",
			len(out1.IgnoredProposals), len(out1.NegativePairs), h.countNegativePairs())
	}
	if out1.NegativePairs[0].ScopeKind != "proposal" {
		t.Fatalf("expected ScopeKind=proposal, got %s", out1.NegativePairs[0].ScopeKind)
	}
	for _, pid := range []model.RevisionProposalID{p1.ProposalID, p2.ProposalID} {
		audit, ok := h.proposalAudit(pid)
		if !ok || audit.DeepDreamIgnoreCount != 1 {
			t.Fatalf("expected proposal_audits deep_dream_ignore_count=1 for %s, got ok=%v audit=%+v", pid, ok, audit)
		}
	}
}
