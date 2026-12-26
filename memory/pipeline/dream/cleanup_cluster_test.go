package dream

import (
	"context"
	"slices"
	"strings"
	"testing"
	"time"

	"evertrace/core/model"
	"evertrace/memory/llm"
	"evertrace/memory/pipeline/extract"
)

func TestStage1_ClusterMergeRefineRejectDefer_AndAntiThrashing(t *testing.T) {
	h := newDreamHarness(t)
	t0, rs := h.clk.NowUS()-int64(time.Hour/time.Microsecond), h.repoScope()

	obs1 := h.seedObservation(h.repoID, "s1", "HTTP client uses 30s timeout and retries status 429",
		t0, model.SourceRoleTool, model.ContentTrustObserved, "")
	d1 := h.seedDigest(h.repoID, "HTTP client timeout and retry rules", "checked client.go",
		[]string{obs1.ObsID.String()}, t0+1000, model.DigestStatusLLMEnriched)
	obs2 := h.seedObservation(h.repoID, "s2", "Vector arena stores SQ8 quantized int8 embeddings",
		t0+500, model.SourceRoleTool, model.ContentTrustObserved, "")
	obs3 := h.seedObservation(h.repoID, "s3", "Temporary debug flag ignored",
		t0+600, model.SourceRoleAssistant, model.ContentTrustObserved, "")
	obs4 := h.seedObservation(h.repoID, "s4", "Sharding partition count tentative",
		t0+700, model.SourceRoleAssistant, model.ContentTrustObserved, "")

	pKeeper := h.seedAtomProposal(
		makeAtomDraft(model.AtomKindClaim, model.EpistemicUnverified, rs,
			"http_client", "timeout", "HTTP client sets 30s timeout in client.go.",
			[]model.SourceObservationID{obs1.ObsID}, []string{d1.SemanticDigestID.String()}),
		model.ProposalCreatedByAgent, model.ProposalStatusPending, []string{d1.SemanticDigestID.String()}, []string{obs1.ObsID.String()}, t0+2000)
	pLoser := h.seedAtomProposal(
		makeAtomDraft(model.AtomKindClaim, model.EpistemicUnverified, rs,
			"http_client", "retry", "HTTP client retries 429 responses in client.go.",
			[]model.SourceObservationID{obs1.ObsID}, []string{d1.SemanticDigestID.String()}),
		model.ProposalCreatedByAgent, model.ProposalStatusPending, []string{d1.SemanticDigestID.String()}, []string{obs1.ObsID.String()}, t0+2100)
	pRefine := h.seedAtomProposal(
		makeAtomDraft(model.AtomKindClaim, model.EpistemicUnverified, rs,
			"vector_arena", "format", "Vector arena uses SQ8 quantized embeddings in arena.go.",
			[]model.SourceObservationID{obs2.ObsID}, []string{obs2.ObsID.String()}),
		model.ProposalCreatedByAgent, model.ProposalStatusPending, []string{obs2.ObsID.String()}, []string{obs2.ObsID.String()}, t0+2200)
	pReject := h.seedAtomProposal(
		makeAtomDraft(model.AtomKindClaim, model.EpistemicUnverified, rs,
			"debug_tmp", "flag", "Temporary scratch debug flag enabled locally.",
			[]model.SourceObservationID{obs3.ObsID}, []string{obs3.ObsID.String()}),
		model.ProposalCreatedByAgent, model.ProposalStatusPending, []string{obs3.ObsID.String()}, []string{obs3.ObsID.String()}, t0+2300)
	pDefer := h.seedAtomProposal(
		makeAtomDraft(model.AtomKindClaim, model.EpistemicUnverified, rs,
			"shard_ring", "partitions", "Shard ring might migrate to 16 partitions later.",
			[]model.SourceObservationID{obs4.ObsID}, []string{obs4.ObsID.String()}),
		model.ProposalCreatedByAgent, model.ProposalStatusPending, []string{obs4.ObsID.String()}, []string{obs4.ObsID.String()}, t0+2400)

	h.client.onCleanup = func(_ context.Context, in llm.DeepDreamCleanupInput, _ llm.AdmissionFunc) (
		llm.DeepDreamCleanupOutput, llm.Usage, error,
	) {
		var decisions []llm.DeepDreamCleanupDecision
		for _, p := range in.Proposals {
			switch p.ProposalID {
			case pKeeper.ProposalID.String():
				decisions = append(decisions, llm.DeepDreamCleanupDecision{
					ProposalID: pKeeper.ProposalID.String(), Action: llm.DreamCleanupMerge,
					MergedProposalIDs: []string{pLoser.ProposalID.String()},
					RefinedAtom: refinedAtom(model.AtomKindClaim, "http_client", "timeout_and_retry",
						"HTTP client sets 30s timeout and retries 429 responses in client.go."),
				})
			case pRefine.ProposalID.String():
				decisions = append(decisions, llm.DeepDreamCleanupDecision{
					ProposalID: pRefine.ProposalID.String(), Action: llm.DreamCleanupRefine,
					RefinedAtom: refinedAtom(model.AtomKindClaim, "vector_arena", "quantization_format",
						"Vector arena stores SQ8 int8 quantized embeddings in arena.go."),
				})
			case pReject.ProposalID.String():
				decisions = append(decisions, llm.DeepDreamCleanupDecision{
					ProposalID: pReject.ProposalID.String(), Action: llm.DreamCleanupReject, Reason: strRef("transient local debug scratch"),
				})
			case pDefer.ProposalID.String():
				w := llm.DreamDeferNewEvidence
				decisions = append(decisions, llm.DeepDreamCleanupDecision{
					ProposalID: pDefer.ProposalID.String(), Action: llm.DreamCleanupDefer,
					DeferWaitingOn: &w, Reason: strRef("needs confirmation"),
				})
			}
		}
		return llm.DeepDreamCleanupOutput{Decisions: decisions}, llm.Usage{InputTokens: 200, OutputTokens: 80, Calls: 1}, nil
	}

	out1, err := h.svc.Execute(context.Background(), h.makeManualLeasedJob(h.repoID), h.cfg)
	if err != nil || out1.Applied != 4 || h.client.CleanupCount() == 0 {
		t.Fatalf("Execute run 1 mismatch: out=%+v calls=%d err=%v", out1, h.client.CleanupCount(), err)
	}
	callsAfterRun1 := h.client.CleanupCount()

	if g := h.currentProposal(pKeeper.ProposalID); g.Status != model.ProposalStatusPending || g.ReviewReason == nil ||
		*g.ReviewReason != Kind || !strings.Contains(g.Payload.Atom.Draft.Value.Text, "30s") ||
		!strings.Contains(g.Payload.Atom.Draft.Value.Text, "429") {
		t.Fatalf("keeper unexpected state: %+v", g)
	}
	if g := h.currentProposal(pLoser.ProposalID); g.Status != model.ProposalStatusSuperseded ||
		g.ReviewReason == nil || *g.ReviewReason != ReviewReasonMerged {
		t.Fatalf("loser unexpected state: %+v", g)
	}
	if g := h.currentProposal(pRefine.ProposalID); g.Status != model.ProposalStatusPending ||
		g.Payload.Atom.Draft.Value.Predicate != "quantization_format" {
		t.Fatalf("refined proposal unexpected: %+v", g)
	}
	if g := h.currentProposal(pReject.ProposalID); g.Status != model.ProposalStatusRejected ||
		g.ReviewReason == nil || !strings.HasPrefix(*g.ReviewReason, "deep_dream_v1:") {
		t.Fatalf("rejected proposal unexpected: %+v", g)
	}
	if g := h.currentProposal(pDefer.ProposalID); g.Status != model.ProposalStatusDeferred ||
		len(g.WaitingOn) != 1 || g.WaitingOn[0] != model.WaitingOnNewEvidence {
		t.Fatalf("deferred proposal unexpected: %+v", g)
	}

	h.clk.Advance(time.Minute)
	out2, err := h.svc.Execute(context.Background(), h.makeManualLeasedJob(h.repoID), h.cfg)
	if err != nil || h.client.CleanupCount() != callsAfterRun1 || out2.Stage1Clusters != 0 || out2.Applied != 0 {
		t.Fatalf("anti-thrashing failed: run2=%+v calls=%d (was %d) err=%v", out2, h.client.CleanupCount(), callsAfterRun1, err)
	}
}

func TestStage1_DeferredRecurrenceWake_AndProposalAudit(t *testing.T) {
	h := newDreamHarness(t)
	t0 := h.clk.NowUS() - int64(2*time.Hour/time.Microsecond)

	obs1 := h.seedObservation(h.repoID, "s1", "GraphQL gateway enforces 64KB query payload cap",
		t0, model.SourceRoleTool, model.ContentTrustObserved, "")
	pDef := h.seedAtomProposal(
		makeAtomDraft(model.AtomKindClaim, model.EpistemicUnverified, h.repoScope(),
			"graphql_gateway", "payload_cap", "GraphQL gateway enforces a 64KB query payload cap in gateway.go.",
			[]model.SourceObservationID{obs1.ObsID}, []string{obs1.ObsID.String()}),
		model.ProposalCreatedByAgent, model.ProposalStatusDeferred,
		[]string{obs1.ObsID.String()}, []string{obs1.ObsID.String()}, t0+1000,
	)

	out1, err := h.svc.Execute(context.Background(), h.makeManualLeasedJob(h.repoID), h.cfg)
	if err != nil || out1.Stage1Clusters != 0 || h.client.CleanupCount() != 0 {
		t.Fatalf("deferred proposal should stay asleep without matching digest: out=%+v calls=%d err=%v",
			out1, h.client.CleanupCount(), err)
	}

	h.clk.Advance(time.Minute)
	obs2 := h.seedObservation(h.repoID, "s2", "Confirmed GraphQL gateway 64KB query payload cap in gateway.go",
		h.clk.NowUS()-5000, model.SourceRoleTool, model.ContentTrustObserved, "")
	dNew := h.seedDigest(h.repoID, "GraphQL gateway enforces 64KB query payload cap in gateway.go",
		"re-verified gateway.go middleware", []string{obs2.ObsID.String()}, h.clk.NowUS()-1000, model.DigestStatusLLMEnriched)

	h.client.onCleanup = func(_ context.Context, in llm.DeepDreamCleanupInput, _ llm.AdmissionFunc) (
		llm.DeepDreamCleanupOutput, llm.Usage, error,
	) {
		if len(in.Proposals) != 1 || in.Proposals[0].ProposalID != pDef.ProposalID.String() || in.Proposals[0].RecurrenceCount != 1 {
			t.Errorf("unexpected cleanup prompt proposals: %+v", in.Proposals)
		}
		return llm.DeepDreamCleanupOutput{
			Decisions: []llm.DeepDreamCleanupDecision{{ProposalID: pDef.ProposalID.String(), Action: llm.DreamCleanupKeep}},
		}, llm.Usage{InputTokens: 140, OutputTokens: 40, Calls: 1}, nil
	}

	out2, err := h.svc.Execute(context.Background(), h.makeManualLeasedJob(h.repoID), h.cfg)
	if err != nil || out2.Applied != 1 || len(out2.RevivedProposals) != 1 {
		t.Fatalf("expected 1 revived proposal, got out=%+v err=%v", out2, err)
	}
	got := h.currentProposal(pDef.ProposalID)
	if got.Status != model.ProposalStatusPending || len(got.WaitingOn) != 0 || got.ReviewedAtUS != nil ||
		!slices.Contains(got.EvidenceRefs, dNew.SemanticDigestID.String()) {
		t.Fatalf("revived proposal invalid state: %+v", got)
	}
	if audit, ok := h.proposalAudit(pDef.ProposalID); !ok || audit.RecurrenceCount != 1 {
		t.Fatalf("expected proposal_audits recurrence_count=1, got ok=%v audit=%+v", ok, audit)
	}
}

func TestStage1_UserProposalAbsoluteImmunity(t *testing.T) {
	h := newDreamHarness(t)
	t0, rs := h.clk.NowUS()-int64(time.Hour/time.Microsecond), h.repoScope()

	obs1 := h.seedObservation(h.repoID, "s1", "Billing service uses Stripe webhook secret signing",
		t0, model.SourceRoleTool, model.ContentTrustObserved, "")
	d1 := h.seedDigest(h.repoID, "Billing service Stripe webhook signing", "audited billing.go",
		[]string{obs1.ObsID.String()}, t0+1000, model.DigestStatusLLMEnriched)
	ev, co := []string{d1.SemanticDigestID.String()}, []string{obs1.ObsID.String()}

	pUserPending := h.seedAtomProposal(
		makeAtomDraft(model.AtomKindClaim, model.EpistemicUnverified, rs,
			"billing", "webhook_signing", "Billing service verifies Stripe webhook signatures in billing.go.",
			[]model.SourceObservationID{obs1.ObsID}, ev),
		model.ProposalCreatedByUser, model.ProposalStatusPending, ev, co, t0+2000)
	pUserDeferred := h.seedAtomProposal(
		makeAtomDraft(model.AtomKindClaim, model.EpistemicUnverified, rs,
			"billing", "webhook_retry", "Billing service retries Stripe webhook handling.",
			[]model.SourceObservationID{obs1.ObsID}, ev),
		model.ProposalCreatedByUser, model.ProposalStatusDeferred, ev, co, t0+2100)
	pAgent := h.seedAtomProposal(
		makeAtomDraft(model.AtomKindClaim, model.EpistemicUnverified, rs,
			"billing", "webhook_signing", "Billing service verifies Stripe webhook HMAC headers in billing.go.",
			[]model.SourceObservationID{obs1.ObsID}, ev),
		model.ProposalCreatedByAgent, model.ProposalStatusPending, ev, co, t0+2200)

	h.client.onCleanup = func(_ context.Context, in llm.DeepDreamCleanupInput, _ llm.AdmissionFunc) (
		llm.DeepDreamCleanupOutput, llm.Usage, error,
	) {
		for _, p := range in.Proposals {
			if p.ProposalID == pUserPending.ProposalID.String() || p.ProposalID == pUserDeferred.ProposalID.String() {
				t.Errorf("User proposal %s leaked into Stage 1 prompt!", p.ProposalID)
			}
		}
		return llm.DeepDreamCleanupOutput{
			Decisions: []llm.DeepDreamCleanupDecision{
				{ProposalID: pUserPending.ProposalID.String(), Action: llm.DreamCleanupReject, Reason: strRef("should be ignored")},
				{ProposalID: pUserDeferred.ProposalID.String(), Action: llm.DreamCleanupDefer, Reason: strRef("should be ignored")},
				{
					ProposalID: pAgent.ProposalID.String(), Action: llm.DreamCleanupMerge,
					MergedProposalIDs: []string{pUserPending.ProposalID.String()},
					RefinedAtom: refinedAtom(model.AtomKindClaim, "billing", "webhook_signing",
						"Billing service verifies Stripe webhook signatures and HMAC headers in billing.go."),
				},
			},
		}, llm.Usage{InputTokens: 150, OutputTokens: 50, Calls: 1}, nil
	}

	if _, err := h.svc.Execute(context.Background(), h.makeManualLeasedJob(h.repoID), h.cfg); err != nil {
		t.Fatalf("Execute: %v", err)
	}
	if g := h.currentProposal(pUserPending.ProposalID); g.ProposalRevisionID != pUserPending.ProposalRevisionID ||
		g.Status != model.ProposalStatusPending {
		t.Fatalf("User Pending proposal was mutated: %+v", g)
	}
	if g := h.currentProposal(pUserDeferred.ProposalID); g.ProposalRevisionID != pUserDeferred.ProposalRevisionID ||
		g.Status != model.ProposalStatusDeferred {
		t.Fatalf("User Deferred proposal was mutated: %+v", g)
	}
	if _, ok := buildStatusTransition(pUserPending, model.ProposalStatusRejected, nil, "deep_dream_v1:test", h.clk.NowUS()); ok {
		t.Fatal("buildStatusTransition must reject ProposalCreatedByUser")
	}
	if _, ok := extract.BuildPendingReconcileSuccessor(pUserPending, nil, ev, nil, h.clk.NowUS(), Kind); ok {
		t.Fatal("BuildPendingReconcileSuccessor must reject ProposalCreatedByUser")
	}
}

func TestStage1_LossyMerge_NoNegativePairPollution_AndGuards(t *testing.T) {
	h := newDreamHarness(t)
	t0, rs := h.clk.NowUS()-int64(time.Hour/time.Microsecond), h.repoScope()

	obs1 := h.seedObservation(h.repoID, "s1", "Provider cooldown triggers on HTTP 402 for 1800 seconds in provider_cooldown.go",
		t0, model.SourceRoleTool, model.ContentTrustObserved, "")
	d1 := h.seedDigest(h.repoID, "Provider cooldown 402 and 1800s backoff", "read provider_cooldown.go",
		[]string{obs1.ObsID.String()}, t0+1000, model.DigestStatusLLMEnriched)
	obs2 := h.seedObservation(h.repoID, "s2", "Never disable fsync on sqlite_wal.go journal",
		t0+500, model.SourceRoleTool, model.ContentTrustObserved, "")

	pA := h.seedAtomProposal(
		makeAtomDraft(model.AtomKindClaim, model.EpistemicUnverified, rs, "provider_cooldown", "status_402",
			"Provider cooldown pauses endpoint on HTTP 402 for 1800 seconds in provider_cooldown.go.",
			[]model.SourceObservationID{obs1.ObsID}, []string{d1.SemanticDigestID.String()}),
		model.ProposalCreatedByAgent, model.ProposalStatusPending, []string{d1.SemanticDigestID.String()}, []string{obs1.ObsID.String()}, t0+2000)
	pB := h.seedAtomProposal(
		makeAtomDraft(model.AtomKindClaim, model.EpistemicUnverified, rs, "provider_cooldown", "status_429",
			"Provider cooldown pauses endpoint on HTTP 429 for 600 seconds in provider_cooldown.go.",
			[]model.SourceObservationID{obs1.ObsID}, []string{d1.SemanticDigestID.String()}),
		model.ProposalCreatedByAgent, model.ProposalStatusPending, []string{d1.SemanticDigestID.String()}, []string{obs1.ObsID.String()}, t0+2100)
	pNorm := h.seedAtomProposal(
		makeAtomDraft(model.AtomKindConstraint, model.EpistemicNotApplicable, rs, "sqlite_wal", "fsync_guard",
			"Never disable fsync on sqlite_wal.go journal writes.",
			[]model.SourceObservationID{obs2.ObsID}, []string{obs2.ObsID.String()}),
		model.ProposalCreatedByAgent, model.ProposalStatusPending, []string{obs2.ObsID.String()}, []string{obs2.ObsID.String()}, t0+2200)

	h.client.onCleanup = func(_ context.Context, in llm.DeepDreamCleanupInput, _ llm.AdmissionFunc) (
		llm.DeepDreamCleanupOutput, llm.Usage, error,
	) {
		var decisions []llm.DeepDreamCleanupDecision
		for _, p := range in.Proposals {
			switch p.ProposalID {
			case pA.ProposalID.String():
				decisions = append(decisions,
					llm.DeepDreamCleanupDecision{
						ProposalID: pA.ProposalID.String(), Action: llm.DreamCleanupMerge,
						MergedProposalIDs: []string{pB.ProposalID.String()},
						RefinedAtom: refinedAtom(model.AtomKindClaim, "provider_cooldown", "backoff",
							"Provider cooldown pauses failing endpoints temporarily."),
					},
					llm.DeepDreamCleanupDecision{ProposalID: pB.ProposalID.String(), Action: llm.DreamCleanupKeep},
				)
			case pNorm.ProposalID.String():
				decisions = append(decisions, llm.DeepDreamCleanupDecision{
					ProposalID: pNorm.ProposalID.String(), Action: llm.DreamCleanupRefine,
					RefinedAtom: refinedAtom(model.AtomKindClaim, "sqlite_wal", "fsync_guard",
						"Never disable fsync on sqlite_wal.go journal writes."),
				})
			}
		}
		return llm.DeepDreamCleanupOutput{Decisions: decisions}, llm.Usage{InputTokens: 200, OutputTokens: 70, Calls: 1}, nil
	}

	out1, err := h.svc.Execute(context.Background(), h.makeManualLeasedJob(h.repoID), h.cfg)
	if err != nil || out1.Applied != 0 || h.countNegativePairs() != 0 || len(out1.NegativePairs) != 0 {
		t.Fatalf("lossy merge / normative downgrade failed: out=%+v dbPairs=%d err=%v", out1, h.countNegativePairs(), err)
	}
	for _, orig := range []model.RevisionProposal{pA, pB, pNorm} {
		if h.currentProposal(orig.ProposalID).ProposalRevisionID != orig.ProposalRevisionID {
			t.Fatalf("proposal %s should remain unchanged", orig.ProposalID)
		}
	}

	h.clk.Advance(time.Minute)
	pStrip := h.seedAtomProposal(
		makeAtomDraft(model.AtomKindClaim, model.EpistemicUnverified, rs, "circuit_breaker", "http_402",
			"Circuit breaker opens on HTTP 402 for 1800s in circuit_breaker.go.",
			[]model.SourceObservationID{obs1.ObsID}, []string{obs1.ObsID.String()}),
		model.ProposalCreatedByAgent, model.ProposalStatusPending, []string{obs1.ObsID.String()}, []string{obs1.ObsID.String()}, h.clk.NowUS()-500)
	h.client.onCleanup = func(_ context.Context, _ llm.DeepDreamCleanupInput, _ llm.AdmissionFunc) (
		llm.DeepDreamCleanupOutput, llm.Usage, error,
	) {
		return llm.DeepDreamCleanupOutput{
			Decisions: []llm.DeepDreamCleanupDecision{{
				ProposalID: pStrip.ProposalID.String(), Action: llm.DreamCleanupRefine,
				RefinedAtom: refinedAtom(model.AtomKindClaim, "provider", "behavior",
					"Component opens temporarily when provider errors happen."),
			}},
		}, llm.Usage{InputTokens: 100, OutputTokens: 30, Calls: 1}, nil
	}
	out2, err := h.svc.Execute(context.Background(), h.makeManualLeasedJob(h.repoID), h.cfg)
	if err != nil || out2.Applied != 0 || h.currentProposal(pStrip.ProposalID).ProposalRevisionID != pStrip.ProposalRevisionID {
		t.Fatalf("anchor-stripping refine must be rejected: out=%+v err=%v", out2, err)
	}
}

func TestStage1_ProposalNegativePair_AndIgnoredAudit(t *testing.T) {
	h := newDreamHarness(t)
	t0, rs := h.clk.NowUS()-int64(time.Hour/time.Microsecond), h.repoScope()

	obs1 := h.seedObservation(h.repoID, "s-np-1", "Telemetry exporter uses port 4317 for gRPC and port 4318 for HTTP",
		t0, model.SourceRoleTool, model.ContentTrustObserved, "")
	d1 := h.seedDigest(h.repoID, "Telemetry exporter ports 4317 and 4318", "checked otel.go",
		[]string{obs1.ObsID.String()}, t0+1000, model.DigestStatusLLMEnriched)
	ev, co := []string{d1.SemanticDigestID.String()}, []string{obs1.ObsID.String()}

	p1 := h.seedAtomProposal(
		makeAtomDraft(model.AtomKindClaim, model.EpistemicUnverified, rs, "telemetry_exporter", "grpc_port",
			"Telemetry exporter listens on gRPC port 4317 in otel.go.", []model.SourceObservationID{obs1.ObsID}, ev),
		model.ProposalCreatedByAgent, model.ProposalStatusPending, ev, co, t0+2000)
	p2 := h.seedAtomProposal(
		makeAtomDraft(model.AtomKindClaim, model.EpistemicUnverified, rs, "telemetry_exporter", "http_port",
			"Telemetry exporter listens on HTTP port 4318 in otel.go.", []model.SourceObservationID{obs1.ObsID}, ev),
		model.ProposalCreatedByAgent, model.ProposalStatusPending, ev, co, t0+2100)

	h.keepAllCleanup(false)
	out1, err := h.svc.Execute(context.Background(), h.makeManualLeasedJob(h.repoID), h.cfg)
	if err != nil || len(out1.IgnoredProposals) != 2 || len(out1.NegativePairs) != 1 ||
		h.countNegativePairs() != 1 || out1.NegativePairs[0].ScopeKind != "proposal" {
		t.Fatalf("proposal negative pair mismatch: out=%+v db=%d err=%v", out1, h.countNegativePairs(), err)
	}
	for _, pid := range []model.RevisionProposalID{p1.ProposalID, p2.ProposalID} {
		if audit, ok := h.proposalAudit(pid); !ok || audit.DeepDreamIgnoreCount != 1 {
			t.Fatalf("expected proposal_audits deep_dream_ignore_count=1 for %s, got ok=%v audit=%+v", pid, ok, audit)
		}
	}
}
