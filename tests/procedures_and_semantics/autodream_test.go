//go:build linux

package procedures_and_semantics_test

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"sync"
	"testing"
	"time"

	"evertrace/internal/dream"
	"evertrace/internal/governance"
	"evertrace/internal/llm"
	"evertrace/internal/model"
	"evertrace/internal/store"
)

type dreamStubClient struct {
	mu            sync.Mutex
	cleanupInputs []llm.DeepDreamCleanupInput
	activeInputs  []llm.DeepDreamActiveInput
	onCleanup     func(ctx context.Context, in llm.DeepDreamCleanupInput, admit llm.AdmissionFunc) (llm.DeepDreamCleanupOutput, llm.Usage, error)
	onActive      func(ctx context.Context, in llm.DeepDreamActiveInput, admit llm.AdmissionFunc) (llm.DeepDreamActiveOutput, llm.Usage, error)
}

var _ llm.SemanticClient = (*dreamStubClient)(nil)

func (c *dreamStubClient) CleanupDeepDream(ctx context.Context, in llm.DeepDreamCleanupInput, admit llm.AdmissionFunc) (llm.DeepDreamCleanupOutput, llm.Usage, error) {
	if admit != nil {
		if err := admit(ctx); err != nil {
			return llm.DeepDreamCleanupOutput{}, llm.Usage{}, err
		}
	}
	c.mu.Lock()
	c.cleanupInputs = append(c.cleanupInputs, in)
	fn := c.onCleanup
	c.mu.Unlock()
	if fn != nil {
		return fn(ctx, in, admit)
	}
	return llm.DeepDreamCleanupOutput{}, llm.Usage{InputTokens: 120, OutputTokens: 40, Calls: 1, WallTimeUS: 5_000}, nil
}

func (c *dreamStubClient) InspectDeepDreamActive(ctx context.Context, in llm.DeepDreamActiveInput, admit llm.AdmissionFunc) (llm.DeepDreamActiveOutput, llm.Usage, error) {
	if admit != nil {
		if err := admit(ctx); err != nil {
			return llm.DeepDreamActiveOutput{}, llm.Usage{}, err
		}
	}
	c.mu.Lock()
	c.activeInputs = append(c.activeInputs, in)
	fn := c.onActive
	c.mu.Unlock()
	if fn != nil {
		return fn(ctx, in, admit)
	}
	return llm.DeepDreamActiveOutput{}, llm.Usage{InputTokens: 150, OutputTokens: 50, Calls: 1, WallTimeUS: 6_000}, nil
}

func (c *dreamStubClient) CleanupCount() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return len(c.cleanupInputs)
}

func (c *dreamStubClient) ActiveCount() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return len(c.activeInputs)
}

func (c *dreamStubClient) AllCleanupInputs() []llm.DeepDreamCleanupInput {
	c.mu.Lock()
	defer c.mu.Unlock()
	return append([]llm.DeepDreamCleanupInput(nil), c.cleanupInputs...)
}

func (c *dreamStubClient) DetectSessionBoundaries(context.Context, llm.BoundaryInput, uint64, llm.AdmissionFunc) (llm.BoundaryDecision, llm.Usage, error) {
	panic("unexpected DetectSessionBoundaries")
}
func (c *dreamStubClient) CompressToolChunk(context.Context, []llm.ToolPreCompressItem, llm.AdmissionFunc) ([]llm.CompressedToolItem, llm.Usage, error) {
	panic("unexpected CompressToolChunk")
}
func (c *dreamStubClient) DeriveEpisodeSummary(context.Context, llm.EpisodeTrajectoryInput, llm.AdmissionFunc) (llm.EpisodeSummary, llm.Usage, error) {
	panic("unexpected DeriveEpisodeSummary")
}
func (c *dreamStubClient) ExtractAssets(context.Context, llm.AssetExtractionInput, uint64, llm.AdmissionFunc) (llm.AssetExtractionOutput, llm.Usage, error) {
	panic("unexpected ExtractAssets")
}
func (c *dreamStubClient) ReconcileAssets(context.Context, llm.AssetReconcileInput, uint64, llm.AdmissionFunc) (llm.AssetReconcileOutput, llm.Usage, error) {
	panic("unexpected ReconcileAssets")
}
func (c *dreamStubClient) DistillProcedures(context.Context, llm.ProcedureDistillInput, uint64, llm.AdmissionFunc) (llm.ProcedureDistillOutput, llm.Usage, error) {
	panic("unexpected DistillProcedures")
}
func (c *dreamStubClient) EvaluateDeepSearch(context.Context, llm.DeepSearchRewriteInput, uint64, llm.AdmissionFunc) (llm.DeepSearchRewriteDecision, llm.Usage, error) {
	panic("unexpected EvaluateDeepSearch")
}
func (c *dreamStubClient) CooldownRemaining(string) time.Duration { return 0 }
func (c *dreamStubClient) ResetCircuitForReload(...string)        {}
func (c *dreamStubClient) SetMaxConcurrency(uint8)                {}

func TestAutoDreamTenCaseNegativeAutoAcceptMatrixAndFullSelectedDirectRefsScan(t *testing.T) {
	h := newPSHarness(t)
	ctx := context.Background()
	cfg, cfgHash := h.defaultDreamConfig()
	client := &dreamStubClient{}
	svc := dream.NewService(h.st, client, dream.Options{Clock: h.clk, Quota: h.quota})

	t0 := h.clk.NowUS() - int64(2*time.Hour/time.Microsecond)
	repoScope := model.Scope{Kind: model.ScopeRepository, RepositoryID: h.repoID}

	obs1 := h.seedObservation(h.repoID, "sess-neg-1", "Observation alpha from session 1", t0, model.SourceRoleTool, model.ContentTrustObserved, "")
	obs2 := h.seedObservation(h.repoID, "sess-neg-2", "Observation beta from session 2", t0+1000, model.SourceRoleTool, model.ContentTrustObserved, "")

	d1 := h.seedDigest(h.repoID, "Shared alpha corroboration", "approach 1", []string{obs1.ObsID.String()}, t0+2000, model.DigestStatusLLMEnriched)
	d2 := h.seedDigest(h.repoID, "Shared beta corroboration", "approach 2", []string{obs2.ObsID.String()}, t0+3000, model.DigestStatusLLMEnriched)
	twoDigests := []string{d1.SemanticDigestID.String(), d2.SemanticDigestID.String()}

	// Active atoms for Case 6 (conflict) and Case 8 (Replace).
	existingActive := h.seedActiveAtom(
		makeAtomDraft(model.AtomKindClaim, model.EpistemicUnverified, repoScope, "auth_service", "token_ttl", "Auth service issues JWT tokens with 900s expiry.", []model.SourceObservationID{obs1.ObsID}, []string{obs1.ObsID.String()}),
		model.AuthorityAgentInferred, t0+100,
	)
	_ = h.seedActiveAtom(
		makeAtomDraft(model.AtomKindConstraint, model.EpistemicNotApplicable, repoScope, "deploy_gate", "prod_push_rule", "Never force push database migration scripts to production cluster branches without signed approval.", []model.SourceObservationID{obs1.ObsID}, []string{obs1.ObsID.String()}),
		model.AuthorityUserExplicit, t0+150,
	)

	// --- ALL 10 NEGATIVE CASES ---
	// Case 1: Normative Constraint
	p1Constraint := h.seedAtomProposal(
		makeAtomDraft(model.AtomKindConstraint, model.EpistemicNotApplicable, repoScope, "sql_layer", "wal_mode", "Always enable SQLite WAL mode for concurrent reads.", []model.SourceObservationID{obs1.ObsID}, twoDigests),
		model.ProposalCreatedByAgent, model.ProposalStatusPending, twoDigests, []string{obs1.ObsID.String()}, t0+4000,
	)
	// Case 2: Normative Decision
	p2Decision := h.seedAtomProposal(
		makeAtomDraft(model.AtomKindDecision, model.EpistemicNotApplicable, repoScope, "ipc_wire", "encoding", "Use canonical JSON framing over Unix domain sockets.", []model.SourceObservationID{obs1.ObsID}, twoDigests),
		model.ProposalCreatedByAgent, model.ProposalStatusPending, twoDigests, []string{obs1.ObsID.String()}, t0+4100,
	)
	// Case 3: ScopeGlobal
	p3Global := h.seedAtomProposal(
		makeAtomDraft(model.AtomKindClaim, model.EpistemicUnverified, model.Scope{Kind: model.ScopeGlobal}, "global_pref", "search_tool", "User prefers ripgrep over GNU grep globally.", []model.SourceObservationID{obs1.ObsID}, twoDigests),
		model.ProposalCreatedByAgent, model.ProposalStatusPending, twoDigests, []string{obs1.ObsID.String()}, t0+4200,
	)
	// Case 4: ScopeTask
	p4Task := h.seedAtomProposal(
		makeAtomDraft(model.AtomKindClaim, model.EpistemicUnverified, model.Scope{Kind: model.ScopeTask, TaskID: model.NewTaskID()}, "task_metric", "latency", "Task benchmark dropped p99 latency to 14ms.", []model.SourceObservationID{obs1.ObsID}, twoDigests),
		model.ProposalCreatedByAgent, model.ProposalStatusPending, twoDigests, []string{obs1.ObsID.String()}, t0+4300,
	)
	// Case 5: Single digest / single session
	p5Single := h.seedAtomProposal(
		makeAtomDraft(model.AtomKindClaim, model.EpistemicUnverified, repoScope, "single_obs", "only_once", "Only seen once in one single digest.", []model.SourceObservationID{obs1.ObsID}, []string{d1.SemanticDigestID.String()}),
		model.ProposalCreatedByAgent, model.ProposalStatusPending, []string{d1.SemanticDigestID.String()}, []string{obs1.ObsID.String()}, t0+4400,
	)
	// Case 6a: Conflict with active atom (same subject+predicate)
	p6aSubPred := h.seedAtomProposal(
		makeAtomDraft(model.AtomKindClaim, model.EpistemicUnverified, repoScope, "auth_service", "token_ttl", "Auth service now uses 1800s JWT expiry.", []model.SourceObservationID{obs1.ObsID}, twoDigests),
		model.ProposalCreatedByAgent, model.ProposalStatusPending, twoDigests, []string{obs1.ObsID.String()}, t0+4500,
	)
	// Case 6b: Conflict via normative lexical overlap >= 0.45
	p6bNormOverlap := h.seedAtomProposal(
		makeAtomDraft(model.AtomKindClaim, model.EpistemicUnverified, repoScope, "release_notes", "migration_practice", "Never force push database migration scripts to production cluster branches without signed approval.", []model.SourceObservationID{obs1.ObsID}, twoDigests),
		model.ProposalCreatedByAgent, model.ProposalStatusPending, twoDigests, []string{obs1.ObsID.String()}, t0+4550,
	)
	// Case 6c: Same-run conflict between two descriptive proposals sharing (subject, predicate)
	p6cFirst := h.seedAtomProposal(
		makeAtomDraft(model.AtomKindClaim, model.EpistemicUnverified, repoScope, "pool_worker", "queue_depth", "Worker pool queue depth defaults to 64 slots.", []model.SourceObservationID{obs1.ObsID}, twoDigests),
		model.ProposalCreatedByAgent, model.ProposalStatusPending, twoDigests, []string{obs1.ObsID.String()}, t0+4560,
	)
	p6cSecond := h.seedAtomProposal(
		makeAtomDraft(model.AtomKindClaim, model.EpistemicUnverified, repoScope, "pool_worker", "queue_depth", "Worker pool queue depth defaults to 256 slots.", []model.SourceObservationID{obs2.ObsID}, twoDigests),
		model.ProposalCreatedByAgent, model.ProposalStatusPending, twoDigests, []string{obs2.ObsID.String()}, t0+4570,
	)
	// Case 7: Procedure target
	p7Procedure := h.seedProcedureProposal(
		makeProcedureDraft(repoScope, "AutoAccept Procedure Guard", "Procedures must NEVER auto-accept.", []string{"guard"}, []string{"step 1"}, []string{"ok"}, twoDigests),
		model.ProposalOpCreate, nil, model.ProposalCreatedByAgent, model.ProposalStatusPending, twoDigests, []string{obs1.ObsID.String()}, t0+4600,
	)
	// Case 8: Replace (non-Create operation)
	p8Replace := h.seedAtomReplaceProposal(
		existingActive,
		makeAtomDraft(model.AtomKindClaim, model.EpistemicUnverified, repoScope, "auth_service", "token_ttl", "Replaced token TTL to 1200s.", []model.SourceObservationID{obs1.ObsID}, twoDigests),
		model.ProposalCreatedByAgent, twoDigests, []string{obs1.ObsID.String()}, t0+4700,
	)
	// Case 9: ProposalCreatedBy::User (MUST ALSO NEVER enter Stage 1 LLM prompt!)
	p9User := h.seedAtomProposal(
		makeAtomDraft(model.AtomKindClaim, model.EpistemicUnverified, repoScope, "user_owned", "note", "Human authored proposal immune to Deep Dream.", []model.SourceObservationID{obs1.ObsID}, twoDigests),
		model.ProposalCreatedByUser, model.ProposalStatusPending, twoDigests, []string{obs1.ObsID.String()}, t0+4800,
	)

	// Case 10: Tombstoned/suppressed target + FULL selected_direct_refs scan past index 4!
	// Place 5 clean obs:... refs + 1 suppressed src:... ref that sorts at index [5] (strictly past index 4!).
	var cleanObs []seededObs
	for i := 0; i < 5; i++ {
		cleanObs = append(cleanObs, h.seedObservation(h.repoID, "sess-tail-clean", "Clean queue retry observation", t0+5000+int64(i*10), model.SourceRoleTool, model.ContentTrustObserved, ""))
	}
	supHash := sha256Hex("suppressed-tail-index-5")
	oTail := h.seedObservation(h.repoID, "sess-tail-sup", "Suppressed observation placed past index 4", t0+5100, model.SourceRoleTool, model.ContentTrustObserved, supHash)

	sixRefs := make([]string, 0, 6)
	for _, co := range cleanObs {
		sixRefs = append(sixRefs, co.ObsID.String())
	}
	sixRefs = append(sixRefs, oTail.ReceiptID.String())
	slices.Sort(sixRefs)
	if sixRefs[5] != oTail.ReceiptID.String() {
		t.Fatalf("expected suppressed src: ref at index [5] (past index 4), got %v", sixRefs)
	}

	// Hard-forget an atom carrying supHash so suppression_hashes contains supHash.
	doomedDraft := makeAtomDraft(model.AtomKindClaim, model.EpistemicUnverified, repoScope, "tail_doomed", "secret", "Forgotten tail secret atom.", []model.SourceObservationID{oTail.ObsID}, []string{oTail.ObsID.String()})
	doomedAtom := h.seedActiveAtom(doomedDraft, model.AuthorityAgentInferred, t0+5150)
	guards, err := model.DeriveObjectDeletionGuards(
		model.ObjectDeletionTarget{Kind: model.ProposalTargetAtom, AtomID: doomedAtom.AtomID},
		string(doomedDraft.Kind),
		[]string{doomedDraft.Value.Subject, doomedDraft.Value.Predicate, doomedDraft.Value.Text},
		h.repoID.String(),
		nil,
	)
	if err != nil {
		t.Fatalf("DeriveObjectDeletionGuards: %v", err)
	}
	if _, err := h.st.ForgetObject(ctx, store.ForgetObjectRequest{
		TargetKind:                    "atom",
		TargetID:                      doomedAtom.AtomID.String(),
		Guards:                        guards,
		ExactRevisionIDs:              []string{doomedAtom.RevisionID.String()},
		CandidateSuppressionRefHashes: []string{supHash},
		RecordedAtUS:                  t0 + 5200,
	}); err != nil {
		t.Fatalf("ForgetObject(tail): %v", err)
	}

	dTailSuppressed := h.seedDigest(h.repoID, "Tail suppressed digest with 6 direct refs", "checked tail", sixRefs, t0+5300, model.DigestStatusLLMEnriched)
	p10TailSuppressed := h.seedAtomProposal(
		makeAtomDraft(model.AtomKindClaim, model.EpistemicUnverified, repoScope, "queue_retry", "backoff_cap", "Queue retry backoff cap uses full direct ref scan.", []model.SourceObservationID{cleanObs[0].ObsID}, []string{d1.SemanticDigestID.String(), dTailSuppressed.SemanticDigestID.String()}),
		model.ProposalCreatedByAgent, model.ProposalStatusPending, []string{d1.SemanticDigestID.String(), dTailSuppressed.SemanticDigestID.String()}, []string{cleanObs[0].ObsID.String()}, t0+5400,
	)

	// Force LLM to recommend auto_accept_recommended=true on EVERY proposal it sees!
	client.onCleanup = func(_ context.Context, in llm.DeepDreamCleanupInput, _ llm.AdmissionFunc) (llm.DeepDreamCleanupOutput, llm.Usage, error) {
		decisions := make([]llm.DeepDreamCleanupDecision, 0, len(in.Proposals))
		for _, p := range in.Proposals {
			if p.ProposalID == p9User.ProposalID.String() {
				t.Errorf("ProposalCreatedBy::User (%s) MUST NEVER enter Stage 1 LLM prompt!", p.ProposalID)
			}
			for _, d := range in.Digests {
				if d.DigestID == dTailSuppressed.SemanticDigestID.String() {
					t.Errorf("suppressed digest (suppressed src: at index 5) leaked into Stage 1 prompt Digests!")
				}
			}
			decisions = append(decisions, llm.DeepDreamCleanupDecision{
				ProposalID:            p.ProposalID,
				Action:                llm.DreamCleanupKeep,
				AutoAcceptRecommended: true,
			})
		}
		return llm.DeepDreamCleanupOutput{Decisions: decisions}, llm.Usage{InputTokens: 200, OutputTokens: 80, Calls: 1}, nil
	}

	job := h.makeManualLeasedDreamJob(h.repoID, cfgHash)
	out, err := svc.Execute(ctx, job, cfg)
	if err != nil {
		t.Fatalf("dream.Execute (10-case negative matrix): %v", err)
	}

	// Note: for Case 6c (same-run conflict), at most 1 of (p6cFirst, p6cSecond) can auto-accept; the second MUST be blocked by same-run conflict!
	// ALL other 9+ cases MUST remain Pending + ManualRequired!
	mustStayPending := []struct {
		label string
		id    model.RevisionProposalID
	}{
		{"case1-constraint", p1Constraint.ProposalID},
		{"case2-decision", p2Decision.ProposalID},
		{"case3-global", p3Global.ProposalID},
		{"case4-task", p4Task.ProposalID},
		{"case5-single-digest", p5Single.ProposalID},
		{"case6a-subpred-conflict", p6aSubPred.ProposalID},
		{"case6b-normative-overlap", p6bNormOverlap.ProposalID},
		{"case7-procedure", p7Procedure.ProposalID},
		{"case8-replace", p8Replace.ProposalID},
		{"case9-user", p9User.ProposalID},
		{"case10-tail-suppressed-idx5", p10TailSuppressed.ProposalID},
	}
	for _, tc := range mustStayPending {
		got := h.currentProposal(tc.id)
		if got.Status != model.ProposalStatusPending || got.Eligibility != model.EligibilityManualRequired {
			t.Fatalf("%s MUST remain Pending + ManualRequired, got status=%s elig=%s", tc.label, got.Status, got.Eligibility)
		}
	}

	// Same-run conflict check: at least one of p6cFirst / p6cSecond MUST stay Pending!
	gFirst := h.currentProposal(p6cFirst.ProposalID)
	gSecond := h.currentProposal(p6cSecond.ProposalID)
	if gFirst.Status == model.ProposalStatusAccepted && gSecond.Status == model.ProposalStatusAccepted {
		t.Fatalf("Case 6c same-run conflict MUST NOT auto-accept both conflicting proposals (%s and %s) in one run (autoAccepted=%v)",
			p6cFirst.ProposalID, p6cSecond.ProposalID, out.AutoAcceptedAtoms)
	}

	// Double-check User proposal never appeared in ANY Stage 1 LLM call input.
	for _, in := range client.AllCleanupInputs() {
		for _, p := range in.Proposals {
			if p.ProposalID == p9User.ProposalID.String() {
				t.Fatalf("ProposalCreatedBy::User entered Stage 1 prompt")
			}
		}
	}
}

func TestAutoDreamPositiveAcceptedBeforeAtomRecordedAntiThrashAndManualBudget(t *testing.T) {
	h := newPSHarness(t)
	ctx := context.Background()
	cfg, cfgHash := h.defaultDreamConfig()
	client := &dreamStubClient{}
	svc := dream.NewService(h.st, client, dream.Options{Clock: h.clk, Quota: h.quota})

	t0 := h.clk.NowUS() - int64(2*time.Hour/time.Microsecond)
	repoScope := model.Scope{Kind: model.ScopeRepository, RepositoryID: h.repoID}

	obs1 := h.seedObservation(h.repoID, "sess-pos-1", "Cache TTL uses 300s sliding window in cache.go", t0, model.SourceRoleTool, model.ContentTrustObserved, "")
	obs2 := h.seedObservation(h.repoID, "sess-pos-2", "Confirmed cache TTL 300s sliding window in cache.go", t0+1000, model.SourceRoleTool, model.ContentTrustObserved, "")
	d1 := h.seedDigest(h.repoID, "Cache TTL uses 300s sliding window", "inspected cache.go", []string{obs1.ObsID.String()}, t0+2000, model.DigestStatusLLMEnriched)
	d2 := h.seedDigest(h.repoID, "Cache TTL confirmed at 300s", "verified tests", []string{obs2.ObsID.String()}, t0+3000, model.DigestStatusLLMEnriched)

	// 1. Positive descriptive Claim corroborated by 2 valid repo digests + 1 proposal that stays Keep (for anti-thrash check).
	pAccept := h.seedAtomProposal(
		makeAtomDraft(model.AtomKindClaim, model.EpistemicUnverified, repoScope, "cache_service", "ttl_window", "Cache TTL uses a 300s sliding window across cache.go workers.", []model.SourceObservationID{obs1.ObsID}, []string{d1.SemanticDigestID.String(), d2.SemanticDigestID.String()}),
		model.ProposalCreatedByAgent, model.ProposalStatusPending, []string{d1.SemanticDigestID.String(), d2.SemanticDigestID.String()}, []string{obs1.ObsID.String()}, t0+4000,
	)
	pKeepOnly := h.seedAtomProposal(
		makeAtomDraft(model.AtomKindClaim, model.EpistemicUnverified, repoScope, "metrics_flush", "interval", "Metrics exporter flushes histograms every 60s.", []model.SourceObservationID{obs1.ObsID}, []string{d1.SemanticDigestID.String()}),
		model.ProposalCreatedByAgent, model.ProposalStatusPending, []string{d1.SemanticDigestID.String()}, []string{obs1.ObsID.String()}, t0+4100,
	)
	pUser := h.seedAtomProposal(
		makeAtomDraft(model.AtomKindClaim, model.EpistemicUnverified, repoScope, "user_rule", "keep", "User proposal never touched by Stage 1.", []model.SourceObservationID{obs1.ObsID}, []string{d1.SemanticDigestID.String(), d2.SemanticDigestID.String()}),
		model.ProposalCreatedByUser, model.ProposalStatusPending, []string{d1.SemanticDigestID.String(), d2.SemanticDigestID.String()}, []string{obs1.ObsID.String()}, t0+4200,
	)

	client.onCleanup = func(_ context.Context, in llm.DeepDreamCleanupInput, _ llm.AdmissionFunc) (llm.DeepDreamCleanupOutput, llm.Usage, error) {
		decisions := make([]llm.DeepDreamCleanupDecision, 0, len(in.Proposals))
		for _, p := range in.Proposals {
			if p.ProposalID == pUser.ProposalID.String() {
				t.Errorf("ProposalCreatedBy::User leaked into Stage 1 prompt")
			}
			decisions = append(decisions, llm.DeepDreamCleanupDecision{
				ProposalID:            p.ProposalID,
				Action:                llm.DreamCleanupKeep,
				AutoAcceptRecommended: p.ProposalID == pAccept.ProposalID.String(),
			})
		}
		return llm.DeepDreamCleanupOutput{Decisions: decisions}, llm.Usage{InputTokens: 150, OutputTokens: 50, Calls: 1}, nil
	}

	// Install TEMP audit triggers on the single writer connection to prove Accepted proposal
	// write strictly precedes AtomRecorded write inside the atomic SQLite transaction!
	if err := h.st.WithWriteTx(ctx, func(tx *store.Tx) error {
		return tx.Conn().Exec(`
			CREATE TEMP TABLE write_order_audit (
				seq INTEGER PRIMARY KEY AUTOINCREMENT,
				table_name TEXT NOT NULL,
				obj_id TEXT NOT NULL,
				status TEXT NOT NULL
			);
			CREATE TEMP TRIGGER trg_audit_proposal_insert AFTER INSERT ON proposals
			BEGIN
				INSERT INTO write_order_audit(table_name, obj_id, status)
				VALUES ('proposals', NEW.proposal_id, NEW.status);
			END;
			CREATE TEMP TRIGGER trg_audit_atom_insert AFTER INSERT ON atoms
			BEGIN
				INSERT INTO write_order_audit(table_name, obj_id, status)
				VALUES ('atoms', NEW.atom_id, NEW.lifecycle_status);
			END;
		`)
	}); err != nil {
		t.Fatalf("install temp triggers: %v", err)
	}

	job1 := h.makeManualLeasedDreamJob(h.repoID, cfgHash)
	out1, err := svc.Execute(ctx, job1, cfg)
	if err != nil {
		t.Fatalf("Execute run 1: %v", err)
	}
	if len(out1.AutoAcceptedAtoms) != 1 {
		t.Fatalf("expected 1 auto-accepted atom, got %d (%v)", len(out1.AutoAcceptedAtoms), out1.AutoAcceptedAtoms)
	}

	// Verify Accepted-before-AtomRecorded strict SQL write ordering + ListAutomaticAcceptanceRefs!
	type auditRow struct {
		seq       int64
		tableName string
		objID     string
		status    string
	}
	var auditRows []auditRow
	var autoRefs []store.Proposal
	if err := h.st.WithWriteTx(ctx, func(tx *store.Tx) error {
		stmt, _, err := tx.Conn().Prepare(`SELECT seq, table_name, obj_id, status FROM write_order_audit ORDER BY seq ASC`)
		if err != nil {
			return err
		}
		defer stmt.Close()
		for stmt.Step() {
			auditRows = append(auditRows, auditRow{
				seq:       stmt.ColumnInt64(0),
				tableName: stmt.ColumnText(1),
				objID:     stmt.ColumnText(2),
				status:    stmt.ColumnText(3),
			})
		}
		if err := stmt.Err(); err != nil {
			return err
		}
		autoRefs, _, err = tx.ListAutomaticAcceptanceRefs("", 16)
		return err
	}); err != nil {
		t.Fatalf("verify Accepted-before-AtomRecorded: %v", err)
	}
	if len(auditRows) != 2 ||
		auditRows[0].tableName != "proposals" || auditRows[0].objID != pAccept.ProposalID.String() || auditRows[0].status != "accepted" ||
		auditRows[1].tableName != "atoms" || auditRows[1].objID != out1.AutoAcceptedAtoms[0].String() || auditRows[1].status != "active" ||
		!(auditRows[0].seq < auditRows[1].seq) {
		t.Fatalf("Accepted proposal write MUST strictly precede AtomRecorded write, got auditRows=%+v", auditRows)
	}
	if len(autoRefs) != 1 || autoRefs[0].ProposalID != pAccept.ProposalID.String() {
		t.Fatalf("ListAutomaticAcceptanceRefs mismatch: %+v", autoRefs)
	}
	if got := h.currentProposal(pKeepOnly.ProposalID); got.Status != model.ProposalStatusPending {
		t.Fatalf("pKeepOnly must remain Pending, got %s", got.Status)
	}

	// 2. Anti-thrashing: re-running manually on unchanged already-audited pending proposal MUST make 0 LLM calls!
	callsBefore := client.CleanupCount()
	h.clk.Advance(time.Minute)
	job2 := h.makeManualLeasedDreamJob(h.repoID, cfgHash)
	if _, err := svc.Execute(ctx, job2, cfg); err != nil {
		t.Fatalf("Execute run 2 (anti-thrash): %v", err)
	}
	if client.CleanupCount() != callsBefore {
		t.Fatalf("anti-thrash violated: unchanged audited proposal triggered %d extra LLM calls", client.CleanupCount()-callsBefore)
	}

	// 3. Manual trigger bypasses schedule gates (idle_enabled=false, deep_enabled=false)
	//    while STILL honoring daily_call_budget!
	cfg.Dreaming.IdleEnabled = false
	cfg.Dreaming.DeepEnabled = false
	planOut, err := svc.PlanManual(ctx, &h.repoID, model.NewRequestID(), cfg, cfgHash)
	if err != nil || planOut.Status != dream.TriggerQueued || len(planOut.Jobs) != 1 {
		t.Fatalf("PlanManual must bypass disabled schedule gates: out=%+v err=%v", planOut, err)
	}

	// Exhaust daily_call_budget (set budget = 1 when 1 call was already recorded today) -> manual Execute MUST return ErrBudgetExhausted!
	cfg.Llm.DailyCallBudget = 1
	budgetJob := h.makeManualLeasedDreamJob(h.repoID, cfgHash)
	_, err = svc.Execute(ctx, budgetJob, cfg)
	if !errors.Is(err, dream.ErrBudgetExhausted) {
		t.Fatalf("manual trigger MUST still obey daily_call_budget and return ErrBudgetExhausted, got %v", err)
	}
}

func TestAutoDreamStage2ProcedureMergeAndMissingSpecificsProtection(t *testing.T) {
	h := newPSHarness(t)
	ctx := context.Background()
	cfg, cfgHash := h.defaultDreamConfig()
	client := &dreamStubClient{}
	svc := dream.NewService(h.st, client, dream.Options{Clock: h.clk, Quota: h.quota})

	t0 := h.clk.NowUS() - int64(2*time.Hour/time.Microsecond)
	repoScope := model.Scope{Kind: model.ScopeRepository, RepositoryID: h.repoID}

	obs1 := h.seedObservation(h.repoID, "s-m-1", "Run migrate_v2.sh --dry-run --timeout=300", t0, model.SourceRoleTool, model.ContentTrustObserved, "")
	obs2 := h.seedObservation(h.repoID, "s-m-2", "Verify schema via sqlite3_check.sh --strict after migrate_v2.sh", t0+1000, model.SourceRoleTool, model.ContentTrustObserved, "")

	procA := h.seedActiveProcedure(
		makeProcedureDraft(repoScope, "Database Migration Dry Run", "Runs migrate_v2.sh dry run with --timeout=300 before rollout", []string{"database migration dry run"}, []string{"run migrate_v2.sh --dry-run --timeout=300", "inspect generated SQL plan"}, []string{"exit code 0"}, []string{obs1.ObsID.String()}),
		model.ProcedureActiveStable, t0+200,
	)
	procB := h.seedActiveProcedure(
		makeProcedureDraft(repoScope, "Database Migration Schema Verify", "Runs sqlite3_check.sh verification after migrate_v2.sh rollout", []string{"database migration schema verify"}, []string{"run sqlite3_check.sh --strict", "check migration checksums"}, []string{"schema_version verified"}, []string{obs2.ObsID.String()}),
		model.ProcedureActiveStable, t0+300,
	)

	countNegPairs := func() int {
		var n int
		_ = h.st.WithReadTx(ctx, func(rx *store.ReadTx) error {
			stmt, _, err := rx.Conn().Prepare(`SELECT COUNT(*) FROM deep_dream_negative_pairs`)
			if err != nil {
				return err
			}
			defer stmt.Close()
			if stmt.Step() {
				n = stmt.ColumnInt(0)
			}
			return nil
		})
		return n
	}

	// 1. Lossy merge dropping technical specifics (migrate_v2.sh, sqlite3_check.sh, 300) MUST be rejected
	//    AND MUST NOT pollute deep_dream_negative_pairs!
	client.onActive = func(_ context.Context, in llm.DeepDreamActiveInput, _ llm.AdmissionFunc) (llm.DeepDreamActiveOutput, llm.Usage, error) {
		return llm.DeepDreamActiveOutput{
			Ops: []llm.DeepDreamActiveOp{{
				Action:         llm.DreamActiveMerge,
				TargetID:       procA.ProcedureID.String(),
				MergeTargetIDs: []string{procB.ProcedureID.String()},
				RefinedProcedure: &llm.ProviderProcedureContent{
					Title:             "Database Migration",
					Summary:           "Run migration and check database.",
					ProcedureKind:     model.ProcedureKindWorkflow,
					When:              model.ProcedureWhen{Goals: []string{"database migration"}, Targets: []string{"repo"}, Signals: []string{"migration"}, Stage: "implement", Requires: []string{}, Excludes: []string{}},
					ApplicabilityExpr: model.ConstraintExists(model.FieldTaskKind),
					AvoidExpr:         model.ConstraintExists(model.FieldFailureSignature),
					CompletionExpr:    model.ConstraintExists(model.FieldVerifierState),
					Actions:           model.ProcedureActions{Stages: []string{"run migration"}, Branches: []model.ProcedureBranch{}, Avoid: []string{}},
					Done:              model.ProcedureDone{Success: []string{"done"}, Abort: []string{"abort"}, Verify: []string{"verify"}},
					Pitfalls:          []string{},
				},
			}},
		}, llm.Usage{InputTokens: 200, OutputTokens: 70, Calls: 1}, nil
	}

	job1 := h.makeManualLeasedDreamJob(h.repoID, cfgHash)
	out1, err := svc.Execute(ctx, job1, cfg)
	if err != nil {
		t.Fatalf("Execute lossy merge: %v", err)
	}
	if out1.Applied != 0 || countNegPairs() != 0 {
		t.Fatalf("missing_merge_specifics rejected merge MUST apply 0 and NEVER pollute deep_dream_negative_pairs: applied=%d negPairs=%d", out1.Applied, countNegPairs())
	}

	// 2. Faithful merge preserving all anchors emits ManualRequired Merge proposal,
	//    and accepting it via ReviewService.AcceptProposal atomically supersedes BOTH
	//    procA and procB AND supersedes the competing open proposal on absorbed procB!
	h.clk.Advance(time.Minute)
	obs3 := h.seedObservation(h.repoID, "s-m-3", "Confirmed combined migrate_v2.sh and sqlite3_check.sh workflow", h.clk.NowUS()-1000, model.SourceRoleTool, model.ContentTrustObserved, "")
	d3 := h.seedDigest(h.repoID, "Database migration migrate_v2.sh and sqlite3_check.sh", "confirmed runbook", []string{obs3.ObsID.String()}, h.clk.NowUS()-500, model.DigestStatusLLMEnriched)

	client.onActive = func(_ context.Context, in llm.DeepDreamActiveInput, _ llm.AdmissionFunc) (llm.DeepDreamActiveOutput, llm.Usage, error) {
		return llm.DeepDreamActiveOutput{
			Ops: []llm.DeepDreamActiveOp{{
				Action:            llm.DreamActiveMerge,
				TargetID:          procA.ProcedureID.String(),
				MergeTargetIDs:    []string{procB.ProcedureID.String()},
				SupportingDigests: []string{d3.SemanticDigestID.String()},
				RefinedProcedure: &llm.ProviderProcedureContent{
					Title:             "Database Migration Dry Run and Schema Verify",
					Summary:           "Runs migrate_v2.sh --dry-run --timeout=300 and verifies with sqlite3_check.sh --strict",
					ProcedureKind:     model.ProcedureKindWorkflow,
					When:              model.ProcedureWhen{Goals: []string{"database migration dry run", "database migration schema verify"}, Targets: []string{"repo"}, Signals: []string{"database migration"}, Stage: "implement", Requires: []string{}, Excludes: []string{}},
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
					Done:     model.ProcedureDone{Success: []string{"completed cleanly"}, Abort: []string{"abort on error"}, Verify: []string{"exit code 0", "schema_version verified"}},
					Pitfalls: []string{},
				},
			}},
		}, llm.Usage{InputTokens: 220, OutputTokens: 90, Calls: 1}, nil
	}

	job2 := h.makeManualLeasedDreamJob(h.repoID, cfgHash)
	out2, err := svc.Execute(ctx, job2, cfg)
	if err != nil || out2.Applied != 1 {
		t.Fatalf("Execute faithful merge: applied=%d err=%v", out2.Applied, err)
	}

	// Find the emitted Merge proposal.
	var mergeProp model.RevisionProposal
	if err := h.st.WithReadTx(ctx, func(rx *store.ReadTx) error {
		stmt, _, err := rx.Conn().Prepare(`SELECT payload_json FROM proposals WHERE is_current = 1 AND target_kind = 'procedure' AND operation = 'merge'`)
		if err != nil {
			return err
		}
		defer stmt.Close()
		if !stmt.Step() {
			return errors.New("merge proposal not found")
		}
		return json.Unmarshal([]byte(stmt.ColumnText(0)), &mergeProp)
	}); err != nil {
		t.Fatalf("find merge proposal: %v", err)
	}

	// Now seed a competing open Replace proposal targeting absorbed procB BEFORE accepting the Merge proposal!
	// Accepting the Merge proposal via ReviewService MUST atomically supersede BOTH procA and procB AND competingProp!
	competingProp := h.seedProcedureProposal(
		makeProcedureDraft(repoScope, "Competing Edit On Absorbed ProcB", "Competing update targeting procB.", []string{"verify schema"}, []string{"run sqlite3_check.sh --verbose"}, []string{"ok"}, []string{obs2.ObsID.String()}),
		model.ProposalOpReplace, &procB, model.ProposalCreatedByUser, model.ProposalStatusPending, []string{obs2.ObsID.String()}, []string{obs2.ObsID.String()}, h.clk.NowUS(),
	)

	// Accept the merge proposal via ReviewService -> atomically supersedes BOTH source procedures AND competingProp!
	revSvc := governance.NewReviewService(h.st, governance.WithReviewClock(h.clk.Now))
	view, err := revSvc.ReadProposalReview(ctx, governance.ProposalReviewQuery{
		ProposalID:         mergeProp.ProposalID,
		ExpectedRevisionID: mergeProp.ProposalRevisionID,
	})
	if err != nil {
		t.Fatalf("ReadProposalReview: %v", err)
	}
	accRes, err := revSvc.AcceptProposal(ctx, governance.AcceptProposalReq{
		RequestID:          model.NewRequestID(),
		ReviewedFrontier:   view.Frontier,
		ProposalID:         mergeProp.ProposalID,
		ExpectedRevisionID: mergeProp.ProposalRevisionID,
		ExpectedDigest:     view.ConfirmationDigest,
	})
	if err != nil || accRes.Status != governance.ReviewStatusApplied {
		t.Fatalf("AcceptProposal(merge): res=%+v err=%v", accRes, err)
	}

	if stA := h.currentProcedureState(procA.RevisionID); stA != model.ProcedureSuperseded {
		t.Fatalf("procA must be Superseded after merge accept, got %s", stA)
	}
	if stB := h.currentProcedureState(procB.RevisionID); stB != model.ProcedureSuperseded {
		t.Fatalf("procB must be Superseded after merge accept, got %s", stB)
	}
	gotCompeting := h.currentProposal(competingProp.ProposalID)
	if gotCompeting.Status != model.ProposalStatusSuperseded {
		t.Fatalf("competing open proposal on absorbed procB MUST be atomically Superseded, got %s", gotCompeting.Status)
	}
}
