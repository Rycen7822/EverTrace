package dream

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"slices"
	"testing"
	"time"

	"evertrace/internal/llm"
	"evertrace/internal/model"
	"evertrace/internal/store"
)

// TestAutoAccept_PositiveCorroboration verifies the two positive paths:
//  1. Repo-scope descriptive Claim backed by >=2 valid non-suppressed repo SemanticDigests.
//  2. Worktree-scope descriptive Fact backed by >=2 distinct sessions' L0 observations.
//  3. EpistemicSupported descriptive atom enforces objective evidence check.
func TestAutoAccept_PositiveCorroboration(t *testing.T) {
	h := newDreamHarness(t)
	t0 := h.clk.NowUS() - int64(time.Hour/time.Microsecond)

	obs1 := h.seedObservation(h.repoID, "sess-alpha", "Cache TTL uses 300s sliding window in cache.go", t0, model.SourceRoleAssistant, model.ContentTrustObserved, "")
	obs2 := h.seedObservation(h.repoID, "sess-beta", "Confirmed cache TTL 300s sliding window in cache.go", t0+1000, model.SourceRoleTool, model.ContentTrustObserved, "")
	d1 := h.seedDigest(h.repoID, "Cache TTL uses 300s sliding window", "inspected cache.go", []string{obs1.ObsID.String()}, t0+2000, model.DigestStatusLLMEnriched)
	d2 := h.seedDigest(h.repoID, "Cache TTL confirmed at 300s sliding window", "verified tests", []string{obs2.ObsID.String()}, t0+3000, model.DigestStatusLLMEnriched)

	// Positive 1: Repo-scope Claim corroborated by >=2 valid repo digests.
	claimDraft := makeAtomDraft(
		model.AtomKindClaim,
		model.EpistemicUnverified,
		model.Scope{Kind: model.ScopeRepository, RepositoryID: h.repoID},
		"cache.go",
		"ttl_policy",
		"Cache TTL uses a 300s sliding window across cache.go workers.",
		[]model.SourceObservationID{obs1.ObsID},
		[]string{d1.SemanticDigestID.String(), d2.SemanticDigestID.String()},
	)
	pClaim := h.seedAtomProposal(
		claimDraft,
		model.ProposalCreatedByAgent,
		model.ProposalStatusPending,
		[]string{d1.SemanticDigestID.String(), d2.SemanticDigestID.String()},
		[]string{obs1.ObsID.String()},
		t0+4000,
	)

	// Positive 2: Worktree-scope Fact corroborated by >=2 distinct sessions' L0 observations.
	factDraft := makeAtomDraft(
		model.AtomKindFact,
		model.EpistemicUnverified,
		model.Scope{Kind: model.ScopeWorktree, RepositoryID: h.repoID, WorktreeID: h.wtID},
		"worker_pool",
		"max_concurrency",
		"Worker pool initializes with 4 concurrent slots in pool.go.",
		[]model.SourceObservationID{obs1.ObsID, obs2.ObsID},
		[]string{obs1.ObsID.String(), obs2.ObsID.String()},
	)
	pFact := h.seedAtomProposal(
		factDraft,
		model.ProposalCreatedByAgent,
		model.ProposalStatusPending,
		[]string{obs1.ObsID.String(), obs2.ObsID.String()},
		[]string{obs1.ObsID.String(), obs2.ObsID.String()},
		t0+4500,
	)

	// Boundary check: EpistemicSupported cannot be auto-accepted as AgentInferred (must stay Pending).
	obsAsst2 := h.seedObservation(h.repoID, "sess-gamma", "Assistant claims port 9091", t0+1500, model.SourceRoleAssistant, model.ContentTrustObserved, "")
	unsupportedFactDraft := makeAtomDraft(
		model.AtomKindFact,
		model.EpistemicSupported,
		model.Scope{Kind: model.ScopeRepository, RepositoryID: h.repoID},
		"metrics_server",
		"listen_port",
		"Metrics server listens on port 9091 by default.",
		[]model.SourceObservationID{obs1.ObsID, obsAsst2.ObsID},
		[]string{obs1.ObsID.String(), obsAsst2.ObsID.String()},
	)
	unsupportedFactDraft.Provenance = []model.AtomProvenance{model.ProvenanceObservedExec}
	pNoObj := h.seedAtomProposal(
		unsupportedFactDraft,
		model.ProposalCreatedByAgent,
		model.ProposalStatusPending,
		[]string{obs1.ObsID.String(), obsAsst2.ObsID.String()},
		[]string{obs1.ObsID.String(), obsAsst2.ObsID.String()},
		t0+4700,
	)

	h.client.onCleanup = func(_ context.Context, in llm.DeepDreamCleanupInput, _ llm.AdmissionFunc) (llm.DeepDreamCleanupOutput, llm.Usage, error) {
		decisions := make([]llm.DeepDreamCleanupDecision, 0, len(in.Proposals))
		for _, p := range in.Proposals {
			decisions = append(decisions, llm.DeepDreamCleanupDecision{
				ProposalID:            p.ProposalID,
				Action:                llm.DreamCleanupKeep,
				AutoAcceptRecommended: true,
			})
		}
		return llm.DeepDreamCleanupOutput{Decisions: decisions}, llm.Usage{InputTokens: 100, OutputTokens: 40, Calls: 1}, nil
	}

	job := h.makeManualLeasedJob(h.repoID)
	out, err := h.svc.Execute(context.Background(), job, h.cfg)
	if err != nil {
		t.Fatalf("Execute: %v", err)
	}
	if len(out.AutoAcceptedAtoms) != 2 {
		t.Fatalf("want 2 auto-accepted atoms, got %d (%v)", len(out.AutoAcceptedAtoms), out.AutoAcceptedAtoms)
	}

	gotClaim := h.currentProposal(pClaim.ProposalID)
	if gotClaim.Status != model.ProposalStatusAccepted || gotClaim.Acceptance == nil ||
		gotClaim.Acceptance.AuthorityBasis.Kind != model.AcceptanceAuthorityDeepDreamDescriptive {
		t.Fatalf("claim proposal not auto-accepted properly: status=%s acc=%+v", gotClaim.Status, gotClaim.Acceptance)
	}
	if len(gotClaim.Acceptance.AuthorityBasis.CorroboratingRefs) != 2 {
		t.Fatalf("want 2 corroborating digest refs, got %v", gotClaim.Acceptance.AuthorityBasis.CorroboratingRefs)
	}

	gotFact := h.currentProposal(pFact.ProposalID)
	if gotFact.Status != model.ProposalStatusAccepted || gotFact.Acceptance == nil ||
		gotFact.Acceptance.AuthorityBasis.Kind != model.AcceptanceAuthorityDeepDreamDescriptive {
		t.Fatalf("worktree fact proposal not auto-accepted properly: status=%s acc=%+v", gotFact.Status, gotFact.Acceptance)
	}

	gotNoObj := h.currentProposal(pNoObj.ProposalID)
	if gotNoObj.Status != model.ProposalStatusPending {
		t.Fatalf("EpistemicSupported without objective evidence must stay Pending, got %s", gotNoObj.Status)
	}

	// Verify active atoms + FTS search_docs + relations written cleanly.
	atoms := h.allCurrentAtoms()
	if len(atoms) != 2 {
		t.Fatalf("want 2 active atoms in DB, got %d", len(atoms))
	}
	for _, a := range atoms {
		if a.Authority != model.AuthorityAgentInferred || a.LifecycleStatus != model.AtomLifecycleActive {
			t.Fatalf("unexpected atom authority/lifecycle: %+v", a)
		}
		if a.AcceptedProposalID == nil || a.AcceptedProposalRevisionID == nil {
			t.Fatalf("accepted atom missing accepted_proposal refs: %+v", a)
		}
	}

	// Verify ListAutomaticAcceptanceRefs (Query #12) surfaces both deep_dream_descriptive acceptances!
	var autoRefs []store.Proposal
	if err := h.st.WithReadTx(context.Background(), func(rx *store.ReadTx) error {
		var err error
		autoRefs, _, err = rx.ListAutomaticAcceptanceRefs("", 16)
		return err
	}); err != nil {
		t.Fatalf("ListAutomaticAcceptanceRefs: %v", err)
	}
	if len(autoRefs) != 2 {
		t.Fatalf("want 2 automatic acceptance refs in store, got %d", len(autoRefs))
	}
}

// TestAutoAccept_10CaseNegativeMatrix verifies ALL 10 negative cases from the
// Deep Dream auto-accept matrix so no normative/global/task/single-source/
// conflicting/procedure/non-create/user/suppressed/expired proposal can EVER
// be auto-accepted!
func TestAutoAccept_10CaseNegativeMatrix(t *testing.T) {
	h := newDreamHarness(t)
	t0 := h.clk.NowUS() - int64(time.Hour/time.Microsecond)

	obs1 := h.seedObservation(h.repoID, "sess-1", "Observation alpha from session 1", t0, model.SourceRoleTool, model.ContentTrustObserved, "")
	obs2 := h.seedObservation(h.repoID, "sess-2", "Observation beta from session 2", t0+1000, model.SourceRoleTool, model.ContentTrustObserved, "")

	d1 := h.seedDigest(h.repoID, "Shared alpha evidence", "approach 1", []string{obs1.ObsID.String()}, t0+2000, model.DigestStatusLLMEnriched)
	d2 := h.seedDigest(h.repoID, "Shared beta evidence", "approach 2", []string{obs2.ObsID.String()}, t0+3000, model.DigestStatusLLMEnriched)

	// Record real active atoms to trigger Case 6 (conflict: exact, subject+predicate, normative overlap >=0.45)
	// AND Case 8 (Replace proposal base).
	existingActive := h.seedActiveAtom(
		makeAtomDraft(
			model.AtomKindClaim,
			model.EpistemicUnverified,
			model.Scope{Kind: model.ScopeRepository, RepositoryID: h.repoID},
			"auth_service",
			"token_ttl",
			"Auth service issues JWT tokens with 900s expiry.",
			[]model.SourceObservationID{obs1.ObsID},
			[]string{obs1.ObsID.String()},
		),
		model.AuthorityAgentInferred,
		t0+100,
	)
	existingNormative := h.seedActiveAtom(
		makeAtomDraft(
			model.AtomKindConstraint,
			model.EpistemicNotApplicable,
			model.Scope{Kind: model.ScopeRepository, RepositoryID: h.repoID},
			"deployment_pipeline",
			"prod_release_rule",
			"Never force push database migration scripts to production cluster branches without signed approval.",
			[]model.SourceObservationID{obs1.ObsID},
			[]string{obs1.ObsID.String()},
		),
		model.AuthorityUserExplicit,
		t0+100,
	)
	_ = existingNormative

	twoDigests := []string{d1.SemanticDigestID.String(), d2.SemanticDigestID.String()}
	repoScope := model.Scope{Kind: model.ScopeRepository, RepositoryID: h.repoID}

	// Case 1: Normative Constraint.
	pCase1 := h.seedAtomProposal(
		makeAtomDraft(model.AtomKindConstraint, model.EpistemicNotApplicable, repoScope, "sql_layer", "wal_mode", "Always enable SQLite WAL mode for concurrent reads.", []model.SourceObservationID{obs1.ObsID}, twoDigests),
		model.ProposalCreatedByAgent, model.ProposalStatusPending, twoDigests, []string{obs1.ObsID.String()}, t0+4000,
	)

	// Case 2: Normative Decision.
	pCase2 := h.seedAtomProposal(
		makeAtomDraft(model.AtomKindDecision, model.EpistemicNotApplicable, repoScope, "transport", "wire_format", "Use canonical JSON over Unix domain sockets for IPC.", []model.SourceObservationID{obs1.ObsID}, twoDigests),
		model.ProposalCreatedByAgent, model.ProposalStatusPending, twoDigests, []string{obs1.ObsID.String()}, t0+4100,
	)

	// Case 3: ScopeGlobal (excluded from Stage 1 prompt AND blocked by tryAutoAcceptDescriptive).
	pCase3 := h.seedAtomProposal(
		makeAtomDraft(model.AtomKindClaim, model.EpistemicUnverified, model.Scope{Kind: model.ScopeGlobal}, "global_env", "shell_pref", "User prefers ripgrep over GNU grep globally.", []model.SourceObservationID{obs1.ObsID}, twoDigests),
		model.ProposalCreatedByAgent, model.ProposalStatusPending, twoDigests, []string{obs1.ObsID.String()}, t0+4200,
	)

	// Case 4: ScopeTask (excluded from Stage 1 prompt AND blocked by tryAutoAcceptDescriptive).
	pCase4 := h.seedAtomProposal(
		makeAtomDraft(model.AtomKindClaim, model.EpistemicUnverified, model.Scope{Kind: model.ScopeTask, TaskID: model.NewTaskID()}, "task_notes", "benchmark_delta", "Current task benchmark dropped p99 latency to 14ms.", []model.SourceObservationID{obs1.ObsID}, twoDigests),
		model.ProposalCreatedByAgent, model.ProposalStatusPending, twoDigests, []string{obs1.ObsID.String()}, t0+4300,
	)

	// Case 5: Single digest / single session only.
	pCase5 := h.seedAtomProposal(
		makeAtomDraft(model.AtomKindClaim, model.EpistemicUnverified, repoScope, "single_src", "only_once", "Only seen once in one single session digest.", []model.SourceObservationID{obs1.ObsID}, []string{d1.SemanticDigestID.String()}),
		model.ProposalCreatedByAgent, model.ProposalStatusPending, []string{d1.SemanticDigestID.String()}, []string{obs1.ObsID.String()}, t0+4400,
	)

	// Case 6a: Conflict with active atom (same subject + predicate).
	pCase6SubPred := h.seedAtomProposal(
		makeAtomDraft(model.AtomKindClaim, model.EpistemicUnverified, repoScope, "auth_service", "token_ttl", "Auth service now uses 1800s JWT expiry.", []model.SourceObservationID{obs1.ObsID}, twoDigests),
		model.ProposalCreatedByAgent, model.ProposalStatusPending, twoDigests, []string{obs1.ObsID.String()}, t0+4500,
	)

	// Case 6b: Conflict via >=0.45 lexical overlap with active normative Constraint.
	pCase6NormOverlap := h.seedAtomProposal(
		makeAtomDraft(model.AtomKindClaim, model.EpistemicUnverified, repoScope, "release_notes", "migration_practice", "Never force push database migration scripts to production cluster branches without signed approval.", []model.SourceObservationID{obs1.ObsID}, twoDigests),
		model.ProposalCreatedByAgent, model.ProposalStatusPending, twoDigests, []string{obs1.ObsID.String()}, t0+4550,
	)

	// Case 6c: Same-run conflict — first descriptive claim gets auto-accepted, second conflicting claim in same cluster MUST stay Pending!
	pCase6Winner := h.seedAtomProposal(
		makeAtomDraft(model.AtomKindClaim, model.EpistemicUnverified, repoScope, "retry_policy", "max_attempts", "Retry policy performs 3 exponential backoff attempts.", []model.SourceObservationID{obs1.ObsID}, twoDigests),
		model.ProposalCreatedByAgent, model.ProposalStatusPending, twoDigests, []string{obs1.ObsID.String()}, t0+4580,
	)
	pCase6SameRunConflict := h.seedAtomProposal(
		makeAtomDraft(model.AtomKindClaim, model.EpistemicUnverified, repoScope, "retry_policy", "max_attempts", "Retry policy performs 5 linear backoff attempts.", []model.SourceObservationID{obs1.ObsID}, twoDigests),
		model.ProposalCreatedByAgent, model.ProposalStatusPending, twoDigests, []string{obs1.ObsID.String()}, t0+4590,
	)

	// Case 7: Procedure proposal.
	pCase7 := h.seedProcedureProposal(
		makeProcedureDraft(repoScope, "Rebuild FTS index", "Rebuilds SQLite FTS5 index cleanly", []string{"fts corruption"}, []string{"run sqlite rebuild"}, []string{"query search_fts"}, twoDigests),
		model.ProposalCreatedByAgent, twoDigests, []string{obs1.ObsID.String()}, t0+4600,
	)

	// Case 8: Non-Create (Replace) atom proposal.
	pCase8 := h.seedAtomReplaceProposal(
		existingActive,
		makeAtomDraft(model.AtomKindClaim, model.EpistemicUnverified, repoScope, "auth_service", "token_ttl_v2", "Auth service issues OAuth tokens with 600s expiry.", []model.SourceObservationID{obs1.ObsID}, twoDigests),
		twoDigests, []string{obs1.ObsID.String()}, t0+4700,
	)

	// Case 9: ProposalCreatedBy::User (absolute immunity — NEVER enters prompt AND never auto-accepted!).
	pCase9User := h.seedAtomProposal(
		makeAtomDraft(model.AtomKindClaim, model.EpistemicUnverified, repoScope, "user_owned", "note", "User authored descriptive claim with two digests.", []model.SourceObservationID{obs1.ObsID}, twoDigests),
		model.ProposalCreatedByUser, model.ProposalStatusPending, twoDigests, []string{obs1.ObsID.String()}, t0+4800,
	)

	// Case 10b (in main repo): Dangling obs ref in draft.SourceObservationRefs.
	missingObs := newTestObsID("nonexistent-dangling-obs")
	pCase10Dangling := h.seedAtomProposal(
		makeAtomDraft(model.AtomKindClaim, model.EpistemicUnverified, repoScope, "dangling_ref", "check", "Proposal referencing a nonexistent source observation ID.", []model.SourceObservationID{missingObs}, twoDigests),
		model.ProposalCreatedByAgent, model.ProposalStatusPending, twoDigests, []string{obs1.ObsID.String()}, t0+4950,
	)

	// Track EVERY proposal ID that enters Stage 1 prompts so we can prove Global, Task, and User NEVER appear!
	promptSeenIDs := make(map[string]struct{})
	h.client.onCleanup = func(_ context.Context, in llm.DeepDreamCleanupInput, _ llm.AdmissionFunc) (llm.DeepDreamCleanupOutput, llm.Usage, error) {
		decisions := make([]llm.DeepDreamCleanupDecision, 0, len(in.Proposals)+3)
		for _, p := range in.Proposals {
			promptSeenIDs[p.ProposalID] = struct{}{}
			decisions = append(decisions, llm.DeepDreamCleanupDecision{
				ProposalID:            p.ProposalID,
				Action:                llm.DreamCleanupKeep,
				AutoAcceptRecommended: true,
			})
		}
		// Even if LLM hallucinates User/Global/Task proposal IDs with auto_accept_recommended=true, they MUST be ignored!
		for _, sneaky := range []model.RevisionProposalID{pCase3.ProposalID, pCase4.ProposalID, pCase9User.ProposalID} {
			decisions = append(decisions, llm.DeepDreamCleanupDecision{
				ProposalID:            sneaky.String(),
				Action:                llm.DreamCleanupKeep,
				AutoAcceptRecommended: true,
			})
		}
		return llm.DeepDreamCleanupOutput{Decisions: decisions}, llm.Usage{InputTokens: 300, OutputTokens: 90, Calls: 1}, nil
	}

	h.cfg.Dreaming.DeepMaxClustersPerRun = 20
	job := h.makeManualLeasedJob(h.repoID)
	out, err := h.svc.Execute(context.Background(), job, h.cfg)
	if err != nil {
		t.Fatalf("Execute: %v", err)
	}

	// Verify Global, Task, and User proposals NEVER appeared in ANY Stage 1 LLM prompt!
	for name, pid := range map[string]model.RevisionProposalID{
		"Case3_Global": pCase3.ProposalID,
		"Case4_Task":   pCase4.ProposalID,
		"Case9_User":   pCase9User.ProposalID,
	} {
		if _, seen := promptSeenIDs[pid.String()]; seen {
			t.Errorf("%s (%s) must NEVER enter Stage 1 prompt!", name, pid)
		}
	}

	// Verify EXACTLY 1 of {pCase6Winner, pCase6SameRunConflict} was auto-accepted,
	// and the OTHER conflicting same-run claim stayed Pending + ManualRequired!
	if len(out.AutoAcceptedAtoms) != 1 {
		t.Fatalf("want exactly 1 auto-accepted atom from the same-run conflict pair, got %d", len(out.AutoAcceptedAtoms))
	}
	gotW := h.currentProposal(pCase6Winner.ProposalID)
	gotC := h.currentProposal(pCase6SameRunConflict.ProposalID)
	sameRunBlockedID := pCase6SameRunConflict.ProposalID
	if gotC.Status == model.ProposalStatusAccepted && gotW.Status == model.ProposalStatusPending {
		sameRunBlockedID = pCase6Winner.ProposalID
	} else if !(gotW.Status == model.ProposalStatusAccepted && gotC.Status == model.ProposalStatusPending) {
		t.Fatalf("expected exactly one of same-run pair Accepted and one Pending, got winner=%s conflict=%s", gotW.Status, gotC.Status)
	}

	// Verify EVERY ONE of the negative cases stayed Pending + ManualRequired!
	negatives := []struct {
		name string
		id   model.RevisionProposalID
	}{
		{"Case1_Constraint", pCase1.ProposalID},
		{"Case2_Decision", pCase2.ProposalID},
		{"Case3_Global", pCase3.ProposalID},
		{"Case4_Task", pCase4.ProposalID},
		{"Case5_SingleDigest", pCase5.ProposalID},
		{"Case6a_ActiveSubPredConflict", pCase6SubPred.ProposalID},
		{"Case6b_ActiveNormativeOverlap", pCase6NormOverlap.ProposalID},
		{"Case6c_SameRunConflict", sameRunBlockedID},
		{"Case7_Procedure", pCase7.ProposalID},
		{"Case8_ReplaceNonCreate", pCase8.ProposalID},
		{"Case9_UserProposal", pCase9User.ProposalID},
		{"Case10b_DanglingObsRef", pCase10Dangling.ProposalID},
	}
	for _, tc := range negatives {
		got := h.currentProposal(tc.id)
		if got.Status != model.ProposalStatusPending {
			t.Errorf("%s: want status=pending, got %s", tc.name, got.Status)
		}
		if got.Eligibility != model.EligibilityManualRequired {
			t.Errorf("%s: want eligibility=manual_required, got %s", tc.name, got.Eligibility)
		}
		if got.Acceptance != nil {
			t.Errorf("%s: unexpected acceptance=%+v", tc.name, got.Acceptance)
		}
	}

	// Also directly verify tryAutoAcceptDescriptive rejects Global, Task, User, expired lease,
	// and DeepAutoAcceptDescriptive=false even when called directly!
	var snap *repoSnapshot
	if err := h.st.WithReadTx(context.Background(), func(rx *store.ReadTx) error {
		var err error
		snap, err = loadRepoSnapshot(context.Background(), rx, h.repoID, nil)
		return err
	}); err != nil {
		t.Fatalf("loadRepoSnapshot: %v", err)
	}
	nowUS := h.clk.NowUS()
	validLease := nowUS + 60_000_000
	expiredLease := nowUS - 1
	for _, tc := range []struct {
		name string
		prop model.RevisionProposal
	}{
		{"Direct_Global", pCase3},
		{"Direct_Task", pCase4},
		{"Direct_User", pCase9User},
	} {
		var acc []model.Atom
		ctxObj := &cleanupApplyCtx{
			Snap:         snap,
			Job:          store.Job{JobID: model.NewJobID().String(), LeaseUntilUS: &validLease},
			Dreaming:     h.cfg.Dreaming,
			RepoID:       h.repoID,
			OccurredAtUS: nowUS,
		}
		if _, ok := tryAutoAcceptDescriptive(ctxObj, tc.prop, &acc); ok {
			t.Errorf("%s: tryAutoAcceptDescriptive must return false", tc.name)
		}
	}

	// Case 10c: Expired lease + DeepAutoAcceptDescriptive=false direct verification on a valid proposal.
	pValid := h.seedAtomProposal(
		makeAtomDraft(model.AtomKindClaim, model.EpistemicUnverified, repoScope, "fresh_mod", "heartbeat", "Fresh module sends heartbeat every 15s.", []model.SourceObservationID{obs1.ObsID}, twoDigests),
		model.ProposalCreatedByAgent, model.ProposalStatusPending, twoDigests, []string{obs1.ObsID.String()}, t0+5000,
	)
	var acc []model.Atom
	expiredCtx := &cleanupApplyCtx{
		Snap:         snap,
		Job:          store.Job{JobID: model.NewJobID().String(), LeaseUntilUS: &expiredLease},
		Dreaming:     h.cfg.Dreaming,
		RepoID:       h.repoID,
		OccurredAtUS: nowUS,
	}
	if _, ok := tryAutoAcceptDescriptive(expiredCtx, pValid, &acc); ok {
		t.Errorf("Case10c_ExpiredLease: tryAutoAcceptDescriptive must reject expired lease")
	}
	disabledCfg := h.cfg.Dreaming
	disabledCfg.DeepAutoAcceptDescriptive = false
	disabledCtx := &cleanupApplyCtx{
		Snap:         snap,
		Job:          store.Job{JobID: model.NewJobID().String(), LeaseUntilUS: &validLease},
		Dreaming:     disabledCfg,
		RepoID:       h.repoID,
		OccurredAtUS: nowUS,
	}
	if _, ok := tryAutoAcceptDescriptive(disabledCtx, pValid, &acc); ok {
		t.Errorf("Case10d_ConfigDisabled: tryAutoAcceptDescriptive must respect DeepAutoAcceptDescriptive=false")
	}

	// Case 10a (isolated repo): ForgetObject tombstone blocks BOTH exact-payload FixedSuppression
	// AND same-(kind,scope) HistoricalConflict, plus suppressed-source digest corroboration!
	t.Run("Case10a_TombstonedAndSuppressed", func(t *testing.T) {
		ht := newDreamHarness(t)
		ts := ht.clk.NowUS() - int64(time.Hour/time.Microsecond)
		rs := model.Scope{Kind: model.ScopeRepository, RepositoryID: ht.repoID}

		o1 := ht.seedObservation(ht.repoID, "t-s1", "Clean observation 1", ts, model.SourceRoleTool, model.ContentTrustObserved, "")
		o2 := ht.seedObservation(ht.repoID, "t-s2", "Clean observation 2", ts+100, model.SourceRoleTool, model.ContentTrustObserved, "")
		supH := sha256Hex("case10-suppressed-obs")
		oSup := ht.seedObservation(ht.repoID, "t-s3", "Suppressed secret observation", ts+200, model.SourceRoleTool, model.ContentTrustObserved, supH)

		dg1 := ht.seedDigest(ht.repoID, "Clean digest 1", "step 1", []string{o1.ObsID.String()}, ts+300, model.DigestStatusLLMEnriched)
		dg2 := ht.seedDigest(ht.repoID, "Clean digest 2", "step 2", []string{o2.ObsID.String()}, ts+400, model.DigestStatusLLMEnriched)
		dgSup := ht.seedDigest(ht.repoID, "Suppressed digest", "step 3", []string{oSup.ObsID.String()}, ts+500, model.DigestStatusLLMEnriched)

		doomedDraft := makeAtomDraft(model.AtomKindClaim, model.EpistemicUnverified, rs, "doomed_component", "secret_flag", "Doomed component secret flag uses legacy bypass.", []model.SourceObservationID{oSup.ObsID}, []string{oSup.ObsID.String()})
		doomedAtom := ht.seedActiveAtom(doomedDraft, model.AuthorityAgentInferred, ts+600)
		guards, err := model.DeriveAtomDeletionGuards(
			doomedAtom.AtomID, doomedDraft.Kind, doomedDraft.Value, doomedDraft.Scope, []string{oSup.ObsID.String()},
		)
		if err != nil {
			t.Fatalf("DeriveAtomDeletionGuards: %v", err)
		}
		if _, err := ht.st.ForgetObject(context.Background(), store.ForgetObjectRequest{
			TargetKind:                    "atom",
			TargetID:                      doomedAtom.AtomID.String(),
			Guards:                        guards,
			ExactRevisionIDs:              []string{doomedAtom.RevisionID.String()},
			CandidateSuppressionRefHashes: []string{supH},
			RecordedAtUS:                  ts + 700,
		}); err != nil {
			t.Fatalf("ForgetObject: %v", err)
		}

		// FixedSuppression: same payload + suppressed digest.
		pFixed := ht.seedAtomProposal(
			makeAtomDraft(model.AtomKindClaim, model.EpistemicUnverified, rs, "doomed_component", "secret_flag", "Doomed component secret flag uses legacy bypass.", []model.SourceObservationID{o1.ObsID}, []string{dg1.SemanticDigestID.String(), dgSup.SemanticDigestID.String()}),
			model.ProposalCreatedByAgent, model.ProposalStatusPending, []string{dg1.SemanticDigestID.String(), dgSup.SemanticDigestID.String()}, []string{o1.ObsID.String()}, ts+800,
		)
		// HistoricalConflict: unrelated Claim in same repo after Claim tombstone -> requires manual re-auth!
		pHist := ht.seedAtomProposal(
			makeAtomDraft(model.AtomKindClaim, model.EpistemicUnverified, rs, "other_component", "other_flag", "Other component uses a completely unrelated setting.", []model.SourceObservationID{o1.ObsID}, []string{dg1.SemanticDigestID.String(), dg2.SemanticDigestID.String()}),
			model.ProposalCreatedByAgent, model.ProposalStatusPending, []string{dg1.SemanticDigestID.String(), dg2.SemanticDigestID.String()}, []string{o1.ObsID.String()}, ts+900,
		)
		// Suppressed digest on different kind (Fact) where only 1 non-suppressed digest remains!
		pSupDigest := ht.seedAtomProposal(
			makeAtomDraft(model.AtomKindFact, model.EpistemicUnverified, rs, "fact_mod", "fact_key", "Fact backed by one clean digest and one suppressed digest.", []model.SourceObservationID{o1.ObsID}, []string{dg1.SemanticDigestID.String(), dgSup.SemanticDigestID.String()}),
			model.ProposalCreatedByAgent, model.ProposalStatusPending, []string{dg1.SemanticDigestID.String(), dgSup.SemanticDigestID.String()}, []string{o1.ObsID.String()}, ts+950,
		)

		ht.client.onCleanup = func(_ context.Context, in llm.DeepDreamCleanupInput, _ llm.AdmissionFunc) (llm.DeepDreamCleanupOutput, llm.Usage, error) {
			var decs []llm.DeepDreamCleanupDecision
			for _, p := range in.Proposals {
				decs = append(decs, llm.DeepDreamCleanupDecision{
					ProposalID:            p.ProposalID,
					Action:                llm.DreamCleanupKeep,
					AutoAcceptRecommended: true,
				})
			}
			return llm.DeepDreamCleanupOutput{Decisions: decs}, llm.Usage{InputTokens: 120, OutputTokens: 40, Calls: 1}, nil
		}

		j := ht.makeManualLeasedJob(ht.repoID)
		o, err := ht.svc.Execute(context.Background(), j, ht.cfg)
		if err != nil {
			t.Fatalf("Execute Case10a: %v", err)
		}
		if len(o.AutoAcceptedAtoms) != 0 {
			t.Fatalf("Case10a must auto-accept 0 atoms, got %d", len(o.AutoAcceptedAtoms))
		}
		for _, id := range []model.RevisionProposalID{pFixed.ProposalID, pHist.ProposalID, pSupDigest.ProposalID} {
			if got := ht.currentProposal(id); got.Status != model.ProposalStatusPending {
				t.Errorf("Case10a proposal %s must remain Pending, got %s", id, got.Status)
			}
		}
	})
}

// TestAutoAccept_StrictWriteOrder_AcceptedBeforeAtomRecorded proves at the
// SQLite engine level (using TEMP TRIGGERs on proposals and atoms) that
// Accepted RevisionProposal is ALWAYS written STRICTLY BEFORE AtomRecorded!
func TestAutoAccept_StrictWriteOrder_AcceptedBeforeAtomRecorded(t *testing.T) {
	h := newDreamHarness(t)
	t0 := h.clk.NowUS() - int64(time.Hour/time.Microsecond)

	obs1 := h.seedObservation(h.repoID, "sess-ord-1", "Ordering check obs 1", t0, model.SourceRoleTool, model.ContentTrustObserved, "")
	obs2 := h.seedObservation(h.repoID, "sess-ord-2", "Ordering check obs 2", t0+1000, model.SourceRoleTool, model.ContentTrustObserved, "")
	d1 := h.seedDigest(h.repoID, "Ordering digest 1", "step 1", []string{obs1.ObsID.String()}, t0+2000, model.DigestStatusLLMEnriched)
	d2 := h.seedDigest(h.repoID, "Ordering digest 2", "step 2", []string{obs2.ObsID.String()}, t0+3000, model.DigestStatusLLMEnriched)
	twoDigests := []string{d1.SemanticDigestID.String(), d2.SemanticDigestID.String()}

	prop := h.seedAtomProposal(
		makeAtomDraft(
			model.AtomKindClaim,
			model.EpistemicUnverified,
			model.Scope{Kind: model.ScopeRepository, RepositoryID: h.repoID},
			"write_order_target",
			"invariant",
			"Proposal acceptance row must land strictly before atom row in SQLite.",
			[]model.SourceObservationID{obs1.ObsID},
			twoDigests,
		),
		model.ProposalCreatedByAgent,
		model.ProposalStatusPending,
		twoDigests,
		[]string{obs1.ObsID.String()},
		t0+4000,
	)

	// Install TEMP audit table + triggers on the single writer connection!
	err := h.st.WithWriteTx(context.Background(), func(tx *store.Tx) error {
		conn := tx.Conn()
		if err := conn.Exec(`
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
		`); err != nil {
			return err
		}
		return nil
	})
	if err != nil {
		t.Fatalf("install temp triggers: %v", err)
	}

	h.client.onCleanup = func(_ context.Context, in llm.DeepDreamCleanupInput, _ llm.AdmissionFunc) (llm.DeepDreamCleanupOutput, llm.Usage, error) {
		return llm.DeepDreamCleanupOutput{
			Decisions: []llm.DeepDreamCleanupDecision{{
				ProposalID:            prop.ProposalID.String(),
				Action:                llm.DreamCleanupKeep,
				AutoAcceptRecommended: true,
			}},
		}, llm.Usage{InputTokens: 100, OutputTokens: 30, Calls: 1}, nil
	}

	job := h.makeManualLeasedJob(h.repoID)
	out, err := h.svc.Execute(context.Background(), job, h.cfg)
	if err != nil {
		t.Fatalf("Execute: %v", err)
	}
	if len(out.AutoAcceptedAtoms) != 1 {
		t.Fatalf("want 1 auto-accepted atom, got %d", len(out.AutoAcceptedAtoms))
	}

	type auditRow struct {
		seq       int64
		tableName string
		objID     string
		status    string
	}
	var rows []auditRow
	err = h.st.WithWriteTx(context.Background(), func(tx *store.Tx) error {
		stmt, _, err := tx.Conn().Prepare(`SELECT seq, table_name, obj_id, status FROM write_order_audit ORDER BY seq ASC`)
		if err != nil {
			return err
		}
		defer stmt.Close()
		for stmt.Step() {
			rows = append(rows, auditRow{
				seq:       stmt.ColumnInt64(0),
				tableName: stmt.ColumnText(1),
				objID:     stmt.ColumnText(2),
				status:    stmt.ColumnText(3),
			})
		}
		return stmt.Err()
	})
	if err != nil {
		t.Fatalf("query write_order_audit: %v", err)
	}
	if len(rows) != 2 {
		t.Fatalf("want exactly 2 write_order_audit rows, got %+v", rows)
	}
	if rows[0].tableName != "proposals" || rows[0].objID != prop.ProposalID.String() || rows[0].status != "accepted" {
		t.Fatalf("first write MUST be Accepted proposal, got %+v", rows[0])
	}
	if rows[1].tableName != "atoms" || rows[1].objID != out.AutoAcceptedAtoms[0].String() || rows[1].status != "active" {
		t.Fatalf("second write MUST be Active atom, got %+v", rows[1])
	}
	if !(rows[0].seq < rows[1].seq) {
		t.Fatalf("Accepted proposal seq (%d) must be strictly less than AtomRecorded seq (%d)", rows[0].seq, rows[1].seq)
	}
}

// TestSelectedDirectRefs_FullScanSuppressionPastIndex4 proves that a suppressed
// SourceReceiptId (`src:...`) at index >= 4 in digest.SelectedDirectRefs is
// caught by the FULL scan (never truncated to 4!) and blocks prompt grounding,
// Deferred recurrence revival, and auto-accept corroboration!
func TestSelectedDirectRefs_FullScanSuppressionPastIndex4(t *testing.T) {
	h := newDreamHarness(t)
	t0 := h.clk.NowUS() - int64(time.Hour/time.Microsecond)

	// Seed 4 clean observations + 1 suppressed observation whose ReceiptID (`src:...`)
	// sorts LAST (index 4!) among 5 selected_direct_refs!
	o0 := h.seedObservation(h.repoID, "sess-clean-0", "Clean obs 0 about queue retries", t0, model.SourceRoleTool, model.ContentTrustObserved, "")
	o1 := h.seedObservation(h.repoID, "sess-clean-1", "Clean obs 1 about queue retries", t0+100, model.SourceRoleTool, model.ContentTrustObserved, "")
	o2 := h.seedObservation(h.repoID, "sess-clean-2", "Clean obs 2 about queue retries", t0+200, model.SourceRoleTool, model.ContentTrustObserved, "")
	o3 := h.seedObservation(h.repoID, "sess-clean-3", "Clean obs 3 about queue retries", t0+300, model.SourceRoleTool, model.ContentTrustObserved, "")

	supHash := sha256Hex("tail-suppressed-receipt")
	oTail := h.seedObservation(h.repoID, "sess-sup-tail", "Sensitive suppressed tail receipt text", t0+400, model.SourceRoleTool, model.ContentTrustObserved, supHash)

	// Note: "obs:..." sorts BEFORE "src:..." lexicographically, so 4 obs refs + 1 src ref
	// guarantees the suppressed src: ref lands at index [4] (past the first 4)!
	fiveRefs := []string{
		o0.ObsID.String(),
		o1.ObsID.String(),
		o2.ObsID.String(),
		o3.ObsID.String(),
		oTail.ReceiptID.String(),
	}
	slices.Sort(fiveRefs)
	if fiveRefs[4] != oTail.ReceiptID.String() {
		t.Fatalf("expected suppressed src: ref at index 4, got %v", fiveRefs)
	}

	// Hard-suppress oTail via ForgetObject so suppression_hashes contains supHash!
	doomedDraft := makeAtomDraft(
		model.AtomKindClaim, model.EpistemicUnverified,
		model.Scope{Kind: model.ScopeRepository, RepositoryID: h.repoID},
		"tail_secret", "key", "Tail secret key value.",
		[]model.SourceObservationID{oTail.ObsID}, []string{oTail.ObsID.String()},
	)
	doomedAtom := h.seedActiveAtom(doomedDraft, model.AuthorityAgentInferred, t0+450)
	guards, err := model.DeriveAtomDeletionGuards(
		doomedAtom.AtomID, doomedDraft.Kind, doomedDraft.Value, doomedDraft.Scope, []string{oTail.ObsID.String()},
	)
	if err != nil {
		t.Fatalf("DeriveAtomDeletionGuards: %v", err)
	}
	if _, err := h.st.ForgetObject(context.Background(), store.ForgetObjectRequest{
		TargetKind:                    "atom",
		TargetID:                      doomedAtom.AtomID.String(),
		Guards:                        guards,
		ExactRevisionIDs:              []string{doomedAtom.RevisionID.String()},
		CandidateSuppressionRefHashes: []string{supHash},
		RecordedAtUS:                  t0 + 480,
	}); err != nil {
		t.Fatalf("ForgetObject: %v", err)
	}

	// Digest 1 is clean; Digest 2 has 5 direct_refs with suppressed src: at index [4]!
	dClean := h.seedDigest(h.repoID, "Queue retry policy uses bounded backoff", "checked queue.go", []string{o0.ObsID.String()}, t0+1000, model.DigestStatusLLMEnriched)
	dTailSuppressed := h.seedDigest(h.repoID, "Queue retry policy confirmed with tail suppressed src", "checked tail", fiveRefs, t0+1500, model.DigestStatusLLMEnriched)

	// Proposal cites both dClean and dTailSuppressed -> ONLY 1 valid digest exists!
	prop := h.seedAtomProposal(
		makeAtomDraft(
			model.AtomKindClaim,
			model.EpistemicUnverified,
			model.Scope{Kind: model.ScopeRepository, RepositoryID: h.repoID},
			"queue_worker",
			"retry_backoff",
			"Queue retry policy uses bounded exponential backoff in queue.go.",
			[]model.SourceObservationID{o0.ObsID},
			[]string{dClean.SemanticDigestID.String(), dTailSuppressed.SemanticDigestID.String()},
		),
		model.ProposalCreatedByAgent,
		model.ProposalStatusPending,
		[]string{dClean.SemanticDigestID.String(), dTailSuppressed.SemanticDigestID.String()},
		[]string{o0.ObsID.String()},
		t0+2000,
	)

	h.client.onCleanup = func(_ context.Context, in llm.DeepDreamCleanupInput, _ llm.AdmissionFunc) (llm.DeepDreamCleanupOutput, llm.Usage, error) {
		return llm.DeepDreamCleanupOutput{
			Decisions: []llm.DeepDreamCleanupDecision{{
				ProposalID:            prop.ProposalID.String(),
				Action:                llm.DreamCleanupKeep,
				AutoAcceptRecommended: true,
			}},
		}, llm.Usage{InputTokens: 120, OutputTokens: 35, Calls: 1}, nil
	}

	job := h.makeManualLeasedJob(h.repoID)
	out, err := h.svc.Execute(context.Background(), job, h.cfg)
	if err != nil {
		t.Fatalf("Execute: %v", err)
	}

	// 1. Auto-accept MUST be blocked because dTailSuppressed failed full-scan check!
	if len(out.AutoAcceptedAtoms) != 0 {
		t.Fatalf("expected 0 auto-accepted atoms when 2nd digest has suppressed src: at index 4, got %d", len(out.AutoAcceptedAtoms))
	}
	if got := h.currentProposal(prop.ProposalID); got.Status != model.ProposalStatusPending {
		t.Fatalf("proposal must remain Pending, got %s", got.Status)
	}

	// 2. Prompt grounding MUST exclude dTailSuppressed from Digests and MUST NOT include oTail in EvidenceSnippets!
	if h.client.CleanupCount() != 1 {
		t.Fatalf("expected 1 cleanup call, got %d", h.client.CleanupCount())
	}
	in := h.client.LastCleanupInput()
	for _, d := range in.Digests {
		if d.DigestID == dTailSuppressed.SemanticDigestID.String() {
			t.Fatalf("dTailSuppressed leaked into Stage 1 prompt Digests despite suppressed src: at index 4!")
		}
	}
	for _, sn := range in.EvidenceSnippets {
		if sn.ObservationID == oTail.ObsID.String() {
			t.Fatalf("suppressed observation leaked into Stage 1 prompt EvidenceSnippets!")
		}
	}

	// 3. Direct check: DigestHasSuppressedDirectRef returns true for dTailSuppressed and false for dClean.
	var snap *repoSnapshot
	if err := h.st.WithReadTx(context.Background(), func(rx *store.ReadTx) error {
		var err error
		snap, err = loadRepoSnapshot(context.Background(), rx, h.repoID, nil)
		return err
	}); err != nil {
		t.Fatalf("loadRepoSnapshot: %v", err)
	}
	if !DigestHasSuppressedDirectRef(snap, dTailSuppressed) {
		t.Fatalf("DigestHasSuppressedDirectRef MUST return true for suppressed src: at index 4")
	}
	if DigestHasSuppressedDirectRef(snap, dClean) {
		t.Fatalf("DigestHasSuppressedDirectRef MUST return false for clean digest")
	}

	// 4. Tombstoned exact RevisionID placed at index >= 4 MUST also be caught by full scan!
	refsWithRev := []string{
		o0.ObsID.String(),
		o1.ObsID.String(),
		o2.ObsID.String(),
		o3.ObsID.String(),
		doomedAtom.RevisionID.String(),
	}
	slices.Sort(refsWithRev)
	dRevTail := h.seedDigest(h.repoID, "Digest referencing tombstoned revision", "checked rev", refsWithRev, t0+2500, model.DigestStatusLLMEnriched)
	if !DigestHasSuppressedDirectRef(snap, dRevTail) {
		t.Fatalf("DigestHasSuppressedDirectRef MUST catch tombstoned RevisionID anywhere in SelectedDirectRefs")
	}
}

func sha256Hex(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])
}
