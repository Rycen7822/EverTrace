package dream

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"evertrace/core/model"
	"evertrace/memory/llm"
)

func TestStage1_ExfilGate_ZeroHTTPCallsForBlockedProposals(t *testing.T) {
	modes := []string{
		"suppression_hashes_obs_no_surface",
		"suppression_hashes_src_receipt",
		"object_deletions_payload_guard",
		"object_deletions_target_replace",
		"blocked_secondary_repo_disabled",
		"blocked_secondary_repo_revoked",
		"blocked_secondary_repo_purged",
		"blocked_secondary_worktree_null_repo",
		"blocked_session_revoked",
		"blocked_proc_proposal_suppressed",
	}

	for _, mode := range modes {
		t.Run(mode, func(t *testing.T) {
			h := newDreamHarness(t)
			t0, rs := h.clk.NowUS()-int64(time.Hour/time.Microsecond), h.repoScope()
			secretText := "CONFIDENTIAL_STAGE1_SECRET_" + mode
			seedSingleClaim := func(subj, pred string, obs []model.SourceObservationID, ref string) {
				d := makeAtomDraft(model.AtomKindClaim, model.EpistemicUnverified, rs, subj, pred, secretText, obs, []string{ref})
				h.seedAtomProposal(d, model.ProposalCreatedByAgent, model.ProposalStatusPending, []string{ref}, []string{ref}, t0+1000)
			}

			switch mode {
			case "suppression_hashes_obs_no_surface":
				supH := sha256Hex("st1-sup-obs")
				o := h.seedObservationOpts(&h.repoID, nil, "s-sup", "inst-sup", nil, t0, supH)
				h.seedSuppressionHash(supH, "atom", "atom:dead-1")
				seedSingleClaim("secret_mod", "token", []model.SourceObservationID{o.ObsID}, o.ObsID.String())

			case "suppression_hashes_src_receipt":
				supH := sha256Hex("st1-sup-src")
				o := h.seedObservationOpts(&h.repoID, nil, "s-src", "inst-src", nil, t0, supH)
				h.seedSuppressionHash(supH, "atom", "atom:dead-src")
				seedSingleClaim("secret_src", "key", nil, o.ReceiptID.String())

			case "object_deletions_payload_guard":
				oClean := h.seedObservation(h.repoID, "s-del", "clean obs text", t0, model.SourceRoleTool, model.ContentTrustObserved, "")
				doomedDraft := makeAtomDraft(model.AtomKindClaim, model.EpistemicUnverified, rs,
					"deleted_mod", "secret", secretText, []model.SourceObservationID{oClean.ObsID}, []string{oClean.ObsID.String()})
				doomed := h.seedActiveAtom(doomedDraft, model.AuthorityAgentInferred, t0+100)
				h.forgetAtom(doomed, doomedDraft, []string{oClean.ObsID.String()}, nil, t0+200)
				h.seedAtomProposal(doomedDraft, model.ProposalCreatedByAgent, model.ProposalStatusPending,
					[]string{oClean.ObsID.String()}, []string{oClean.ObsID.String()}, t0+1000)

			case "object_deletions_target_replace":
				oClean := h.seedObservation(h.repoID, "s-del-rep", "clean obs text", t0, model.SourceRoleTool, model.ContentTrustObserved, "")
				baseDraft := makeAtomDraft(model.AtomKindClaim, model.EpistemicUnverified, rs,
					"base_mod", "key", "base atom before deletion", []model.SourceObservationID{oClean.ObsID}, []string{oClean.ObsID.String()})
				baseAtom := h.seedActiveAtom(baseDraft, model.AuthorityAgentInferred, t0+100)
				repDraft := makeAtomDraft(model.AtomKindClaim, model.EpistemicUnverified, rs,
					"base_mod", "key", secretText, []model.SourceObservationID{oClean.ObsID}, []string{oClean.ObsID.String()})
				h.seedAtomReplaceProposal(baseAtom, repDraft, []string{oClean.ObsID.String()}, []string{oClean.ObsID.String()}, t0+500)
				h.forgetAtom(baseAtom, baseDraft, []string{oClean.ObsID.String()}, nil, t0+600)

			case "blocked_secondary_repo_disabled", "blocked_secondary_repo_revoked", "blocked_secondary_repo_purged":
				secRepo := model.NewRepositoryID()
				h.seedRepository(secRepo, "/workspace/sec-"+mode,
					mode == "blocked_secondary_repo_disabled", mode == "blocked_secondary_repo_revoked")
				if mode == "blocked_secondary_repo_purged" {
					h.seedScopePurge(secRepo, 71)
				}
				oSec := h.seedObservationOpts(&secRepo, nil, "s-sec", "inst-sec", nil, t0, "")
				seedSingleClaim("sec_leak", "cfg", []model.SourceObservationID{oSec.ObsID}, oSec.ObsID.String())

			case "blocked_secondary_worktree_null_repo":
				secRepo, secWt := model.NewRepositoryID(), model.NewWorktreeID()
				h.seedRepository(secRepo, "/workspace/sec-wt", true, false)
				h.seedWorktreeRow(secWt, secRepo)
				oWt := h.seedObservationOpts(nil, &secWt, "s-wt", "inst-wt", nil, t0, "")
				seedSingleClaim("wt_leak", "cfg", []model.SourceObservationID{oWt.ObsID}, oWt.ObsID.String())

			case "blocked_session_revoked":
				oSess := h.seedObservationOpts(&h.repoID, nil, "sess-revoked-1", "inst-revoked-1", nil, t0, "")
				rev := "revoked"
				h.seedSessionState("inst-revoked-1", "sess-revoked-1", "inst-revoked-1", "indexed", &rev, &h.repoID)
				seedSingleClaim("sess_leak", "cfg", []model.SourceObservationID{oSess.ObsID}, oSess.ObsID.String())

			case "blocked_proc_proposal_suppressed":
				supH := sha256Hex("st1-proc-sup")
				o := h.seedObservationOpts(&h.repoID, nil, "s-psup", "inst-psup", nil, t0, supH)
				h.seedSuppressionHash(supH, "procedure", "proc:dead")
				pd := makeProcedureDraft(rs, "Secret Procedure", secretText,
					[]string{"run secret"}, []string{"step 1"}, []string{"verify"}, []string{o.ObsID.String()})
				h.seedProcedureProposal(pd, model.ProposalCreatedByAgent, []string{o.ObsID.String()}, []string{o.ObsID.String()}, t0+1000)
			}

			out, err := h.svc.Execute(context.Background(), h.makeManualLeasedJob(h.repoID), h.cfg)
			if err != nil {
				t.Fatalf("Execute(%s): %v", mode, err)
			}
			if h.client.CleanupCount() != 0 || h.client.ActiveCount() != 0 || out.Stage1Clusters != 0 || out.Stage2Clusters != 0 {
				t.Fatalf("%s: expected 0 calls & 0 clusters, got cleanup=%d active=%d s1=%d s2=%d",
					mode, h.client.CleanupCount(), h.client.ActiveCount(), out.Stage1Clusters, out.Stage2Clusters)
			}
		})
	}

	t.Run("positive_control_clean_no_surface_dreams", func(t *testing.T) {
		h := newDreamHarness(t)
		t0 := h.clk.NowUS() - int64(time.Hour/time.Microsecond)
		oClean := h.seedObservationOpts(&h.repoID, nil, "s-ok", "inst-ok", nil, t0, "")
		h.seedAtomProposal(
			makeAtomDraft(model.AtomKindClaim, model.EpistemicUnverified, h.repoScope(),
				"clean_mod", "timeout", "Clean HTTP client timeout is 30s in client.go.",
				[]model.SourceObservationID{oClean.ObsID}, []string{oClean.ObsID.String()}),
			model.ProposalCreatedByAgent, model.ProposalStatusPending, []string{oClean.ObsID.String()}, []string{oClean.ObsID.String()}, t0+1000,
		)
		h.keepAllCleanup(false)
		out, err := h.svc.Execute(context.Background(), h.makeManualLeasedJob(h.repoID), h.cfg)
		if err != nil || h.client.CleanupCount() != 1 || out.Stage1Clusters != 1 {
			t.Fatalf("control expected 1 Stage 1 call, got calls=%d clusters=%d err=%v", h.client.CleanupCount(), out.Stage1Clusters, err)
		}
	})
}

func TestStage1_ActiveContext_OmitsBlockedRelatedActiveAtomsAndProcs(t *testing.T) {
	h := newDreamHarness(t)
	t0, rs := h.clk.NowUS()-int64(time.Hour/time.Microsecond), h.repoScope()

	oClean := h.seedObservation(h.repoID, "s-ctx-clean", "cache retry gateway policy clean",
		t0, model.SourceRoleTool, model.ContentTrustObserved, "")
	oCleanRelNoSurf := h.seedObservationOpts(&h.repoID, nil, "s-ctx-rel", "inst-ctx-rel", nil, t0+10, "")

	supH := sha256Hex("ctx-sup-active")
	oSup := h.seedObservationOpts(&h.repoID, nil, "s-ctx-sup", "inst-ctx-sup", nil, t0+20, supH)
	h.seedSuppressionHash(supH, "atom", "atom:ctx-dead")

	secDisabled := model.NewRepositoryID()
	h.seedRepository(secDisabled, "/workspace/ctx-disabled", true, false)
	oSec := h.seedObservationOpts(&secDisabled, nil, "s-ctx-sec", "inst-ctx-sec", nil, t0+30, "")

	oRev := h.seedObservationOpts(&h.repoID, nil, "sess-ctx-rev", "inst-ctx-rev", nil, t0+40, "")
	revStr := "revoked"
	h.seedSessionState("inst-ctx-rev", "sess-ctx-rev", "inst-ctx-rev", "indexed", &revStr, &h.repoID)

	cleanActiveAtom := h.seedActiveAtom(
		makeAtomDraft(model.AtomKindClaim, model.EpistemicUnverified, rs, "cache_gateway", "retry_policy",
			"Cache gateway retry policy clean active context item.",
			[]model.SourceObservationID{oCleanRelNoSurf.ObsID}, []string{oCleanRelNoSurf.ObsID.String()}),
		model.AuthorityAgentInferred, t0+100)
	supAtom := h.seedActiveAtom(
		makeAtomDraft(model.AtomKindConstraint, model.EpistemicNotApplicable, rs, "cache_gateway", "sup_secret",
			"Cache gateway LEAK_SUPPRESSED_ACTIVE_ATOM secret.", []model.SourceObservationID{oSup.ObsID}, []string{oSup.ObsID.String()}),
		model.AuthorityAgentInferred, t0+110)
	secAtom := h.seedActiveAtom(
		makeAtomDraft(model.AtomKindConstraint, model.EpistemicNotApplicable, rs, "cache_gateway", "sec_secret",
			"Cache gateway LEAK_SEC_REPO_ACTIVE_ATOM secret.", []model.SourceObservationID{oSec.ObsID}, []string{oSec.ObsID.String()}),
		model.AuthorityAgentInferred, t0+120)
	revAtom := h.seedActiveAtom(
		makeAtomDraft(model.AtomKindConstraint, model.EpistemicNotApplicable, rs, "cache_gateway", "rev_secret",
			"Cache gateway LEAK_REVOKED_SESS_ACTIVE_ATOM secret.", []model.SourceObservationID{oRev.ObsID}, []string{oRev.ObsID.String()}),
		model.AuthorityAgentInferred, t0+130)
	delAtom := h.seedActiveAtom(
		makeAtomDraft(model.AtomKindConstraint, model.EpistemicNotApplicable, rs, "cache_gateway", "del_secret",
			"Cache gateway LEAK_DELETED_ACTIVE_ATOM secret.", []model.SourceObservationID{oClean.ObsID}, []string{oClean.ObsID.String()}),
		model.AuthorityAgentInferred, t0+140)
	h.seedPendingObjectDeletion("atom", delAtom.AtomID.String(), delAtom.RevisionID.String(), 901)

	cleanActiveProc := h.seedActiveProcedure(makeProcedureDraft(rs, "Deploy Cache Gateway Clean", "Deploy cache gateway clean runbook",
		[]string{"deploy cache gateway"}, []string{"run deploy"}, []string{"verify health"}, []string{oClean.ObsID.String()}),
		model.ProcedureActiveStable, t0+150)
	supProc := h.seedActiveProcedure(makeProcedureDraft(rs, "Deploy Cache Gateway Suppressed", "Deploy cache gateway LEAK_SUPPRESSED_PROC",
		[]string{"deploy cache gateway"}, []string{"run secret"}, []string{"verify"}, []string{oSup.ObsID.String()}),
		model.ProcedureActiveStable, t0+160)
	secProc := h.seedActiveProcedure(makeProcedureDraft(rs, "Deploy Cache Gateway Secondary", "Deploy cache gateway LEAK_SEC_REPO_PROC",
		[]string{"deploy cache gateway"}, []string{"run sec"}, []string{"verify"}, []string{oSec.ObsID.String()}),
		model.ProcedureActiveStable, t0+170)
	delProc := h.seedActiveProcedure(makeProcedureDraft(rs, "Deploy Cache Gateway Deleted", "Deploy cache gateway LEAK_DELETED_PROC",
		[]string{"deploy cache gateway"}, []string{"run del"}, []string{"verify"}, []string{oClean.ObsID.String()}),
		model.ProcedureActiveStable, t0+180)
	h.seedPendingObjectDeletion("procedure", delProc.ProcedureID.String(), delProc.RevisionID.String(), 902)

	h.seedAtomProposal(
		makeAtomDraft(model.AtomKindClaim, model.EpistemicUnverified, rs, "cache_gateway", "retry_backoff",
			"Cache gateway retry backoff policy proposal.", []model.SourceObservationID{oClean.ObsID}, []string{oClean.ObsID.String()}),
		model.ProposalCreatedByAgent, model.ProposalStatusPending, []string{oClean.ObsID.String()}, []string{oClean.ObsID.String()}, t0+500)
	h.seedProcedureProposal(
		makeProcedureDraft(rs, "Deploy Cache Gateway Proposal", "Deploy cache gateway runbook proposal",
			[]string{"deploy cache gateway"}, []string{"run deploy"}, []string{"verify"}, []string{oClean.ObsID.String()}),
		model.ProposalCreatedByAgent, []string{oClean.ObsID.String()}, []string{oClean.ObsID.String()}, t0+600)

	var seenAtomCtx, seenProcCtx []llm.DeepDreamActiveContextItem
	h.client.onCleanup = func(_ context.Context, in llm.DeepDreamCleanupInput, _ llm.AdmissionFunc) (
		llm.DeepDreamCleanupOutput, llm.Usage, error,
	) {
		if in.TargetKind == "atom" {
			seenAtomCtx = append(seenAtomCtx, in.RelatedActive...)
		} else {
			seenProcCtx = append(seenProcCtx, in.RelatedActive...)
		}
		return llm.DeepDreamCleanupOutput{}, llm.Usage{InputTokens: 100, OutputTokens: 30, Calls: 1}, nil
	}

	if _, err := h.svc.Execute(context.Background(), h.makeManualLeasedJob(h.repoID), h.cfg); err != nil {
		t.Fatalf("Execute: %v", err)
	}
	if h.client.CleanupCount() != 2 {
		t.Fatalf("expected 2 Stage 1 calls (atom + proc), got %d", h.client.CleanupCount())
	}

	assertOnlyClean := func(label string, items []llm.DeepDreamActiveContextItem, cleanID string, blocked map[string]bool) {
		foundClean := false
		for _, item := range items {
			if blocked[item.ID] || strings.Contains(item.Text, "LEAK_") {
				t.Fatalf("blocked %s leaked into Stage 1 ActiveContext: %+v", label, item)
			}
			if item.ID == cleanID {
				foundClean = true
			}
		}
		if !foundClean {
			t.Fatalf("expected clean %s %s in Stage 1 ActiveContext, got %+v", label, cleanID, items)
		}
	}
	assertOnlyClean("active atom", seenAtomCtx, cleanActiveAtom.AtomID.String(), map[string]bool{
		supAtom.AtomID.String(): true, secAtom.AtomID.String(): true, revAtom.AtomID.String(): true, delAtom.AtomID.String(): true,
	})
	assertOnlyClean("active procedure", seenProcCtx, cleanActiveProc.ProcedureID.String(), map[string]bool{
		supProc.ProcedureID.String(): true, secProc.ProcedureID.String(): true, delProc.ProcedureID.String(): true,
	})

	foundRelObs := false
	h.withRepoDB(func(db *repoDB) {
		db.LastRunSeq = 0
		for _, cl := range buildPendingClusters(db, 8) {
			if cl.TargetKind != model.ProposalTargetAtom {
				continue
			}
			for _, r := range prepareCleanupCall(db, cl, false).ObsRefs {
				if r == oCleanRelNoSurf.ObsID.String() {
					foundRelObs = true
				}
			}
		}
	})
	if !foundRelObs {
		t.Fatalf("expected relatedActive no-surface obs %s preserved in call.ObsRefs", oCleanRelNoSurf.ObsID)
	}
}

func TestStage2_ExfilGate_ZeroHTTPCallsForBlockedActiveAtomsAndProcs(t *testing.T) {
	modes := []string{
		"atom_suppression_hashes",
		"atom_object_deletions",
		"atom_blocked_secondary_repo_disabled",
		"atom_blocked_secondary_repo_revoked",
		"atom_blocked_secondary_repo_purged",
		"atom_blocked_session_revoked",
		"proc_suppression_hashes",
		"proc_object_deletions",
		"proc_blocked_secondary_repo_purged",
		"stale_digest_suppressed_skipped",
	}

	for _, mode := range modes {
		t.Run(mode, func(t *testing.T) {
			h := newDreamHarness(t)
			t0, rs := h.clk.NowUS()-int64(2*time.Hour/time.Microsecond), h.repoScope()
			seedAtomPair := func(obs model.SourceObservationID, tag string) (model.Atom, model.Atom) {
				a1 := h.seedActiveAtom(makeAtomDraft(model.AtomKindClaim, model.EpistemicUnverified, rs,
					"rate_limiter", "burst_a", "Rate limiter burst 100 "+tag+" A.", []model.SourceObservationID{obs}, []string{obs.String()}),
					model.AuthorityAgentInferred, t0+10)
				a2 := h.seedActiveAtom(makeAtomDraft(model.AtomKindClaim, model.EpistemicUnverified, rs,
					"rate_limiter", "burst_b", "Rate limiter burst 200 "+tag+" B.", []model.SourceObservationID{obs}, []string{obs.String()}),
					model.AuthorityAgentInferred, t0+20)
				return a1, a2
			}
			seedProcPair := func(ref, tag string) (model.ProcedureRevision, model.ProcedureRevision) {
				p1 := h.seedActiveProcedure(makeProcedureDraft(rs, "DB Migrate "+tag+" A", "Runs migrate_v2.sh "+tag+" A",
					[]string{"db migrate"}, []string{"run migrate_v2.sh"}, []string{"check"}, []string{ref}),
					model.ProcedureActiveStable, t0+10)
				p2 := h.seedActiveProcedure(makeProcedureDraft(rs, "DB Migrate "+tag+" B", "Runs migrate_v2.sh "+tag+" B",
					[]string{"db migrate"}, []string{"run migrate_v2.sh"}, []string{"check"}, []string{ref}),
					model.ProcedureActiveStable, t0+20)
				return p1, p2
			}

			switch mode {
			case "atom_suppression_hashes":
				supH := sha256Hex("st2-atom-sup")
				oSup := h.seedObservationOpts(&h.repoID, nil, "s2-sup", "i2-sup", nil, t0, supH)
				h.seedSuppressionHash(supH, "atom", "atom:st2-dead")
				seedAtomPair(oSup.ObsID, "CONFIDENTIAL_ST2")

			case "atom_object_deletions":
				oClean := h.seedObservation(h.repoID, "s2-del", "clean obs", t0, model.SourceRoleTool, model.ContentTrustObserved, "")
				a1, a2 := seedAtomPair(oClean.ObsID, "limiter.go")
				h.seedPendingObjectDeletion("atom", a1.AtomID.String(), a1.RevisionID.String(), 801)
				h.seedPendingObjectDeletion("atom", a2.AtomID.String(), a2.RevisionID.String(), 802)

			case "atom_blocked_secondary_repo_disabled", "atom_blocked_secondary_repo_revoked", "atom_blocked_secondary_repo_purged":
				secRepo := model.NewRepositoryID()
				h.seedRepository(secRepo, "/workspace/st2-sec",
					mode == "atom_blocked_secondary_repo_disabled", mode == "atom_blocked_secondary_repo_revoked")
				if mode == "atom_blocked_secondary_repo_purged" {
					h.seedScopePurge(secRepo, 81)
				}
				oSec := h.seedObservationOpts(&secRepo, nil, "s2-sec", "i2-sec", nil, t0, "")
				seedAtomPair(oSec.ObsID, "sec leak")

			case "atom_blocked_session_revoked":
				oRev := h.seedObservationOpts(&h.repoID, nil, "s2-rev", "i2-rev", nil, t0, "")
				rev := "revoked"
				h.seedSessionState("i2-rev", "s2-rev", "i2-rev", "indexed", &rev, &h.repoID)
				seedAtomPair(oRev.ObsID, "revoked")

			case "proc_suppression_hashes":
				supH := sha256Hex("st2-proc-sup")
				oSup := h.seedObservationOpts(&h.repoID, nil, "s2-ps", "i2-ps", nil, t0, supH)
				h.seedSuppressionHash(supH, "procedure", "proc:st2-dead")
				seedProcPair(oSup.ReceiptID.String(), "secret")

			case "proc_object_deletions":
				oClean := h.seedObservation(h.repoID, "s2-pdel", "clean obs", t0, model.SourceRoleTool, model.ContentTrustObserved, "")
				p1, p2 := seedProcPair(oClean.ObsID.String(), "Del")
				h.seedPendingObjectDeletion("procedure", p1.ProcedureID.String(), p1.RevisionID.String(), 803)
				h.seedPendingObjectDeletion("procedure", p2.ProcedureID.String(), p2.RevisionID.String(), 804)

			case "proc_blocked_secondary_repo_purged":
				secRepo := model.NewRepositoryID()
				h.seedRepository(secRepo, "/workspace/st2-psec", false, false)
				h.seedScopePurge(secRepo, 82)
				oSec := h.seedObservationOpts(&secRepo, nil, "s2-psec", "i2-psec", nil, t0, "")
				seedProcPair(oSec.ObsID.String(), "Sec")

			case "stale_digest_suppressed_skipped":
				oClean := h.seedObservation(h.repoID, "s2-clean", "clean redis config", t0, model.SourceRoleTool, model.ContentTrustObserved, "")
				supH := sha256Hex("st2-dig-sup")
				oSup := h.seedObservationOpts(&h.repoID, nil, "s2-dsup", "i2-dsup", nil, t0+100, supH)
				h.seedSuppressionHash(supH, "atom", "atom:st2-dig-dead")
				h.seedActiveAtom(makeAtomDraft(model.AtomKindClaim, model.EpistemicUnverified, rs,
					"redis_client", "port", "Redis client connects to port 6379 in redis.go.",
					[]model.SourceObservationID{oClean.ObsID}, []string{oClean.ObsID.String()}),
					model.AuthorityAgentInferred, t0+50)
				h.seedDigest(h.repoID, "Redis client port 6379 in redis.go", "inspected redis.go",
					[]string{oSup.ObsID.String()}, t0+200, model.DigestStatusLLMEnriched)
			}

			out, err := h.svc.Execute(context.Background(), h.makeManualLeasedJob(h.repoID), h.cfg)
			if err != nil {
				t.Fatalf("Execute(%s): %v", mode, err)
			}
			if h.client.ActiveCount() != 0 || h.client.CleanupCount() != 0 || out.Stage2Clusters != 0 {
				t.Fatalf("%s: expected 0 calls & 0 clusters, got active=%d cleanup=%d s2=%d",
					mode, h.client.ActiveCount(), h.client.CleanupCount(), out.Stage2Clusters)
			}
		})
	}
}

func TestAdmissionGate_PreHTTPAndPhase3BlocksSrcReceiptSecondaryRepoWorktreeSession(t *testing.T) {
	ctx := context.Background()

	t.Run("CheckRefsAdmissionDirectMatrix", func(t *testing.T) {
		h := newDreamHarness(t)
		t0 := h.clk.NowUS() - int64(time.Hour/time.Microsecond)

		oClean := h.seedObservationOpts(&h.repoID, nil, "adm-clean", "inst-adm-clean", nil, t0, "")
		if err := h.svc.checkRefsAdmissionChunked(ctx, h.repoID, []string{oClean.ObsID.String(), oClean.ReceiptID.String()}); err != nil {
			t.Fatalf("clean obs+src must pass admission, got %v", err)
		}

		supH := sha256Hex("adm-sup-src")
		oSup := h.seedObservationOpts(&h.repoID, nil, "adm-sup", "inst-adm-sup", nil, t0, supH)
		h.seedSuppressionHash(supH, "atom", "atom:adm-dead")
		if err := h.svc.checkRefsAdmissionChunked(ctx, h.repoID, []string{oSup.ReceiptID.String()}); !errors.Is(err, ErrBaseConflict) {
			t.Fatalf("suppressed src: receipt must fail with ErrBaseConflict, got %v", err)
		}

		for _, kind := range []string{"disabled", "revoked", "purged"} {
			sec := model.NewRepositoryID()
			h.seedRepository(sec, "/workspace/adm-"+kind, kind == "disabled", kind == "revoked")
			if kind == "purged" {
				h.seedScopePurge(sec, 91+int64(len(kind)))
			}
			oSec := h.seedObservationOpts(&sec, nil, "adm-"+kind, "inst-adm-"+kind, nil, t0, "")
			if err := h.svc.checkRefsAdmissionChunked(ctx, h.repoID, []string{oSec.ObsID.String()}); !errors.Is(err, ErrBaseConflict) {
				t.Fatalf("secondary repo (%s) obs must fail with ErrBaseConflict, got %v", kind, err)
			}
		}

		secWtRepo, secWt := model.NewRepositoryID(), model.NewWorktreeID()
		h.seedRepository(secWtRepo, "/workspace/adm-wt", false, true)
		h.seedWorktreeRow(secWt, secWtRepo)
		oWt := h.seedObservationOpts(nil, &secWt, "adm-wt", "inst-adm-wt", nil, t0, "")
		if err := h.svc.checkRefsAdmissionChunked(ctx, h.repoID, []string{oWt.ObsID.String()}); !errors.Is(err, ErrBaseConflict) {
			t.Fatalf("blocked worktree obs must fail with ErrBaseConflict, got %v", err)
		}

		oRev := h.seedObservationOpts(&h.repoID, nil, "adm-srev", "inst-adm-srev", nil, t0, "")
		rev := "revoked"
		h.seedSessionState("inst-adm-srev", "adm-srev", "inst-adm-srev", "indexed", &rev, &h.repoID)
		if err := h.svc.checkRefsAdmissionChunked(ctx, h.repoID, []string{oRev.ObsID.String()}); !errors.Is(err, ErrBaseConflict) {
			t.Fatalf("revoked session obs must fail with ErrBaseConflict, got %v", err)
		}

		oUnt := h.seedObservationOpts(&h.repoID, nil, "adm-sunt", "inst-adm-sunt", nil, t0, "")
		h.seedSessionState("inst-adm-sunt", "adm-sunt", "inst-adm-sunt", "blocked_untrusted", nil, &h.repoID)
		if err := h.svc.checkRefsAdmissionChunked(ctx, h.repoID, []string{oUnt.ObsID.String()}); !errors.Is(err, ErrBaseConflict) {
			t.Fatalf("blocked_untrusted session obs must fail with ErrBaseConflict, got %v", err)
		}
	})

	t.Run("MidFlightSecondaryRepoBlockAndRelatedActiveSuppressionAbortCommit", func(t *testing.T) {
		h := newDreamHarness(t)
		t0 := h.clk.NowUS() - int64(time.Hour/time.Microsecond)
		secRepo := model.NewRepositoryID()
		h.seedRepository(secRepo, "/workspace/midflight-sec", false, false)

		oSec := h.seedObservationOpts(&secRepo, nil, "mf-sec", "inst-mf-sec", nil, t0, "")
		prop := h.seedAtomProposal(
			makeAtomDraft(model.AtomKindClaim, model.EpistemicUnverified, h.repoScope(),
				"midflight_sec", "rule", "Mid-flight secondary repo proposal check.",
				[]model.SourceObservationID{oSec.ObsID}, []string{oSec.ReceiptID.String()}),
			model.ProposalCreatedByAgent, model.ProposalStatusPending,
			[]string{oSec.ReceiptID.String()}, []string{oSec.ReceiptID.String()}, t0+1000,
		)
		h.client.onCleanup = func(_ context.Context, _ llm.DeepDreamCleanupInput, _ llm.AdmissionFunc) (
			llm.DeepDreamCleanupOutput, llm.Usage, error,
		) {
			h.seedRepository(secRepo, "/workspace/midflight-sec", false, true)
			return llm.DeepDreamCleanupOutput{
				Decisions: []llm.DeepDreamCleanupDecision{{
					ProposalID: prop.ProposalID.String(), Action: llm.DreamCleanupReject, Reason: strRef("rejected"),
				}},
			}, llm.Usage{InputTokens: 100, OutputTokens: 30, Calls: 1}, nil
		}

		if _, err := h.svc.Execute(ctx, h.makeManualLeasedJob(h.repoID), h.cfg); !errors.Is(err, ErrBaseConflict) {
			t.Fatalf("expected ErrBaseConflict when secondary repo revoked mid-flight, got %v", err)
		}
		if got := h.currentProposal(prop.ProposalID); got.Status != model.ProposalStatusPending {
			t.Fatalf("aborted mid-flight run must leave proposal untouched, got %s", got.Status)
		}
	})

	t.Run("SelectOpEvidenceSkipsSuppressedRefs", func(t *testing.T) {
		h := newDreamHarness(t)
		t0 := h.clk.NowUS() - int64(time.Hour/time.Microsecond)
		oClean := h.seedObservation(h.repoID, "sel-clean", "clean obs", t0, model.SourceRoleTool, model.ContentTrustObserved, "")
		supH := sha256Hex("sel-sup")
		oSup := h.seedObservationOpts(&h.repoID, nil, "sel-sup", "inst-sel-sup", nil, t0+100, supH)
		h.seedSuppressionHash(supH, "atom", "atom:sel-dead")

		h.withRepoDB(func(db *repoDB) {
			actx := &activeApplyCtx{DB: db, RepoID: h.repoID, OccurredAtUS: h.clk.NowUS()}
			evRefs, srcRefs, _, ok := selectOpEvidence(
				actx,
				llm.DeepDreamActiveOp{SupportingRefs: []string{oSup.ObsID.String(), oClean.ObsID.String()}},
				[]string{oSup.ObsID.String()},
			)
			if !ok {
				t.Fatal("expected selectOpEvidence ok with clean ref present")
			}
			for _, r := range append(evRefs, srcRefs...) {
				if r == oSup.ObsID.String() {
					t.Fatalf("selectOpEvidence leaked suppressed obs %s into output refs", oSup.ObsID)
				}
			}
		})
	})
}
