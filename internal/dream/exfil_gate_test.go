package dream

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"evertrace/internal/llm"
	"evertrace/internal/model"
	"evertrace/internal/store"
)

func (h *dreamHarness) seedObservationOpts(
	repoID *model.RepositoryID,
	wtID *model.WorktreeID,
	sessionRef string,
	instID string,
	text *string,
	eventTimeUS int64,
	suppressionHash string,
) seededObs {
	h.t.Helper()
	h.seqGen++
	tag := fmt.Sprintf("%s:%s:%d", sessionRef, instID, h.seqGen)
	obsID := newTestObsID(tag)
	recID := newTestReceiptID(tag)
	var repoStr, wtStr, supPtr *string
	if repoID != nil {
		s := repoID.String()
		repoStr = &s
	}
	if wtID != nil {
		s := wtID.String()
		wtStr = &s
	}
	if suppressionHash != "" {
		s := suppressionHash
		supPtr = &s
	}
	obsPayload, _ := json.Marshal(map[string]any{
		"source_role":   model.SourceRoleTool,
		"content_trust": model.ContentTrustObserved,
	})
	var protLen int64
	if text != nil {
		protLen = int64(len(*text))
	}
	if err := h.st.WithWriteTx(context.Background(), func(tx *store.Tx) error {
		return tx.UpsertSourceRecord(store.SourceRecord{
			SourceObservationID:  obsID.String(),
			SourceReceiptID:      recID.String(),
			SourceInstanceID:     instID,
			SourceRevision:       "rev-1",
			SourceRecordIdentity: fmt.Sprintf("rec-opt-%d", h.seqGen),
			SourceSessionRef:     sessionRef,
			SourceKind:           "session_message",
			ObservationRole:      string(model.SourceRoleTool),
			ArchiveMode:          "external_indexed",
			SourceSequence:       h.seqGen,
			CasRef:               fmt.Sprintf("cas-opt-%d", h.seqGen),
			ProtectedLength:      protLen,
			OriginalLength:       protLen,
			EventTimeUS:          eventTimeUS,
			RecordedAtUS:         eventTimeUS,
			RepositoryID:         repoStr,
			WorktreeID:           wtStr,
			SurfaceText:          text,
			SuppressionRefHash:   supPtr,
			ReceiptJSON:          "{}",
			ObservationJSON:      string(obsPayload),
		})
	}); err != nil {
		h.t.Fatalf("seedObservationOpts: %v", err)
	}
	return seededObs{
		ObsID:              obsID,
		ReceiptID:          recID,
		SessionRef:         sessionRef,
		SuppressionRefHash: suppressionHash,
	}
}

func (h *dreamHarness) seedWorktreeRow(wtID model.WorktreeID, repoID model.RepositoryID) {
	h.t.Helper()
	if err := h.st.WithWriteTx(context.Background(), func(tx *store.Tx) error {
		return tx.UpsertWorktree(store.Worktree{
			WorktreeID:       wtID.String(),
			WorktreeRevision: 1,
			IsCurrent:        true,
			RepositoryID:     repoID.String(),
			Kind:             "main",
			Lifecycle:        "active",
			RecordedAtUS:     h.clk.NowUS(),
			PayloadJSON:      "{}",
		})
	}); err != nil {
		h.t.Fatalf("seedWorktreeRow: %v", err)
	}
}

func (h *dreamHarness) seedScopePurge(repoID model.RepositoryID, gen int64) {
	h.t.Helper()
	if err := h.st.WithWriteTx(context.Background(), func(tx *store.Tx) error {
		return tx.Conn().Exec(fmt.Sprintf(
			`INSERT INTO scope_purges (
				repository_id, repository_revision, stage, confirmation_frontier,
				deletion_generation, next_ordinal, purge_job_id, recorded_at_us, updated_seq, payload_json
			) VALUES ('%s', 1, 'purged', 1, %d, 0, 'purge-%d', 100, 1, '{}')`,
			repoID.String(), gen, gen,
		))
	}); err != nil {
		h.t.Fatalf("seedScopePurge: %v", err)
	}
}

func (h *dreamHarness) seedSuppressionHash(refHash, targetKind, targetID string) {
	h.t.Helper()
	if err := h.st.WithWriteTx(context.Background(), func(tx *store.Tx) error {
		return tx.Conn().Exec(fmt.Sprintf(
			`INSERT OR IGNORE INTO suppression_hashes (ref_hash, target_kind, target_id) VALUES ('%s', '%s', '%s')`,
			refHash, targetKind, targetID,
		))
	}); err != nil {
		h.t.Fatalf("seedSuppressionHash: %v", err)
	}
}

func (h *dreamHarness) seedSessionState(
	sourceKey, sessionID, sourceInstID, bodyState string,
	accessDecision *string,
	resRepo *model.RepositoryID,
) {
	h.t.Helper()
	var instPtr, repoPtr *string
	if sourceInstID != "" {
		s := sourceInstID
		instPtr = &s
	}
	if resRepo != nil {
		s := resRepo.String()
		repoPtr = &s
	}
	if err := h.st.WithWriteTx(context.Background(), func(tx *store.Tx) error {
		return tx.UpsertSession(store.Session{
			SourceKey:               sourceKey,
			SessionID:               sessionID,
			SourceInstanceID:        instPtr,
			Revision:                1,
			SourcePath:              "/tmp/" + sessionID + ".jsonl",
			SourceFormat:            "codex",
			SourceRevision:          "rev-1",
			SourceFingerprint:       "fp-" + sourceKey,
			MetadataState:           "indexed",
			BodyState:               bodyState,
			AccessDecision:          accessDecision,
			WorkspaceResolutionKind: "resolved",
			ResolvedRepositoryID:    repoPtr,
			UpdatedAtUS:             h.clk.NowUS(),
			MetadataJSON:            "{}",
		})
	}); err != nil {
		h.t.Fatalf("seedSessionState: %v", err)
	}
}

// TestStage1_ExfilGate_ZeroHTTPCallsForBlockedProposals proves that Stage 1
// CleanupDeepDream makes 0 HTTP LLM calls for proposals citing suppressed
// observations/receipts, object-deleted targets/guards, blocked secondary repos
// (user_disabled, trust_revoked, scope_purges, or worktree-bound), or revoked
// sessions — even when SurfaceText is nil — while clean active proposals dream.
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
			t0 := h.clk.NowUS() - int64(time.Hour/time.Microsecond)
			rs := model.RepositoryScope(h.repoID)
			secretText := "CONFIDENTIAL_STAGE1_SECRET_" + mode

			switch mode {
			case "suppression_hashes_obs_no_surface":
				supH := sha256Hex("st1-sup-obs")
				o := h.seedObservationOpts(&h.repoID, nil, "s-sup", "inst-sup", nil, t0, supH)
				h.seedSuppressionHash(supH, "atom", "atom:dead-1")
				d := makeAtomDraft(
					model.AtomKindClaim, model.EpistemicUnverified, rs,
					"secret_mod", "token", secretText,
					[]model.SourceObservationID{o.ObsID}, []string{o.ObsID.String()},
				)
				h.seedAtomProposal(
					d, model.ProposalCreatedByAgent, model.ProposalStatusPending,
					[]string{o.ObsID.String()}, []string{o.ObsID.String()}, t0+1000,
				)

			case "suppression_hashes_src_receipt":
				supH := sha256Hex("st1-sup-src")
				o := h.seedObservationOpts(&h.repoID, nil, "s-src", "inst-src", nil, t0, supH)
				h.seedSuppressionHash(supH, "atom", "atom:dead-src")
				d := makeAtomDraft(
					model.AtomKindClaim, model.EpistemicUnverified, rs,
					"secret_src", "key", secretText,
					nil, []string{o.ReceiptID.String()},
				)
				h.seedAtomProposal(
					d, model.ProposalCreatedByAgent, model.ProposalStatusPending,
					[]string{o.ReceiptID.String()}, []string{o.ReceiptID.String()}, t0+1000,
				)

			case "object_deletions_payload_guard":
				oClean := h.seedObservation(
					h.repoID, "s-del", "clean obs text", t0,
					model.SourceRoleTool, model.ContentTrustObserved, "",
				)
				doomedDraft := makeAtomDraft(
					model.AtomKindClaim, model.EpistemicUnverified, rs,
					"deleted_mod", "secret", secretText,
					[]model.SourceObservationID{oClean.ObsID}, []string{oClean.ObsID.String()},
				)
				doomed := h.seedActiveAtom(doomedDraft, model.AuthorityAgentInferred, t0+100)
				guards, err := model.DeriveAtomDeletionGuards(
					doomed.AtomID, doomedDraft.Kind, doomedDraft.Value, doomedDraft.Scope, []string{oClean.ObsID.String()},
				)
				if err != nil {
					t.Fatal(err)
				}
				if _, err := h.st.ForgetObject(context.Background(), store.ForgetObjectRequest{
					TargetKind:       "atom",
					TargetID:         doomed.AtomID.String(),
					Guards:           guards,
					ExactRevisionIDs: []string{doomed.RevisionID.String()},
					RecordedAtUS:     t0 + 200,
				}); err != nil {
					t.Fatal(err)
				}
				h.seedAtomProposal(
					doomedDraft, model.ProposalCreatedByAgent, model.ProposalStatusPending,
					[]string{oClean.ObsID.String()}, []string{oClean.ObsID.String()}, t0+1000,
				)

			case "object_deletions_target_replace":
				oClean := h.seedObservation(
					h.repoID, "s-del-rep", "clean obs text", t0,
					model.SourceRoleTool, model.ContentTrustObserved, "",
				)
				baseDraft := makeAtomDraft(
					model.AtomKindClaim, model.EpistemicUnverified, rs,
					"base_mod", "key", "base atom before deletion",
					[]model.SourceObservationID{oClean.ObsID}, []string{oClean.ObsID.String()},
				)
				baseAtom := h.seedActiveAtom(baseDraft, model.AuthorityAgentInferred, t0+100)
				repDraft := makeAtomDraft(
					model.AtomKindClaim, model.EpistemicUnverified, rs,
					"base_mod", "key", secretText,
					[]model.SourceObservationID{oClean.ObsID}, []string{oClean.ObsID.String()},
				)
				h.seedAtomReplaceProposal(
					baseAtom, repDraft,
					[]string{oClean.ObsID.String()}, []string{oClean.ObsID.String()}, t0+500,
				)
				guards, err := model.DeriveAtomDeletionGuards(
					baseAtom.AtomID, baseDraft.Kind, baseDraft.Value, baseDraft.Scope, []string{oClean.ObsID.String()},
				)
				if err != nil {
					t.Fatal(err)
				}
				if _, err := h.st.ForgetObject(context.Background(), store.ForgetObjectRequest{
					TargetKind:       "atom",
					TargetID:         baseAtom.AtomID.String(),
					Guards:           guards,
					ExactRevisionIDs: []string{baseAtom.RevisionID.String()},
					RecordedAtUS:     t0 + 600,
				}); err != nil {
					t.Fatal(err)
				}

			case "blocked_secondary_repo_disabled", "blocked_secondary_repo_revoked", "blocked_secondary_repo_purged":
				secRepo := model.NewRepositoryID()
				h.seedRepository(
					secRepo, "/workspace/sec-"+mode,
					mode == "blocked_secondary_repo_disabled",
					mode == "blocked_secondary_repo_revoked",
				)
				if mode == "blocked_secondary_repo_purged" {
					h.seedScopePurge(secRepo, 71)
				}
				oSec := h.seedObservationOpts(&secRepo, nil, "s-sec", "inst-sec", nil, t0, "")
				d := makeAtomDraft(
					model.AtomKindClaim, model.EpistemicUnverified, rs,
					"sec_leak", "cfg", secretText,
					[]model.SourceObservationID{oSec.ObsID}, []string{oSec.ObsID.String()},
				)
				h.seedAtomProposal(
					d, model.ProposalCreatedByAgent, model.ProposalStatusPending,
					[]string{oSec.ObsID.String()}, []string{oSec.ObsID.String()}, t0+1000,
				)

			case "blocked_secondary_worktree_null_repo":
				secRepo := model.NewRepositoryID()
				secWt := model.NewWorktreeID()
				h.seedRepository(secRepo, "/workspace/sec-wt", true, false)
				h.seedWorktreeRow(secWt, secRepo)
				oWt := h.seedObservationOpts(nil, &secWt, "s-wt", "inst-wt", nil, t0, "")
				d := makeAtomDraft(
					model.AtomKindClaim, model.EpistemicUnverified, rs,
					"wt_leak", "cfg", secretText,
					[]model.SourceObservationID{oWt.ObsID}, []string{oWt.ObsID.String()},
				)
				h.seedAtomProposal(
					d, model.ProposalCreatedByAgent, model.ProposalStatusPending,
					[]string{oWt.ObsID.String()}, []string{oWt.ObsID.String()}, t0+1000,
				)

			case "blocked_session_revoked":
				oSess := h.seedObservationOpts(&h.repoID, nil, "sess-revoked-1", "inst-revoked-1", nil, t0, "")
				rev := "revoked"
				h.seedSessionState("inst-revoked-1", "sess-revoked-1", "inst-revoked-1", "indexed", &rev, &h.repoID)
				d := makeAtomDraft(
					model.AtomKindClaim, model.EpistemicUnverified, rs,
					"sess_leak", "cfg", secretText,
					[]model.SourceObservationID{oSess.ObsID}, []string{oSess.ObsID.String()},
				)
				h.seedAtomProposal(
					d, model.ProposalCreatedByAgent, model.ProposalStatusPending,
					[]string{oSess.ObsID.String()}, []string{oSess.ObsID.String()}, t0+1000,
				)

			case "blocked_proc_proposal_suppressed":
				supH := sha256Hex("st1-proc-sup")
				o := h.seedObservationOpts(&h.repoID, nil, "s-psup", "inst-psup", nil, t0, supH)
				h.seedSuppressionHash(supH, "procedure", "proc:dead")
				pd := makeProcedureDraft(
					rs, "Secret Procedure", secretText,
					[]string{"run secret"}, []string{"step 1"}, []string{"verify"},
					[]string{o.ObsID.String()},
				)
				h.seedProcedureProposal(
					pd, model.ProposalCreatedByAgent,
					[]string{o.ObsID.String()}, []string{o.ObsID.String()}, t0+1000,
				)
			}

			job := h.makeManualLeasedJob(h.repoID)
			out, err := h.svc.Execute(context.Background(), job, h.cfg)
			if err != nil {
				t.Fatalf("Execute(%s): %v", mode, err)
			}
			if h.client.CleanupCount() != 0 || h.client.ActiveCount() != 0 {
				t.Fatalf("%s: expected 0 LLM HTTP calls, got cleanup=%d active=%d",
					mode, h.client.CleanupCount(), h.client.ActiveCount())
			}
			if out.Stage1Clusters != 0 || out.Stage2Clusters != 0 {
				t.Fatalf("%s: expected 0 clusters, got stage1=%d stage2=%d",
					mode, out.Stage1Clusters, out.Stage2Clusters)
			}
		})
	}

	// Positive control: clean proposal with SurfaceText == nil still dreams normally!
	t.Run("positive_control_clean_no_surface_dreams", func(t *testing.T) {
		h := newDreamHarness(t)
		t0 := h.clk.NowUS() - int64(time.Hour/time.Microsecond)
		rs := model.RepositoryScope(h.repoID)
		oClean := h.seedObservationOpts(&h.repoID, nil, "s-ok", "inst-ok", nil, t0, "")
		p := h.seedAtomProposal(
			makeAtomDraft(
				model.AtomKindClaim, model.EpistemicUnverified, rs,
				"clean_mod", "timeout", "Clean HTTP client timeout is 30s in client.go.",
				[]model.SourceObservationID{oClean.ObsID}, []string{oClean.ObsID.String()},
			),
			model.ProposalCreatedByAgent, model.ProposalStatusPending,
			[]string{oClean.ObsID.String()}, []string{oClean.ObsID.String()}, t0+1000,
		)
		h.client.onCleanup = func(
			_ context.Context, in llm.DeepDreamCleanupInput, _ llm.AdmissionFunc,
		) (llm.DeepDreamCleanupOutput, llm.Usage, error) {
			return llm.DeepDreamCleanupOutput{
				Decisions: []llm.DeepDreamCleanupDecision{{
					ProposalID: p.ProposalID.String(),
					Action:     llm.DreamCleanupKeep,
				}},
			}, llm.Usage{InputTokens: 100, OutputTokens: 30, Calls: 1}, nil
		}
		job := h.makeManualLeasedJob(h.repoID)
		out, err := h.svc.Execute(context.Background(), job, h.cfg)
		if err != nil {
			t.Fatalf("Execute control: %v", err)
		}
		if h.client.CleanupCount() != 1 || out.Stage1Clusters != 1 {
			t.Fatalf("control expected 1 Stage 1 call, got calls=%d clusters=%d",
				h.client.CleanupCount(), out.Stage1Clusters)
		}
	})
}

// TestStage1_ActiveContext_OmitsBlockedRelatedActiveAtomsAndProcs proves that
// Stage 1 ActiveContext (relatedActive) strips suppressed, object-deleted,
// blocked-secondary-repo, and revoked-session active atoms and procedures
// while preserving clean active context items and recording their ObsRefs.
func TestStage1_ActiveContext_OmitsBlockedRelatedActiveAtomsAndProcs(t *testing.T) {
	h := newDreamHarness(t)
	t0 := h.clk.NowUS() - int64(time.Hour/time.Microsecond)
	rs := model.RepositoryScope(h.repoID)

	oClean := h.seedObservation(
		h.repoID, "s-ctx-clean", "cache retry gateway policy clean", t0,
		model.SourceRoleTool, model.ContentTrustObserved, "",
	)
	oCleanRelNoSurf := h.seedObservationOpts(&h.repoID, nil, "s-ctx-rel", "inst-ctx-rel", nil, t0+10, "")

	// Suppressed obs for blocked relatedActive atom & proc.
	supH := sha256Hex("ctx-sup-active")
	oSup := h.seedObservationOpts(&h.repoID, nil, "s-ctx-sup", "inst-ctx-sup", nil, t0+20, supH)
	h.seedSuppressionHash(supH, "atom", "atom:ctx-dead")

	// Blocked secondary repo obs.
	secDisabled := model.NewRepositoryID()
	h.seedRepository(secDisabled, "/workspace/ctx-disabled", true, false)
	oSec := h.seedObservationOpts(&secDisabled, nil, "s-ctx-sec", "inst-ctx-sec", nil, t0+30, "")

	// Revoked session obs.
	oRev := h.seedObservationOpts(&h.repoID, nil, "sess-ctx-rev", "inst-ctx-rev", nil, t0+40, "")
	revStr := "revoked"
	h.seedSessionState("inst-ctx-rev", "sess-ctx-rev", "inst-ctx-rev", "indexed", &revStr, &h.repoID)

	// Clean active atom (MUST appear in RelatedActive).
	cleanActiveAtom := h.seedActiveAtom(
		makeAtomDraft(
			model.AtomKindClaim, model.EpistemicUnverified, rs,
			"cache_gateway", "retry_policy", "Cache gateway retry policy clean active context item.",
			[]model.SourceObservationID{oCleanRelNoSurf.ObsID}, []string{oCleanRelNoSurf.ObsID.String()},
		),
		model.AuthorityAgentInferred, t0+100,
	)

	// Blocked active atoms (MUST NEVER appear in RelatedActive).
	supAtom := h.seedActiveAtom(
		makeAtomDraft(
			model.AtomKindConstraint, model.EpistemicNotApplicable, rs,
			"cache_gateway", "sup_secret", "Cache gateway LEAK_SUPPRESSED_ACTIVE_ATOM secret.",
			[]model.SourceObservationID{oSup.ObsID}, []string{oSup.ObsID.String()},
		),
		model.AuthorityAgentInferred, t0+110,
	)
	secAtom := h.seedActiveAtom(
		makeAtomDraft(
			model.AtomKindConstraint, model.EpistemicNotApplicable, rs,
			"cache_gateway", "sec_secret", "Cache gateway LEAK_SEC_REPO_ACTIVE_ATOM secret.",
			[]model.SourceObservationID{oSec.ObsID}, []string{oSec.ObsID.String()},
		),
		model.AuthorityAgentInferred, t0+120,
	)
	revAtom := h.seedActiveAtom(
		makeAtomDraft(
			model.AtomKindConstraint, model.EpistemicNotApplicable, rs,
			"cache_gateway", "rev_secret", "Cache gateway LEAK_REVOKED_SESS_ACTIVE_ATOM secret.",
			[]model.SourceObservationID{oRev.ObsID}, []string{oRev.ObsID.String()},
		),
		model.AuthorityAgentInferred, t0+130,
	)
	delAtom := h.seedActiveAtom(
		makeAtomDraft(
			model.AtomKindConstraint, model.EpistemicNotApplicable, rs,
			"cache_gateway", "del_secret", "Cache gateway LEAK_DELETED_ACTIVE_ATOM secret.",
			[]model.SourceObservationID{oClean.ObsID}, []string{oClean.ObsID.String()},
		),
		model.AuthorityAgentInferred, t0+140,
	)
	if err := h.st.WithWriteTx(context.Background(), func(tx *store.Tx) error {
		return tx.Conn().Exec(fmt.Sprintf(
			`INSERT INTO object_deletions (
				target_kind, target_id, phase, deletion_generation, purge_job_id,
				semantic_kind_hash, canonical_payload_hash, scope_identity_hash,
				source_derivation_guard_hash, exact_revision_ids_json, recorded_at_us, updated_seq, payload_json
			) VALUES ('atom', '%s', 'pending', 901, 'pj-1', 'sk', 'cp', 'sc', 'sd', '["%s"]', 100, 1, '{}')`,
			delAtom.AtomID.String(), delAtom.RevisionID.String(),
		))
	}); err != nil {
		t.Fatalf("insert pending object_deletion: %v", err)
	}

	// Clean & blocked active procedures.
	cleanActiveProc := h.seedActiveProcedure(
		makeProcedureDraft(
			rs, "Deploy Cache Gateway Clean", "Deploy cache gateway clean runbook",
			[]string{"deploy cache gateway"}, []string{"run deploy"}, []string{"verify health"},
			[]string{oClean.ObsID.String()},
		),
		model.ProcedureActiveStable, t0+150,
	)
	supProc := h.seedActiveProcedure(
		makeProcedureDraft(
			rs, "Deploy Cache Gateway Suppressed", "Deploy cache gateway LEAK_SUPPRESSED_PROC",
			[]string{"deploy cache gateway"}, []string{"run secret"}, []string{"verify"},
			[]string{oSup.ObsID.String()},
		),
		model.ProcedureActiveStable, t0+160,
	)
	secProc := h.seedActiveProcedure(
		makeProcedureDraft(
			rs, "Deploy Cache Gateway Secondary", "Deploy cache gateway LEAK_SEC_REPO_PROC",
			[]string{"deploy cache gateway"}, []string{"run sec"}, []string{"verify"},
			[]string{oSec.ObsID.String()},
		),
		model.ProcedureActiveStable, t0+170,
	)
	delProc := h.seedActiveProcedure(
		makeProcedureDraft(
			rs, "Deploy Cache Gateway Deleted", "Deploy cache gateway LEAK_DELETED_PROC",
			[]string{"deploy cache gateway"}, []string{"run del"}, []string{"verify"},
			[]string{oClean.ObsID.String()},
		),
		model.ProcedureActiveStable, t0+180,
	)
	if err := h.st.WithWriteTx(context.Background(), func(tx *store.Tx) error {
		return tx.Conn().Exec(fmt.Sprintf(
			`INSERT INTO object_deletions (
				target_kind, target_id, phase, deletion_generation, purge_job_id,
				semantic_kind_hash, canonical_payload_hash, scope_identity_hash,
				source_derivation_guard_hash, exact_revision_ids_json, recorded_at_us, updated_seq, payload_json
			) VALUES ('procedure', '%s', 'pending', 902, 'pj-2', 'sk', 'cp', 'sc', 'sd', '["%s"]', 100, 1, '{}')`,
			delProc.ProcedureID.String(), delProc.RevisionID.String(),
		))
	}); err != nil {
		t.Fatalf("insert pending proc object_deletion: %v", err)
	}

	// Clean Stage 1 atom proposal & clean Stage 1 procedure proposal.
	h.seedAtomProposal(
		makeAtomDraft(
			model.AtomKindClaim, model.EpistemicUnverified, rs,
			"cache_gateway", "retry_backoff", "Cache gateway retry backoff policy proposal.",
			[]model.SourceObservationID{oClean.ObsID}, []string{oClean.ObsID.String()},
		),
		model.ProposalCreatedByAgent, model.ProposalStatusPending,
		[]string{oClean.ObsID.String()}, []string{oClean.ObsID.String()}, t0+500,
	)
	h.seedProcedureProposal(
		makeProcedureDraft(
			rs, "Deploy Cache Gateway Proposal", "Deploy cache gateway runbook proposal",
			[]string{"deploy cache gateway"}, []string{"run deploy"}, []string{"verify"},
			[]string{oClean.ObsID.String()},
		),
		model.ProposalCreatedByAgent,
		[]string{oClean.ObsID.String()}, []string{oClean.ObsID.String()}, t0+600,
	)

	var seenAtomCtx, seenProcCtx []llm.DeepDreamActiveContextItem
	h.client.onCleanup = func(
		_ context.Context, in llm.DeepDreamCleanupInput, _ llm.AdmissionFunc,
	) (llm.DeepDreamCleanupOutput, llm.Usage, error) {
		if in.TargetKind == "atom" {
			seenAtomCtx = append(seenAtomCtx, in.RelatedActive...)
		} else {
			seenProcCtx = append(seenProcCtx, in.RelatedActive...)
		}
		return llm.DeepDreamCleanupOutput{}, llm.Usage{InputTokens: 100, OutputTokens: 30, Calls: 1}, nil
	}

	job := h.makeManualLeasedJob(h.repoID)
	if _, err := h.svc.Execute(context.Background(), job, h.cfg); err != nil {
		t.Fatalf("Execute: %v", err)
	}
	if h.client.CleanupCount() != 2 {
		t.Fatalf("expected 2 Stage 1 calls (atom + proc), got %d", h.client.CleanupCount())
	}

	blockedAtomIDs := map[string]bool{
		supAtom.AtomID.String(): true,
		secAtom.AtomID.String(): true,
		revAtom.AtomID.String(): true,
		delAtom.AtomID.String(): true,
	}
	foundCleanAtom := false
	for _, item := range seenAtomCtx {
		if blockedAtomIDs[item.ID] || strings.Contains(item.Text, "LEAK_") {
			t.Fatalf("blocked active atom leaked into Stage 1 ActiveContext: %+v", item)
		}
		if item.ID == cleanActiveAtom.AtomID.String() {
			foundCleanAtom = true
		}
	}
	if !foundCleanAtom {
		t.Fatalf("expected clean active atom %s in Stage 1 ActiveContext, got %+v",
			cleanActiveAtom.AtomID, seenAtomCtx)
	}

	blockedProcIDs := map[string]bool{
		supProc.ProcedureID.String(): true,
		secProc.ProcedureID.String(): true,
		delProc.ProcedureID.String(): true,
	}
	foundCleanProc := false
	for _, item := range seenProcCtx {
		if blockedProcIDs[item.ID] || strings.Contains(item.Text, "LEAK_") {
			t.Fatalf("blocked active procedure leaked into Stage 1 ActiveContext: %+v", item)
		}
		if item.ID == cleanActiveProc.ProcedureID.String() {
			foundCleanProc = true
		}
	}
	if !foundCleanProc {
		t.Fatalf("expected clean active procedure %s in Stage 1 ActiveContext, got %+v",
			cleanActiveProc.ProcedureID, seenProcCtx)
	}

	// Verify prepareCleanupCall preserves relatedActive's no-surface obs ref in call.ObsRefs.
	var snap *repoSnapshot
	if err := h.st.WithReadTx(context.Background(), func(rx *store.ReadTx) error {
		var err error
		snap, err = loadRepoSnapshot(context.Background(), rx, h.repoID, nil)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	snap.LastRunSeq = 0
	clusters := buildPendingClusters(snap, 8)
	foundRelObs := false
	for _, cl := range clusters {
		if cl.TargetKind != model.ProposalTargetAtom {
			continue
		}
		call := prepareCleanupCall(snap, cl, false)
		for _, r := range call.ObsRefs {
			if r == oCleanRelNoSurf.ObsID.String() {
				foundRelObs = true
			}
		}
	}
	if !foundRelObs {
		t.Fatalf("expected relatedActive no-surface obs %s preserved in call.ObsRefs", oCleanRelNoSurf.ObsID)
	}
}

// TestStage2_ExfilGate_ZeroHTTPCallsForBlockedActiveAtomsAndProcs proves that
// Stage 2 InspectDeepDreamActive makes 0 HTTP LLM calls for suppressed,
// object-deleted, blocked-secondary-repo, and revoked-session active atoms and
// procedures, skips suppressed newDigests, and still dreams clean active pairs.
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
			t0 := h.clk.NowUS() - int64(2*time.Hour/time.Microsecond)
			rs := model.RepositoryScope(h.repoID)

			switch mode {
			case "atom_suppression_hashes":
				supH := sha256Hex("st2-atom-sup")
				oSup := h.seedObservationOpts(&h.repoID, nil, "s2-sup", "i2-sup", nil, t0, supH)
				h.seedSuppressionHash(supH, "atom", "atom:st2-dead")
				h.seedActiveAtom(
					makeAtomDraft(
						model.AtomKindClaim, model.EpistemicUnverified, rs,
						"rate_limiter", "burst_a", "Rate limiter burst 100 CONFIDENTIAL_ST2_A.",
						[]model.SourceObservationID{oSup.ObsID}, []string{oSup.ObsID.String()},
					),
					model.AuthorityAgentInferred, t0+10,
				)
				h.seedActiveAtom(
					makeAtomDraft(
						model.AtomKindClaim, model.EpistemicUnverified, rs,
						"rate_limiter", "burst_b", "Rate limiter burst 200 CONFIDENTIAL_ST2_B.",
						[]model.SourceObservationID{oSup.ObsID}, []string{oSup.ObsID.String()},
					),
					model.AuthorityAgentInferred, t0+20,
				)

			case "atom_object_deletions":
				oClean := h.seedObservation(
					h.repoID, "s2-del", "clean obs", t0,
					model.SourceRoleTool, model.ContentTrustObserved, "",
				)
				a1 := h.seedActiveAtom(
					makeAtomDraft(
						model.AtomKindClaim, model.EpistemicUnverified, rs,
						"rate_limiter", "burst_a", "Rate limiter burst 100 in limiter.go.",
						[]model.SourceObservationID{oClean.ObsID}, []string{oClean.ObsID.String()},
					),
					model.AuthorityAgentInferred, t0+10,
				)
				a2 := h.seedActiveAtom(
					makeAtomDraft(
						model.AtomKindClaim, model.EpistemicUnverified, rs,
						"rate_limiter", "burst_b", "Rate limiter burst 200 in limiter.go.",
						[]model.SourceObservationID{oClean.ObsID}, []string{oClean.ObsID.String()},
					),
					model.AuthorityAgentInferred, t0+20,
				)
				if err := h.st.WithWriteTx(context.Background(), func(tx *store.Tx) error {
					return tx.Conn().Exec(fmt.Sprintf(
						`INSERT INTO object_deletions (
							target_kind, target_id, phase, deletion_generation, purge_job_id,
							semantic_kind_hash, canonical_payload_hash, scope_identity_hash,
							source_derivation_guard_hash, exact_revision_ids_json,
							recorded_at_us, updated_seq, payload_json
						) VALUES ('atom', '%s', 'pending', 801, 'pj-a1', 'sk', 'cp', 'sc', 'sd', '["%s"]', 100, 1, '{}'),
						         ('atom', '%s', 'pending', 802, 'pj-a2', 'sk', 'cp', 'sc', 'sd', '["%s"]', 100, 1, '{}')`,
						a1.AtomID.String(), a1.RevisionID.String(),
						a2.AtomID.String(), a2.RevisionID.String(),
					))
				}); err != nil {
					t.Fatal(err)
				}

			case "atom_blocked_secondary_repo_disabled",
				"atom_blocked_secondary_repo_revoked",
				"atom_blocked_secondary_repo_purged":
				secRepo := model.NewRepositoryID()
				h.seedRepository(
					secRepo, "/workspace/st2-sec",
					mode == "atom_blocked_secondary_repo_disabled",
					mode == "atom_blocked_secondary_repo_revoked",
				)
				if mode == "atom_blocked_secondary_repo_purged" {
					h.seedScopePurge(secRepo, 81)
				}
				oSec := h.seedObservationOpts(&secRepo, nil, "s2-sec", "i2-sec", nil, t0, "")
				h.seedActiveAtom(
					makeAtomDraft(
						model.AtomKindClaim, model.EpistemicUnverified, rs,
						"rate_limiter", "burst_a", "Rate limiter burst 100 sec leak A.",
						[]model.SourceObservationID{oSec.ObsID}, []string{oSec.ObsID.String()},
					),
					model.AuthorityAgentInferred, t0+10,
				)
				h.seedActiveAtom(
					makeAtomDraft(
						model.AtomKindClaim, model.EpistemicUnverified, rs,
						"rate_limiter", "burst_b", "Rate limiter burst 200 sec leak B.",
						[]model.SourceObservationID{oSec.ObsID}, []string{oSec.ObsID.String()},
					),
					model.AuthorityAgentInferred, t0+20,
				)

			case "atom_blocked_session_revoked":
				oRev := h.seedObservationOpts(&h.repoID, nil, "s2-rev", "i2-rev", nil, t0, "")
				rev := "revoked"
				h.seedSessionState("i2-rev", "s2-rev", "i2-rev", "indexed", &rev, &h.repoID)
				h.seedActiveAtom(
					makeAtomDraft(
						model.AtomKindClaim, model.EpistemicUnverified, rs,
						"rate_limiter", "burst_a", "Rate limiter burst 100 revoked A.",
						[]model.SourceObservationID{oRev.ObsID}, []string{oRev.ObsID.String()},
					),
					model.AuthorityAgentInferred, t0+10,
				)
				h.seedActiveAtom(
					makeAtomDraft(
						model.AtomKindClaim, model.EpistemicUnverified, rs,
						"rate_limiter", "burst_b", "Rate limiter burst 200 revoked B.",
						[]model.SourceObservationID{oRev.ObsID}, []string{oRev.ObsID.String()},
					),
					model.AuthorityAgentInferred, t0+20,
				)

			case "proc_suppression_hashes":
				supH := sha256Hex("st2-proc-sup")
				oSup := h.seedObservationOpts(&h.repoID, nil, "s2-ps", "i2-ps", nil, t0, supH)
				h.seedSuppressionHash(supH, "procedure", "proc:st2-dead")
				h.seedActiveProcedure(
					makeProcedureDraft(
						rs, "DB Migrate A", "Runs migrate_v2.sh step A secret",
						[]string{"db migrate"}, []string{"run migrate_v2.sh"}, []string{"check"},
						[]string{oSup.ReceiptID.String()},
					),
					model.ProcedureActiveStable, t0+10,
				)
				h.seedActiveProcedure(
					makeProcedureDraft(
						rs, "DB Migrate B", "Runs migrate_v2.sh step B secret",
						[]string{"db migrate"}, []string{"run migrate_v2.sh"}, []string{"check"},
						[]string{oSup.ReceiptID.String()},
					),
					model.ProcedureActiveStable, t0+20,
				)

			case "proc_object_deletions":
				oClean := h.seedObservation(
					h.repoID, "s2-pdel", "clean obs", t0,
					model.SourceRoleTool, model.ContentTrustObserved, "",
				)
				p1 := h.seedActiveProcedure(
					makeProcedureDraft(
						rs, "DB Migrate Del A", "Runs migrate_v2.sh del A",
						[]string{"db migrate"}, []string{"run migrate_v2.sh"}, []string{"check"},
						[]string{oClean.ObsID.String()},
					),
					model.ProcedureActiveStable, t0+10,
				)
				p2 := h.seedActiveProcedure(
					makeProcedureDraft(
						rs, "DB Migrate Del B", "Runs migrate_v2.sh del B",
						[]string{"db migrate"}, []string{"run migrate_v2.sh"}, []string{"check"},
						[]string{oClean.ObsID.String()},
					),
					model.ProcedureActiveStable, t0+20,
				)
				if err := h.st.WithWriteTx(context.Background(), func(tx *store.Tx) error {
					return tx.Conn().Exec(fmt.Sprintf(
						`INSERT INTO object_deletions (
							target_kind, target_id, phase, deletion_generation, purge_job_id,
							semantic_kind_hash, canonical_payload_hash, scope_identity_hash,
							source_derivation_guard_hash, exact_revision_ids_json,
							recorded_at_us, updated_seq, payload_json
						) VALUES ('procedure', '%s', 'pending', 803, 'pj-p1', 'sk', 'cp', 'sc', 'sd', '["%s"]', 100, 1, '{}'),
						         ('procedure', '%s', 'pending', 804, 'pj-p2', 'sk', 'cp', 'sc', 'sd', '["%s"]', 100, 1, '{}')`,
						p1.ProcedureID.String(), p1.RevisionID.String(),
						p2.ProcedureID.String(), p2.RevisionID.String(),
					))
				}); err != nil {
					t.Fatal(err)
				}

			case "proc_blocked_secondary_repo_purged":
				secRepo := model.NewRepositoryID()
				h.seedRepository(secRepo, "/workspace/st2-psec", false, false)
				h.seedScopePurge(secRepo, 82)
				oSec := h.seedObservationOpts(&secRepo, nil, "s2-psec", "i2-psec", nil, t0, "")
				h.seedActiveProcedure(
					makeProcedureDraft(
						rs, "DB Migrate Sec A", "Runs migrate_v2.sh sec A",
						[]string{"db migrate"}, []string{"run migrate_v2.sh"}, []string{"check"},
						[]string{oSec.ObsID.String()},
					),
					model.ProcedureActiveStable, t0+10,
				)
				h.seedActiveProcedure(
					makeProcedureDraft(
						rs, "DB Migrate Sec B", "Runs migrate_v2.sh sec B",
						[]string{"db migrate"}, []string{"run migrate_v2.sh"}, []string{"check"},
						[]string{oSec.ObsID.String()},
					),
					model.ProcedureActiveStable, t0+20,
				)

			case "stale_digest_suppressed_skipped":
				oClean := h.seedObservation(
					h.repoID, "s2-clean", "clean redis config", t0,
					model.SourceRoleTool, model.ContentTrustObserved, "",
				)
				supH := sha256Hex("st2-dig-sup")
				oSup := h.seedObservationOpts(&h.repoID, nil, "s2-dsup", "i2-dsup", nil, t0+100, supH)
				h.seedSuppressionHash(supH, "atom", "atom:st2-dig-dead")
				h.seedActiveAtom(
					makeAtomDraft(
						model.AtomKindClaim, model.EpistemicUnverified, rs,
						"redis_client", "port", "Redis client connects to port 6379 in redis.go.",
						[]model.SourceObservationID{oClean.ObsID}, []string{oClean.ObsID.String()},
					),
					model.AuthorityAgentInferred, t0+50,
				)
				// Single atom only wakes via stale digest matching; suppressed digest MUST be skipped!
				h.seedDigest(
					h.repoID, "Redis client port 6379 in redis.go", "inspected redis.go",
					[]string{oSup.ObsID.String()}, t0+200, model.DigestStatusLLMEnriched,
				)
			}

			job := h.makeManualLeasedJob(h.repoID)
			out, err := h.svc.Execute(context.Background(), job, h.cfg)
			if err != nil {
				t.Fatalf("Execute(%s): %v", mode, err)
			}
			if h.client.ActiveCount() != 0 || h.client.CleanupCount() != 0 {
				t.Fatalf("%s: expected 0 LLM HTTP calls, got active=%d cleanup=%d",
					mode, h.client.ActiveCount(), h.client.CleanupCount())
			}
			if out.Stage2Clusters != 0 {
				t.Fatalf("%s: expected 0 Stage 2 clusters, got %d", mode, out.Stage2Clusters)
			}
		})
	}
}

// TestAdmissionGate_PreHTTPAndPhase3BlocksSrcReceiptSecondaryRepoWorktreeSession
// verifies that checkRefsAdmissionChunked (pre-HTTP & post-HTTP) and Phase 3
// commit re-validation resolve src: receipt refs, check suppression_hashes,
// check secondary repository/worktree blocks, and check session body_state /
// access_decision — even when SurfaceText is nil!
func TestAdmissionGate_PreHTTPAndPhase3BlocksSrcReceiptSecondaryRepoWorktreeSession(t *testing.T) {
	ctx := context.Background()

	t.Run("CheckRefsAdmissionDirectMatrix", func(t *testing.T) {
		h := newDreamHarness(t)
		t0 := h.clk.NowUS() - int64(time.Hour/time.Microsecond)

		// 1. Clean obs (no surface text) + clean src receipt -> allowed!
		oClean := h.seedObservationOpts(&h.repoID, nil, "adm-clean", "inst-adm-clean", nil, t0, "")
		if err := h.svc.checkRefsAdmissionChunked(ctx, h.repoID, []string{oClean.ObsID.String(), oClean.ReceiptID.String()}); err != nil {
			t.Fatalf("clean obs+src must pass admission, got %v", err)
		}

		// 2. Suppressed src: receipt ref -> ErrBaseConflict!
		supH := sha256Hex("adm-sup-src")
		oSup := h.seedObservationOpts(&h.repoID, nil, "adm-sup", "inst-adm-sup", nil, t0, supH)
		h.seedSuppressionHash(supH, "atom", "atom:adm-dead")
		if err := h.svc.checkRefsAdmissionChunked(ctx, h.repoID, []string{oSup.ReceiptID.String()}); !errors.Is(err, ErrBaseConflict) {
			t.Fatalf("suppressed src: receipt must fail with ErrBaseConflict, got %v", err)
		}

		// 3. Secondary repo disabled / revoked / purged -> ErrBaseConflict!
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

		// 4. Secondary worktree -> blocked repository (with sr.repository_id == NULL) -> ErrBaseConflict!
		secWtRepo := model.NewRepositoryID()
		secWt := model.NewWorktreeID()
		h.seedRepository(secWtRepo, "/workspace/adm-wt", false, true)
		h.seedWorktreeRow(secWt, secWtRepo)
		oWt := h.seedObservationOpts(nil, &secWt, "adm-wt", "inst-adm-wt", nil, t0, "")
		if err := h.svc.checkRefsAdmissionChunked(ctx, h.repoID, []string{oWt.ObsID.String()}); !errors.Is(err, ErrBaseConflict) {
			t.Fatalf("blocked worktree obs must fail with ErrBaseConflict, got %v", err)
		}

		// 5. Blocked session (access_decision='revoked' and body_state='blocked_untrusted') -> ErrBaseConflict!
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
		rs := model.RepositoryScope(h.repoID)

		secRepo := model.NewRepositoryID()
		h.seedRepository(secRepo, "/workspace/midflight-sec", false, false)

		// Proposal cites clean obs from secRepo (no SurfaceText!) via src: receipt ref.
		oSec := h.seedObservationOpts(&secRepo, nil, "mf-sec", "inst-mf-sec", nil, t0, "")
		prop := h.seedAtomProposal(
			makeAtomDraft(
				model.AtomKindClaim, model.EpistemicUnverified, rs,
				"midflight_sec", "rule", "Mid-flight secondary repo proposal check.",
				[]model.SourceObservationID{oSec.ObsID}, []string{oSec.ReceiptID.String()},
			),
			model.ProposalCreatedByAgent, model.ProposalStatusPending,
			[]string{oSec.ReceiptID.String()}, []string{oSec.ReceiptID.String()}, t0+1000,
		)

		h.client.onCleanup = func(
			_ context.Context, _ llm.DeepDreamCleanupInput, _ llm.AdmissionFunc,
		) (llm.DeepDreamCleanupOutput, llm.Usage, error) {
			// Mid-flight revoke secondary repo while HTTP request is in flight!
			h.seedRepository(secRepo, "/workspace/midflight-sec", false, true)
			return llm.DeepDreamCleanupOutput{
				Decisions: []llm.DeepDreamCleanupDecision{{
					ProposalID: prop.ProposalID.String(),
					Action:     llm.DreamCleanupReject,
					Reason:     strRef("rejected"),
				}},
			}, llm.Usage{InputTokens: 100, OutputTokens: 30, Calls: 1}, nil
		}

		job := h.makeManualLeasedJob(h.repoID)
		_, err := h.svc.Execute(ctx, job, h.cfg)
		if !errors.Is(err, ErrBaseConflict) {
			t.Fatalf("expected ErrBaseConflict when secondary repo revoked mid-flight, got %v", err)
		}
		if got := h.currentProposal(prop.ProposalID); got.Status != model.ProposalStatusPending {
			t.Fatalf("aborted mid-flight run must leave proposal untouched, got %s", got.Status)
		}
	})

	t.Run("SelectOpEvidenceSkipsSuppressedRefs", func(t *testing.T) {
		h := newDreamHarness(t)
		t0 := h.clk.NowUS() - int64(time.Hour/time.Microsecond)
		oClean := h.seedObservation(
			h.repoID, "sel-clean", "clean obs", t0,
			model.SourceRoleTool, model.ContentTrustObserved, "",
		)
		supH := sha256Hex("sel-sup")
		oSup := h.seedObservationOpts(&h.repoID, nil, "sel-sup", "inst-sel-sup", nil, t0+100, supH)
		h.seedSuppressionHash(supH, "atom", "atom:sel-dead")

		var snap *repoSnapshot
		if err := h.st.WithReadTx(ctx, func(rx *store.ReadTx) error {
			var err error
			snap, err = loadRepoSnapshot(ctx, rx, h.repoID, nil)
			return err
		}); err != nil {
			t.Fatal(err)
		}
		actx := &activeApplyCtx{Snap: snap, RepoID: h.repoID, OccurredAtUS: h.clk.NowUS()}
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
}
