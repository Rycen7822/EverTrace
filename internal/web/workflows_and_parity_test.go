package web

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"evertrace/internal/codec"
	"evertrace/internal/governance"
	"evertrace/internal/ipc"
	"evertrace/internal/model"
	"evertrace/internal/store"
)

func assertNoTemplateMissingValue(t *testing.T, label, html string) {
	t.Helper()
	if strings.Contains(html, "<no value>") {
		t.Fatalf("%s rendered <no value>:\n%s", label, html)
	}
}

func mustPostOK(t *testing.T, env *testEnv, cookie *http.Cookie, csrf, urlPath string, body any) map[string]any {
	t.Helper()
	code, resp, rec := env.postJSON(cookie, csrf, urlPath, body)
	if code != http.StatusOK {
		t.Fatalf("POST %s expected 200, got %d: %s", urlPath, code, rec.Body.String())
	}
	return resp
}

func TestProposalReviewLifecycleEditPreviewAcceptDispositionAndDedup(t *testing.T) {
	env := newTestEnv(t, nil)
	seedRepoAndWorktree(t, env.store, filepath.Join(env.dir, "demo-repo"))
	cookie, csrf := env.login()
	ctx := context.Background()

	obsID := "obs:" + strings.Repeat("5", 64)
	sdigID := "sdig:019d0000-0000-7000-8000-000000000502"
	epID := "ep:019d0000-0000-7000-8000-000000000503"
	epRev := "019d0000-0000-7000-8000-000000000504"
	propAtomID := model.RevisionProposalID("proposal:019d0000-0000-7000-8000-000000000510")
	propAtomRev := model.RevisionID("019d0000-0000-7000-8000-000000000511")
	propProcID := model.RevisionProposalID("proposal:019d0000-0000-7000-8000-000000000520")
	propProcRev := model.RevisionID("019d0000-0000-7000-8000-000000000521")

	nowUS := int64(1_700_000_000_000_000)
	repoStr := testRepoID
	if err := env.store.WithWriteTx(ctx, func(tx *store.Tx) error {
		ep := model.WorkEpisode{
			EpisodeID:       model.WorkEpisodeID(epID),
			RevisionID:      model.RevisionID(epRev),
			TaskID:          testTaskID,
			WorkstreamID:    model.WorkstreamID("ws:019d0000-0000-7000-8000-000000000506"),
			LifecycleStatus: model.EpisodeClosed,
			BoundaryStatus:  model.BoundaryConfirmed,
			SourceWatermark: 10,
			PhaseContract: model.PhaseContract{
				PhaseKind:  model.PhaseImplement,
				PhaseLabel: "WebUI 路由与安全",
				LocalGoal:  "实现 29 个路由",
			},
			SourceObservationRefs: codec.NonNilSlice[model.SourceObservationID]{model.SourceObservationID(obsID)},
		}
		rawEp, _ := codec.MarshalCanonical(ep)
		if err := tx.UpsertWorkEpisode(store.WorkEpisode{
			RevisionID: epRev, EpisodeID: epID, IsCurrent: true, TaskID: testTaskID,
			WorkstreamID: ep.WorkstreamID.String(), LifecycleStatus: "closed", BoundaryStatus: "confirmed",
			SourceWatermark: 10, SemanticWatermark: 10, OccurredAtUS: nowUS, PayloadJSON: string(rawEp),
		}, "sess-review-01"); err != nil {
			return err
		}
		epIDObj := model.WorkEpisodeID(epID)
		epRevObj := model.RevisionID(epRev)
		ki := "Always check CSRF before parsing body"
		dig := model.SemanticDigest{
			SemanticDigestID:   model.SemanticDigestID(sdigID),
			EpisodeID:          &epIDObj,
			EpisodeRevisionID:  &epRevObj,
			Status:             model.DigestStatusLLMEnriched,
			Trigger:            model.DigestTriggerEpisodeFinal,
			FromWatermark:      1,
			ToWatermark:        10,
			CreatedAtUS:        nowUS,
			SelectedDirectRefs: codec.NonNilSlice[string]{obsID},
			Application: model.SemanticDigestApplication{
				Completeness: model.CompletenessComplete,
				KeyInsight:   &ki,
			},
		}
		rawDig, _ := codec.MarshalCanonical(dig)
		if err := tx.UpsertSemanticDigest(store.SemanticDigest{
			SemanticDigestID: sdigID, EpisodeID: &epID,
			Status: "llm_enriched", TriggerKind: "episode_final",
			FromWatermark: 1, ToWatermark: 10, CreatedAtUS: nowUS, OccurredAtUS: nowUS, IngestedAtUS: nowUS, PayloadJSON: string(rawDig),
		}); err != nil {
			return err
		}

		// Seed Atom proposal with sdig: in proposal evidence and identical obs: in draft & source_cohort_refs.
		atomDraft := model.AtomDraft{
			Kind:              model.AtomKindConstraint,
			EpistemicStatus:   model.EpistemicNotApplicable,
			Scope:             model.RepositoryScope(testRepoID),
			ApplicabilityExpr: model.ApplicabilityAlways(),
			ValidityInterval:  model.ValidityInterval{ValidFromUS: nowUS},
			Provenance:        codec.NonNilSlice[model.AtomProvenance]{model.ProvenanceAgentClaimed},
			EvidenceRefs:      codec.NonNilSlice[string]{obsID},
			Value: model.AtomValue{
				Subject:              "web_server",
				Predicate:            "binds_to",
				Text:                 "Must bind loopback 127.0.0.1 only",
				Qualifiers:           codec.NonNilSlice[model.SemanticQualifier]{},
				CriticalRevisionRefs: codec.NonNilSlice[model.RevisionID]{},
			},
		}
		atomProp := model.RevisionProposal{
			ProposalID:         propAtomID,
			ProposalRevisionID: propAtomRev,
			Operation:          model.ProposalOpCreate,
			TargetKind:         model.ProposalTargetAtom,
			Status:             model.ProposalStatusPending,
			Eligibility:        model.EligibilityManualRequired,
			CreatedAtUS:        nowUS,
			EvidenceRefs:       codec.NonNilSlice[string]{sdigID},
			SourceCohortRefs:   codec.NonNilSlice[string]{obsID},
			Payload: model.ProposalPayload{
				Kind: model.ProposalTargetAtom,
				Atom: &model.AtomProposalPayload{Operation: model.ProposalOpCreate, Draft: &atomDraft},
			},
		}
		atomProp.SourceCohortHash, _ = atomProp.RecomputeSourceCohortHash()
		atomProp.Fingerprint, _ = atomProp.RecomputeFingerprint()
		rawAtomProp, _ := codec.MarshalCanonical(atomProp)
		if err := tx.UpsertProposal(store.Proposal{
			ProposalRevisionID: propAtomRev.String(), ProposalID: propAtomID.String(), IsCurrent: true,
			TargetKind: "atom", Operation: "create", Status: "pending", CreatedBy: "agent",
			RepositoryID: &repoStr, CreatedAtUS: nowUS, OccurredAtUS: nowUS, IngestedAtUS: nowUS, PayloadJSON: string(rawAtomProp),
		}); err != nil {
			return err
		}

		// Seed Procedure proposal for edit preview & disposition test.
		procDraft := sampleProcedureDraft("Run Go race suite")
		procDraft.ApplicabilityExpr = model.ConstraintEq("phase_kind", model.TextValue("diagnose"))
		procDraft.AvoidExpr = model.ConstraintEq("phase_kind", model.TextValue("aborted"))
		procDraft.CompletionExpr = model.ConstraintEq("phase_kind", model.TextValue("verify"))
		procDraft.EvidenceRefs = codec.NonNilSlice[string]{obsID}
		procProp := model.RevisionProposal{
			ProposalID:         propProcID,
			ProposalRevisionID: propProcRev,
			Operation:          model.ProposalOpCreate,
			TargetKind:         model.ProposalTargetProcedure,
			Status:             model.ProposalStatusPending,
			Eligibility:        model.EligibilityManualRequired,
			CreatedAtUS:        nowUS,
			EvidenceRefs:       codec.NonNilSlice[string]{sdigID},
			SourceCohortRefs:   codec.NonNilSlice[string]{obsID},
			Payload: model.ProposalPayload{
				Kind:      model.ProposalTargetProcedure,
				Procedure: &model.ProcedureProposalPayload{Operation: model.ProposalOpCreate, Draft: &procDraft},
			},
		}
		procProp.SourceCohortHash, _ = procProp.RecomputeSourceCohortHash()
		procProp.Fingerprint, _ = procProp.RecomputeFingerprint()
		rawProcProp, _ := codec.MarshalCanonical(procProp)
		return tx.UpsertProposal(store.Proposal{
			ProposalRevisionID: propProcRev.String(), ProposalID: propProcID.String(), IsCurrent: true,
			TargetKind: "procedure", Operation: "create", Status: "pending", CreatedBy: "agent",
			RepositoryID: &repoStr, CreatedAtUS: nowUS, OccurredAtUS: nowUS, IngestedAtUS: nowUS, PayloadJSON: string(rawProcProp),
		})
	}); err != nil {
		t.Fatalf("seed proposals: %v", err)
	}

	// 1. Read inbox list: explicit_add atom proposal must be pinned first before procedure proposal.
	inbox := mustPostOK(t, env, cookie, csrf, "/api/read", map[string]any{"kind": "inbox", "view": "pending"})
	inboxHTML := inbox["html"].(string)
	assertNoTemplateMissingValue(t, "inbox", inboxHTML)
	frontier := inbox["frontier"].(string)
	if strings.Index(inboxHTML, propAtomID.String()) > strings.Index(inboxHTML, propProcID.String()) {
		t.Fatalf("expected explicit_add atom proposal pinned first in inbox")
	}

	// 2. Read Atom proposal detail in inbox surface (renders observation_detail + proposal_review + semantic_content).
	detail := mustPostOK(t, env, cookie, csrf, "/api/read", map[string]any{
		"kind":        "detail",
		"reference":   propAtomID.String(),
		"revision":    propAtomRev.String(),
		"frontier":    frontier,
		"surface":     "inbox",
		"object_kind": "revision_proposal_revision",
	})
	detailHTML := detail["html"].(string)
	assertNoTemplateMissingValue(t, "proposal_review_atom", detailHTML)
	if !strings.Contains(detailHTML, `data-kind="semantic_digest"`) || !strings.Contains(detailHTML, sdigID) {
		t.Fatalf("expected clickable sdig pill in proposal review HTML:\n%s", detailHTML)
	}
	if strings.Count(detailHTML, `data-link-key="`+obsID+`"`) != 1 {
		t.Fatalf("expected deduplicated obs pill count == 1, got %d", strings.Count(detailHTML, `data-link-key="`+obsID+`"`))
	}
	if !strings.Contains(detailHTML, "原生来源集合与上方草案证据引用一致") {
		t.Fatalf("expected deduplication note when source_cohort_refs matches draft.evidence_refs")
	}

	viewAtom, err := env.review.ReadProposalReview(ctx, governance.ProposalReviewQuery{
		ProposalID: propAtomID, ExpectedRevisionID: propAtomRev,
	})
	if err != nil {
		t.Fatalf("ReadProposalReview atom: %v", err)
	}
	digestAtom := viewAtom.ConfirmationDigest

	// 3. Proposal confirmation check (match + mismatch).
	confOK := mustPostOK(t, env, cookie, csrf, "/api/read", map[string]any{
		"kind":          "proposal_confirmation",
		"proposal_id":   propAtomID.String(),
		"revision":      propAtomRev.String(),
		"frontier":      frontier,
		"review_digest": digestAtom,
	})
	if confOK["confirmation"] != "matches" || confOK["edit_available"] != true {
		t.Fatalf("unexpected confirmation response: %#v", confOK)
	}
	confBad := mustPostOK(t, env, cookie, csrf, "/api/read", map[string]any{
		"kind":          "proposal_confirmation",
		"proposal_id":   propAtomID.String(),
		"revision":      propAtomRev.String(),
		"frontier":      frontier,
		"review_digest": strings.Repeat("a", 64),
	})
	if confBad["confirmation"] != "conflict" {
		t.Fatalf("expected conflict on mismatched digest, got %#v", confBad)
	}

	// 4. Atom edit preview (renders proposal_edit.html + proposal_changes.html).
	atomEdit := mustPostOK(t, env, cookie, csrf, "/api/read", map[string]any{
		"kind":          "proposal_atom_edit",
		"proposal_id":   propAtomID.String(),
		"revision":      propAtomRev.String(),
		"frontier":      frontier,
		"review_digest": digestAtom,
		"atom_edit": map[string]any{
			"text":      "Must bind loopback 127.0.0.1 only (verified)",
			"subject":   "web_server",
			"predicate": "binds_to",
			"object":    "127.0.0.1",
		},
	})
	atomEditHTML, _ := atomEdit["html"].(string)
	if atomEditHTML == "" || !strings.Contains(atomEditHTML, "Must bind loopback 127.0.0.1 only (verified)") {
		t.Fatalf("expected atom edit preview HTML, got %#v", atomEdit)
	}
	assertNoTemplateMissingValue(t, "proposal_edit_atom", atomEditHTML)

	// 5. Accept Atom proposal cleanly!
	acc := mustPostOK(t, env, cookie, csrf, "/api/proposal-accept", map[string]any{
		"request_id":    newUUIDv7String(),
		"proposal_id":   propAtomID.String(),
		"revision":      propAtomRev.String(),
		"frontier":      frontier,
		"review_digest": digestAtom,
	})
	if acc["status"] != "applied" {
		t.Fatalf("expected proposal accept applied, got %#v", acc)
	}

	// 6. Read Procedure proposal detail + edit preview + disposition defer!
	viewProc, err := env.review.ReadProposalReview(ctx, governance.ProposalReviewQuery{
		ProposalID: propProcID, ExpectedRevisionID: propProcRev,
	})
	if err != nil {
		t.Fatalf("ReadProposalReview proc: %v", err)
	}
	procFrontier := strconv.FormatUint(viewProc.Frontier, 10)
	procDetail := mustPostOK(t, env, cookie, csrf, "/api/read", map[string]any{
		"kind":        "detail",
		"reference":   propProcID.String(),
		"revision":    propProcRev.String(),
		"frontier":    procFrontier,
		"surface":     "inbox",
		"object_kind": "revision_proposal_revision",
	})
	assertNoTemplateMissingValue(t, "proposal_review_proc", procDetail["html"].(string))

	procEdit := mustPostOK(t, env, cookie, csrf, "/api/read", map[string]any{
		"kind":          "proposal_procedure_edit",
		"proposal_id":   propProcID.String(),
		"revision":      propProcRev.String(),
		"frontier":      procFrontier,
		"review_digest": viewProc.ConfirmationDigest,
		"procedure_edit": map[string]any{
			"title":   "Run Go race suite (strict)",
			"summary": "Verify Go packages under race detector with count=1",
			"stages":  []string{"Run go vet", "Run go test -race -count=1"},
			"done": map[string]any{
				"success": []string{"All tests pass"},
				"abort":   []string{"Compilation error"},
				"verify":  []string{"Exit code 0"},
			},
		},
	})
	procEditHTML, _ := procEdit["html"].(string)
	if procEditHTML == "" || !strings.Contains(procEditHTML, "Run Go race suite (strict)") {
		t.Fatalf("expected procedure edit preview HTML, got %#v", procEdit)
	}
	assertNoTemplateMissingValue(t, "proposal_edit_proc", procEditHTML)

	disp := mustPostOK(t, env, cookie, csrf, "/api/proposal-disposition", map[string]any{
		"request_id":    newUUIDv7String(),
		"proposal_id":   propProcID.String(),
		"revision":      propProcRev.String(),
		"frontier":      procFrontier,
		"review_digest": viewProc.ConfirmationDigest,
		"decision":      map[string]any{"kind": "defer", "waiting_on": "manual_review"},
	})
	if disp["status"] != "applied" {
		t.Fatalf("expected proposal defer applied, got %#v", disp)
	}

	// 7. Read accepted proposal in explorer surface (renders proposal_history.html!).
	hist := mustPostOK(t, env, cookie, csrf, "/api/read", map[string]any{
		"kind":        "detail",
		"reference":   propAtomRev.String(),
		"revision":    propAtomRev.String(),
		"frontier":    procFrontier,
		"surface":     "explorer",
		"object_kind": "revision_proposal_revision",
	})
	histHTML := hist["html"].(string)
	assertNoTemplateMissingValue(t, "proposal_history", histHTML)
	if !strings.Contains(histHTML, propAtomID.String()) {
		t.Fatalf("expected proposal ID in proposal_history detail:\n%s", histHTML)
	}
}

func TestAllObjectDetailsArchiveSourcesRevisionsScopesSearchAndForget(t *testing.T) {
	env := newTestEnv(t, nil)
	seedRepoAndWorktree(t, env.store, filepath.Join(env.dir, "demo-repo"))
	cookie, csrf := env.login()
	ctx := context.Background()

	repoStr := testRepoID
	wtStr := testWorktreeID
	wsID := "ws:019d0000-0000-7000-8000-000000000602"
	srcInstID := "session-rollout:sess-all-01:abc"
	srcRev := strings.Repeat("a", 64)
	obsID := "obs:" + strings.Repeat("6", 64)
	srcReceiptID := "src:" + strings.Repeat("7", 64)
	epID := "ep:019d0000-0000-7000-8000-000000000605"
	epRev := "019d0000-0000-7000-8000-000000000606"
	sdigID := "sdig:019d0000-0000-7000-8000-000000000607"
	atomID := "atom:019d0000-0000-7000-8000-000000000608"
	atomRev := "019d0000-0000-7000-8000-000000000609"
	procID := "proc:019d0000-0000-7000-8000-000000000610"
	procRev := "019d0000-0000-7000-8000-000000000611"
	coreID := "coremem:019d0000-0000-7000-8000-000000000612"
	coreRev := "019d0000-0000-7000-8000-000000000613"
	jobID := "019d0000-0000-7000-8000-000000000614"

	nowUS := int64(1_700_000_000_000_000)

	atom := sampleAtom(atomID, atomRev, "session_store", "Race detector catches concurrent session reads", model.RepositoryScope(testRepoID))
	atom.EvidenceRefs = codec.NonNilSlice[string]{obsID}
	atom.SourceObservationRefs = codec.NonNilSlice[model.SourceObservationID]{model.SourceObservationID(obsID)}
	seedAtom(t, env.store, atom, 100)

	if err := env.store.WithWriteTx(ctx, func(tx *store.Tx) error {
		if err := tx.UpsertWorkstream(store.Workstream{
			RevisionID: "019d0000-0000-7000-8000-000000000692", WorkstreamID: wsID, IsCurrent: true,
			TaskID: testTaskID, RepositoryID: &repoStr, WorktreeID: &wtStr, Status: "active", PayloadJSON: `{}`,
		}); err != nil {
			return err
		}
		wsHint := filepath.Join(env.dir, "demo-repo")
		if err := tx.UpsertSession(store.Session{
			SourceKey:               srcInstID,
			SessionID:               "sess-all-01",
			SourceInstanceID:        &srcInstID,
			Revision:                1,
			SourcePath:              "/tmp/sess-all-01.jsonl",
			SourceFormat:            "codex_session_jsonl",
			SourceRevision:          srcRev,
			SourceFingerprint:       srcRev,
			MetadataState:           "indexed",
			BodyState:               "imported",
			WorkspaceResolutionKind: "repository",
			WorkspaceHint:           &wsHint,
			ResolvedRepositoryID:    &repoStr,
			FileSize:                1024,
			StartedAtUS:             &nowUS,
			EndedAtUS:               &nowUS,
			UpdatedAtUS:             nowUS,
			MetadataJSON:            "{}",
		}); err != nil {
			return err
		}
		if err := tx.UpsertSourceWatermark(store.SourceWatermark{
			SourceInstanceID: srcInstID, SourceRevision: srcRev, SourceSequence: 1,
		}); err != nil {
			return err
		}
		surface := `{"type":"response_item","payload":{"type":"message","role":"user","content":[{"type":"input_text","text":"Check race safety"}]}}`
		if err := tx.UpsertSourceRecord(store.SourceRecord{
			SourceObservationID: obsID, SourceReceiptID: srcReceiptID,
			SourceInstanceID: srcInstID, SourceRevision: srcRev, SourceRecordIdentity: "rec-1",
			SourceSessionRef: "sess-all-01", SourceKind: "codex_session_jsonl",
			ObservationRole: "user_utterance", ArchiveMode: "exact", SourceSequence: 1,
			ProtectedLength: int64(len(surface)), OriginalLength: int64(len(surface)),
			EventTimeUS: nowUS, RecordedAtUS: nowUS, SurfaceText: &surface,
			RepositoryID: &repoStr, WorktreeID: &wtStr,
			ReceiptJSON: "{}", ObservationJSON: "{}",
		}); err != nil {
			return err
		}

		// WorkEpisode
		ep := model.WorkEpisode{
			EpisodeID: model.WorkEpisodeID(epID), RevisionID: model.RevisionID(epRev),
			TaskID: testTaskID, WorkstreamID: model.WorkstreamID(wsID),
			LifecycleStatus: model.EpisodeClosed, BoundaryStatus: model.BoundaryConfirmed,
			SourceWatermark: 1,
			PhaseContract: model.PhaseContract{
				PhaseKind: model.PhaseImplement, PhaseLabel: "Race Safety Audit", LocalGoal: "Ensure zero data races",
			},
			SourceObservationRefs: codec.NonNilSlice[model.SourceObservationID]{model.SourceObservationID(obsID)},
		}
		rawEp, _ := codec.MarshalCanonical(ep)
		if err := tx.UpsertWorkEpisode(store.WorkEpisode{
			RevisionID: epRev, EpisodeID: epID, IsCurrent: true, TaskID: testTaskID,
			WorkstreamID: wsID, RepositoryID: &repoStr, WorktreeID: &wtStr,
			LifecycleStatus: "closed", BoundaryStatus: "confirmed",
			SourceWatermark: 1, SemanticWatermark: 1, StartedAtUS: &nowUS, EndedAtUS: &nowUS,
			OccurredAtUS: nowUS, PayloadJSON: string(rawEp),
		}, "sess-all-01"); err != nil {
			return err
		}

		// SemanticDigest
		epIDObj := model.WorkEpisodeID(epID)
		epRevObj := model.RevisionID(epRev)
		ki := "Use mutex for session map"
		dig := model.SemanticDigest{
			SemanticDigestID: model.SemanticDigestID(sdigID), EpisodeID: &epIDObj, EpisodeRevisionID: &epRevObj,
			Status: model.DigestStatusLLMEnriched, Trigger: model.DigestTriggerEpisodeFinal,
			FromWatermark: 1, ToWatermark: 1, CreatedAtUS: nowUS,
			SelectedDirectRefs: codec.NonNilSlice[string]{obsID},
			Application: model.SemanticDigestApplication{
				Completeness: model.CompletenessComplete, KeyInsight: &ki,
				Omissions: codec.NonNilSlice[model.SemanticOmission]{
					{Category: "noise", Reason: "short_ack", DirectRefs: codec.NonNilSlice[string]{obsID}},
				},
			},
		}
		rawDig, _ := codec.MarshalCanonical(dig)
		if err := tx.UpsertSemanticDigest(store.SemanticDigest{
			SemanticDigestID: sdigID, EpisodeID: &epID,
			SourceInstanceID: &srcInstID, Status: "llm_enriched", TriggerKind: "episode_final",
			FromWatermark: 1, ToWatermark: 1, CreatedAtUS: nowUS, OccurredAtUS: nowUS, IngestedAtUS: nowUS, PayloadJSON: string(rawDig),
		}); err != nil {
			return err
		}

		// Core membership
		cm := governance.ReviewCoreMembership{
			CoreMembershipID:       model.CoreMembershipID(coreID),
			MembershipRevisionID:   model.RevisionID(coreRev),
			AtomRevisionID:         model.RevisionID(atomRev),
			ScopeIdentity:          model.RepositoryCoreScope(model.RepositoryID(testRepoID)),
			SupportContractRef:     model.RevisionID("019d0000-0000-7000-8000-000000000699"),
			CreatedByAcceptanceRef: model.RevisionID("019d0000-0000-7000-8000-000000000698"),
			Active:                 true,
		}
		rawCM, _ := codec.MarshalCanonical(cm)
		if err := tx.UpsertCoreMembership(store.CoreMembership{
			MembershipRevisionID: coreRev, CoreMembershipID: coreID, IsCurrent: true,
			ScopeKind: "repository", RepositoryID: &repoStr, AtomRevisionID: atomRev,
			SupportContractRef: cm.SupportContractRef.String(), Active: true,
			OccurredAtUS: nowUS, IngestedAtUS: nowUS, PayloadJSON: string(rawCM),
		}); err != nil {
			return err
		}

		// Procedure
		procDraft := sampleProcedureDraft("Build & race check")
		procDraft.EvidenceRefs = codec.NonNilSlice[string]{obsID}
		proc := model.ProcedureRevision{
			ProcedureID:        model.ProcedureID(procID),
			RevisionID:         model.RevisionID(procRev),
			RevisionGeneration: 1,
			Draft:              procDraft,
			SourceWatermark:    1,
			CreatedAtUS:        nowUS,
		}
		rawProc, _ := codec.MarshalCanonical(proc)
		if err := tx.UpsertProcedure(store.Procedure{
			RevisionID: procRev, ProcedureID: procID, IsCurrent: true,
			ScopeKind: "repository", RepositoryID: &repoStr,
			PublicationState: "active_stable", Title: proc.Draft.Title, Summary: proc.Draft.Summary,
			CreatedAtUS: nowUS, OccurredAtUS: nowUS, IngestedAtUS: nowUS, PayloadJSON: string(rawProc),
		}); err != nil {
			return err
		}

		// Background job with backup result summary
		term := `{"reason":"completed","result_ref":"backup:01","result":{"kind":"backup","frontier":12,"file_count":3,"total_bytes":4096,"required_space_bytes":4096,"available_space_bytes_at_preflight":1048576,"verify_job":false}}`
		return tx.UpsertJob(store.Job{
			JobID: jobID, IdempotencyKey: "backup-test-01", Kind: "create_backup", State: "succeeded",
			Attempt: 1, AlgorithmRevision: "1", TerminalJSON: &term,
		})
	}); err != nil {
		t.Fatalf("seed all objects: %v", err)
	}

	// 1. Detail views across all 6 semantic & source object kinds!
	cases := []struct {
		ref, rev, kind, wantSub, wantLayer string
	}{
		{atomID, atomRev, "atom_revision", "Race detector catches concurrent session reads", "layer-tag-l2"},
		{procID, procRev, "procedure_revision", "Build &amp; race check", "layer-tag-l2"},
		{coreID, coreRev, "core_membership", "Core", "layer-tag-l3"},
		{epID, epRev, "work_episode", "Race Safety Audit", "layer-tag-l1"},
		{sdigID, sdigID, "semantic_digest", "Use mutex for session map", "layer-tag-l1"},
		{obsID, obsID, "source_observation", "Check race safety", "layer-tag-l0"},
	}
	for _, tc := range cases {
		res := mustPostOK(t, env, cookie, csrf, "/api/read", map[string]any{
			"kind":        "detail",
			"reference":   tc.ref,
			"revision":    tc.rev,
			"frontier":    "0",
			"surface":     "explorer",
			"object_kind": tc.kind,
		})
		html := res["html"].(string)
		assertNoTemplateMissingValue(t, "detail_"+tc.kind, html)
		if !strings.Contains(html, tc.wantSub) {
			t.Fatalf("detail %s missing %q:\n%s", tc.kind, tc.wantSub, html)
		}
		if !strings.Contains(html, tc.wantLayer) {
			t.Fatalf("detail %s missing layer class %q:\n%s", tc.kind, tc.wantLayer, html)
		}
	}

	// 2. Source Archive: revisions AND records (with sequence range filter).
	archRevs := mustPostOK(t, env, cookie, csrf, "/api/read", map[string]any{
		"kind": "source_archive",
		"query": map[string]any{
			"kind":               "revisions",
			"source_instance_id": srcInstID,
		},
	})
	assertNoTemplateMissingValue(t, "source_archive_revisions", archRevs["html"].(string))
	if !strings.Contains(archRevs["html"].(string), srcRev[:12]) {
		t.Fatalf("expected source revision in source archive revisions:\n%s", archRevs["html"].(string))
	}

	archRecs := mustPostOK(t, env, cookie, csrf, "/api/read", map[string]any{
		"kind": "source_archive",
		"query": map[string]any{
			"kind":               "records",
			"source_instance_id": srcInstID,
			"source_revision":    srcRev,
			"from_sequence":      "1",
			"until_sequence":     "10",
		},
	})
	assertNoTemplateMissingValue(t, "source_archive_records", archRecs["html"].(string))
	if !strings.Contains(archRecs["html"].(string), "Check race safety") {
		t.Fatalf("expected parsed record preview in source archive records:\n%s", archRecs["html"].(string))
	}

	// 3. Direct sources & revisions history.
	srcs := mustPostOK(t, env, cookie, csrf, "/api/read", map[string]any{
		"kind":      "sources",
		"reference": atomID,
		"revision":  atomRev,
		"frontier":  "0",
	})
	assertNoTemplateMissingValue(t, "sources", srcs["html"].(string))
	if !strings.Contains(srcs["html"].(string), "layer-tag-l0") {
		t.Fatalf("expected L0 layer tag in sources.html:\n%s", srcs["html"].(string))
	}

	revs := mustPostOK(t, env, cookie, csrf, "/api/read", map[string]any{
		"kind":      "revisions",
		"reference": atomID,
		"revision":  atomRev,
		"frontier":  "0",
	})
	assertNoTemplateMissingValue(t, "revisions", revs["html"].(string))
	if !strings.Contains(revs["html"].(string), atomRev) {
		t.Fatalf("expected revision ID in revisions.html:\n%s", revs["html"].(string))
	}

	// 4. Scopes hierarchy: root -> repo children -> worktree children -> missing parent!
	scRoot := mustPostOK(t, env, cookie, csrf, "/api/read", map[string]any{
		"kind": "scopes", "query": map[string]any{"parent": nil, "name": ""},
	})
	assertNoTemplateMissingValue(t, "scopes_root", scRoot["html"].(string))
	if scRoot["parent_available"] != true || !strings.Contains(scRoot["html"].(string), "demo-repo") || !strings.Contains(scRoot["html"].(string), "Verify Go v2 WebUI parity") {
		t.Fatalf("expected both repo and task in root scopes: %#v", scRoot)
	}
	scRepo := mustPostOK(t, env, cookie, csrf, "/api/read", map[string]any{
		"kind": "scopes", "query": map[string]any{"parent": map[string]any{"kind": "repository", "repository_id": testRepoID}, "name": ""},
	})
	if !strings.Contains(scRepo["html"].(string), testWorktreeID) && !strings.Contains(scRepo["html"].(string), "demo-repo") {
		t.Fatalf("expected worktree under repository parent: %s", scRepo["html"].(string))
	}
	scWT := mustPostOK(t, env, cookie, csrf, "/api/read", map[string]any{
		"kind": "scopes", "query": map[string]any{"parent": map[string]any{"kind": "worktree", "worktree_id": testWorktreeID}, "name": ""},
	})
	if !strings.Contains(scWT["html"].(string), "Verify Go v2 WebUI parity") {
		t.Fatalf("expected linked task under worktree parent: %s", scWT["html"].(string))
	}
	scMissing := mustPostOK(t, env, cookie, csrf, "/api/read", map[string]any{
		"kind": "scopes", "query": map[string]any{"parent": map[string]any{"kind": "repository", "repository_id": "repo:019d0000-0000-7000-8000-000000000999"}, "name": ""},
	})
	if scMissing["parent_available"] != false || scMissing["complete"] != false {
		t.Fatalf("expected parent_available=false for missing parent, got %#v", scMissing)
	}

	// 5. Search with facets + context_state + time_range!
	sr := mustPostOK(t, env, cookie, csrf, "/api/search", map[string]any{
		"text":      "race detector",
		"selection": map[string]any{"kind": "repository", "repository_id": testRepoID},
		"after":     nil,
		"filters": map[string]any{
			"answer_shape":      "source_snippet",
			"temporal_mode":     "current",
			"time_domain":       "event_time",
			"from_us":           "1000",
			"until_us":          strconv.FormatInt(nowUS+10_000_000, 10),
			"context":           "phase_kind=verify\ntoolchain=go",
			"exact_identifiers": atomID,
			"literals":          "race",
		},
	})
	assertNoTemplateMissingValue(t, "search_results", sr["html"].(string))

	// 6. Job detail with parsed BackupResultSummary!
	jd := mustPostOK(t, env, cookie, csrf, "/api/read", map[string]any{
		"kind":     "job",
		"job_id":   jobID,
		"frontier": "0",
	})
	assertNoTemplateMissingValue(t, "job_detail", jd["html"].(string))
	if !strings.Contains(jd["html"].(string), "4.0 KB") {
		t.Fatalf("expected backup summary bytes in job_detail.html:\n%s", jd["html"].(string))
	}

	// 7. Forget preview + forget-object on CoreMembership (must report core_membership_atom_retained=true)!
	fp := mustPostOK(t, env, cookie, csrf, "/api/read", map[string]any{
		"kind":   "forget_preview",
		"target": map[string]any{"kind": "core_membership", "core_membership_id": coreID},
	})
	if fp["status"] != "available" || fp["core_membership_atom_retained"] != true {
		t.Fatalf("expected available core_membership forget preview with atom retained, got %#v", fp)
	}
	prevMap := fp["preview"].(map[string]any)
	fo := mustPostOK(t, env, cookie, csrf, "/api/forget-object", map[string]any{
		"request_id":                   newUUIDv7String(),
		"frontier":                     fp["frontier"],
		"target":                       map[string]any{"kind": "core_membership", "core_membership_id": coreID},
		"expected_revision_ids":        prevMap["exact_revision_ids"],
		"expected_deletion_generation": prevMap["deletion_generation"],
	})
	if fo["status"] != "applied" {
		t.Fatalf("expected forget-object applied, got %#v", fo)
	}

	// 8. Purge preview on repository!
	pp := mustPostOK(t, env, cookie, csrf, "/api/read", map[string]any{
		"kind":                "purge_preview",
		"repository_id":       testRepoID,
		"repository_revision": 1,
	})
	if pp["status"] != "available" {
		t.Fatalf("expected purge_preview available, got %#v", pp)
	}

	// 9. Procedure suspend!
	susp := mustPostOK(t, env, cookie, csrf, "/api/procedure-suspend", map[string]any{
		"request_id": newUUIDv7String(),
		"revision":   procRev,
		"frontier":   pp["frontier"],
	})
	if susp["status"] != "applied" {
		t.Fatalf("expected procedure-suspend applied, got %#v", susp)
	}
}

func TestSessionEpisodesTrueTotalCountAcrossPages(t *testing.T) {
	env := newTestEnv(t, nil)
	seedRepoAndWorktree(t, env.store, filepath.Join(env.dir, "demo-repo"))
	cookie, csrf := env.login()
	ctx := context.Background()
	nowUS := int64(1_700_000_000_000_000)
	wsID := model.WorkstreamID("ws:019d0000-0000-7000-8000-000000000701")
	srcInstID := "session-rollout:sess-multi-ep:abc"
	repoStr := testRepoID

	if err := env.store.WithWriteTx(ctx, func(tx *store.Tx) error {
		wsHint := filepath.Join(env.dir, "demo-repo")
		if err := tx.UpsertSession(store.Session{
			SourceKey: srcInstID, SessionID: "sess-multi-ep", SourceInstanceID: &srcInstID,
			Revision: 1, SourcePath: "/tmp/sess-multi-ep.jsonl", SourceFormat: "codex_session_jsonl",
			SourceRevision: strings.Repeat("b", 64), SourceFingerprint: strings.Repeat("b", 64),
			MetadataState: "indexed", BodyState: "imported",
			WorkspaceResolutionKind: "repository", WorkspaceHint: &wsHint, ResolvedRepositoryID: &repoStr,
			FileSize: 1024, StartedAtUS: &nowUS, EndedAtUS: &nowUS, UpdatedAtUS: nowUS, MetadataJSON: "{}",
		}); err != nil {
			return err
		}
		for i := 1; i <= 5; i++ {
			id := "ep:019d0000-0000-7000-8000-00000000071" + strconv.Itoa(i)
			rev := "019d0000-0000-7000-8000-00000000072" + strconv.Itoa(i)
			ep := model.WorkEpisode{
				EpisodeID: model.WorkEpisodeID(id), RevisionID: model.RevisionID(rev),
				TaskID: testTaskID, WorkstreamID: wsID,
				LifecycleStatus: model.EpisodeClosed, BoundaryStatus: model.BoundaryConfirmed,
				SourceWatermark: uint64(i * 10),
				PhaseContract: model.PhaseContract{
					PhaseKind: model.PhaseImplement, PhaseLabel: "Phase #" + strconv.Itoa(i), LocalGoal: "Goal " + strconv.Itoa(i),
				},
			}
			raw, _ := codec.MarshalCanonical(ep)
			if err := tx.UpsertWorkEpisode(store.WorkEpisode{
				RevisionID: rev, EpisodeID: id, IsCurrent: true, TaskID: testTaskID,
				WorkstreamID: wsID.String(), LifecycleStatus: "closed", BoundaryStatus: "confirmed",
				SourceWatermark: int64(i * 10), SemanticWatermark: int64(i * 10),
				OccurredAtUS: nowUS + int64(i)*1000, PayloadJSON: string(raw),
			}, "sess-multi-ep"); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		t.Fatalf("seed 5 episodes: %v", err)
	}

	// Verify source_catalog reports true total=5 in detail_html!
	cat := mustPostOK(t, env, cookie, csrf, "/api/read", map[string]any{
		"kind":  "source_catalog",
		"query": map[string]any{"source_instance_id": srcInstID},
	})
	if !strings.Contains(cat["detail_html"].(string), `data-total-count="5"`) {
		t.Fatalf("expected data-total-count=5 in source_catalog detail_html:\n%s", cat["detail_html"].(string))
	}

	// Page 1 (limit=2 descending): count=2, matching_count="5", Phase #5 and #4!
	p1 := mustPostOK(t, env, cookie, csrf, "/api/read", map[string]any{
		"kind":               "session_episodes",
		"session_id":         "sess-multi-ep",
		"source_instance_id": srcInstID,
		"limit":              2,
		"start_index":        5,
		"descending":         true,
	})
	if int(p1["count"].(float64)) != 2 || p1["matching_count"] != "5" || p1["next_cursor"] == nil {
		t.Fatalf("expected count=2, matching_count='5', next_cursor!=nil, got %#v", p1)
	}
	if !strings.Contains(p1["html"].(string), "Phase #5") || !strings.Contains(p1["html"].(string), "Phase #4") {
		t.Fatalf("expected Phase #5 and #4 on page 1")
	}

	// Page 2 -> count=2, matching_count="5", Phase #3 and #2!
	p2 := mustPostOK(t, env, cookie, csrf, "/api/read", map[string]any{
		"kind":               "session_episodes",
		"session_id":         "sess-multi-ep",
		"source_instance_id": srcInstID,
		"limit":              2,
		"start_index":        3,
		"descending":         true,
		"after":              p1["next_cursor"],
	})
	if int(p2["count"].(float64)) != 2 || p2["matching_count"] != "5" || p2["next_cursor"] == nil {
		t.Fatalf("expected page 2 count=2, matching_count='5', got %#v", p2)
	}
	if !strings.Contains(p2["html"].(string), "Phase #3") || !strings.Contains(p2["html"].(string), "Phase #2") {
		t.Fatalf("expected Phase #3 and #2 on page 2")
	}

	// Page 3 -> count=1, matching_count="5", next_cursor==nil, Phase #1!
	p3 := mustPostOK(t, env, cookie, csrf, "/api/read", map[string]any{
		"kind":               "session_episodes",
		"session_id":         "sess-multi-ep",
		"source_instance_id": srcInstID,
		"limit":              2,
		"start_index":        1,
		"descending":         true,
		"after":              p2["next_cursor"],
	})
	if int(p3["count"].(float64)) != 1 || p3["matching_count"] != "5" || p3["next_cursor"] != nil {
		t.Fatalf("expected page 3 count=1, matching_count='5', next_cursor=nil, got %#v", p3)
	}
	if !strings.Contains(p3["html"].(string), "Phase #1") {
		t.Fatalf("expected Phase #1 on page 3")
	}
}

func TestExportMidStreamSessionAbortAndFieldsCacheEpochInvalidation(t *testing.T) {
	env := newTestEnv(t, nil)
	cookie, csrf := env.login()
	ctx := context.Background()

	// 1. Fields cache LRU + epoch invalidation + logout clear!
	di := ipc.ReadDataIdentity{}
	key1 := env.srv.cacheKey("atom:1", "rev:1", di)
	env.srv.putCached(key1, map[string]string{"v": "hello"})
	if got, ok := env.srv.getCached(key1); !ok || got.(map[string]string)["v"] != "hello" {
		t.Fatalf("expected cache hit before epoch bump")
	}
	env.srv.bumpCacheEpoch("new-config-hash")
	if _, ok := env.srv.getCached(key1); ok {
		t.Fatalf("expected cache miss after bumpCacheEpoch")
	}
	key2 := env.srv.cacheKey("atom:1", "rev:1", di)
	env.srv.putCached(key2, "val2")
	if _, ok := env.srv.getCached(key2); !ok {
		t.Fatalf("expected hit under new epoch")
	}
	mustPostOK(t, env, cookie, csrf, "/api/logout", map[string]any{})
	if _, ok := env.srv.getCached(key2); ok {
		t.Fatalf("expected cache miss after logout")
	}

	// Re-establish session.
	cookie, csrf = env.login()

	// 2. Multi-chunk (>64 KiB) export file: verify chunk-0 preflight + per-chunk session check!
	expID := "export-019d0000-0000-7000-8000-000000000801"
	expDir := filepath.Join(env.dir, "data", "exports", expID)
	if err := os.MkdirAll(expDir, 0o700); err != nil {
		t.Fatalf("mkdir export dir: %v", err)
	}
	bigContent := strings.Repeat("EverTrace export payload line 0123456789\n", 4000) // ~164 KiB (> 2 chunks)
	if err := os.WriteFile(filepath.Join(expDir, "01-object.md"), []byte(bigContent), 0o600); err != nil {
		t.Fatalf("write big export file: %v", err)
	}

	rawBody, _ := json.Marshal(map[string]any{"export_id": expID, "file_name": "01-object.md"})
	reqDL := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:8765/api/export-download", bytes.NewReader(rawBody))
	reqDL.Host = "127.0.0.1:8765"
	reqDL.Header.Set("Origin", "http://127.0.0.1:8765")
	reqDL.Header.Set("Content-Type", "application/json")
	reqDL.Header.Set("X-EverTrace-Web", "1")
	reqDL.Header.Set("X-EverTrace-CSRF", csrf)
	reqDL.AddCookie(cookie)
	recDL := httptest.NewRecorder()
	env.srv.Handler().ServeHTTP(recDL, reqDL)
	if recDL.Code != http.StatusOK {
		t.Fatalf("expected 200 multi-chunk download, got %d: %s", recDL.Code, recDL.Body.String())
	}
	if recDL.Body.Len() != len(bigContent) {
		t.Fatalf("expected %d bytes downloaded, got %d", len(bigContent), recDL.Body.Len())
	}

	// Test ExportDownloadStream directly with a session callback that flips false after chunk-0!
	checks := 0
	stream, err := env.ops.OpenExportDownloadStream(ctx, expID, "01-object.md", func() bool {
		checks++
		return checks == 1 // true during preflight, false on chunk-1 check!
	})
	if err != nil {
		t.Fatalf("OpenExportDownloadStream: %v", err)
	}
	c0, done, err := stream.NextChunk(ctx)
	if err != nil || done || len(c0) == 0 {
		t.Fatalf("expected preflighted chunk-0, got len=%d done=%v err=%v", len(c0), done, err)
	}
	_, _, err = stream.NextChunk(ctx)
	if err == nil {
		t.Fatalf("expected mid-stream abort when session becomes inactive before chunk-1")
	}
	_ = time.Second
}
