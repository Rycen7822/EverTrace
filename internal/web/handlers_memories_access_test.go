package web

import (
	"context"
	"fmt"
	"path/filepath"
	"strings"
	"testing"

	"evertrace/internal/codec"
	"evertrace/internal/governance"
	"evertrace/internal/model"
	"evertrace/internal/store"
)

func seedRepoWithFixture(
	t *testing.T,
	st *store.Store,
	repoID, wtID, taskID, repoPath string,
	userDisabled, trustRevoked bool,
) {
	t.Helper()
	if err := st.WithWriteTx(context.Background(), func(tx *store.Tx) error {
		if err := tx.UpsertRepository(store.Repository{
			RepositoryID:       repoID,
			RepositoryRevision: 1,
			ObjectFormat:       "sha1",
			CommonDirDev:       1,
			CommonDirIno:       int64(len(repoPath) + int(repoID[len(repoID)-1])),
			CurrentPath:        repoPath,
			UserDisabled:       userDisabled,
			TrustRevoked:       trustRevoked,
			RecordedAtUS:       1_700_000_000_000_000,
			PayloadJSON:        "{}",
		}); err != nil {
			return err
		}
		p := repoPath
		if err := tx.UpsertWorktree(store.Worktree{
			WorktreeID:       wtID,
			WorktreeRevision: 1,
			IsCurrent:        true,
			RepositoryID:     repoID,
			Kind:             "main",
			Lifecycle:        "active",
			CurrentPath:      &p,
			RecordedAtUS:     1_700_000_000_000_000,
			PayloadJSON:      "{}",
		}); err != nil {
			return err
		}
		return tx.UpsertTask(store.Task{
			RevisionID:    newUUIDv7String(),
			TaskID:        taskID,
			IsCurrent:     true,
			Lifecycle:     "active",
			CanonicalGoal: "Task for " + filepath.Base(repoPath),
			CreatedAtUS:   1_700_000_000_000_000,
			OccurredAtUS:  1_700_000_000_000_000,
			IngestedAtUS:  1_700_000_000_000_000,
			PayloadJSON:   "{}",
		})
	}); err != nil {
		t.Fatalf("seed repo %s: %v", repoID, err)
	}
}

func TestOverviewScopeFilterDisabledRepoAndExactReviewCount(t *testing.T) {
	env := newTestEnv(t, nil)
	cookie, csrf := env.login()

	const (
		repo1 = "repo:01960000-0000-7000-8000-000000000701"
		repo2 = "repo:01960000-0000-7000-8000-000000000702"
		wt1   = "wt:01960000-0000-7000-8000-000000000701"
		wt2   = "wt:01960000-0000-7000-8000-000000000702"
		task1 = "task:01960000-0000-7000-8000-000000000701"
		task2 = "task:01960000-0000-7000-8000-000000000702"
		ep1ID = "ep:01960000-0000-7000-8000-000000000701"
		ep2ID = "ep:01960000-0000-7000-8000-000000000702"
	)

	seedRepoWithFixture(t, env.store, repo1, wt1, task1, filepath.Join(env.dir, "alpha"), false, false)
	seedRepoWithFixture(t, env.store, repo2, wt2, task2, filepath.Join(env.dir, "beta"), false, false)

	nowUS := int64(1_700_000_000_000_000)
	obsID := "obs:" + strings.Repeat("a", 64)
	if err := env.store.WithWriteTx(context.Background(), func(tx *store.Tx) error {
		for _, spec := range []struct {
			epID, revID, taskID, repoID, wtID, label, loop string
		}{
			{ep1ID, "01960000-0000-7000-8000-000000000711", task1, repo1, wt1, "REPO1_OPEN_EP", "REPO1_LOOP_ITEM"},
			{ep2ID, "01960000-0000-7000-8000-000000000712", task2, repo2, wt2, "REPO2_OPEN_EP", "REPO2_LOOP_ITEM"},
		} {
			rID, wID := spec.repoID, spec.wtID
			ep := model.WorkEpisode{
				EpisodeID:       model.WorkEpisodeID(spec.epID),
				RevisionID:      model.RevisionID(spec.revID),
				TaskID:          model.TaskID(spec.taskID),
				WorkstreamID:    model.WorkstreamID("ws:01960000-0000-7000-8000-000000000799"),
				LifecycleStatus: model.EpisodeOpen,
				BoundaryStatus:  model.BoundaryProvisional,
				SourceWatermark: 5,
				PhaseContract:   model.PhaseContract{PhaseKind: model.PhaseVerify, PhaseLabel: spec.label, LocalGoal: spec.label},
				OpenLoops:       codec.NonNilSlice[string]{spec.loop},
			}
			raw, err := codec.MarshalCanonical(ep)
			if err != nil {
				return err
			}
			if err := tx.UpsertWorkEpisode(store.WorkEpisode{
				RevisionID: spec.revID, EpisodeID: spec.epID, IsCurrent: true,
				TaskID: spec.taskID, WorkstreamID: ep.WorkstreamID.String(),
				RepositoryID: &rID, WorktreeID: &wID,
				LifecycleStatus: "open", BoundaryStatus: "open",
				SourceWatermark: 5, SemanticWatermark: 5,
				HasOpenLoops: true, OpenLoopCount: 1, Actionable: false,
				OccurredAtUS: nowUS, IngestedAtUS: nowUS, PayloadJSON: string(raw),
			}, "sess-"+spec.label); err != nil {
				return err
			}
		}

		// Seed 4 pending proposals in repo1, 2 in repo2, and 1 global.
		seedPendingProp := func(idx int, repoID string, global bool) error {
			sc := model.GlobalScope()
			var repoPtr *string
			var scKindStr string
			if !global {
				sc = model.RepositoryScope(model.RepositoryID(repoID))
				rCopy := repoID
				repoPtr = &rCopy
				scKindStr = "repository"
			} else {
				scKindStr = "global"
			}
			pid := model.RevisionProposalID(fmt.Sprintf("proposal:01960000-0000-7000-8000-00000000%04d", idx))
			prev := model.RevisionID(fmt.Sprintf("01960000-0000-7000-8000-00000001%04d", idx))
			draft := model.AtomDraft{
				Kind: model.AtomKindFact, EpistemicStatus: model.EpistemicSupported, Scope: sc,
				ApplicabilityExpr: model.ApplicabilityAlways(), ValidityInterval: model.ValidityInterval{ValidFromUS: nowUS},
				Provenance: codec.NonNilSlice[model.AtomProvenance]{model.ProvenanceAgentClaimed},
				Value: model.AtomValue{
					Subject: fmt.Sprintf("PROP_%s_%d", scKindStr, idx), Predicate: "is",
					Text:                 fmt.Sprintf("PROP_TEXT_%d", idx),
					Qualifiers:           codec.NonNilSlice[model.SemanticQualifier]{},
					CriticalRevisionRefs: codec.NonNilSlice[model.RevisionID]{},
				},
			}
			p := model.RevisionProposal{
				ProposalID: pid, ProposalRevisionID: prev, Operation: model.ProposalOpCreate,
				TargetKind: model.ProposalTargetAtom, Status: model.ProposalStatusPending,
				Eligibility: model.EligibilityManualRequired, CreatedAtUS: nowUS + int64(idx),
				EvidenceRefs: codec.NonNilSlice[string]{obsID}, SourceCohortRefs: codec.NonNilSlice[string]{obsID},
				Payload: model.ProposalPayload{
					Kind: model.ProposalTargetAtom,
					Atom: &model.AtomProposalPayload{Operation: model.ProposalOpCreate, Draft: &draft},
				},
			}
			p.SourceCohortHash, _ = p.RecomputeSourceCohortHash()
			p.Fingerprint, _ = p.RecomputeFingerprint()
			raw, err := codec.MarshalCanonical(p)
			if err != nil {
				return err
			}
			return tx.UpsertProposal(store.Proposal{
				ProposalRevisionID: prev.String(), ProposalID: pid.String(), IsCurrent: true,
				TargetKind: "atom", Operation: "create", Status: "pending", CreatedBy: "agent",
				ScopeKind: &scKindStr, RepositoryID: repoPtr,
				CreatedAtUS: nowUS + int64(idx), OccurredAtUS: nowUS + int64(idx),
				IngestedAtUS: nowUS + int64(idx), PayloadJSON: string(raw),
			})
		}
		for i := 1; i <= 4; i++ {
			if err := seedPendingProp(i, repo1, false); err != nil {
				return err
			}
		}
		for i := 11; i <= 12; i++ {
			if err := seedPendingProp(i, repo2, false); err != nil {
				return err
			}
		}
		return seedPendingProp(99, "", true)
	}); err != nil {
		t.Fatalf("seed overview fixtures: %v", err)
	}

	// 1. Overview scoped to repo1 (limit=2, include_global=false):
	//    must show REPO1_OPEN_EP, must NOT leak REPO2_OPEN_EP / ep2ID / repo2 proposals / global proposal,
	//    and MUST report exact total pending reviews "4 项" (not truncated to limit=2)!
	c1, r1, _ := env.postJSON(cookie, csrf, "/api/read", map[string]any{
		"kind": "overview",
		"query": map[string]any{
			"selection":      map[string]any{"kind": "repository", "repository_id": repo1},
			"include_global": false,
			"limit":          2,
		},
	})
	if c1 != 200 || r1["scope_available"] != true {
		t.Fatalf("overview(repo1) failed: code=%d resp=%v", c1, r1)
	}
	html1 := r1["html"].(string)
	if !strings.Contains(html1, ep1ID) || !strings.Contains(html1, "REPO1_LOOP_ITEM") {
		t.Fatalf("overview(repo1) missing ep1/REPO1_LOOP_ITEM:\n%s", html1)
	}
	for _, forbidden := range []string{"REPO2_LOOP_ITEM", ep2ID, "PROP_TEXT_11", "PROP_TEXT_12", "PROP_TEXT_99"} {
		if strings.Contains(html1, forbidden) {
			t.Fatalf("overview(repo1) leaked %q:\n%s", forbidden, html1)
		}
	}
	if !strings.Contains(html1, "4 项") {
		t.Fatalf("overview(repo1) expected exact review count '4 项' (not truncated to limit=2):\n%s", html1)
	}

	// 2. Overview scoped to repo1 with include_global=true (limit=2):
	//    total pending review count becomes 5 项 (4 repo1 + 1 global), still no repo2!
	c2, r2, _ := env.postJSON(cookie, csrf, "/api/read", map[string]any{
		"kind": "overview",
		"query": map[string]any{
			"selection":      map[string]any{"kind": "repository", "repository_id": repo1},
			"include_global": true,
			"limit":          2,
		},
	})
	if c2 != 200 {
		t.Fatalf("overview(repo1+global) failed: %d", c2)
	}
	html2 := r2["html"].(string)
	if !strings.Contains(html2, "5 项") {
		t.Fatalf("overview(repo1+global) expected '5 项':\n%s", html2)
	}
	if strings.Contains(html2, ep2ID) || strings.Contains(html2, "REPO2_LOOP_ITEM") || strings.Contains(html2, "PROP_TEXT_11") {
		t.Fatalf("overview(repo1+global) leaked repo2:\n%s", html2)
	}

	// 3. Disable repo2, then query overview scoped to repo2:
	//    scope_available=false and ZERO items from repo1, repo2, or global!
	seedRepoWithFixture(t, env.store, repo2, wt2, task2, filepath.Join(env.dir, "beta"), true, false)
	c3, r3, _ := env.postJSON(cookie, csrf, "/api/read", map[string]any{
		"kind": "overview",
		"query": map[string]any{
			"selection":      map[string]any{"kind": "repository", "repository_id": repo2},
			"include_global": true,
			"limit":          8,
		},
	})
	if c3 != 200 || r3["scope_available"] != false {
		t.Fatalf("overview(disabled repo2) expected 200 scope_available=false, got %d %v", c3, r3)
	}
	html3 := r3["html"].(string)
	for _, forbidden := range []string{ep1ID, ep2ID, "REPO1_LOOP_ITEM", "REPO2_LOOP_ITEM", "PROP_TEXT_1", "PROP_TEXT_11", "PROP_TEXT_99"} {
		if strings.Contains(html3, forbidden) {
			t.Fatalf("overview(disabled repo2) leaked %q:\n%s", forbidden, html3)
		}
	}
}

func TestDisabledAndRevokedRepoBlockedAcrossListAllOverviewDetailContent(t *testing.T) {
	env := newTestEnv(t, nil)
	cookie, csrf := env.login()

	const (
		repo1   = "repo:01960000-0000-7000-8000-000000000801"
		repo2   = "repo:01960000-0000-7000-8000-000000000802"
		repo3   = "repo:01960000-0000-7000-8000-000000000803"
		wt1     = "wt:01960000-0000-7000-8000-000000000801"
		wt2     = "wt:01960000-0000-7000-8000-000000000802"
		wt3     = "wt:01960000-0000-7000-8000-000000000803"
		task1   = "task:01960000-0000-7000-8000-000000000801"
		task2   = "task:01960000-0000-7000-8000-000000000802"
		task3   = "task:01960000-0000-7000-8000-000000000803"
		atom1ID = "atom:01960000-0000-7000-8000-000000000811"
		atom1Rv = "01960000-0000-7000-8000-000000000811"
		atom2ID = "atom:01960000-0000-7000-8000-000000000812"
		atom2Rv = "01960000-0000-7000-8000-000000000812"
		atom3ID = "atom:01960000-0000-7000-8000-000000000813"
		atom3Rv = "01960000-0000-7000-8000-000000000813"
		proc2ID = "proc:01960000-0000-7000-8000-000000000822"
		proc2Rv = "01960000-0000-7000-8000-000000000822"
		ep2ID   = "ep:01960000-0000-7000-8000-000000000832"
		ep2Rv   = "01960000-0000-7000-8000-000000000832"
		sdig2ID = "sdig:01960000-0000-7000-8000-000000000842"
		cm2ID   = "coremem:01960000-0000-7000-8000-000000000852"
		cm2Rv   = "01960000-0000-7000-8000-000000000852"
		prop2ID = "proposal:01960000-0000-7000-8000-000000000862"
		prop2Rv = "01960000-0000-7000-8000-000000000862"
	)
	obs2ID := "obs:" + strings.Repeat("b", 64)
	src2ID := "src:" + strings.Repeat("b", 64)

	seedRepoWithFixture(t, env.store, repo1, wt1, task1, filepath.Join(env.dir, "allowed"), false, false)
	seedRepoWithFixture(t, env.store, repo2, wt2, task2, filepath.Join(env.dir, "disabled"), true, false)
	seedRepoWithFixture(t, env.store, repo3, wt3, task3, filepath.Join(env.dir, "revoked"), false, true)

	seedAtom(t, env.store, sampleAtom(atom1ID, atom1Rv, "ALLOWED_SUBJECT", "ALLOWED_SECRET_TEXT", model.RepositoryScope(repo1)), 10)
	seedAtom(t, env.store, sampleAtom(atom2ID, atom2Rv, "DISABLED_SUBJECT", "DISABLED_SECRET_TEXT", model.RepositoryScope(repo2)), 20)
	seedAtom(t, env.store, sampleAtom(atom3ID, atom3Rv, "REVOKED_SUBJECT", "REVOKED_SECRET_TEXT", model.RepositoryScope(repo3)), 30)

	nowUS := int64(1_700_000_000_000_000)
	r2 := repo2
	if err := env.store.WithWriteTx(context.Background(), func(tx *store.Tx) error {
		procDraft := sampleProcedureDraft("DISABLED_PROC_TITLE")
		procDraft.Scope = model.RepositoryScope(repo2)
		procDraft.Summary = "DISABLED_PROC_SUMMARY"
		procObj := model.ProcedureRevision{
			ProcedureID: model.ProcedureID(proc2ID), RevisionID: model.RevisionID(proc2Rv),
			Draft: procDraft, CreatedAtUS: nowUS,
		}
		rawProc, _ := codec.MarshalCanonical(procObj)
		if err := tx.UpsertProcedure(store.Procedure{
			RevisionID: proc2Rv, ProcedureID: proc2ID, IsCurrent: true,
			ScopeKind: "repository", RepositoryID: &r2, PublicationState: "active_stable",
			Title: procDraft.Title, Summary: procDraft.Summary,
			CreatedAtUS: nowUS, OccurredAtUS: nowUS, IngestedAtUS: nowUS, PayloadJSON: string(rawProc),
		}); err != nil {
			return err
		}

		ep := model.WorkEpisode{
			EpisodeID: model.WorkEpisodeID(ep2ID), RevisionID: model.RevisionID(ep2Rv),
			TaskID: model.TaskID(task2), WorkstreamID: model.WorkstreamID("ws:01960000-0000-7000-8000-000000000899"),
			LifecycleStatus: model.EpisodeOpen, BoundaryStatus: model.BoundaryProvisional,
			SourceWatermark: 5,
			PhaseContract:   model.PhaseContract{PhaseKind: model.PhaseVerify, PhaseLabel: "DISABLED_EP_LABEL", LocalGoal: "DISABLED_EP_GOAL"},
			OpenLoops:       codec.NonNilSlice[string]{"DISABLED_OPEN_LOOP"},
		}
		rawEp, _ := codec.MarshalCanonical(ep)
		if err := tx.UpsertWorkEpisode(store.WorkEpisode{
			RevisionID: ep2Rv, EpisodeID: ep2ID, IsCurrent: true,
			TaskID: task2, WorkstreamID: ep.WorkstreamID.String(), RepositoryID: &r2,
			LifecycleStatus: "open", BoundaryStatus: "open", SourceWatermark: 5, SemanticWatermark: 5,
			HasOpenLoops: true, OpenLoopCount: 1, Actionable: true,
			OccurredAtUS: nowUS, IngestedAtUS: nowUS, PayloadJSON: string(rawEp),
		}, "sess-disabled"); err != nil {
			return err
		}

		ki := "DISABLED_DIGEST_INSIGHT"
		dig := model.SemanticDigest{
			SemanticDigestID: model.SemanticDigestID(sdig2ID), Status: model.DigestStatusLLMEnriched,
			Trigger: model.DigestTriggerEpisodeFinal, FromWatermark: 1, ToWatermark: 5, CreatedAtUS: nowUS,
			SelectedDirectRefs: codec.NonNilSlice[string]{obs2ID},
			Application:        model.SemanticDigestApplication{Completeness: model.CompletenessComplete, KeyInsight: &ki},
		}
		rawDig, _ := codec.MarshalCanonical(dig)
		if err := tx.UpsertSemanticDigest(store.SemanticDigest{
			SemanticDigestID: sdig2ID, Status: "llm_enriched", TriggerKind: "episode_final",
			FromWatermark: 1, ToWatermark: 5, RepositoryID: &r2,
			CreatedAtUS: nowUS, OccurredAtUS: nowUS, IngestedAtUS: nowUS, PayloadJSON: string(rawDig),
		}); err != nil {
			return err
		}

		cm := governance.ReviewCoreMembership{
			CoreMembershipID:     model.CoreMembershipID(cm2ID),
			MembershipRevisionID: model.RevisionID(cm2Rv),
			Active:               true,
			AtomRevisionID:       model.RevisionID(atom2Rv),
			ScopeIdentity:          model.RepositoryCoreScope(model.RepositoryID(repo2)),
			SupportContractRef:     model.RevisionID("01960000-0000-7000-8000-000000000859"),
			CreatedByAcceptanceRef: model.RevisionID("01960000-0000-7000-8000-000000000858"),
		}
		rawCM, _ := codec.MarshalCanonical(cm)
		if err := tx.UpsertCoreMembership(store.CoreMembership{
			MembershipRevisionID: cm2Rv, CoreMembershipID: cm2ID, IsCurrent: true,
			ScopeKind: "repository", RepositoryID: &r2, AtomRevisionID: atom2Rv,
			SupportContractRef: cm.SupportContractRef.String(), Active: true,
			OccurredAtUS: nowUS, IngestedAtUS: nowUS, PayloadJSON: string(rawCM),
		}); err != nil {
			return err
		}

		draft := model.AtomDraft{
			Kind: model.AtomKindFact, EpistemicStatus: model.EpistemicSupported, Scope: model.RepositoryScope(repo2),
			ApplicabilityExpr: model.ApplicabilityAlways(), ValidityInterval: model.ValidityInterval{ValidFromUS: nowUS},
			Provenance: codec.NonNilSlice[model.AtomProvenance]{model.ProvenanceAgentClaimed},
			Value: model.AtomValue{
				Subject: "DISABLED_PROP_SUB", Predicate: "is", Text: "DISABLED_PROP_TEXT",
				Qualifiers:           codec.NonNilSlice[model.SemanticQualifier]{},
				CriticalRevisionRefs: codec.NonNilSlice[model.RevisionID]{},
			},
		}
		prop := model.RevisionProposal{
			ProposalID: model.RevisionProposalID(prop2ID), ProposalRevisionID: model.RevisionID(prop2Rv),
			Operation: model.ProposalOpCreate, TargetKind: model.ProposalTargetAtom,
			Status: model.ProposalStatusPending, Eligibility: model.EligibilityManualRequired,
			CreatedAtUS: nowUS, EvidenceRefs: codec.NonNilSlice[string]{obs2ID}, SourceCohortRefs: codec.NonNilSlice[string]{obs2ID},
			Payload: model.ProposalPayload{
				Kind: model.ProposalTargetAtom,
				Atom: &model.AtomProposalPayload{Operation: model.ProposalOpCreate, Draft: &draft},
			},
		}
		prop.SourceCohortHash, _ = prop.RecomputeSourceCohortHash()
		prop.Fingerprint, _ = prop.RecomputeFingerprint()
		rawProp, _ := codec.MarshalCanonical(prop)
		scKind := "repository"
		if err := tx.UpsertProposal(store.Proposal{
			ProposalRevisionID: prop2Rv, ProposalID: prop2ID, IsCurrent: true,
			TargetKind: "atom", Operation: "create", Status: "pending", CreatedBy: "agent",
			ScopeKind: &scKind, RepositoryID: &r2,
			CreatedAtUS: nowUS, OccurredAtUS: nowUS, IngestedAtUS: nowUS, PayloadJSON: string(rawProp),
		}); err != nil {
			return err
		}

		surfText := `{"type":"message","role":"user","content":"DISABLED_SOURCE_SECRET"}`
		return tx.UpsertSourceRecord(store.SourceRecord{
			SourceObservationID: obs2ID, SourceReceiptID: src2ID,
			SourceInstanceID: "inst-disabled", SourceRevision: strings.Repeat("c", 64),
			SourceRecordIdentity: "rec-disabled", SourceSessionRef: "sess-disabled",
			SourceKind: "codex_session_jsonl", ObservationRole: "user_utterance",
			ArchiveMode: "exact", SourceSequence: 1, CasRef: "cas:disabled",
			ProtectedLength: int64(len(surfText)), OriginalLength: int64(len(surfText)),
			EventTimeUS: nowUS, RecordedAtUS: nowUS, RepositoryID: &r2,
			SurfaceText: &surfText, ReceiptJSON: `{}`, ObservationJSON: `{"source_role":"user"}`,
		})
	}); err != nil {
		t.Fatalf("seed disabled repo objects: %v", err)
	}

	// 1. list(selection="all") across all kinds MUST exclude repo2 (disabled) and repo3 (revoked), keeping repo1!
	for _, listKind := range []string{"all", "summaries", "references"} {
		code, resp, _ := env.postJSON(cookie, csrf, "/api/read", map[string]any{
			"kind":  "list",
			"query": map[string]any{"selection": map[string]any{"kind": "all"}, "kind": listKind},
		})
		if code != 200 {
			t.Fatalf("list(all, %s) failed: %d", listKind, code)
		}
		html := resp["html"].(string)
		for _, leaked := range []string{
			"DISABLED_SECRET_TEXT", "DISABLED_SUBJECT", "REVOKED_SECRET_TEXT",
			"DISABLED_PROC_TITLE", "DISABLED_DIGEST_INSIGHT", "DISABLED_PROP_TEXT",
		} {
			if strings.Contains(html, leaked) {
				t.Fatalf("list(all, %s) leaked %q:\n%s", listKind, leaked, html)
			}
		}
		if listKind == "all" && !strings.Contains(html, "ALLOWED_SECRET_TEXT") {
			t.Fatalf("list(all) missing ALLOWED_SECRET_TEXT:\n%s", html)
		}
	}

	// 2. overview(selection="all") MUST exclude repo2 and repo3 across all 4 sections!
	cOv, rOv, _ := env.postJSON(cookie, csrf, "/api/read", map[string]any{
		"kind":  "overview",
		"query": map[string]any{"selection": map[string]any{"kind": "all"}},
	})
	if cOv != 200 {
		t.Fatalf("overview(all) failed: %d", cOv)
	}
	ovHTML := rOv["html"].(string)
	for _, leaked := range []string{
		"DISABLED_SECRET_TEXT", "REVOKED_SECRET_TEXT", "DISABLED_PROC_TITLE",
		"DISABLED_EP_LABEL", "DISABLED_OPEN_LOOP", "DISABLED_DIGEST_INSIGHT", "DISABLED_PROP_TEXT",
	} {
		if strings.Contains(ovHTML, leaked) {
			t.Fatalf("overview(all) leaked %q:\n%s", leaked, ovHTML)
		}
	}

	// 3. detail on EVERY disabled/revoked object kind + source_observation/source_receipt MUST return empty/blocked!
	detailCases := []struct {
		kind, ref, rev, secret string
	}{
		{"atom_revision", atom2ID, atom2Rv, "DISABLED_SECRET_TEXT"},
		{"atom_revision", atom3ID, atom3Rv, "REVOKED_SECRET_TEXT"},
		{"procedure_revision", proc2ID, proc2Rv, "DISABLED_PROC_SUMMARY"},
		{"work_episode", ep2ID, ep2Rv, "DISABLED_EP_GOAL"},
		{"semantic_digest", sdig2ID, sdig2ID, "DISABLED_DIGEST_INSIGHT"},
		{"core_membership", cm2ID, cm2Rv, cm2ID},
		{"revision_proposal_revision", prop2ID, prop2Rv, "DISABLED_PROP_TEXT"},
		{"source_observation", obs2ID, obs2ID, "DISABLED_SOURCE_SECRET"},
		{"source_receipt", src2ID, src2ID, "DISABLED_SOURCE_SECRET"},
	}
	for _, tc := range detailCases {
		c, r, _ := env.postJSON(cookie, csrf, "/api/read", map[string]any{
			"kind": "detail", "reference": tc.ref, "revision": tc.rev,
			"frontier": "0", "surface": "explorer", "object_kind": tc.kind,
		})
		if c != 200 {
			t.Fatalf("detail(%s) status=%d", tc.kind, c)
		}
		if r["selection"] != nil || r["semantic_text"] != nil || r["source_preview"] != nil {
			t.Fatalf("detail(%s) leaked metadata/content for disabled repo: %v", tc.kind, r)
		}
		if strings.Contains(r["html"].(string), tc.secret) {
			t.Fatalf("detail(%s) html leaked %q:\n%s", tc.kind, tc.secret, r["html"].(string))
		}
	}

	// 4. content on disabled/revoked objects & source_text MUST return state="access_denied" and text=nil!
	contentCases := []struct {
		ref, rev, repr, secret string
	}{
		{atom2ID, atom2Rv, "text", "DISABLED_SECRET_TEXT"},
		{atom2ID, atom2Rv, "semantic_json", "DISABLED_SECRET_TEXT"},
		{atom3ID, atom3Rv, "text", "REVOKED_SECRET_TEXT"},
		{proc2ID, proc2Rv, "text", "DISABLED_PROC_SUMMARY"},
		{ep2ID, ep2Rv, "text", "DISABLED_EP_GOAL"},
		{sdig2ID, sdig2ID, "text", "DISABLED_DIGEST_INSIGHT"},
		{obs2ID, obs2ID, "source_text", "DISABLED_SOURCE_SECRET"},
	}
	for _, tc := range contentCases {
		c, r, _ := env.postJSON(cookie, csrf, "/api/read", map[string]any{
			"kind": "content", "reference": tc.ref, "revision": tc.rev,
			"frontier": "0", "representation": tc.repr, "after": nil,
		})
		if c != 200 {
			t.Fatalf("content(%s, %s) status=%d", tc.ref, tc.repr, c)
		}
		if r["state"] != "access_denied" || r["text"] != nil {
			t.Fatalf("content(%s, %s) expected state=access_denied text=nil, got state=%v text=%v",
				tc.ref, tc.repr, r["state"], r["text"])
		}
		if strings.Contains(r["html"].(string), tc.secret) {
			t.Fatalf("content(%s, %s) html leaked %q", tc.ref, tc.repr, tc.secret)
		}
	}

	// 5. Sanity: allowed repo1 atom detail and content remain readable!
	cOkDet, rOkDet, _ := env.postJSON(cookie, csrf, "/api/read", map[string]any{
		"kind": "detail", "reference": atom1ID, "revision": atom1Rv,
		"frontier": "0", "surface": "explorer", "object_kind": "atom_revision",
	})
	if cOkDet != 200 || rOkDet["semantic_text"] != "ALLOWED_SECRET_TEXT" || rOkDet["selection"] == nil {
		t.Fatalf("allowed repo1 detail failed: code=%d resp=%v", cOkDet, rOkDet)
	}
	cOkCon, rOkCon, _ := env.postJSON(cookie, csrf, "/api/read", map[string]any{
		"kind": "content", "reference": atom1ID, "revision": atom1Rv,
		"frontier": "0", "representation": "text", "after": nil,
	})
	if cOkCon != 200 || rOkCon["state"] != "ready" || rOkCon["text"] != "ALLOWED_SECRET_TEXT" {
		t.Fatalf("allowed repo1 content failed: code=%d resp=%v", cOkCon, rOkCon)
	}
}
