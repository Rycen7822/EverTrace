package web

import (
	"context"
	"fmt"
	"path/filepath"
	"strings"
	"testing"

	"evertrace/internal/codec"
	"evertrace/internal/model"
	"evertrace/internal/store"
)

func TestWebUISourceLineageAndInboxAccessControl(t *testing.T) {
	env := newTestEnv(t, nil)
	ctx := context.Background()

	const (
		repoActive   = "repo:01971000-0000-7000-8000-000000000001"
		repoActive2  = "repo:01971000-0000-7000-8000-000000000002"
		repoDisabled = "repo:01971000-0000-7000-8000-000000000003"
		repoRevoked  = "repo:01971000-0000-7000-8000-000000000004"
		repoPurged   = "repo:01971000-0000-7000-8000-000000000005"

		wtActive   = "wt:01971000-0000-7000-8000-000000000001"
		wtActive2  = "wt:01971000-0000-7000-8000-000000000002"
		wtDisabled = "wt:01971000-0000-7000-8000-000000000003"
		wtRevoked  = "wt:01971000-0000-7000-8000-000000000004"
		wtPurged   = "wt:01971000-0000-7000-8000-000000000005"

		taskActive   = "task:01971000-0000-7000-8000-000000000001"
		taskActive2  = "task:01971000-0000-7000-8000-000000000002"
		taskDisabled = "task:01971000-0000-7000-8000-000000000003"
		taskRevoked  = "task:01971000-0000-7000-8000-000000000004"
		taskPurged   = "task:01971000-0000-7000-8000-000000000005"
	)

	seedRepoWithFixture(t, env.store, repoActive, wtActive, taskActive, filepath.Join(env.dir, "active1"), false, false)
	seedRepoWithFixture(t, env.store, repoActive2, wtActive2, taskActive2, filepath.Join(env.dir, "active2"), false, false)
	seedRepoWithFixture(t, env.store, repoDisabled, wtDisabled, taskDisabled, filepath.Join(env.dir, "disabled"), true, false)
	seedRepoWithFixture(t, env.store, repoRevoked, wtRevoked, taskRevoked, filepath.Join(env.dir, "revoked"), false, true)
	seedRepoWithFixture(t, env.store, repoPurged, wtPurged, taskPurged, filepath.Join(env.dir, "purged"), false, false)

	type fixture struct {
		tag, repoID, wtID, taskID            string
		sessID, instID, srcRev, obsID, recID string
		atomID, atomRev1, atomRev2           string
		epID, epRev, digID                   string
		pendPropID, pendPropRev              string
		autoPropID, autoPropRev              string
		blocked                              bool
	}
	fixtures := []fixture{
		{
			tag: "ACTIVE1", repoID: repoActive, wtID: wtActive, taskID: taskActive,
			sessID: "sess-web-act1", instID: "session-rollout:sess-web-act1:live",
			srcRev: strings.Repeat("1", 64), obsID: "obs:" + strings.Repeat("1", 64),
			recID: "src:" + strings.Repeat("1", 64),
			atomID: "atom:01971000-0000-7000-8000-000000000101",
			atomRev1: "01971000-0000-7000-8000-000000000111",
			atomRev2: "01971000-0000-7000-8000-000000000112",
			epID: "ep:01971000-0000-7000-8000-000000000121",
			epRev: "01971000-0000-7000-8000-000000000122",
			digID: "sdig:01971000-0000-7000-8000-000000000123",
			pendPropID: "proposal:01971000-0000-7000-8000-000000000131",
			pendPropRev: "01971000-0000-7000-8000-000000000132",
			autoPropID: "proposal:01971000-0000-7000-8000-000000000141",
			autoPropRev: "01971000-0000-7000-8000-000000000142",
		},
		{
			tag: "ACTIVE2", repoID: repoActive2, wtID: wtActive2, taskID: taskActive2,
			sessID: "sess-web-act2", instID: "session-rollout:sess-web-act2:live",
			srcRev: strings.Repeat("2", 64), obsID: "obs:" + strings.Repeat("2", 64),
			recID: "src:" + strings.Repeat("2", 64),
			atomID: "atom:01971000-0000-7000-8000-000000000201",
			atomRev1: "01971000-0000-7000-8000-000000000211",
			atomRev2: "01971000-0000-7000-8000-000000000212",
			epID: "ep:01971000-0000-7000-8000-000000000221",
			epRev: "01971000-0000-7000-8000-000000000222",
			digID: "sdig:01971000-0000-7000-8000-000000000223",
			pendPropID: "proposal:01971000-0000-7000-8000-000000000231",
			pendPropRev: "01971000-0000-7000-8000-000000000232",
			autoPropID: "proposal:01971000-0000-7000-8000-000000000241",
			autoPropRev: "01971000-0000-7000-8000-000000000242",
		},
		{
			tag: "DISABLED", repoID: repoDisabled, wtID: wtDisabled, taskID: taskDisabled,
			sessID: "sess-web-dis", instID: "session-rollout:sess-web-dis:live",
			srcRev: strings.Repeat("3", 64), obsID: "obs:" + strings.Repeat("3", 64),
			recID: "src:" + strings.Repeat("3", 64),
			atomID: "atom:01971000-0000-7000-8000-000000000301",
			atomRev1: "01971000-0000-7000-8000-000000000311",
			atomRev2: "01971000-0000-7000-8000-000000000312",
			epID: "ep:01971000-0000-7000-8000-000000000321",
			epRev: "01971000-0000-7000-8000-000000000322",
			digID: "sdig:01971000-0000-7000-8000-000000000323",
			pendPropID: "proposal:01971000-0000-7000-8000-000000000331",
			pendPropRev: "01971000-0000-7000-8000-000000000332",
			autoPropID: "proposal:01971000-0000-7000-8000-000000000341",
			autoPropRev: "01971000-0000-7000-8000-000000000342",
			blocked: true,
		},
		{
			tag: "REVOKED", repoID: repoRevoked, wtID: wtRevoked, taskID: taskRevoked,
			sessID: "sess-web-rev", instID: "session-rollout:sess-web-rev:live",
			srcRev: strings.Repeat("4", 64), obsID: "obs:" + strings.Repeat("4", 64),
			recID: "src:" + strings.Repeat("4", 64),
			atomID: "atom:01971000-0000-7000-8000-000000000401",
			atomRev1: "01971000-0000-7000-8000-000000000411",
			atomRev2: "01971000-0000-7000-8000-000000000412",
			epID: "ep:01971000-0000-7000-8000-000000000421",
			epRev: "01971000-0000-7000-8000-000000000422",
			digID: "sdig:01971000-0000-7000-8000-000000000423",
			pendPropID: "proposal:01971000-0000-7000-8000-000000000431",
			pendPropRev: "01971000-0000-7000-8000-000000000432",
			autoPropID: "proposal:01971000-0000-7000-8000-000000000441",
			autoPropRev: "01971000-0000-7000-8000-000000000442",
			blocked: true,
		},
		{
			tag: "PURGED", repoID: repoPurged, wtID: wtPurged, taskID: taskPurged,
			sessID: "sess-web-prg", instID: "session-rollout:sess-web-prg:live",
			srcRev: strings.Repeat("5", 64), obsID: "obs:" + strings.Repeat("5", 64),
			recID: "src:" + strings.Repeat("5", 64),
			atomID: "atom:01971000-0000-7000-8000-000000000501",
			atomRev1: "01971000-0000-7000-8000-000000000511",
			atomRev2: "01971000-0000-7000-8000-000000000512",
			epID: "ep:01971000-0000-7000-8000-000000000521",
			epRev: "01971000-0000-7000-8000-000000000522",
			digID: "sdig:01971000-0000-7000-8000-000000000523",
			pendPropID: "proposal:01971000-0000-7000-8000-000000000531",
			pendPropRev: "01971000-0000-7000-8000-000000000532",
			autoPropID: "proposal:01971000-0000-7000-8000-000000000541",
			autoPropRev: "01971000-0000-7000-8000-000000000542",
			blocked: true,
		},
	}

	nowUS := int64(1_700_000_000_000_000)
	if err := env.store.WithWriteTx(ctx, func(tx *store.Tx) error {
		for i, fx := range fixtures {
			rCopy, wCopy, instCopy := fx.repoID, fx.wtID, fx.instID
			title := "SESSION_TITLE_" + fx.tag
			if err := tx.UpsertSession(store.Session{
				SourceKey: fx.instID, SessionID: fx.sessID, SourceInstanceID: &instCopy,
				Revision: 1, SourcePath: filepath.Join(env.dir, fx.tag+".jsonl"),
				SourceFormat: "codex_session_jsonl", SourceRevision: fx.srcRev,
				SourceFingerprint: fx.srcRev, Title: &title,
				MetadataState: "indexed", BodyState: "imported",
				WorkspaceResolutionKind: "repository", ResolvedRepositoryID: &rCopy,
				ResolvedWorktreeID: &wCopy, FileSize: 512,
				UpdatedAtUS: nowUS + int64(1000-i*100), MetadataJSON: "{}",
			}); err != nil {
				return err
			}
			if err := tx.UpsertSourceWatermark(store.SourceWatermark{
				SourceInstanceID: fx.instID, SourceRevision: fx.srcRev,
				AdmissionSeq: 1, SourceSequence: 5,
			}); err != nil {
				return err
			}
			surfText := fmt.Sprintf(`{"type":"user","message":"ARCHIVE_SECRET_%s"}`, fx.tag)
			if err := tx.UpsertSourceRecord(store.SourceRecord{
				SourceObservationID: fx.obsID, SourceReceiptID: fx.recID,
				SourceInstanceID: fx.instID, SourceRevision: fx.srcRev,
				SourceRecordIdentity: "rec-" + fx.tag, SourceSessionRef: fx.sessID,
				SourceKind: "codex_session_jsonl", ObservationRole: "message",
				ArchiveMode: "exact", SourceSequence: 10, CasRef: "cas:" + fx.tag,
				ProtectedLength: int64(len(surfText)), OriginalLength: int64(len(surfText)),
				EventTimeUS: nowUS, RecordedAtUS: nowUS,
				RepositoryID: &rCopy, WorktreeID: &wCopy, SurfaceText: &surfText,
				ReceiptJSON: `{}`, ObservationJSON: `{"source_role":"user"}`,
			}); err != nil {
				return err
			}

			ep := model.WorkEpisode{
				EpisodeID: model.WorkEpisodeID(fx.epID), RevisionID: model.RevisionID(fx.epRev),
				TaskID: model.TaskID(fx.taskID), WorkstreamID: "ws:01971000-0000-7000-8000-000000000999",
				LifecycleStatus: model.EpisodeClosed, BoundaryStatus: model.BoundaryConfirmed,
				SourceWatermark: 5,
				PhaseContract: model.PhaseContract{
					PhaseKind: model.PhaseImplement, PhaseLabel: "EP_PHASE_" + fx.tag,
					LocalGoal: "EP_GOAL_" + fx.tag,
				},
				SourceObservationRefs: codec.NonNilSlice[model.SourceObservationID]{model.SourceObservationID(fx.obsID)},
			}
			rawEp, err := codec.MarshalCanonical(ep)
			if err != nil {
				return err
			}
			if err := tx.UpsertWorkEpisode(store.WorkEpisode{
				RevisionID: fx.epRev, EpisodeID: fx.epID, IsCurrent: true,
				TaskID: fx.taskID, WorkstreamID: ep.WorkstreamID.String(),
				RepositoryID: &rCopy, WorktreeID: &wCopy,
				LifecycleStatus: "closed", BoundaryStatus: "confirmed",
				SourceWatermark: 5, SemanticWatermark: 5,
				OccurredAtUS: nowUS, IngestedAtUS: nowUS, PayloadJSON: string(rawEp),
			}, fx.sessID); err != nil {
				return err
			}
			epIDObj, epRevObj := model.WorkEpisodeID(fx.epID), model.RevisionID(fx.epRev)
			ki := "DIGEST_INSIGHT_" + fx.tag
			dig := model.SemanticDigest{
				SemanticDigestID: model.SemanticDigestID(fx.digID),
				EpisodeID: &epIDObj, EpisodeRevisionID: &epRevObj,
				Status: model.DigestStatusLLMEnriched, Trigger: model.DigestTriggerEpisodeFinal,
				FromWatermark: 1, ToWatermark: 5, CreatedAtUS: nowUS,
				SelectedDirectRefs: codec.NonNilSlice[string]{fx.obsID},
				Application:        model.SemanticDigestApplication{Completeness: model.CompletenessComplete, KeyInsight: &ki},
			}
			rawDig, err := codec.MarshalCanonical(dig)
			if err != nil {
				return err
			}
			epIDCopy := fx.epID
			if err := tx.UpsertSemanticDigest(store.SemanticDigest{
				SemanticDigestID: fx.digID, EpisodeID: &epIDCopy,
				Status: "llm_enriched", TriggerKind: "episode_finalization",
				FromWatermark: 1, ToWatermark: 5, RepositoryID: &rCopy, WorktreeID: &wCopy,
				CreatedAtUS: nowUS, OccurredAtUS: nowUS, IngestedAtUS: nowUS, PayloadJSON: string(rawDig),
			}); err != nil {
				return err
			}

			// Two atom revisions + source observation link.
			sc := model.RepositoryScope(model.RepositoryID(fx.repoID))
			for rIdx, revID := range []string{fx.atomRev1, fx.atomRev2} {
				a := sampleAtom(fx.atomID, revID, "ATOM_SUB_"+fx.tag, "ATOM_TEXT_"+fx.tag, sc)
				a.SourceObservationRefs = codec.NonNilSlice[model.SourceObservationID]{model.SourceObservationID(fx.obsID)}
				a.EvidenceRefs = codec.NonNilSlice[string]{}
				rawA, err := codec.MarshalCanonical(a)
				if err != nil {
					return err
				}
				if err := tx.UpsertAtom(store.Atom{
					RevisionID: revID, AtomID: fx.atomID, IsCurrent: rIdx == 1,
					Kind: "fact", ScopeKind: "repository", RepositoryID: &rCopy, WorktreeID: &wCopy,
					LifecycleStatus: "active", EpistemicStatus: "confirmed", Authority: "user_explicit",
					Subject: a.Value.Subject, Predicate: a.Value.Predicate, Text: a.Value.Text,
					CreatedAtUS: nowUS + int64(rIdx), OccurredAtUS: nowUS + int64(rIdx),
					IngestedAtUS: nowUS + int64(rIdx), UpdatedSeq: int64(10 + i*10 + rIdx),
					PayloadJSON: string(rawA),
				}); err != nil {
					return err
				}
			}

			// Pending proposal & automatic-accepted proposal.
			pendDraft := model.AtomDraft{
				Kind: model.AtomKindFact, Scope: sc, EpistemicStatus: model.EpistemicUnverified,
				ApplicabilityExpr: model.ApplicabilityAlways(),
				ValidityInterval: model.ValidityInterval{ValidFromUS: nowUS},
				Provenance:       codec.NonNilSlice[model.AtomProvenance]{model.ProvenanceAgentClaimed},
				Value: model.AtomValue{
					Subject: "INBOX_PEND_" + fx.tag, Predicate: "is", Text: "PEND_BODY_" + fx.tag,
					Qualifiers:           codec.NonNilSlice[model.SemanticQualifier]{},
					CriticalRevisionRefs: codec.NonNilSlice[model.RevisionID]{},
				},
				SourceObservationRefs:   codec.NonNilSlice[model.SourceObservationID]{model.SourceObservationID(fx.obsID)},
				EvidenceRefs:            codec.NonNilSlice[string]{fx.obsID},
				SupersedesRevisionRefs:  codec.NonNilSlice[model.RevisionID]{},
				SupportsRevisionRefs:    codec.NonNilSlice[model.RevisionID]{},
				ContradictsRevisionRefs: codec.NonNilSlice[model.RevisionID]{},
			}
			pendProp := model.RevisionProposal{
				ProposalID: model.RevisionProposalID(fx.pendPropID),
				ProposalRevisionID: model.RevisionID(fx.pendPropRev),
				TargetKind: model.ProposalTargetAtom, Operation: model.ProposalOpCreate,
				Status: model.ProposalStatusPending, Eligibility: model.EligibilityManualRequired,
				CreatedBy: model.ProposalCreatedByAgent, CreatedAtUS: nowUS,
				EvidenceRefs: codec.NonNilSlice[string]{fx.obsID},
				SourceCohortRefs: codec.NonNilSlice[string]{fx.obsID},
				Payload: model.ProposalPayload{
					Kind: model.ProposalTargetAtom,
					Atom: &model.AtomProposalPayload{Operation: model.ProposalOpCreate, Draft: &pendDraft},
				},
			}
			rawPend, err := codec.MarshalCanonical(pendProp)
			if err != nil {
				return err
			}
			scKind := "repository"
			if err := tx.UpsertProposal(store.Proposal{
				ProposalRevisionID: fx.pendPropRev, ProposalID: fx.pendPropID, IsCurrent: true,
				TargetKind: "atom", Operation: "create", Status: "pending", CreatedBy: "agent",
				ScopeKind: &scKind, RepositoryID: &rCopy, WorktreeID: &wCopy,
				CreatedAtUS: nowUS, OccurredAtUS: nowUS, IngestedAtUS: nowUS, PayloadJSON: string(rawPend),
			}); err != nil {
				return err
			}

			autoDraft := model.AtomDraft{
				Kind: model.AtomKindFact, Scope: sc, EpistemicStatus: model.EpistemicSupported,
				ApplicabilityExpr: model.ApplicabilityAlways(),
				ValidityInterval: model.ValidityInterval{ValidFromUS: nowUS},
				Provenance:       codec.NonNilSlice[model.AtomProvenance]{model.ProvenanceObservedHost},
				Value: model.AtomValue{
					Subject: "INBOX_AUTO_" + fx.tag, Predicate: "is", Text: "AUTO_BODY_" + fx.tag,
					Qualifiers:           codec.NonNilSlice[model.SemanticQualifier]{},
					CriticalRevisionRefs: codec.NonNilSlice[model.RevisionID]{},
				},
				SourceObservationRefs:   codec.NonNilSlice[model.SourceObservationID]{model.SourceObservationID(fx.obsID)},
				EvidenceRefs:            codec.NonNilSlice[string]{fx.obsID},
				SupersedesRevisionRefs:  codec.NonNilSlice[model.RevisionID]{},
				SupportsRevisionRefs:    codec.NonNilSlice[model.RevisionID]{},
				ContradictsRevisionRefs: codec.NonNilSlice[model.RevisionID]{},
			}
			autoProp := model.RevisionProposal{
				ProposalID: model.RevisionProposalID(fx.autoPropID),
				ProposalRevisionID: model.RevisionID(fx.autoPropRev),
				TargetKind: model.ProposalTargetAtom, Operation: model.ProposalOpCreate,
				Status: model.ProposalStatusAccepted, Eligibility: model.EligibilityAutoEligibleFull,
				CreatedBy: model.ProposalCreatedBySystem, CreatedAtUS: nowUS,
				EvidenceRefs: codec.NonNilSlice[string]{fx.obsID},
				SourceCohortRefs: codec.NonNilSlice[string]{fx.obsID},
				Payload: model.ProposalPayload{
					Kind: model.ProposalTargetAtom,
					Atom: &model.AtomProposalPayload{Operation: model.ProposalOpCreate, Draft: &autoDraft},
				},
			}
			rawAuto, err := codec.MarshalCanonical(autoProp)
			if err != nil {
				return err
			}
			authBasis := "deep_dream_descriptive"
			if err := tx.UpsertProposal(store.Proposal{
				ProposalRevisionID: fx.autoPropRev, ProposalID: fx.autoPropID, IsCurrent: true,
				TargetKind: "atom", Operation: "create", Status: "accepted", CreatedBy: "deep_dream",
				AcceptanceAuthority: &authBasis, ScopeKind: &scKind,
				RepositoryID: &rCopy, WorktreeID: &wCopy,
				CreatedAtUS: nowUS, OccurredAtUS: nowUS, IngestedAtUS: nowUS, PayloadJSON: string(rawAuto),
			}); err != nil {
				return err
			}
		}

		// Link ACTIVE1 atom -> DISABLED atom via relation to ensure handleReadSources filters denied targets!
		if err := tx.UpsertRelation(store.Relation{
			RelationKind: "supports", SourceID: fixtures[0].atomRev2,
			TargetID: fixtures[2].atomRev2, UpdatedSeq: 99,
		}); err != nil {
			return err
		}

		// Mark repoPurged in scope_purges.
		stmt, _, err := tx.Conn().Prepare(`
			INSERT INTO scope_purges (
				repository_id, repository_revision, stage, confirmation_frontier,
				deletion_generation, next_ordinal, purge_job_id, recorded_at_us, updated_seq, payload_json
			) VALUES (?, 1, 'purged', 1, 1, 0, 'job:purge-web-1', 1000, 100, '{}')
		`)
		if err != nil {
			return err
		}
		defer stmt.Close()
		stmt.BindText(1, repoPurged)
		if err := stmt.Exec(); err != nil {
			return err
		}
		return nil
	}); err != nil {
		t.Fatalf("seed web access fixtures: %v", err)
	}

	cookie, csrf := env.login()
	act1, act2 := fixtures[0], fixtures[1]

	// 1. kind="revisions": active succeeds; disabled/revoked/purged return access_denied with zero IDs/count.
	revsOK := mustPostOK(t, env, cookie, csrf, "/api/read", map[string]any{
		"kind": "revisions", "reference": act1.atomID, "revision": act1.atomRev2, "frontier": "0",
	})
	if revsOK["state"] != "ready" || revsOK["matching_count"] != "2" ||
		!strings.Contains(revsOK["html"].(string), act1.atomRev2) {
		t.Fatalf("active revisions failed: %+v", revsOK)
	}
	for _, fx := range fixtures[2:] {
		r := mustPostOK(t, env, cookie, csrf, "/api/read", map[string]any{
			"kind": "revisions", "reference": fx.atomID, "revision": fx.atomRev2, "frontier": "0",
		})
		if r["state"] != "access_denied" || r["matching_count"] != nil || r["next_cursor"] != nil {
			t.Fatalf("%s revisions leaked state/count: %+v", fx.tag, r)
		}
		h := r["html"].(string)
		if strings.Contains(h, fx.atomRev1) || strings.Contains(h, fx.atomRev2) {
			t.Fatalf("%s revisions HTML leaked revision IDs:\n%s", fx.tag, h)
		}
		// Cross-reference spoof: reference=blocked atom, revision=active atom.
		spoof := mustPostOK(t, env, cookie, csrf, "/api/read", map[string]any{
			"kind": "revisions", "reference": fx.atomID, "revision": act1.atomRev2, "frontier": "0",
		})
		if spoof["state"] != "access_denied" || strings.Contains(spoof["html"].(string), fx.atomRev1) {
			t.Fatalf("%s revisions cross-ref spoof bypassed gating: %+v", fx.tag, spoof)
		}
	}

	// 2. kind="sources": active filters out disabled relation target; blocked roots return access_denied.
	srcsOK := mustPostOK(t, env, cookie, csrf, "/api/read", map[string]any{
		"kind": "sources", "reference": act1.atomID, "revision": act1.atomRev2, "frontier": "0",
	})
	if srcsOK["status"] != "ready" || srcsOK["matching_count"] != "1" {
		t.Fatalf("active sources mismatch (should exclude denied target): %+v", srcsOK)
	}
	if strings.Contains(srcsOK["html"].(string), fixtures[2].atomRev2) {
		t.Fatalf("active sources leaked disabled linked target:\n%s", srcsOK["html"].(string))
	}
	for _, fx := range fixtures[2:] {
		r := mustPostOK(t, env, cookie, csrf, "/api/read", map[string]any{
			"kind": "sources", "reference": fx.atomID, "revision": fx.atomRev2, "frontier": "0",
		})
		if r["status"] != "access_denied" || r["matching_count"] != nil || r["next_cursor"] != nil {
			t.Fatalf("%s sources leaked status/count: %+v", fx.tag, r)
		}
		if strings.Contains(r["html"].(string), fx.obsID) {
			t.Fatalf("%s sources HTML leaked observation ID:\n%s", fx.tag, r["html"].(string))
		}
	}

	// 3. kind="source_catalog": all, selection=repository(blocked), and exact source_instance_id bypass check.
	catAll := mustPostOK(t, env, cookie, csrf, "/api/read", map[string]any{
		"kind": "source_catalog", "query": map[string]any{"selection": map[string]any{"kind": "all"}},
	})
	if catAll["count"] != float64(2) || catAll["matching_count"] != "2" {
		t.Fatalf("source_catalog(all) expected 2 active sessions, got count=%v matching=%v",
			catAll["count"], catAll["matching_count"])
	}
	catAllHTML := catAll["html"].(string)
	for _, fx := range fixtures[2:] {
		if strings.Contains(catAllHTML, fx.instID) || strings.Contains(catAllHTML, "SESSION_TITLE_"+fx.tag) {
			t.Fatalf("source_catalog(all) leaked %s session:\n%s", fx.tag, catAllHTML)
		}
		// Selection=repository(blocked) must return empty & non-ready state.
		catRepo := mustPostOK(t, env, cookie, csrf, "/api/read", map[string]any{
			"kind": "source_catalog",
			"query": map[string]any{
				"selection":          map[string]any{"kind": "repository", "repository_id": fx.repoID},
				"source_instance_id": fx.instID,
			},
		})
		if catRepo["count"] != float64(0) || catRepo["state"] == "ready" || catRepo["matching_count"] != nil {
			t.Fatalf("source_catalog(repo=%s) leaked: count=%v state=%v matching=%v",
				fx.tag, catRepo["count"], catRepo["state"], catRepo["matching_count"])
		}
		if strings.Contains(catRepo["detail_html"].(string), "EP_GOAL_"+fx.tag) ||
			strings.Contains(catRepo["detail_html"].(string), "DIGEST_INSIGHT_"+fx.tag) {
			t.Fatalf("source_catalog(repo=%s) leaked detail_html:\n%s", fx.tag, catRepo["detail_html"].(string))
		}
		// Exact lookup under selection=all for blocked source_instance_id must NOT render detail_html!
		catExact := mustPostOK(t, env, cookie, csrf, "/api/read", map[string]any{
			"kind": "source_catalog",
			"query": map[string]any{
				"selection":          map[string]any{"kind": "all"},
				"source_instance_id": fx.instID,
			},
		})
		dh := catExact["detail_html"].(string)
		if strings.Contains(dh, fx.instID) || strings.Contains(dh, "EP_GOAL_"+fx.tag) ||
			strings.Contains(dh, "DIGEST_INSIGHT_"+fx.tag) {
			t.Fatalf("source_catalog exact lookup leaked %s detail_html:\n%s", fx.tag, dh)
		}
	}
	// Exact lookup on ACTIVE2 while selection=repository(ACTIVE1) MUST NOT bypass active selection!
	catCrossRepo := mustPostOK(t, env, cookie, csrf, "/api/read", map[string]any{
		"kind": "source_catalog",
		"query": map[string]any{
			"selection":          map[string]any{"kind": "repository", "repository_id": act1.repoID},
			"source_instance_id": act2.instID,
		},
	})
	if strings.Contains(catCrossRepo["detail_html"].(string), "EP_GOAL_ACTIVE2") ||
		strings.Contains(catCrossRepo["detail_html"].(string), act2.instID) {
		t.Fatalf("source_catalog exact lookup bypassed active repo selection:\n%s",
			catCrossRepo["detail_html"].(string))
	}

	// 4. kind="source_archive": both revisions & records blocked on disabled/revoked/purged repos.
	for _, fx := range fixtures[2:] {
		arRev := mustPostOK(t, env, cookie, csrf, "/api/read", map[string]any{
			"kind":  "source_archive",
			"query": map[string]any{"kind": "revisions", "source_instance_id": fx.instID},
		})
		if arRev["state"] != "access_denied" || arRev["matching_count"] != nil ||
			strings.Contains(arRev["html"].(string), fx.srcRev) {
			t.Fatalf("source_archive(revisions, %s) leaked: %+v", fx.tag, arRev)
		}
		arRec := mustPostOK(t, env, cookie, csrf, "/api/read", map[string]any{
			"kind": "source_archive",
			"query": map[string]any{
				"kind": "records", "source_instance_id": fx.instID, "source_revision": fx.srcRev,
			},
		})
		if arRec["state"] != "access_denied" || arRec["matching_count"] != nil ||
			strings.Contains(arRec["html"].(string), "ARCHIVE_SECRET_"+fx.tag) {
			t.Fatalf("source_archive(records, %s) leaked: %+v", fx.tag, arRec)
		}
	}

	// 5. kind="session_episodes": blocked on disabled/revoked/purged repos; active succeeds.
	epOK := mustPostOK(t, env, cookie, csrf, "/api/read", map[string]any{
		"kind": "session_episodes", "session_id": act1.sessID, "source_instance_id": act1.instID,
	})
	if epOK["state"] != "ready" || epOK["count"] != float64(1) ||
		!strings.Contains(epOK["html"].(string), "DIGEST_INSIGHT_ACTIVE1") {
		t.Fatalf("active session_episodes failed: %+v", epOK)
	}
	for _, fx := range fixtures[2:] {
		epDeny := mustPostOK(t, env, cookie, csrf, "/api/read", map[string]any{
			"kind": "session_episodes", "session_id": fx.sessID, "source_instance_id": fx.instID,
		})
		if epDeny["state"] != "access_denied" || epDeny["count"] != float64(0) ||
			epDeny["matching_count"] != nil || epDeny["pending_uncut_count"] != float64(0) {
			t.Fatalf("session_episodes(%s) leaked metadata: %+v", fx.tag, epDeny)
		}
		h := epDeny["html"].(string)
		if strings.Contains(h, "EP_GOAL_"+fx.tag) || strings.Contains(h, "DIGEST_INSIGHT_"+fx.tag) {
			t.Fatalf("session_episodes(%s) leaked HTML:\n%s", fx.tag, h)
		}
	}

	// 6. kind="inbox": BOTH view="pending" and view="automatic" hide disabled, revoked, and purged repos!
	inPend := mustPostOK(t, env, cookie, csrf, "/api/read", map[string]any{"kind": "inbox", "view": "pending"})
	if inPend["count"] != float64(2) {
		t.Fatalf("inbox pending expected 2 active items, got %v", inPend["count"])
	}
	inPendHTML := inPend["html"].(string)
	if !strings.Contains(inPendHTML, "INBOX_PEND_ACTIVE1") || !strings.Contains(inPendHTML, "INBOX_PEND_ACTIVE2") {
		t.Fatalf("inbox pending missing active proposals:\n%s", inPendHTML)
	}
	for _, fx := range fixtures[2:] {
		for _, secret := range []string{"INBOX_PEND_" + fx.tag, "PEND_BODY_" + fx.tag, fx.pendPropID, fx.pendPropRev} {
			if strings.Contains(inPendHTML, secret) {
				t.Fatalf("inbox pending leaked %s (%q):\n%s", fx.tag, secret, inPendHTML)
			}
		}
	}

	inAuto := mustPostOK(t, env, cookie, csrf, "/api/read", map[string]any{"kind": "inbox", "view": "automatic"})
	if inAuto["count"] != float64(2) {
		t.Fatalf("inbox automatic expected 2 active items, got %v", inAuto["count"])
	}
	inAutoHTML := inAuto["html"].(string)
	if !strings.Contains(inAutoHTML, "INBOX_AUTO_ACTIVE1") || !strings.Contains(inAutoHTML, "INBOX_AUTO_ACTIVE2") {
		t.Fatalf("inbox automatic missing active proposals:\n%s", inAutoHTML)
	}
	for _, fx := range fixtures[2:] {
		for _, secret := range []string{"INBOX_AUTO_" + fx.tag, "AUTO_BODY_" + fx.tag, fx.autoPropID, fx.autoPropRev} {
			if strings.Contains(inAutoHTML, secret) {
				t.Fatalf("inbox automatic leaked %s (%q):\n%s", fx.tag, secret, inAutoHTML)
			}
		}
	}
}
