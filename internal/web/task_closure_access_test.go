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

func TestWebUITaskClosureAccessControlAcrossAllEndpoints(t *testing.T) {
	env := newTestEnv(t, nil)
	ctx := context.Background()
	nowUS := int64(1_700_000_000_000_000)

	const (
		repoActive   = "repo:01982000-0000-7000-8000-000000000001"
		repoDisabled = "repo:01982000-0000-7000-8000-000000000002"
		repoRevoked  = "repo:01982000-0000-7000-8000-000000000003"
		repoPurged   = "repo:01982000-0000-7000-8000-000000000004"

		wtActive   = "wt:01982000-0000-7000-8000-000000000001"
		wtDisabled = "wt:01982000-0000-7000-8000-000000000002"
		wtRevoked  = "wt:01982000-0000-7000-8000-000000000003"
		wtPurged   = "wt:01982000-0000-7000-8000-000000000004"
	)

	seedRepoWithFixture(t, env.store, repoActive, wtActive, "task:01982000-0000-7000-8000-000000000091",
		filepath.Join(env.dir, "act"), false, false)
	seedRepoWithFixture(t, env.store, repoDisabled, wtDisabled, "task:01982000-0000-7000-8000-000000000092",
		filepath.Join(env.dir, "dis"), true, false)
	seedRepoWithFixture(t, env.store, repoRevoked, wtRevoked, "task:01982000-0000-7000-8000-000000000093",
		filepath.Join(env.dir, "rev"), false, true)
	seedRepoWithFixture(t, env.store, repoPurged, wtPurged, "task:01982000-0000-7000-8000-000000000094",
		filepath.Join(env.dir, "prg"), false, false)

	type taskFixture struct {
		tag                      string
		taskID                   string
		atomID, atomRev1, atomR2 string
		digID                    string
		pendID, pendRev          string
		autoID, autoRev          string
		obsID                    string
		blocked                  bool
	}
	fixtures := []taskFixture{
		{
			tag: "ACT_WS", taskID: "task:01982000-0000-7000-8000-000000000101",
			atomID:   "atom:01982000-0000-7000-8000-000000000201",
			atomRev1: "01982000-0000-7000-8000-000000000301",
			atomR2:   "01982000-0000-7000-8000-000000000401",
			digID:    "sdig:01982000-0000-7000-8000-000000000501",
			pendID:   "proposal:01982000-0000-7000-8000-000000000601",
			pendRev:  "01982000-0000-7000-8000-000000000701",
			autoID:   "proposal:01982000-0000-7000-8000-000000000801",
			autoRev:  "01982000-0000-7000-8000-000000000901",
			obsID:    "obs:" + strings.Repeat("a", 64),
		},
		{
			tag: "REV_WORKSTREAM", taskID: "task:01982000-0000-7000-8000-000000000102",
			atomID:   "atom:01982000-0000-7000-8000-000000000202",
			atomRev1: "01982000-0000-7000-8000-000000000302",
			atomR2:   "01982000-0000-7000-8000-000000000402",
			digID:    "sdig:01982000-0000-7000-8000-000000000502",
			pendID:   "proposal:01982000-0000-7000-8000-000000000602",
			pendRev:  "01982000-0000-7000-8000-000000000702",
			autoID:   "proposal:01982000-0000-7000-8000-000000000802",
			autoRev:  "01982000-0000-7000-8000-000000000902",
			obsID:    "obs:" + strings.Repeat("b", 64),
			blocked:  true,
		},
		{
			tag: "DIS_EPISODE", taskID: "task:01982000-0000-7000-8000-000000000103",
			atomID:   "atom:01982000-0000-7000-8000-000000000203",
			atomRev1: "01982000-0000-7000-8000-000000000303",
			atomR2:   "01982000-0000-7000-8000-000000000403",
			digID:    "sdig:01982000-0000-7000-8000-000000000503",
			pendID:   "proposal:01982000-0000-7000-8000-000000000603",
			pendRev:  "01982000-0000-7000-8000-000000000703",
			autoID:   "proposal:01982000-0000-7000-8000-000000000803",
			autoRev:  "01982000-0000-7000-8000-000000000903",
			obsID:    "obs:" + strings.Repeat("c", 64),
			blocked:  true,
		},
		{
			tag: "REV_ATTEMPT_WT", taskID: "task:01982000-0000-7000-8000-000000000104",
			atomID:   "atom:01982000-0000-7000-8000-000000000204",
			atomRev1: "01982000-0000-7000-8000-000000000304",
			atomR2:   "01982000-0000-7000-8000-000000000404",
			digID:    "sdig:01982000-0000-7000-8000-000000000504",
			pendID:   "proposal:01982000-0000-7000-8000-000000000604",
			pendRev:  "01982000-0000-7000-8000-000000000704",
			autoID:   "proposal:01982000-0000-7000-8000-000000000804",
			autoRev:  "01982000-0000-7000-8000-000000000904",
			obsID:    "obs:" + strings.Repeat("d", 64),
			blocked:  true,
		},
		{
			tag: "DIS_BINDING_WT", taskID: "task:01982000-0000-7000-8000-000000000105",
			atomID:   "atom:01982000-0000-7000-8000-000000000205",
			atomRev1: "01982000-0000-7000-8000-000000000305",
			atomR2:   "01982000-0000-7000-8000-000000000405",
			digID:    "sdig:01982000-0000-7000-8000-000000000505",
			pendID:   "proposal:01982000-0000-7000-8000-000000000605",
			pendRev:  "01982000-0000-7000-8000-000000000705",
			autoID:   "proposal:01982000-0000-7000-8000-000000000805",
			autoRev:  "01982000-0000-7000-8000-000000000905",
			obsID:    "obs:" + strings.Repeat("e", 64),
			blocked:  true,
		},
		{
			tag: "PRG_SCOPE_MEMBERSHIP", taskID: "task:01982000-0000-7000-8000-000000000106",
			atomID:   "atom:01982000-0000-7000-8000-000000000206",
			atomRev1: "01982000-0000-7000-8000-000000000306",
			atomR2:   "01982000-0000-7000-8000-000000000406",
			digID:    "sdig:01982000-0000-7000-8000-000000000506",
			pendID:   "proposal:01982000-0000-7000-8000-000000000606",
			pendRev:  "01982000-0000-7000-8000-000000000706",
			autoID:   "proposal:01982000-0000-7000-8000-000000000806",
			autoRev:  "01982000-0000-7000-8000-000000000906",
			obsID:    "obs:" + strings.Repeat("f", 64),
			blocked:  true,
		},
	}

	if err := env.store.WithWriteTx(ctx, func(tx *store.Tx) error {
		// Mark repoPurged in scope_purges.
		stmt, _, err := tx.Conn().Prepare(`
			INSERT INTO scope_purges (
				repository_id, repository_revision, stage, confirmation_frontier,
				deletion_generation, next_ordinal, purge_job_id, recorded_at_us, updated_seq, payload_json
			) VALUES (?, 1, 'purged', 1, 1, 0, 'job:web-tc-purge', ?, 10, '{}')
		`)
		if err != nil {
			return err
		}
		stmt.BindText(1, repoPurged)
		stmt.BindInt64(2, nowUS)
		if err := stmt.Exec(); err != nil {
			stmt.Close()
			return err
		}
		stmt.Close()

		for i, fx := range fixtures {
			taskPayload := `{}`
			if fx.tag == "PRG_SCOPE_MEMBERSHIP" {
				taskPayload = fmt.Sprintf(`{"scope_memberships":[{"worktree_instance_ids":[%q]}]}`, wtPurged)
			}
			if err := tx.UpsertTask(store.Task{
				RevisionID: newUUIDv7String(), TaskID: fx.taskID, IsCurrent: true,
				Lifecycle: "active", CanonicalGoal: "goal-" + fx.tag,
				CreatedAtUS: nowUS, OccurredAtUS: nowUS, IngestedAtUS: nowUS,
				PayloadJSON: taskPayload,
			}); err != nil {
				return err
			}

			rAct, rRev, rDis := repoActive, repoRevoked, repoDisabled
			wRev, wDis := wtRevoked, wtDisabled
			tCopy := fx.taskID
			switch fx.tag {
			case "ACT_WS":
				if err := tx.UpsertWorkstream(store.Workstream{
					RevisionID: newUUIDv7String(), WorkstreamID: "ws:01982000-0000-7000-8000-000000000001",
					IsCurrent: true, TaskID: fx.taskID, RepositoryID: &rAct, Status: "active", PayloadJSON: `{}`,
				}); err != nil {
					return err
				}
			case "REV_WORKSTREAM":
				if err := tx.UpsertWorkstream(store.Workstream{
					RevisionID: newUUIDv7String(), WorkstreamID: "ws:01982000-0000-7000-8000-000000000002",
					IsCurrent: true, TaskID: fx.taskID, RepositoryID: &rRev, Status: "active", PayloadJSON: `{}`,
				}); err != nil {
					return err
				}
			case "DIS_EPISODE":
				if err := tx.UpsertWorkEpisode(store.WorkEpisode{
					RevisionID: newUUIDv7String(), EpisodeID: "ep:01982000-0000-7000-8000-000000000003",
					IsCurrent: true, TaskID: fx.taskID, WorkstreamID: "ws:01982000-0000-7000-8000-000000000003",
					RepositoryID: &rDis, LifecycleStatus: "open", BoundaryStatus: "open",
					SourceWatermark: 5, SemanticWatermark: 5, HasOpenLoops: true, OpenLoopCount: 2,
					Actionable: true, OccurredAtUS: nowUS, IngestedAtUS: nowUS, PayloadJSON: `{}`,
				}, "sess-dis-ep"); err != nil {
					return err
				}
			case "REV_ATTEMPT_WT":
				if err := tx.UpsertWorkAttempt(store.WorkAttempt{
					RevisionID: newUUIDv7String(), AttemptID: "att:01982000-0000-7000-8000-000000000004",
					IsCurrent: true, TaskID: fx.taskID, WorkstreamID: "ws:01982000-0000-7000-8000-000000000004",
					WorktreeID: &wRev, LifecycleStatus: "failed", Actionable: true, PayloadJSON: `{}`,
				}); err != nil {
					return err
				}
			case "DIS_BINDING_WT":
				if err := tx.UpsertWorkBinding(store.WorkBinding{
					RecordID: "wb:web-tc-5", RecordKind: "work_binding", ObjectID: "wbobj:web-tc-5",
					RevisionID: newUUIDv7String(), Generation: 1, IsCurrent: true,
					PrimaryTaskID: &tCopy, WorktreeID: &wDis, ResolutionState: "resolved",
					RecordedAtUS: nowUS, PayloadJSON: `{}`,
				}); err != nil {
					return err
				}
			}

			// Seed task-scoped source observation (repository_id=NULL, worktree_id=NULL, task_id=T).
			surf := fmt.Sprintf(`{"type":"user","message":"OBS_SECRET_%s"}`, fx.tag)
			if err := tx.UpsertSourceRecord(store.SourceRecord{
				SourceObservationID: fx.obsID, SourceReceiptID: "src:" + fx.obsID[4:],
				SourceInstanceID:     "session-rollout:tc-" + fx.tag + ":live",
				SourceRevision:       strings.Repeat(fmt.Sprintf("%d", i+1), 64),
				SourceRecordIdentity: "rec-" + fx.tag, SourceSessionRef: "sess-tc-" + fx.tag,
				SourceKind: "codex_session_jsonl", ObservationRole: "message",
				ArchiveMode: "exact", SourceSequence: 1, CasRef: "cas:" + fx.tag,
				ProtectedLength: int64(len(surf)), OriginalLength: int64(len(surf)),
				EventTimeUS: nowUS, RecordedAtUS: nowUS, TaskID: &tCopy, SurfaceText: &surf,
				ReceiptJSON: `{}`, ObservationJSON: `{"source_role":"user"}`,
			}); err != nil {
				return err
			}

			// Task-scoped atom (2 revisions, repository_id=NULL, worktree_id=NULL, task_id=T).
			sc := model.TaskScope(model.TaskID(fx.taskID))
			for rIdx, revID := range []string{fx.atomRev1, fx.atomR2} {
				a := sampleAtom(fx.atomID, revID, "TATOM_SUB_"+fx.tag, "TATOM_BODY_"+fx.tag, sc)
				a.SourceObservationRefs = codec.NonNilSlice[model.SourceObservationID]{
					model.SourceObservationID(fx.obsID),
				}
				a.EvidenceRefs = codec.NonNilSlice[string]{}
				rawA, err := codec.MarshalCanonical(a)
				if err != nil {
					return err
				}
				if err := tx.UpsertAtom(store.Atom{
					RevisionID: revID, AtomID: fx.atomID, IsCurrent: rIdx == 1,
					Kind: "fact", ScopeKind: "task", TaskID: &tCopy,
					LifecycleStatus: "active", EpistemicStatus: "confirmed", Authority: "user_explicit",
					Subject: a.Value.Subject, Predicate: a.Value.Predicate, Text: a.Value.Text,
					CreatedAtUS: nowUS + int64(rIdx), OccurredAtUS: nowUS + int64(rIdx),
					IngestedAtUS: nowUS + int64(rIdx), UpdatedSeq: int64(20 + i*10 + rIdx),
					PayloadJSON: string(rawA),
				}); err != nil {
					return err
				}
			}

			// Task-scoped semantic digest (repository_id=NULL, worktree_id=NULL, task_id=T).
			ki := "TDIGEST_SECRET_" + fx.tag
			dig := model.SemanticDigest{
				SemanticDigestID: model.SemanticDigestID(fx.digID),
				Status:           model.DigestStatusLLMEnriched, Trigger: model.DigestTriggerEpisodeFinal,
				FromWatermark: 1, ToWatermark: 5, CreatedAtUS: nowUS,
				SelectedDirectRefs: codec.NonNilSlice[string]{fx.obsID},
				Application:        model.SemanticDigestApplication{Completeness: model.CompletenessComplete, KeyInsight: &ki},
			}
			rawDig, err := codec.MarshalCanonical(dig)
			if err != nil {
				return err
			}
			if err := tx.UpsertSemanticDigest(store.SemanticDigest{
				SemanticDigestID: fx.digID, Status: "llm_enriched", TriggerKind: "episode_finalization",
				FromWatermark: 1, ToWatermark: 5, TaskID: &tCopy,
				CreatedAtUS: nowUS, OccurredAtUS: nowUS, IngestedAtUS: nowUS, PayloadJSON: string(rawDig),
			}); err != nil {
				return err
			}

			// Task-scoped pending proposal & automatic-accepted proposal.
			pendDraft := model.AtomDraft{
				Kind: model.AtomKindFact, Scope: sc, EpistemicStatus: model.EpistemicUnverified,
				ApplicabilityExpr: model.ApplicabilityAlways(),
				ValidityInterval:  model.ValidityInterval{ValidFromUS: nowUS},
				Provenance:        codec.NonNilSlice[model.AtomProvenance]{model.ProvenanceAgentClaimed},
				Value: model.AtomValue{
					Subject: "TPEND_SUB_" + fx.tag, Predicate: "is", Text: "TPEND_BODY_" + fx.tag,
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
				ProposalID: model.RevisionProposalID(fx.pendID), ProposalRevisionID: model.RevisionID(fx.pendRev),
				TargetKind: model.ProposalTargetAtom, Operation: model.ProposalOpCreate,
				Status: model.ProposalStatusPending, Eligibility: model.EligibilityManualRequired,
				CreatedBy: model.ProposalCreatedByAgent, CreatedAtUS: nowUS,
				EvidenceRefs:     codec.NonNilSlice[string]{fx.obsID},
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
			scKind := "task"
			if err := tx.UpsertProposal(store.Proposal{
				ProposalRevisionID: fx.pendRev, ProposalID: fx.pendID, IsCurrent: true,
				TargetKind: "atom", Operation: "create", Status: "pending", CreatedBy: "agent",
				ScopeKind: &scKind, TaskID: &tCopy,
				CreatedAtUS: nowUS, OccurredAtUS: nowUS, IngestedAtUS: nowUS, PayloadJSON: string(rawPend),
			}); err != nil {
				return err
			}

			autoDraft := pendDraft
			autoDraft.Value.Subject = "TAUTO_SUB_" + fx.tag
			autoDraft.Value.Text = "TAUTO_BODY_" + fx.tag
			autoProp := model.RevisionProposal{
				ProposalID: model.RevisionProposalID(fx.autoID), ProposalRevisionID: model.RevisionID(fx.autoRev),
				TargetKind: model.ProposalTargetAtom, Operation: model.ProposalOpCreate,
				Status: model.ProposalStatusAccepted, Eligibility: model.EligibilityAutoEligibleFull,
				CreatedBy: model.ProposalCreatedBySystem, CreatedAtUS: nowUS,
				EvidenceRefs:     codec.NonNilSlice[string]{fx.obsID},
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
				ProposalRevisionID: fx.autoRev, ProposalID: fx.autoID, IsCurrent: true,
				TargetKind: "atom", Operation: "create", Status: "accepted", CreatedBy: "deep_dream",
				AcceptanceAuthority: &authBasis, ScopeKind: &scKind, TaskID: &tCopy,
				CreatedAtUS: nowUS, OccurredAtUS: nowUS, IngestedAtUS: nowUS, PayloadJSON: string(rawAuto),
			}); err != nil {
				return err
			}
		}

		// Link ACT_WS atom -> REV_WORKSTREAM atom via relation so sources must filter denied linked targets.
		return tx.UpsertRelation(store.Relation{
			RelationKind: "supports", SourceID: fixtures[0].atomR2, TargetID: fixtures[1].atomR2, UpdatedSeq: 99,
		})
	}); err != nil {
		t.Fatalf("seed web task closure fixtures: %v", err)
	}

	cookie, csrf := env.login()
	act := fixtures[0]

	// 1. list (selection=all + selection=task across all, summaries, references).
	for _, memKind := range []string{"all", "summaries", "references"} {
		res := mustPostOK(t, env, cookie, csrf, "/api/read", map[string]any{
			"kind": "list", "query": map[string]any{"selection": map[string]any{"kind": "all"}, "kind": memKind},
		})
		h := res["html"].(string)
		for _, fx := range fixtures[1:] {
			for _, secret := range []string{"TATOM_BODY_" + fx.tag, "TDIGEST_SECRET_" + fx.tag, "TPEND_BODY_" + fx.tag, "TAUTO_BODY_" + fx.tag} {
				if strings.Contains(h, secret) {
					t.Fatalf("list(all, kind=%s) leaked %s:\n%s", memKind, secret, h)
				}
			}
		}
	}
	listAct := mustPostOK(t, env, cookie, csrf, "/api/read", map[string]any{
		"kind": "list", "query": map[string]any{"selection": map[string]any{"kind": "task", "task_id": act.taskID}},
	})
	if listAct["scope_available"] != true || !strings.Contains(listAct["html"].(string), "TATOM_BODY_ACT_WS") {
		t.Fatalf("list(task=ACT_WS) missing active atom: %+v", listAct)
	}
	for _, fx := range fixtures[1:] {
		res := mustPostOK(t, env, cookie, csrf, "/api/read", map[string]any{
			"kind": "list", "query": map[string]any{
				"selection": map[string]any{"kind": "task", "task_id": fx.taskID}, "include_global": true,
			},
		})
		if res["scope_available"] != false || res["count"] != float64(0) ||
			strings.Contains(res["html"].(string), fx.tag) {
			t.Fatalf("list(task=%s) leaked blocked task: %+v", fx.tag, res)
		}
	}

	// 2. overview (selection=all + selection=task).
	ovAll := mustPostOK(t, env, cookie, csrf, "/api/read", map[string]any{
		"kind": "overview", "query": map[string]any{"selection": map[string]any{"kind": "all"}},
	})
	ovAllHTML := ovAll["html"].(string)
	if !strings.Contains(ovAllHTML, "TATOM_BODY_ACT_WS") || !strings.Contains(ovAllHTML, "TDIGEST_SECRET_ACT_WS") {
		t.Fatalf("overview(all) missing active task items:\n%s", ovAllHTML)
	}
	for _, fx := range fixtures[1:] {
		if strings.Contains(ovAllHTML, fx.tag) {
			t.Fatalf("overview(all) leaked blocked task %s:\n%s", fx.tag, ovAllHTML)
		}
		ovTask := mustPostOK(t, env, cookie, csrf, "/api/read", map[string]any{
			"kind": "overview", "query": map[string]any{
				"selection": map[string]any{"kind": "task", "task_id": fx.taskID},
			},
		})
		if ovTask["scope_available"] != false || strings.Contains(ovTask["html"].(string), fx.tag) {
			t.Fatalf("overview(task=%s) leaked blocked task: %+v", fx.tag, ovTask)
		}
	}

	// 3. detail (explorer: atom, digest, proposal; inbox: pending proposal).
	for _, fx := range fixtures[1:] {
		for _, req := range []map[string]any{
			{
				"kind": "detail", "reference": fx.atomID, "revision": fx.atomR2,
				"frontier": "0", "surface": "explorer", "object_kind": "atom_revision",
			},
			{
				"kind": "detail", "reference": fx.digID, "revision": fx.digID,
				"frontier": "0", "surface": "explorer", "object_kind": "semantic_digest",
			},
			{
				"kind": "detail", "reference": fx.pendID, "revision": fx.pendRev,
				"frontier": "0", "surface": "explorer", "object_kind": "revision_proposal_revision",
			},
			{
				"kind": "detail", "reference": fx.pendID, "revision": fx.pendRev,
				"frontier": "0", "surface": "inbox", "object_kind": "revision_proposal_revision",
			},
		} {
			resp := mustPostOK(t, env, cookie, csrf, "/api/read", req)
			h := resp["html"].(string)
			if req["surface"] == "inbox" {
				if resp["semantic_text"] != nil || !strings.Contains(h, "当前无权读取提案正文") ||
					strings.Contains(h, fx.tag) {
					t.Fatalf("detail(%s, inbox) leaked blocked task: %+v", fx.tag, resp)
				}
			} else if resp["semantic_text"] != nil || resp["selection"] != nil || strings.Contains(h, fx.tag) {
				t.Fatalf("detail(%s, %s/%s) leaked blocked task: %+v",
					fx.tag, req["surface"], req["object_kind"], resp)
			}
		}
	}
	// Active task detail succeeds.
	detAct := mustPostOK(t, env, cookie, csrf, "/api/read", map[string]any{
		"kind": "detail", "reference": act.atomID, "revision": act.atomR2,
		"frontier": "0", "surface": "explorer", "object_kind": "atom_revision",
	})
	if detAct["semantic_text"] != "TATOM_BODY_ACT_WS" {
		t.Fatalf("detail(ACT_WS) failed: %+v", detAct)
	}

	// 4. content (text & semantic_json for atom, digest, proposal).
	for _, fx := range fixtures[1:] {
		for _, pair := range [][2]string{
			{fx.atomID, fx.atomR2},
			{fx.digID, fx.digID},
			{fx.pendID, fx.pendRev},
		} {
			for _, repr := range []string{"text", "semantic_json"} {
				resp := mustPostOK(t, env, cookie, csrf, "/api/read", map[string]any{
					"kind": "content", "reference": pair[0], "revision": pair[1],
					"frontier": "0", "representation": repr, "after": nil,
				})
				if resp["state"] != "access_denied" || resp["text"] != nil {
					t.Fatalf("content(%s, %s, %s) leaked: %+v", fx.tag, pair[0], repr, resp)
				}
			}
		}
	}

	// 5. revisions (atom, digest, proposal).
	revsAct := mustPostOK(t, env, cookie, csrf, "/api/read", map[string]any{
		"kind": "revisions", "reference": act.atomID, "revision": act.atomR2, "frontier": "0",
	})
	if revsAct["state"] != "ready" || revsAct["matching_count"] != "2" {
		t.Fatalf("revisions(ACT_WS) failed: %+v", revsAct)
	}
	for _, fx := range fixtures[1:] {
		for _, pair := range [][2]string{
			{fx.atomID, fx.atomR2},
			{fx.digID, fx.digID},
			{fx.pendID, fx.pendRev},
		} {
			resp := mustPostOK(t, env, cookie, csrf, "/api/read", map[string]any{
				"kind": "revisions", "reference": pair[0], "revision": pair[1], "frontier": "0",
			})
			if resp["state"] != "access_denied" || resp["matching_count"] != nil ||
				strings.Contains(resp["html"].(string), pair[1]) {
				t.Fatalf("revisions(%s, %s) leaked: %+v", fx.tag, pair[0], resp)
			}
		}
	}

	// 6. sources (blocked roots denied; active root filters blocked task relation target).
	srcsAct := mustPostOK(t, env, cookie, csrf, "/api/read", map[string]any{
		"kind": "sources", "reference": act.atomID, "revision": act.atomR2, "frontier": "0",
	})
	if srcsAct["status"] != "ready" || srcsAct["matching_count"] != "1" ||
		strings.Contains(srcsAct["html"].(string), fixtures[1].atomR2) {
		t.Fatalf("sources(ACT_WS) leaked blocked task relation target: %+v", srcsAct)
	}
	for _, fx := range fixtures[1:] {
		resp := mustPostOK(t, env, cookie, csrf, "/api/read", map[string]any{
			"kind": "sources", "reference": fx.atomID, "revision": fx.atomR2, "frontier": "0",
		})
		if resp["status"] != "access_denied" || resp["matching_count"] != nil ||
			strings.Contains(resp["html"].(string), fx.obsID) {
			t.Fatalf("sources(%s) leaked: %+v", fx.tag, resp)
		}
	}

	// 7. inbox (pending & automatic).
	for _, view := range []string{"pending", "automatic"} {
		resp := mustPostOK(t, env, cookie, csrf, "/api/read", map[string]any{
			"kind": "inbox", "view": view,
		})
		if resp["count"] != float64(1) {
			t.Fatalf("inbox(%s) expected 1 active proposal, got %v: %s", view, resp["count"], resp["html"])
		}
		h := resp["html"].(string)
		for _, fx := range fixtures[1:] {
			if strings.Contains(h, fx.tag) || strings.Contains(h, fx.pendID) || strings.Contains(h, fx.autoID) {
				t.Fatalf("inbox(%s) leaked blocked task %s:\n%s", view, fx.tag, h)
			}
		}
	}

	// 8. source_catalog (selection=task via all 6 closure sources).
	for _, fx := range fixtures[1:] {
		cat := mustPostOK(t, env, cookie, csrf, "/api/read", map[string]any{
			"kind":  "source_catalog",
			"query": map[string]any{"selection": map[string]any{"kind": "task", "task_id": fx.taskID}},
		})
		if cat["state"] != "access_denied" || cat["count"] != float64(0) || cat["matching_count"] != nil {
			t.Fatalf("source_catalog(task=%s) leaked: %+v", fx.tag, cat)
		}
	}
}
