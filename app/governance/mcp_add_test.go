package governance

import (
	"context"
	"strings"
	"testing"

	"evertrace/core/codec"
	"evertrace/core/config"
	"evertrace/core/model"
	"evertrace/core/security"
	"evertrace/storage/store"
)

func TestClassifyAddedMemoryENAndCJK(t *testing.T) {
	groups := []struct {
		name      string
		wantKind  model.AtomKind
		wantPred  string
		wantEpist model.EpistemicStatus
		texts     []string
	}{
		{
			name:      "constraint",
			wantKind:  model.AtomKindConstraint,
			wantPred:  "requires",
			wantEpist: model.EpistemicNotApplicable,
			texts: []string{
				"Always run go test -race before merging.",
				"Never squash commits on main.",
				"Do not modify upstream reference crates.",
				"Don't use CGO_ENABLED=1 for vet.",
				"It is forbidden to commit credentials.",
				"Single source of truth for schema is SQLite.",
				"User preference: concise responses.",
				"Must run go vet before commit.",
				"必须使用本地原生 Go 工具链。",
				"不要修改共享目录里的文件。",
				"禁止提交未脱敏密钥。",
				"工程规范要求统一错误处理。",
				"个人偏好简洁清晰的输出格式。",
				"核心约束条件必须保持一致。",
				"始终保留独立提交历史。",
			},
		},
		{
			name:      "decision",
			wantKind:  model.AtomKindDecision,
			wantPred:  "decides",
			wantEpist: model.EpistemicNotApplicable,
			texts: []string{
				"We decided to use SQLite WAL mode.",
				"Decision: adopt ETC1 canonical encoding.",
				"We settled on ncruces/go-sqlite3 for zero-CGO builds.",
				"Architecture uses a single SQLite writer queue.",
				"决定采用两层状态机管理提案。",
				"技术决策记录：选用 SQLite 单库。",
				"最终选定分片并行开发模式。",
				"最终方案为统一审计表记录。",
			},
		},
		{
			name:      "failure",
			wantKind:  model.AtomKindFailure,
			wantPred:  "warns",
			wantEpist: model.EpistemicUnverified,
			texts: []string{
				"The migration failed on empty database.",
				"Gotcha: nil slice encodes to JSON null without wrapper.",
				"Pitfall: Windows symlink breaks lock file.",
				"Avoid polling in a busy loop.",
				"Broken FTS5 trigger caused bug and error.",
				"构建失败，原因是缓存损坏。",
				"运行时报错导致测试中断。",
				"这里踩坑了，注意路径前缀问题。",
				"避坑指南：及时关闭 SQLite 语句句柄。",
			},
		},
		{
			name:      "fact",
			wantKind:  model.AtomKindFact,
			wantPred:  "records",
			wantEpist: model.EpistemicUnverified,
			texts: []string{
				"SQLite journal mode is configured as WAL.",
				"本项目采用 Go 1.27 编写。",
			},
		},
	}

	repoScope := model.RepositoryScope(model.NewRepositoryID())
	obsRef := revTestObs(0x01).String()
	for _, g := range groups {
		t.Run(g.name, func(t *testing.T) {
			for _, text := range g.texts {
				gotKind, gotPred := ClassifyAddedMemory(text)
				if gotKind != g.wantKind || gotPred != g.wantPred {
					t.Errorf("ClassifyAddedMemory(%q) = (%s, %s), want (%s, %s)",
						text, gotKind, gotPred, g.wantKind, g.wantPred)
				}
				draft := BuildAgentAddedAtomDraft(text, "demo-repo", repoScope, obsRef, 1000)
				if draft == nil {
					t.Fatalf("BuildAgentAddedAtomDraft(%q) returned nil", text)
				}
				if draft.Kind != g.wantKind || draft.EpistemicStatus != g.wantEpist || draft.Value.Predicate != g.wantPred {
					t.Errorf("draft mismatch for %q: kind=%s ep=%s pred=%s",
						text, draft.Kind, draft.EpistemicStatus, draft.Value.Predicate)
				}
				if !strings.HasPrefix(draft.Value.Subject, "demo-repo: ") {
					t.Errorf("expected repo-prefixed subject, got %q", draft.Value.Subject)
				}
			}
		})
	}

	noDoublePrefix := BuildAgentAddedAtomDraft("Do not touch evertrace-r.", "evertrace", repoScope, obsRef, 1000)
	if noDoublePrefix == nil || strings.HasPrefix(noDoublePrefix.Value.Subject, "evertrace: ") {
		t.Fatalf("expected repo-name dedup without double prefix, got %+v", noDoublePrefix)
	}
	if BuildAgentAddedAtomDraft("   \t\n ", "evertrace", repoScope, obsRef, 1000) != nil {
		t.Fatal("blank input must return nil draft")
	}
}

func TestMCPAddRepoScopedWithoutTaskAndSecretRedaction(t *testing.T) {
	env := newRevTestEnv(t)
	ctx := context.Background()

	const secretToken = "S04_CANARY_SECRET_123456"
	out := env.runMCPAdd(MCPAddRequest{
		RepositoryID: &env.repoID,
		Input:        `必须使用本地原生 Go 工具链；禁止提交 api_key = "` + secretToken + `"`,
	})
	if out.Status != "ok" || out.Completeness != "proposal_only" || out.ObservationRef == "" || out.ProposalRef == "" {
		t.Fatalf("unexpected MCPAdd outcome: %+v", out)
	}
	if len(out.Warnings) != 1 || out.Warnings[0] != "pending_human_review" {
		t.Fatalf("expected pending_human_review warning, got %v", out.Warnings)
	}

	var storedText string
	if err := env.store.WithReadTx(ctx, func(rx *store.ReadTx) error {
		q := `SELECT COALESCE(surface_text, '') || ' ' || observation_json || ' ' || receipt_json
		      FROM source_records WHERE source_observation_id = ?`
		stmt, _, err := rx.Conn().Prepare(q)
		if err != nil {
			return err
		}
		defer stmt.Close()
		stmt.BindText(1, out.ObservationRef)
		if !stmt.Step() {
			t.Fatal("expected source_records row for MCPAdd")
		}
		storedText = stmt.ColumnText(0)
		return stmt.Err()
	}); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(storedText, secretToken) {
		t.Fatalf("secret token leaked into source_records: %s", storedText)
	}

	propID, err := model.ParseRevisionProposalID(out.ProposalRef)
	if err != nil {
		t.Fatal(err)
	}
	inbox, err := env.svc.ReadInbox(ctx, InboxQuery{})
	if err != nil {
		t.Fatal(err)
	}
	if len(inbox.Items) != 1 || inbox.Items[0].Proposal.ProposalID != propID || !inbox.Items[0].ExplicitAdd {
		t.Fatalf("expected explicit_add proposal pinned in inbox, got %+v", inbox.Items)
	}
	draft := inbox.Items[0].Proposal.Payload.Atom.Draft
	if draft.Kind != model.AtomKindConstraint || draft.Scope != env.repoScope() {
		t.Fatalf("unexpected queued draft: %+v", draft)
	}
	if strings.Contains(draft.Value.Text, secretToken) {
		t.Fatalf("secret token leaked into queued proposal draft: %s", draft.Value.Text)
	}

	otherTask := model.NewTaskID()
	unres := env.runMCPAdd(MCPAddRequest{
		TaskID:       &env.taskID,
		RepositoryID: &env.repoID,
		Refs:         []string{otherTask.String()},
		Input:        "Conflicting task ref",
	})
	assertMCPStatus(t, "conflicting_task_ref", unres, "scope_unresolved")
}

func TestMCPAddIdempotencyReplayAndMismatchConflict(t *testing.T) {
	env := newRevTestEnv(t)
	ctx := context.Background()

	req := MCPAddRequest{
		RequestID:    model.NewRequestID(),
		RepositoryID: &env.repoID,
		Input:        "Decision: first immutable note for MCPAdd idempotency.",
	}
	first := env.runMCPAdd(req)
	if first.Status != "ok" || first.Completeness != "proposal_only" || first.ProposalRef == "" {
		t.Fatalf("first MCPAdd failed: %+v", first)
	}
	afterFirst := env.dbSnap()

	t.Run("identical_replay", func(t *testing.T) {
		replay := env.runMCPAdd(req)
		assertSameMCPOutcome(t, "MCPAdd replay", replay, first)
		env.assertSnapUnchanged("identical MCPAdd retry", afterFirst)
	})

	mismatchInput := req
	mismatchInput.Input = "Decision: completely different note reusing same request_id."
	mismatchTask := req
	mismatchTask.TaskID = &env.taskID

	for _, tc := range []struct {
		name string
		req  MCPAddRequest
	}{
		{"different_input", mismatchInput},
		{"different_task", mismatchTask},
	} {
		t.Run(tc.name, func(t *testing.T) {
			out := env.runMCPAdd(tc.req)
			assertMCPWarning(t, tc.name, out, "conflict", "idempotency_conflict")
			env.assertSnapUnchanged(tc.name, afterFirst)
		})
	}

	t.Run("cross_action_create_atom", func(t *testing.T) {
		authReqID := model.NewRequestID()
		authRes, err := env.svc.CreateAtom(ctx, CreateAtomReq{
			RequestID: authReqID,
			Scope:     env.repoScope(),
			Kind:      HumanCreateClaim,
			Content:   model.WebAtomEdit{Text: "Claim occupying authReqID.", Subject: "claim", Predicate: "notes"},
		})
		if err != nil || authRes.Status != ReviewStatusApplied {
			t.Fatalf("seed CreateAtom failed: %+v err=%v", authRes, err)
		}
		afterAuth := env.dbSnap()
		conf := env.runMCPAdd(MCPAddRequest{
			RequestID:    authReqID,
			RepositoryID: &env.repoID,
			Input:        "Cross-action request_id reuse.",
		})
		assertMCPWarning(t, "cross_action", conf, "conflict", "idempotency_conflict")
		env.assertSnapUnchanged("cross_action", afterAuth)
	})
}

func TestMCPAddWorkAnnotation(t *testing.T) {
	env := newRevTestEnv(t)
	hostObsID := revTestObs(0xaa)
	env.seedHostObs(hostObsID, "sess-1", "host-1", 1, &env.repoID, nil)

	newTaskID := model.NewTaskID()
	newWSID := model.NewWorkstreamID()
	rootWS := waWorkstream(newWSID, "Deliver G1 review & tests", "proposal_fsm", nil)
	waJSON := waPayloadJSON(t, "root", newTaskID, "Implement G1 governance review service", map[string]any{"workstream": rootWS})

	for _, tc := range []struct {
		name       string
		session    string
		exactClaim bool
		wantStatus string
	}{
		{"missing_exact_claim", "sess-1", false, "scope_unresolved"},
		{"wrong_session", "sess-other", true, "invalid_input"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			out := env.runMCPAdd(MCPAddRequest{
				SessionID:  tc.session,
				ExactClaim: tc.exactClaim,
				Refs:       []string{hostObsID.String()},
				Input:      waJSON,
			})
			assertMCPStatus(t, tc.name, out, tc.wantStatus)
		})
	}

	res := env.runMCPAdd(MCPAddRequest{
		SessionID:    "sess-1",
		ExactClaim:   true,
		RepositoryID: &env.repoID,
		WorktreeID:   &env.wtID,
		Refs:         []string{hostObsID.String()},
		Input:        waJSON,
	})
	if res.Status != "partial" || len(res.Items) != 2 {
		t.Fatalf("valid work_annotation failed: %+v", res)
	}

	t.Run("repeat_no_delta", func(t *testing.T) {
		repeat := env.runMCPAdd(MCPAddRequest{
			SessionID:    "sess-1",
			ExactClaim:   true,
			RepositoryID: &env.repoID,
			Refs:         []string{hostObsID.String()},
			Input:        waJSON,
		})
		if repeat.Status != "partial" || !strings.Contains(repeat.Items[0].Text, `"outcome":"no_delta"`) {
			t.Fatalf("repeat work_annotation expected no_delta: %+v", repeat)
		}
	})

	t.Run("fork_child_workstream", func(t *testing.T) {
		childWSID := model.NewWorkstreamID()
		forkWS := waWorkstream(childWSID, "Investigate edge cases", "edge_cases", map[string]any{
			"parent_workstream_id": newWSID.String(),
			"phase_contract":       waPhaseContract("diagnose", "Check fork workstream", "diagnose"),
		})
		forkJSON := waPayloadJSON(t, "fork", newTaskID, "Implement G1 governance review service", map[string]any{
			"expected_task_revision": res.Items[0].ObjectRevisionRef,
			"workstream":             forkWS,
		})
		forkRes := env.runMCPAdd(MCPAddRequest{
			SessionID:    "sess-1",
			ExactClaim:   true,
			RepositoryID: &env.repoID,
			WorktreeID:   &env.wtID,
			Refs:         []string{hostObsID.String()},
			Input:        forkJSON,
		})
		if forkRes.Status != "partial" || len(forkRes.Items) != 2 || forkRes.Items[1].ObjectRef != childWSID.String() {
			t.Fatalf("work_annotation fork failed: %+v", forkRes)
		}
	})

	t.Run("switch_different_goal_conflict", func(t *testing.T) {
		switchJSON := waPayloadJSON(t, "switch", newTaskID, "Different goal", map[string]any{"workstream": rootWS})
		swRes := env.runMCPAdd(MCPAddRequest{
			SessionID:  "sess-1",
			ExactClaim: true,
			Refs:       []string{hostObsID.String()},
			Input:      switchJSON,
		})
		assertMCPStatus(t, "switch_conflict", swRes, "conflict")
	})

	t.Run("continue_from_completed_task", func(t *testing.T) {
		completedTaskID := model.NewTaskID()
		env.seedTask(completedTaskID, "completed", "Follow-up release checklist", `{}`)
		contTaskID := model.NewTaskID()
		contJSON := waPayloadJSON(t, "continue", contTaskID, "Follow-up release checklist", map[string]any{
			"from_task_id": completedTaskID.String(),
		})
		contRes := env.runMCPAdd(MCPAddRequest{
			SessionID:  "sess-1",
			ExactClaim: true,
			Refs:       []string{hostObsID.String()},
			Input:      contJSON,
		})
		if contRes.Status != "partial" || contRes.Items[0].ObjectRef != contTaskID.String() {
			t.Fatalf("work_annotation continue failed: %+v", contRes)
		}
	})
}

func TestMCPAddWorkAnnotationAtomicRollbackOnFailure(t *testing.T) {
	env := newRevTestEnv(t)
	ctx := context.Background()
	hostObsID := revTestObs(0xf1)
	env.seedHostObs(hostObsID, "sess-atomic", "host-atomic", 1, &env.repoID, nil)

	waReq := func(input string, withWT bool) MCPAddRequest {
		r := MCPAddRequest{
			SessionID:    "sess-atomic",
			ExactClaim:   true,
			RepositoryID: &env.repoID,
			Refs:         []string{hostObsID.String()},
			Input:        input,
		}
		if withWT {
			r.WorktreeID = &env.wtID
		}
		return r
	}

	before := env.dbSnap()
	invalidCases := []struct {
		name     string
		input    string
		withWT   bool
		wantWarn string
	}{
		{
			name:   "invalid_workstream_target",
			withWT: true,
			input: waPayloadJSON(t, "root", model.NewTaskID(), "Must not partially commit task", map[string]any{
				"workstream": waWorkstream(model.NewWorkstreamID(), "Invalid workstream", "atomicity", map[string]any{
					"expected_revision": model.NewRevisionID().String(),
				}),
			}),
			wantWarn: "invalid_workstream_target",
		},
		{
			name:   "bad_phase_contract",
			withWT: false,
			input: waPayloadJSON(t, "root", model.NewTaskID(), "Must not commit on bad phase contract", map[string]any{
				"workstream": waWorkstream(model.NewWorkstreamID(), "Bad phase", "atomicity", map[string]any{
					"phase_contract": waPhaseContract("not_a_real_phase", "Bad", "bad"),
				}),
			}),
		},
	}
	for _, tc := range invalidCases {
		t.Run(tc.name, func(t *testing.T) {
			res := env.runMCPAdd(waReq(tc.input, tc.withWT))
			if tc.wantWarn != "" {
				assertMCPWarning(t, tc.name, res, "invalid_input", tc.wantWarn)
			} else {
				assertMCPStatus(t, tc.name, res, "invalid_input")
			}
			env.assertSnapUnchanged(tc.name, before)
		})
	}

	t.Run("stale_workstream_revision_conflict", func(t *testing.T) {
		goodTaskID := model.NewTaskID()
		goodWSID := model.NewWorkstreamID()
		goodJSON := waPayloadJSON(t, "root", goodTaskID, "Original task goal", map[string]any{
			"workstream": waWorkstream(goodWSID, "Original ws goal", "atomicity", nil),
		})
		created := env.runMCPAdd(waReq(goodJSON, true))
		if created.Status != "partial" || len(created.Items) != 2 {
			t.Fatalf("seed work_annotation failed: %+v", created)
		}
		mid := env.dbSnap()

		conflictJSON := waPayloadJSON(t, "root", goodTaskID, "Updated goal that must roll back on ws conflict", map[string]any{
			"expected_task_revision": created.Items[0].ObjectRevisionRef,
			"workstream": waWorkstream(goodWSID, "Stale ws update", "atomicity", map[string]any{
				"expected_revision": model.NewRevisionID().String(),
			}),
		})
		res := env.runMCPAdd(waReq(conflictJSON, true))
		assertMCPStatus(t, "stale_ws_conflict", res, "conflict")
		env.assertSnapUnchanged("stale_ws_conflict", mid)

		if err := env.store.WithReadTx(ctx, func(rx *store.ReadTx) error {
			cur, err := rx.GetCurrentTask(goodTaskID.String())
			if err != nil {
				return err
			}
			if cur.CanonicalGoal != "Original task goal" || cur.RevisionID != created.Items[0].ObjectRevisionRef {
				t.Fatalf("existing task was partially updated despite workstream conflict: %+v", cur)
			}
			return nil
		}); err != nil {
			t.Fatal(err)
		}
	})
}

func TestMCPOrganizeProtectedKeysCanonicalAndCoreFullAuto(t *testing.T) {
	env := newRevTestEnv(t, WithReviewGlobalPromotion(config.GlobalPromotionConfig{
		CoreMembership: config.PromotionFullAuto,
	}))
	obs := revTestObs(0xb1)

	t.Run("noncanonical_input", func(t *testing.T) {
		raw := `{ "v": 1, "op": "create", "target": "new", "expected_revision": null, "patch": {}, "reason": "spaces" }`
		assertMCPWarning(t, "noncanonical", env.trustedOrg(obs, raw), "invalid_input", "noncanonical_input")
	})

	t.Run("protected_patch_keys", func(t *testing.T) {
		for i, key := range ProtectedOrganizePatchKeys {
			var patch any
			switch i % 3 {
			case 0:
				patch = map[string]any{key: "spoofed"}
			case 1:
				patch = map[string]any{"draft": map[string]any{"nested": map[string]any{key: true}}}
			case 2:
				patch = map[string]any{"items": []any{map[string]any{key: 1}}}
			}
			out := env.trustedOrg(obs, env.orgInput("create", "new", nil, patch, "attempt privilege escalation"))
			assertMCPWarning(t, key, out, "conflict", "protected_patch_field")
		}
	})

	t.Run("clean_create_deprecate_and_core_full_auto", func(t *testing.T) {
		draft := env.atomDraft(model.AtomKindFact, env.repoScope(), "storage", "uses", "Uses SQLite single-writer queue.", obs)
		draft.ValidityInterval.ValidFromUS = 1_700_000_000_000_000
		draftMap := decodeJSONMapWithNumbers(t, draft)
		draftMap["validity_interval"] = map[string]any{
			"valid_from_us":  int64(1_700_000_000_000_000),
			"valid_until_us": nil,
		}
		orgCreate := env.mustTrustedOrgOK(obs, env.orgInput(
			"create", "new", nil, map[string]any{"draft": draftMap}, "Record storage architecture fact",
		))
		if orgCreate.Completeness != "proposal_only" {
			t.Fatalf("expected proposal_only, got %+v", orgCreate)
		}

		existingAtom, _ := env.submitAndAcceptAtom(env.atomDraft(model.AtomKindFact, env.repoScope(), "old", "uses", "Old fact.", obs))
		expRev := existingAtom.RevisionID.String()
		env.mustTrustedOrgOK(obs, env.orgInput("deprecate", existingAtom.AtomID.String(), &expRev, map[string]any{}, "No longer accurate"))

		globalDraft := env.atomDraft(model.AtomKindConstraint, model.GlobalScope(), "security", "forbids", "Never hardcode API keys.", obs)
		globalDraft.SupportsRevisionRefs = []model.RevisionID{existingAtom.RevisionID}
		globalAtom, _ := env.submitAndAcceptAtom(globalDraft)

		corePatch := map[string]any{
			"action":           "create",
			"atom_revision_id": globalAtom.RevisionID.String(),
			"scope_identity":   map[string]any{"kind": "global"},
		}
		env.mustTrustedOrgOK(globalAtom.SourceObservationRefs[0], env.orgInput(
			"create", "new", nil, corePatch, "Nominate global security constraint to core",
		))

		jobCount := env.queryInt64(`SELECT COUNT(*) FROM jobs WHERE kind = 'core_automatic_v1' AND state = 'queued'`)
		if jobCount != 1 {
			t.Fatalf("expected 1 queued core_automatic_v1 job under PromotionFullAuto, got %d", jobCount)
		}
	})
}

func TestMCPOrganizeSecretRedaction(t *testing.T) {
	env := newRevTestEnv(t)
	ctx := context.Background()
	obs := revTestObs(0xc1)

	const (
		cAtomText     = "S04_ORG_CANARY_TOKEN_55443322"
		cAtomPEM      = "MIIEvQIBADANBgkqhkiG9w0S04PEMCANARY"
		cAtomSubj     = "S04_ORG_BEARER_SUBJ_11223344"
		cAtomPred     = "S04_ORG_TOKEN_PRED_22334455"
		cAtomObj      = "S04_ORG_PASS_OBJ_33445566"
		cQualVal      = "S04_ORG_QUAL_VAL_44556677"
		cQualPair     = "S04_ORG_QUAL_PAIR_55667788"
		cAppA         = "S04_ORG_APP_A_66778899"
		cAppB         = "S04_ORG_APP_B_77889900"
		cSmuggle      = "S04_ORG_SMUGGLE_CRED_99001122"
		cCreateReason = "S04_ORG_CREATE_REASON_10101010"
		cRefCanary    = "S04_ORG_REF_CANARY_20202020"
		cEvRefFail    = "S04_ORG_EVREF_FAIL_30303030"
		cReplText     = "S04_ORG_REPLACE_ATOM_40404040"
		cSplitA       = "S04_ORG_SPLIT_A_50505050"
		cSplitB       = "S04_ORG_SPLIT_B_60606060"
		cProcTitle    = "S04_ORG_PROC_TITLE_70707070"
		cProcSummary  = "S04_ORG_PROC_SUMM_80808080"
		cProcWhen     = "S04_ORG_PROC_WHEN_90909090"
		cProcExpr     = "S04_ORG_PROC_EXPR_11112222"
		cProcStage    = "S04_ORG_PROC_STAGE_33334444"
		cProcBranch   = "S04_ORG_PROC_BRANCH_44445555"
		cProcAvoid    = "S04_ORG_PROC_AVOID_55556666"
		cProcDone     = "S04_ORG_PROC_DONE_66667777"
		cProcPitfall  = "S04_ORG_PROC_PITFALL_77778888"
		cProcEvRef    = "S04_ORG_PROC_EVREF_88889999"
		cDepAtom      = "S04_ORG_DEP_ATOM_99990000"
		cDepProc      = "S04_ORG_DEP_PROC_12121212"
		cDepCore      = "S04_ORG_DEP_CORE_34343434"
	)
	canaries := []string{
		cAtomText, cAtomPEM, cAtomSubj, cAtomPred, cAtomObj,
		cQualVal, cQualPair, cAppA, cAppB, cSmuggle,
		cCreateReason, cRefCanary, cEvRefFail, cReplText,
		cSplitA, cSplitB, cProcTitle, cProcSummary, cProcWhen,
		cProcExpr, cProcStage, cProcBranch, cProcAvoid,
		cProcDone, cProcPitfall, cProcEvRef, cDepAtom, cDepProc, cDepCore,
	}
	pemBlock := func(body string) string {
		return "-----BEGIN PRIVATE KEY-----\n" + body + "\n-----END PRIVATE KEY-----"
	}

	objVal := `password="` + cAtomObj + `"`
	createDraft := env.atomDraft(
		model.AtomKindConstraint, env.repoScope(),
		"Authorization: Bearer "+cAtomSubj, "token="+cAtomPred,
		`api_key = "`+cAtomText+`" and `+pemBlock(cAtomPEM), obs,
	)
	createDraft.Value.Object = &objVal
	createDraft.Value.Qualifiers = codec.NonNilSlice[model.SemanticQualifier]{
		{Name: "api_key", Value: cQualPair},
		{Name: "note", Value: "secret_key=" + cQualVal},
	}
	createDraft.ApplicabilityExpr = model.ApplicabilityConstraint(model.ConstraintIn(
		model.FieldPhase,
		model.TextValue("api_key="+cAppA),
		model.TextValue("api_key="+cAppB),
	))
	orgCreate := env.mustTrustedOrgOK(obs, env.orgInput(
		"create", "new", nil,
		map[string]any{"draft": decodeJSONMapWithNumbers(t, createDraft), "reason": "credential=" + cSmuggle},
		`api_key = "`+cCreateReason+`"`,
	))

	createPropID, _ := model.ParseRevisionProposalID(orgCreate.ProposalRef)
	d := env.readProposal(createPropID).Payload.Atom.Draft
	if !strings.Contains(d.Value.Text, security.RedactionToken) {
		t.Fatalf("expected [REDACTED] in atom text, got %q", d.Value.Text)
	}
	if !strings.Contains(d.Value.Subject, security.RedactionToken) {
		t.Fatalf("expected [REDACTED] in atom subject, got %q", d.Value.Subject)
	}
	if len(d.Value.Qualifiers) != 2 || d.Value.Qualifiers[0].Value != security.RedactionToken {
		t.Fatalf("expected api_key qualifier value redacted, got %+v", d.Value.Qualifiers)
	}
	acceptPendingProposal(t, env, orgCreate.ProposalRef)

	refDraft := env.atomDraft(model.AtomKindFact, env.repoScope(), "refs-check", "records", "clean draft text", obs)
	orgRef := env.runMCPOrganize(MCPOrganizeRequest{
		TaskID:       &env.taskID,
		RepositoryID: &env.repoID,
		Refs:         []string{obs.String(), "api_key=" + cRefCanary},
		Input:        env.orgInput("create", "new", nil, env.orgDraftPatch(refDraft), "check req.Refs redaction"),
	})
	if orgRef.Status != "ok" || orgRef.ProposalRef == "" {
		t.Fatalf("MCPOrganize create with secret ref failed: %+v", orgRef)
	}

	badEvDraft := env.atomDraft(model.AtomKindFact, env.repoScope(), "cfg", "records", "clean text", obs)
	badEvDraft.EvidenceRefs = codec.NonNilSlice[string]{"api_key:" + cEvRefFail}
	badEvOut := env.trustedOrg(obs, env.orgInput("create", "new", nil, env.orgDraftPatch(badEvDraft), "attempt evidence_refs secret"))
	assertMCPStatus(t, "secret_evidence_refs", badEvOut, "invalid_input")

	baseAtom, _ := env.submitAndAcceptAtom(env.atomDraft(model.AtomKindFact, env.repoScope(), "svc", "records", "Original clean fact.", obs))
	baseRev := baseAtom.RevisionID.String()

	replDraft := env.atomDraft(model.AtomKindFact, env.repoScope(), "svc", "records", `Updated with api_key = "`+cReplText+`"`, obs)
	env.mustTrustedOrgOK(obs, env.orgInput("replace", baseAtom.AtomID.String(), &baseRev, env.orgDraftPatch(replDraft), "replace atom with secret"))

	splitA := env.atomDraft(model.AtomKindFact, env.repoScope(), "svc-a", "records", "Authorization: Bearer "+cSplitA, obs)
	splitB := env.atomDraft(model.AtomKindFact, env.repoScope(), "svc-b", "records", "api_key="+cSplitB, obs)
	env.mustTrustedOrgOK(obs, env.orgInput("split", baseAtom.AtomID.String(), &baseRev, map[string]any{
		"drafts": []any{decodeJSONMapWithNumbers(t, splitA), decodeJSONMapWithNumbers(t, splitB)},
	}, "split atom with secrets"))

	baseProc, _ := env.submitAndAcceptProcedure(env.procDraft(env.repoScope(), "Base runbook", "Original summary", nil, obs.String()))
	procRev := baseProc.Revision.RevisionID.String()
	procDraft := env.procDraft(
		env.repoScope(), `Title api_key = "`+cProcTitle+`"`,
		"Summary Authorization: Bearer "+cProcSummary, nil, "ref api_key="+cProcEvRef,
	)
	procDraft.When = model.ProcedureWhen{
		Goals:    codec.NonNilSlice[string]{"goal api_key=" + cProcWhen},
		Targets:  codec.NonNilSlice[string]{"target token=" + cProcWhen},
		Signals:  codec.NonNilSlice[string]{"signal password=" + cProcWhen},
		Stage:    "stage credential=" + cProcWhen,
		Requires: codec.NonNilSlice[string]{"req secret_key=" + cProcWhen},
		Excludes: codec.NonNilSlice[string]{"excl apikey=" + cProcWhen},
	}
	procDraft.ApplicabilityExpr = model.ConstraintEq(model.FieldPhase, model.TextValue("api_key="+cProcExpr))
	procDraft.AvoidExpr = model.ConstraintEq(model.FieldPhaseKind, model.TextValue("token="+cProcExpr))
	procDraft.CompletionExpr = model.ConstraintEq(model.FieldVerifierState, model.TextValue("password="+cProcExpr))
	procDraft.Actions = model.ProcedureActions{
		Stages: codec.NonNilSlice[string]{"run api_key=" + cProcStage},
		Branches: codec.NonNilSlice[model.ProcedureBranch]{
			{
				Label:     "branch Authorization: Bearer " + cProcBranch,
				Condition: model.ConstraintEq(model.FieldPhase, model.TextValue("token="+cProcBranch)),
				Stages:    codec.NonNilSlice[string]{"branch step password=" + cProcBranch},
			},
		},
		Avoid: codec.NonNilSlice[string]{"avoid secret_key=" + cProcAvoid},
	}
	procDraft.Done = model.ProcedureDone{
		Success: codec.NonNilSlice[string]{"ok api_key=" + cProcDone},
		Abort:   codec.NonNilSlice[string]{"abort Authorization: Bearer " + cProcDone},
		Verify:  codec.NonNilSlice[string]{"verify token=" + cProcDone},
	}
	procDraft.Pitfalls = codec.NonNilSlice[string]{"pitfall password=" + cProcPitfall}

	orgProcRepl := env.mustTrustedOrgOK(obs, env.orgInput(
		"replace", baseProc.Revision.ProcedureID.String(), &procRev, env.orgDraftPatch(procDraft), "replace procedure with secrets",
	))
	acceptPendingProposal(t, env, orgProcRepl.ProposalRef)

	env.mustTrustedOrgOK(obs, env.orgInput(
		"deprecate", baseAtom.AtomID.String(), &baseRev, map[string]any{}, "Retire atom: "+pemBlock(cDepAtom),
	))

	curProcRev := env.readProc(baseProc.Revision.ProcedureID).Revision.RevisionID.String()
	env.mustTrustedOrgOK(obs, env.orgInput(
		"deprecate", baseProc.Revision.ProcedureID.String(), &curProcRev, map[string]any{},
		`Retire procedure with api_key = "`+cDepProc+`"`,
	))

	coreAtom, _ := env.submitAndAcceptAtom(env.atomDraft(model.AtomKindConstraint, env.repoScope(), "core-s04", "requires", "Clean core rule.", obs))
	coreCreate := env.mustTrustedOrgOK(coreAtom.SourceObservationRefs[0], env.orgInput("create", "new", nil, map[string]any{
		"action":           "create",
		"atom_revision_id": coreAtom.RevisionID.String(),
		"scope_identity":   map[string]any{"kind": "repository", "id": env.repoID.String()},
	}, "Nominate clean repo core rule"))
	acceptPendingProposal(t, env, coreCreate.ProposalRef)

	members := env.readCoreMemberships()
	if len(members) == 0 || !members[0].Active {
		t.Fatalf("expected active core membership, got %+v", members)
	}
	cmRev := members[0].MembershipRevisionID.String()
	env.mustTrustedOrgOK(coreAtom.SourceObservationRefs[0], env.orgInput(
		"deprecate", members[0].CoreMembershipID.String(), &cmRev,
		map[string]any{
			"action":           "deprecate",
			"atom_revision_id": coreAtom.RevisionID.String(),
			"scope_identity":   map[string]any{"kind": "repository", "id": env.repoID.String()},
		},
		"Remove core member Authorization: Bearer "+cDepCore,
	))

	assertNoSecretLeaksInStore(t, ctx, env.store, canaries)
}

func TestMCPOrganizeScopeIsolationAndProcedureBaseValidation(t *testing.T) {
	env := newRevTestEnv(t)
	ctx := context.Background()
	obs := revTestObs(0xe1)

	repos := env.seedBlockedRepos("evertrace", 100, false)
	otherTask := model.NewTaskID()
	env.seedTask(otherTask, "active", "Other task", `{}`)

	seedInRepo := func(rid model.RepositoryID, tag string) (model.Atom, revProcedureWithState) {
		sc := model.RepositoryScope(rid)
		a := model.Atom{
			AtomID:                  model.NewAtomID(),
			RevisionID:              model.NewRevisionID(),
			Kind:                    model.AtomKindFact,
			EpistemicStatus:         model.EpistemicUnverified,
			LifecycleStatus:         model.AtomLifecycleActive,
			Authority:               model.AuthorityAgentInferred,
			Value:                   env.atomDraft(model.AtomKindFact, sc, tag, "records", "Fact in "+tag, obs).Value,
			Scope:                   sc,
			ConditionIRVersion:      1,
			ApplicabilityExpr:       model.ApplicabilityAlways(),
			ValidityInterval:        model.ValidityInterval{ValidFromUS: 1_000_000},
			Provenance:              codec.NonNilSlice[model.AtomProvenance]{model.ProvenanceAgentClaimed},
			SourceObservationRefs:   codec.NonNilSlice[model.SourceObservationID]{obs},
			EvidenceRefs:            codec.NonNilSlice[string]{obs.String()},
			SupersedesRevisionRefs:  codec.NonNilSlice[model.RevisionID]{},
			SupportsRevisionRefs:    codec.NonNilSlice[model.RevisionID]{},
			ContradictsRevisionRefs: codec.NonNilSlice[model.RevisionID]{},
			CreatedAtUS:             env.clock.Add(100),
		}
		pr := model.ProcedureRevision{
			ProcedureID:        model.NewProcedureID(),
			RevisionID:         model.NewRevisionID(),
			RevisionGeneration: 1,
			Draft:              env.procDraft(sc, "Proc "+tag, "Summary "+tag, nil, obs.String()),
			SourceWatermark:    1,
			CreatedAtUS:        env.clock.Add(100),
		}
		if err := env.store.WithWriteTx(ctx, func(tx *store.Tx) error {
			if err := revUpsertAtomModel(tx, a, nil); err != nil {
				return err
			}
			return revUpsertProcedureModel(tx, pr, model.ProcedureActiveProbationary, nil)
		}); err != nil {
			t.Fatalf("seedInRepo(%s): %v", tag, err)
		}
		return a, revProcedureWithState{Revision: pr, PublicationState: model.ProcedureActiveProbationary, IsCurrent: true}
	}

	atomOther, procOther := seedInRepo(repos.other, "other")
	atomDis, procDis := seedInRepo(repos.disabled, "disabled")
	atomRev, procRev := seedInRepo(repos.revoked, "revoked")
	atomPurge, procPurge := seedInRepo(repos.purged, "purged")

	localAtom, _ := env.submitAndAcceptAtom(env.atomDraft(model.AtomKindFact, env.repoScope(), "local", "records", "Local fact", obs))
	localProc, _ := env.submitAndAcceptProcedure(env.procDraft(env.repoScope(), "Local proc", "Local summary", nil, obs.String()))

	beforeProps := env.queryInt64(`SELECT COUNT(*) FROM proposals`)

	t.Run("cross_scope_create", func(t *testing.T) {
		scopes := []struct {
			name string
			sc   model.Scope
		}{
			{"other", model.RepositoryScope(repos.other)},
			{"disabled", model.RepositoryScope(repos.disabled)},
			{"revoked", model.RepositoryScope(repos.revoked)},
			{"purged", model.RepositoryScope(repos.purged)},
			{"other_wt", model.WorktreeScope(repos.revoked, model.NewWorktreeID())},
			{"other_task", model.TaskScope(otherTask)},
		}
		for _, tc := range scopes {
			d := env.atomDraft(model.AtomKindFact, tc.sc, "escape", "records", "Escape attempt "+tc.name, obs)
			out := env.trustedOrg(obs, env.orgInput("create", "new", nil, env.orgDraftPatch(d), "cross-scope create "+tc.name))
			assertMCPStatus(t, "create_in_"+tc.name, out, "scope_unresolved", "untrusted")
		}
	})

	t.Run("blocked_target_mutations", func(t *testing.T) {
		targets := []struct {
			name string
			a    model.Atom
			p    revProcedureWithState
		}{
			{"other", atomOther, procOther},
			{"disabled", atomDis, procDis},
			{"revoked", atomRev, procRev},
			{"purged", atomPurge, procPurge},
		}
		for _, tc := range targets {
			aRev := tc.a.RevisionID.String()
			pRev := tc.p.Revision.RevisionID.String()
			replA := env.atomDraft(model.AtomKindFact, tc.a.Scope, "esc", "records", "Mutated "+tc.name, obs)
			replP := env.procDraft(tc.p.Revision.Draft.Scope, "Mutated "+tc.name, "Summary", nil, obs.String())

			assertMCPStatus(t, "deprecate_atom_"+tc.name,
				env.trustedOrg(obs, env.orgInput("deprecate", tc.a.AtomID.String(), &aRev, map[string]any{}, "dep "+tc.name)),
				"scope_unresolved", "untrusted")
			assertMCPStatus(t, "replace_atom_"+tc.name,
				env.trustedOrg(obs, env.orgInput("replace", tc.a.AtomID.String(), &aRev, env.orgDraftPatch(replA), "rep "+tc.name)),
				"scope_unresolved", "untrusted")
			assertMCPStatus(t, "deprecate_proc_"+tc.name,
				env.trustedOrg(obs, env.orgInput("deprecate", tc.p.Revision.ProcedureID.String(), &pRev, map[string]any{}, "dep "+tc.name)),
				"scope_unresolved", "untrusted")
			assertMCPStatus(t, "replace_proc_"+tc.name,
				env.trustedOrg(obs, env.orgInput("replace", tc.p.Revision.ProcedureID.String(), &pRev, env.orgDraftPatch(replP), "rep "+tc.name)),
				"scope_unresolved", "untrusted")
		}
	})

	t.Run("move_atom_to_revoked", func(t *testing.T) {
		localRev := localAtom.RevisionID.String()
		moveDraft := env.atomDraft(model.AtomKindFact, model.RepositoryScope(repos.revoked), "local", "records", "Moved", obs)
		out := env.trustedOrg(obs, env.orgInput("replace", localAtom.AtomID.String(), &localRev, env.orgDraftPatch(moveDraft), "move"))
		assertMCPStatus(t, "move_atom_to_revoked", out, "scope_unresolved", "untrusted")
	})

	t.Run("direct_anchor_blocked", func(t *testing.T) {
		for _, tc := range []struct {
			name string
			rid  model.RepositoryID
		}{
			{"disabled", repos.disabled},
			{"revoked", repos.revoked},
			{"purged", repos.purged},
		} {
			rCopy := tc.rid
			d := env.atomDraft(model.AtomKindFact, model.RepositoryScope(tc.rid), "blocked", "records", "Direct "+tc.name, obs)
			out := env.runMCPOrganize(MCPOrganizeRequest{
				RepositoryID: &rCopy,
				Refs:         []string{obs.String()},
				Input:        env.orgInput("create", "new", nil, env.orgDraftPatch(d), "direct call on "+tc.name),
			})
			assertMCPStatus(t, "direct_anchor_"+tc.name, out, "untrusted")
		}
	})

	t.Run("procedure_base_validation", func(t *testing.T) {
		fakeRev := model.NewRevisionID().String()
		assertMCPStatus(t, "missing_proc_deprecate",
			env.trustedOrg(obs, env.orgInput("deprecate", model.NewProcedureID().String(), &fakeRev, map[string]any{}, "missing")),
			"conflict")

		staleProcDraft := env.procDraft(env.repoScope(), "Stale replace", "Stale summary", nil, obs.String())
		assertMCPStatus(t, "stale_proc_replace",
			env.trustedOrg(obs, env.orgInput("replace", localProc.Revision.ProcedureID.String(), &fakeRev, env.orgDraftPatch(staleProcDraft), "stale")),
			"conflict")

		procTarget := model.ProposalTargetID{Kind: model.ProposalTargetProcedure, ProcedureID: localProc.Revision.ProcedureID}
		staleRevID := model.NewRevisionID()
		if _, err := env.svc.SubmitProposal(ctx, SubmitProposalRequest{
			TargetKind:     model.ProposalTargetProcedure,
			TargetID:       &procTarget,
			BaseRevisionID: &staleRevID,
			Operation:      model.ProposalOpDeprecate,
			Payload: model.ProposalPayload{
				Kind:      model.ProposalTargetProcedure,
				Procedure: &model.ProcedureProposalPayload{Operation: model.ProposalOpDeprecate, Reason: "stale direct submit"},
			},
			EvidenceRefs:     []string{obs.String()},
			SourceCohortRefs: []string{obs.String()},
			Eligibility:      model.EligibilityManualRequired,
			CreatedBy:        model.ProposalCreatedByAgent,
		}); err == nil {
			t.Fatal("expected SubmitProposal to reject stale procedure base_revision_id")
		}
	})

	if afterProps := env.queryInt64(`SELECT COUNT(*) FROM proposals`); afterProps != beforeProps {
		t.Fatalf("expected 0 new proposals after rejected organize calls, delta=%d", afterProps-beforeProps)
	}
}

func TestMCPOrganizeIdempotencyReplayAndMismatchConflict(t *testing.T) {
	env := newRevTestEnv(t, WithReviewGlobalPromotion(config.GlobalPromotionConfig{
		CoreMembership: config.PromotionFullAuto,
	}))
	obs1, obs2 := revTestObs(0xd1), revTestObs(0xd2)

	assertReplay := func(label string, req MCPOrganizeRequest, want *MCPActionOutcome) {
		t.Helper()
		snap := env.dbSnap()
		got := env.runMCPOrganize(req)
		assertSameMCPOutcome(t, label, got, want)
		env.assertSnapUnchanged(label, snap)
	}

	draft1 := env.atomDraft(model.AtomKindFact, env.repoScope(), "org-idem", "records", "Idempotent organize fact.", obs1)
	orgInput1 := env.orgInput("create", "new", nil, env.orgDraftPatch(draft1), "create idempotent fact")
	req1 := MCPOrganizeRequest{
		RequestID:    model.NewRequestID(),
		TaskID:       &env.taskID,
		RepositoryID: &env.repoID,
		WorktreeID:   &env.wtID,
		Refs:         []string{obs1.String()},
		Input:        orgInput1,
	}
	first := env.runMCPOrganize(req1)
	if first.Status != "ok" || first.Completeness != "proposal_only" ||
		first.ProposalRef == "" || first.AuditRef == "" || len(first.Items) != 1 {
		t.Fatalf("first MCPOrganize failed: %+v", first)
	}

	t.Run("open_and_post_accept_replay", func(t *testing.T) {
		assertReplay("open retry", req1, first)
		acceptPendingProposal(t, env, first.ProposalRef)
		assertReplay("post-accept retry", req1, first)
	})

	t.Run("post_reject_replay", func(t *testing.T) {
		draftRej := env.atomDraft(model.AtomKindFact, env.repoScope(), "org-rej", "records", "Rejected organize fact.", obs1)
		reqRej := MCPOrganizeRequest{
			RequestID:    model.NewRequestID(),
			TaskID:       &env.taskID,
			RepositoryID: &env.repoID,
			Refs:         []string{obs1.String()},
			Input:        env.orgInput("create", "new", nil, env.orgDraftPatch(draftRej), "create rejected fact"),
		}
		firstRej := env.runMCPOrganize(reqRej)
		if firstRej.Status != "ok" || firstRej.ProposalRef == "" {
			t.Fatalf("rejected-case seed failed: %+v", firstRej)
		}
		rejectPendingProposal(t, env, firstRej.ProposalRef)
		assertReplay("post-reject retry", reqRej, firstRej)
	})

	t.Run("mismatches", func(t *testing.T) {
		mismatchDraft := env.atomDraft(model.AtomKindFact, env.repoScope(), "org-idem", "records", "Different fact text.", obs1)
		base := req1
		cases := []struct {
			name   string
			mutate func(*MCPOrganizeRequest)
		}{
			{"different_draft_text", func(r *MCPOrganizeRequest) {
				r.Input = env.orgInput("create", "new", nil, env.orgDraftPatch(mismatchDraft), "create idempotent fact")
			}},
			{"different_reason", func(r *MCPOrganizeRequest) {
				r.Input = env.orgInput("create", "new", nil, env.orgDraftPatch(draft1), "altered reason reusing same request_id")
			}},
			{"different_refs", func(r *MCPOrganizeRequest) { r.Refs = []string{obs1.String(), obs2.String()} }},
			{"different_task_id", func(r *MCPOrganizeRequest) { r.TaskID = nil }},
			{"different_cwd_only", func(r *MCPOrganizeRequest) { r.CwdOnly = true }},
		}
		before := env.dbSnap()
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				r := base
				tc.mutate(&r)
				assertMCPWarning(t, tc.name, env.runMCPOrganize(r), "conflict", "idempotency_conflict")
				env.assertSnapUnchanged(tc.name, before)
			})
		}
	})

	t.Run("cross_action_mcp_add", func(t *testing.T) {
		addReqID := model.NewRequestID()
		addOut := env.runMCPAdd(MCPAddRequest{
			RequestID:    addReqID,
			RepositoryID: &env.repoID,
			Input:        "Decision: occupy addReqID for cross-action organize check.",
		})
		if addOut.Status != "ok" {
			t.Fatalf("seed MCPAdd failed: %+v", addOut)
		}
		afterAdd := env.dbSnap()
		cross := req1
		cross.RequestID = addReqID
		assertMCPWarning(t, "cross_action", env.runMCPOrganize(cross), "conflict", "idempotency_conflict")
		env.assertSnapUnchanged("cross_action", afterAdd)
	})

	t.Run("deprecate_replay_and_mismatch", func(t *testing.T) {
		depTarget, _ := env.submitAndAcceptAtom(env.atomDraft(model.AtomKindFact, env.repoScope(), "dep-idem", "records", "Deprecatable fact.", obs1))
		depRev := depTarget.RevisionID.String()
		depReq := MCPOrganizeRequest{
			RequestID:    model.NewRequestID(),
			TaskID:       &env.taskID,
			RepositoryID: &env.repoID,
			Refs:         []string{obs1.String()},
			Input:        env.orgInput("deprecate", depTarget.AtomID.String(), &depRev, map[string]any{}, "retire obsolete fact"),
		}
		firstDep := env.runMCPOrganize(depReq)
		if firstDep.Status != "ok" || firstDep.ProposalRef == "" {
			t.Fatalf("deprecate MCPOrganize failed: %+v", firstDep)
		}
		acceptPendingProposal(t, env, firstDep.ProposalRef)
		assertReplay("post-accept deprecate retry", depReq, firstDep)

		afterDep := env.dbSnap()
		depMismatch := depReq
		depMismatch.Input = env.orgInput(
			"deprecate", depTarget.AtomID.String(), &depRev, map[string]any{"extra": "changed"}, "retire obsolete fact",
		)
		assertMCPWarning(t, "deprecate_mismatch", env.runMCPOrganize(depMismatch), "conflict", "idempotency_conflict")
		env.assertSnapUnchanged("deprecate_mismatch", afterDep)
	})

	t.Run("core_open_and_post_accept_replay", func(t *testing.T) {
		supportAtom, _ := env.submitAndAcceptAtom(
			env.atomDraft(model.AtomKindFact, env.repoScope(), "core-support", "records", "Active support fact.", obs1),
		)
		globalDraft := env.atomDraft(model.AtomKindConstraint, model.GlobalScope(), "core-idem", "forbids", "Never commit tokens.", obs1)
		globalDraft.SupportsRevisionRefs = []model.RevisionID{supportAtom.RevisionID}
		globalAtom, _ := env.submitAndAcceptAtom(globalDraft)

		coreReq := MCPOrganizeRequest{
			RequestID:    model.NewRequestID(),
			TaskID:       &env.taskID,
			RepositoryID: &env.repoID,
			Refs:         []string{globalAtom.SourceObservationRefs[0].String()},
			Input: env.orgInput("create", "new", nil, map[string]any{
				"action":           "create",
				"atom_revision_id": globalAtom.RevisionID.String(),
				"scope_identity":   map[string]any{"kind": "global"},
			}, "nominate global core constraint"),
		}
		firstCore := env.runMCPOrganize(coreReq)
		if firstCore.Status != "ok" || firstCore.ProposalRef == "" {
			t.Fatalf("core MCPOrganize failed: %+v", firstCore)
		}
		assertReplay("open core retry", coreReq, firstCore)
		acceptPendingProposal(t, env, firstCore.ProposalRef)
		assertReplay("post-accept core retry", coreReq, firstCore)
	})
}

func TestMCPOrganizeDeniedInvalidAndNoDeltaDoNotBumpSeqCounter(t *testing.T) {
	env := newRevTestEnv(t)
	obs := revTestObs(0xd9)
	repos := env.seedBlockedRepos("evertrace-org", 200, false)

	openDraft := env.atomDraft(model.AtomKindFact, env.repoScope(), "open-dup", "records", "Open duplicate target.", obs)
	openInput := env.orgInput("create", "new", nil, env.orgDraftPatch(openDraft), "seed open proposal")
	env.mustTrustedOrgOK(obs, openInput)

	baseline := env.frontier()
	draftIn := func(rid model.RepositoryID, text, reason string) string {
		d := env.atomDraft(model.AtomKindFact, model.RepositoryScope(rid), "x", "records", text, obs)
		return env.orgInput("create", "new", nil, env.orgDraftPatch(d), reason)
	}
	fakeAtomID, fakeRev := model.NewAtomID().String(), model.NewRevisionID().String()

	cases := []struct {
		name             string
		req              MCPOrganizeRequest
		wantStatus       string
		wantCompleteness string
	}{
		{
			name: "denied_disabled_repo",
			req: MCPOrganizeRequest{
				RepositoryID: &repos.disabled, Refs: []string{obs.String()},
				Input: draftIn(repos.disabled, "Disabled repo fact.", "disabled repo call"),
			},
			wantStatus: "untrusted",
		},
		{
			name: "denied_revoked_repo",
			req: MCPOrganizeRequest{
				RepositoryID: &repos.revoked, Refs: []string{obs.String()},
				Input: draftIn(repos.revoked, "Revoked repo fact.", "revoked repo call"),
			},
			wantStatus: "untrusted",
		},
		{
			name: "denied_purged_repo",
			req: MCPOrganizeRequest{
				RepositoryID: &repos.purged, Refs: []string{obs.String()},
				Input: draftIn(repos.purged, "Purged repo fact.", "purged repo call"),
			},
			wantStatus: "untrusted",
		},
		{
			name: "denied_cross_repo",
			req: MCPOrganizeRequest{
				TaskID: &env.taskID, RepositoryID: &env.repoID, Refs: []string{obs.String()},
				Input: draftIn(repos.other, "Cross-repo fact.", "cross-repo call"),
			},
			wantStatus: "scope_unresolved",
		},
		{
			name: "invalid_pre_tx_noncanonical",
			req: MCPOrganizeRequest{
				TaskID: &env.taskID, RepositoryID: &env.repoID, Refs: []string{obs.String()},
				Input: `{ "v": 1, "op": "create", "target": "new", "expected_revision": null, "patch": {}, "reason": "spaces" }`,
			},
			wantStatus: "invalid_input",
		},
		{
			name: "invalid_in_tx_core_unavailable",
			req: MCPOrganizeRequest{
				TaskID: &env.taskID, RepositoryID: &env.repoID, CwdOnly: true, Refs: []string{obs.String()},
				Input: env.orgInput("create", "new", nil, map[string]any{
					"action":           "create",
					"atom_revision_id": fakeRev,
					"scope_identity":   map[string]any{"kind": "global"},
				}, "cwd_only core nomination rejected in tx"),
			},
			wantStatus: "invalid_input",
		},
		{
			name: "conflict_in_tx_missing_target",
			req: MCPOrganizeRequest{
				TaskID: &env.taskID, RepositoryID: &env.repoID, Refs: []string{obs.String()},
				Input: env.orgInput("deprecate", fakeAtomID, &fakeRev, map[string]any{}, "deprecate missing atom"),
			},
			wantStatus: "conflict",
		},
		{
			name: "no_delta_duplicate_new_request_id",
			req: MCPOrganizeRequest{
				TaskID: &env.taskID, RepositoryID: &env.repoID, Refs: []string{obs.String()},
				Input: openInput,
			},
			wantStatus:       "ok",
			wantCompleteness: "no_delta",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			out := env.runMCPOrganize(tc.req)
			if out.Status != tc.wantStatus {
				t.Fatalf("status=%q, want %q (out=%+v)", out.Status, tc.wantStatus, out)
			}
			if tc.wantCompleteness != "" && out.Completeness != tc.wantCompleteness {
				t.Fatalf("completeness=%q, want %q (out=%+v)", out.Completeness, tc.wantCompleteness, out)
			}
			if after := env.frontier(); after != baseline {
				t.Fatalf("bumped store_meta.seq_counter: before=%d after=%d", baseline, after)
			}
		})
	}
}

func TestMCPAddWorkAnnotationBlockedAndPurgedRepoDenied(t *testing.T) {
	env := newRevTestEnv(t)
	ctx := context.Background()
	repos := env.seedBlockedRepos("evertrace-wa", 300, true)

	obsUnbound := revTestObs(0xe2)
	obsActive := revTestObs(0xe3)
	obsDisabled := revTestObs(0xe4)
	obsRevoked := revTestObs(0xe5)
	obsPurged := revTestObs(0xe6)

	env.seedHostObs(obsUnbound, "sess-wa-acl", "wa-unbound", 1, nil, nil)
	env.seedHostObs(obsActive, "sess-wa-acl", "wa-active", 1, &env.repoID, nil)
	env.seedHostObs(obsDisabled, "sess-wa-acl", "wa-disabled", 1, &repos.disabled, nil)
	env.seedHostObs(obsRevoked, "sess-wa-acl", "wa-revoked", 1, &repos.revoked, nil)
	env.seedHostObs(obsPurged, "sess-wa-acl", "wa-purged", 1, &repos.purged, nil)

	taskByWS := model.NewTaskID()
	taskByMembership := model.NewTaskID()
	taskCompletedRevoked := model.NewTaskID()

	env.seedTask(taskByWS, "active", "Old disabled goal", `{}`)
	if err := env.store.WithWriteTx(ctx, func(tx *store.Tx) error {
		return tx.UpsertWorkstream(store.Workstream{
			RevisionID:   model.NewRevisionID().String(),
			WorkstreamID: model.NewWorkstreamID().String(),
			IsCurrent:    true,
			TaskID:       taskByWS.String(),
			RepositoryID: opsPtr(repos.disabled.String()),
			Status:       "active",
			PayloadJSON:  `{}`,
		})
	}); err != nil {
		t.Fatal(err)
	}
	scopeMemJSON := func(rid model.RepositoryID) string {
		return mustMarshalCanonical(t, map[string]any{
			"scope_memberships": []map[string]any{{"repository_instance_id": rid.String()}},
		})
	}
	env.seedTask(taskByMembership, "active", "Purged membership task", scopeMemJSON(repos.purged))
	env.seedTask(taskCompletedRevoked, "completed", "Closed revoked goal", scopeMemJSON(repos.revoked))

	makeRoot := func(tid model.TaskID, goal string) string {
		return waPayloadJSON(t, "root", tid, goal, map[string]any{
			"workstream": waWorkstream(model.NewWorkstreamID(), "Must not persist", "acl", nil),
		})
	}
	contJSON := waPayloadJSON(t, "continue", model.NewTaskID(), "Closed revoked goal", map[string]any{
		"from_task_id": taskCompletedRevoked.String(),
	})

	waReq := func(repo *model.RepositoryID, wt *model.WorktreeID, obs model.SourceObservationID, input string) MCPAddRequest {
		return MCPAddRequest{
			SessionID:    "sess-wa-acl",
			ExactClaim:   true,
			RepositoryID: repo,
			WorktreeID:   wt,
			Refs:         []string{obs.String()},
			Input:        input,
		}
	}

	baseline := env.dbSnap()
	cases := []struct {
		name       string
		req        MCPAddRequest
		wantStatus string
	}{
		{"req_repo_disabled", waReq(&repos.disabled, &repos.wtDis, obsUnbound, makeRoot(model.NewTaskID(), "Disabled repo")), "untrusted"},
		{"req_repo_revoked", waReq(&repos.revoked, &repos.wtRev, obsUnbound, makeRoot(model.NewTaskID(), "Revoked repo")), "untrusted"},
		{"req_repo_purged", waReq(&repos.purged, nil, obsUnbound, makeRoot(model.NewTaskID(), "Purged repo")), "untrusted"},
		{"req_wt_only_disabled", waReq(nil, &repos.wtDis, obsUnbound, makeRoot(model.NewTaskID(), "Disabled wt")), "untrusted"},
		{"req_wt_only_purged_missing", waReq(nil, &repos.wtPurge, obsUnbound, makeRoot(model.NewTaskID(), "Purged wt")), "untrusted"},
		{"root_source_disabled_repo", waReq(nil, nil, obsDisabled, makeRoot(model.NewTaskID(), "Disabled root obs")), "untrusted"},
		{"root_source_revoked_repo", waReq(nil, nil, obsRevoked, makeRoot(model.NewTaskID(), "Revoked root obs")), "untrusted"},
		{"root_source_purged_repo", waReq(nil, nil, obsPurged, makeRoot(model.NewTaskID(), "Purged root obs")), "untrusted"},
		{"existing_task_workstream_disabled_repo", waReq(&env.repoID, nil, obsActive, makeRoot(taskByWS, "Hijack disabled")), "scope_unresolved"},
		{"existing_task_membership_purged_repo", waReq(&env.repoID, nil, obsActive, makeRoot(taskByMembership, "Hijack purged")), "scope_unresolved"},
		{"continuation_from_revoked_task", waReq(&env.repoID, nil, obsActive, contJSON), "scope_unresolved"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			assertMCPStatus(t, tc.name, env.runMCPAdd(tc.req), tc.wantStatus)
			env.assertSnapUnchanged(tc.name, baseline)
		})
	}
}

func TestMCPAddWorkAnnotationIdempotencyReplayAndMismatchConflict(t *testing.T) {
	env := newRevTestEnv(t)
	obs1, obs2 := revTestObs(0xfa), revTestObs(0xfb)
	env.seedHostObs(obs1, "sess-wa-idem", "wa-idem-1", 1, &env.repoID, &env.wtID)
	env.seedHostObs(obs2, "sess-wa-idem", "wa-idem-2", 2, &env.repoID, &env.wtID)

	taskID := model.NewTaskID()
	wsID := model.NewWorkstreamID()
	waJSON := waPayloadJSON(t, "root", taskID, "Idempotent work annotation goal", map[string]any{
		"workstream": waWorkstream(wsID, "Idempotent stream goal", "idempotency", nil),
	})

	req1 := MCPAddRequest{
		RequestID:    model.NewRequestID(),
		SessionID:    "sess-wa-idem",
		ExactClaim:   true,
		RepositoryID: &env.repoID,
		WorktreeID:   &env.wtID,
		Refs:         []string{obs1.String()},
		Input:        waJSON,
	}
	first := env.runMCPAdd(req1)
	if first.Status != "partial" || first.ObservationRef == "" || first.AuditRef == "" || len(first.Items) != 2 {
		t.Fatalf("first work_annotation failed: %+v", first)
	}

	t.Run("immediate_replay", func(t *testing.T) {
		afterFirst := env.dbSnap()
		assertSameMCPOutcome(t, "immediate retry", env.runMCPAdd(req1), first)
		env.assertSnapUnchanged("immediate retry", afterFirst)
	})

	updateJSON := waPayloadJSON(t, "root", taskID, "Updated work annotation goal", map[string]any{
		"expected_task_revision": first.Items[0].ObjectRevisionRef,
	})
	updated := env.runMCPAdd(MCPAddRequest{
		SessionID:    "sess-wa-idem",
		ExactClaim:   true,
		RepositoryID: &env.repoID,
		WorktreeID:   &env.wtID,
		Refs:         []string{obs1.String()},
		Input:        updateJSON,
	})
	if updated.Status != "partial" || updated.Items[0].ObjectRevisionRef == first.Items[0].ObjectRevisionRef {
		t.Fatalf("task update work_annotation failed: %+v", updated)
	}
	afterUpdate := env.dbSnap()

	t.Run("post_update_replay", func(t *testing.T) {
		assertSameMCPOutcome(t, "post-update retry", env.runMCPAdd(req1), first)
		env.assertSnapUnchanged("post-update retry", afterUpdate)
	})

	otherTaskJSON := waPayloadJSON(t, "root", model.NewTaskID(), "Different task reusing req1.RequestID", nil)
	t.Run("mismatches", func(t *testing.T) {
		cases := []struct {
			name   string
			mutate func(*MCPAddRequest)
		}{
			{"different_task_id", func(r *MCPAddRequest) { r.Input = otherTaskJSON }},
			{"different_refs", func(r *MCPAddRequest) { r.Refs = []string{obs2.String()} }},
			{"different_worktree_anchor", func(r *MCPAddRequest) { r.WorktreeID = nil }},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				r := req1
				tc.mutate(&r)
				assertMCPWarning(t, tc.name, env.runMCPAdd(r), "conflict", "idempotency_conflict")
				env.assertSnapUnchanged(tc.name, afterUpdate)
			})
		}
	})

	t.Run("cross_action_note", func(t *testing.T) {
		noteReqID := model.NewRequestID()
		noteOut := env.runMCPAdd(MCPAddRequest{
			RequestID:    noteReqID,
			RepositoryID: &env.repoID,
			Input:        "Decision: occupy noteReqID before work_annotation reuse.",
		})
		if noteOut.Status != "ok" {
			t.Fatalf("seed MCPAdd note failed: %+v", noteOut)
		}
		afterNote := env.dbSnap()
		cross := req1
		cross.RequestID = noteReqID
		cross.Input = otherTaskJSON
		assertMCPWarning(t, "cross_action", env.runMCPAdd(cross), "conflict", "idempotency_conflict")
		env.assertSnapUnchanged("cross_action", afterNote)
	})

	t.Run("post_revoke_replay_untrusted", func(t *testing.T) {
		env.execSQL(`UPDATE repositories SET trust_revoked = 1 WHERE repository_id = ?`, env.repoID.String())
		afterRevoke := env.dbSnap()
		assertMCPStatus(t, "post_revoke", env.runMCPAdd(req1), "untrusted")
		env.assertSnapUnchanged("post_revoke", afterRevoke)
	})
}
