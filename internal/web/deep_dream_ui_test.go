package web

import (
	"context"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"evertrace/internal/codec"
	"evertrace/internal/governance"
	"evertrace/internal/ipc"
	"evertrace/internal/model"
	"evertrace/internal/store"
)

// Faithful Go port of evertrace-r/webui/tests/test_deep_dream_ui.py.

func sampleProcedureDraft(title string) model.ProcedureDraft {
	return model.ProcedureDraft{
		Title:   title,
		Summary: "统一后的构建与回归排查流程。",
		Kind:    model.ProcedureKindWorkflow,
		Scope:   model.RepositoryScope(testRepoID),
		When: model.ProcedureWhen{
			Stage:    "diagnose",
			Goals:    codec.NonNilSlice[string]{"排查失败测试"},
			Targets:  codec.NonNilSlice[string]{"pytest"},
			Signals:  codec.NonNilSlice[string]{"exit code != 0"},
			Requires: codec.NonNilSlice[string]{},
			Excludes: codec.NonNilSlice[string]{},
		},
		ConditionIRVersion: 1,
		ApplicabilityExpr:  model.ConstraintAll(),
		AvoidExpr:          model.ConstraintNot(model.ConstraintAll()),
		CompletionExpr:     model.ConstraintAll(),
		Actions: model.ProcedureActions{
			Stages:   codec.NonNilSlice[string]{"先运行最窄失败测试", "定位根因并验证修复"},
			Branches: codec.NonNilSlice[model.ProcedureBranch]{},
			Avoid:    codec.NonNilSlice[string]{"盲目修改无关模块"},
		},
		Done: model.ProcedureDone{
			Success: codec.NonNilSlice[string]{"目标测试通过"},
			Abort:   codec.NonNilSlice[string]{"依赖环境不可用"},
			Verify:  codec.NonNilSlice[string]{"运行 go test ./internal/web/..."},
		},
		Pitfalls:            codec.NonNilSlice[string]{"不要跳过回归检查"},
		EvidenceRefs:        codec.NonNilSlice[string]{testDigest1, testDigest2},
		SupportRevisionRefs: codec.NonNilSlice[model.RevisionID]{},
	}
}

func TestDeepDreamTriggerRouteGuardsAndErrorMapping(t *testing.T) {
	var calls []*model.RepositoryID
	var triggerErr error

	env := newTestEnv(t, func(o *Options) {
		o.TriggerDeepDream = func(_ context.Context, repoID *model.RepositoryID) (*ipc.DeepDreamTriggerResponse, error) {
			calls = append(calls, repoID)
			if triggerErr != nil {
				return nil, triggerErr
			}
			return &ipc.DeepDreamTriggerResponse{
				Status:              ipc.DeepDreamQueued,
				QueuedJobIDs:        codec.NonNilSlice[model.JobID]{model.JobID(testJobID)},
				SkippedRepositories: 0,
			}, nil
		}
	})
	cookie, csrf := env.login()

	// Valid specific repo, explicit nil, and empty {} payloads.
	code, resp, _ := env.postJSON(cookie, csrf, "/api/trigger-deep-dream", map[string]any{"repository_id": testRepoID})
	if code != 200 || resp["status"] != "queued" {
		t.Fatalf("repo trigger failed: %d %v", code, resp)
	}
	code, _, _ = env.postJSON(cookie, csrf, "/api/trigger-deep-dream", map[string]any{"repository_id": nil})
	if code != 200 {
		t.Fatalf("null repo trigger failed: %d", code)
	}
	code, _, _ = env.postJSON(cookie, csrf, "/api/trigger-deep-dream", map[string]any{})
	if code != 200 {
		t.Fatalf("empty trigger failed: %d", code)
	}
	if len(calls) != 3 || calls[0] == nil || calls[0].String() != testRepoID || calls[1] != nil || calls[2] != nil {
		t.Fatalf("unexpected trigger calls: %+v", calls)
	}

	// Invalid repository_id or unexpected fields -> 400 invalid_input.
	for _, bad := range []map[string]any{
		{"repository_id": "repo:invalid"},
		{"repository_id": testWorktreeID},
		{"repository_id": 42},
		{"repository_id": nil, "extra": true},
	} {
		c, errResp, _ := env.postJSON(cookie, csrf, "/api/trigger-deep-dream", bad)
		if c != 400 || errResp["error"] != "invalid_input" {
			t.Errorf("bad payload %v expected 400 invalid_input, got %d %v", bad, c, errResp)
		}
	}

	// Method GET -> 405.
	reqGet := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:8765/api/trigger-deep-dream", nil)
	reqGet.Host = "127.0.0.1:8765"
	reqGet.Header.Set("X-EverTrace-Web", "1")
	reqGet.AddCookie(cookie)
	recGet := httptest.NewRecorder()
	env.srv.ServeHTTP(recGet, reqGet)
	if recGet.Code != http.StatusMethodNotAllowed {
		t.Errorf("GET trigger expected 405, got %d", recGet.Code)
	}

	// Transport/internal failure -> HTTP 200 {"status":"unknown","request_id":null}.
	triggerErr = model.NewError(model.ErrorInternal, "daemon_unavailable")
	codeLost, respLost, _ := env.postJSON(cookie, csrf, "/api/trigger-deep-dream", map[string]any{})
	if codeLost != 200 || respLost["status"] != "unknown" || respLost["request_id"] != nil {
		t.Errorf("transport loss expected 200 unknown, got %d %v", codeLost, respLost)
	}

	// Explicit daemon errors map to exact HTTP codes.
	for _, tc := range []struct {
		errCode model.ErrorCode
		status  int
	}{
		{model.ErrorMaintenanceMode, 503},
		{model.ErrorUntrusted, 403},
		{model.ErrorNotFound, 404},
	} {
		triggerErr = model.NewError(tc.errCode, string(tc.errCode))
		c, r, _ := env.postJSON(cookie, csrf, "/api/trigger-deep-dream", map[string]any{})
		if c != tc.status || r["error"] != string(tc.errCode) {
			t.Errorf("error %s expected %d, got %d %v", tc.errCode, tc.status, c, r)
		}
	}
}

func TestDeepDreamProcedureDeprecateWithoutDraftAndMergeReview(t *testing.T) {
	env := newTestEnv(t, nil)
	seedRepoAndWorktree(t, env.store, filepath.Join(env.dir, "EverTrace"))

	baseDraft := sampleProcedureDraft("旧排障流程")
	baseProc := &model.ProcedureRevision{
		ProcedureID: testProcID,
		RevisionID:  testProcRevA,
		Draft:       baseDraft,
	}

	// 1. Procedure deprecate proposal WITHOUT draft: XSS-escaped reason, no editor/coverage/usage, base <details open>.
	reason := "已被新的统一验证流程替代 <script>alert(1)</script>"
	ddReason := "deep_dream_v1"
	depProp := &model.RevisionProposal{
		ProposalID:         testPropID,
		ProposalRevisionID: testPropRevID,
		TargetKind:         model.ProposalTargetProcedure,
		BaseRevisionID:     ptrRev(testProcRevA),
		Operation:          model.ProposalOpDeprecate,
		Payload: model.ProposalPayload{
			Kind:      model.ProposalTargetProcedure,
			Procedure: &model.ProcedureProposalPayload{Operation: model.ProposalOpDeprecate, Reason: reason},
		},
		EvidenceRefs:     codec.NonNilSlice[string]{testDigest1, testDigest2},
		SourceCohortRefs: codec.NonNilSlice[string]{testDigest1, testDigest2},
		Eligibility:      model.EligibilityManualRequired,
		Status:           model.ProposalStatusPending,
		ReviewReason:     &ddReason,
	}
	prev := buildPreviewForProposal(*depProp)
	if prev.Title != "弃用方法提案" || !strings.Contains(prev.Excerpt, "已被新的统一验证流程替代") {
		t.Fatalf("unexpected deprecate preview: %+v", prev)
	}

	depView := &governance.ProposalReviewView{
		Frontier:                    120,
		Proposal:                    depProp,
		BaseProcedure:               baseProc,
		ConfirmationDigest:          testDigestHex,
		PlainAcceptEligible:         true,
		WebAcceptAvailable:          true,
		WebDispositionAvailable:     true,
		WebEditAvailable:            false,
		IsProcedureDeprecateNoDraft: true,
	}
	depVM := env.srv.buildProposalReviewData(context.Background(), depView, "")
	depHTML, err := env.srv.renderTemplate("proposal_review.html", depVM)
	if err != nil {
		t.Fatalf("render deprecate proposal_review.html: %v", err)
	}
	for _, must := range []string{
		"<h4>弃用理由</h4>",
		"已被新的统一验证流程替代",
		"确认弃用此 Procedure",
		`data-proposal-accept="deprecate"`,
		`data-target-kind="procedure"`,
		"深度整理",
		`<details class="compact-meta" open>`,
		"原基准修订",
	} {
		if !strings.Contains(depHTML, must) {
			t.Errorf("deprecate HTML missing %q", must)
		}
	}
	for _, forbidden := range []string{
		"<script>alert(1)</script>",
		"data-procedure-edit",
		"原生能力覆盖",
		"data-procedure-usage",
	} {
		if strings.Contains(depHTML, forbidden) {
			t.Errorf("deprecate HTML must not contain %q", forbidden)
		}
	}

	// 2. Procedure merge proposal: merged_revision_refs, coverage, usage, Description before 步骤, deep_dream_v1:<detail>.
	mergeReason := "deep_dream_v1:merged duplicate workflows"
	mergedDraft := sampleProcedureDraft("合并后排障流程")
	mergeProp := &model.RevisionProposal{
		ProposalID:         testPropID,
		ProposalRevisionID: testPropRevID,
		TargetKind:         model.ProposalTargetProcedure,
		BaseRevisionID:     ptrRev(testProcRevA),
		Operation:          model.ProposalOpMerge,
		Payload: model.ProposalPayload{
			Kind: model.ProposalTargetProcedure,
			Procedure: &model.ProcedureProposalPayload{
				Operation:          model.ProposalOpMerge,
				Draft:              &mergedDraft,
				MergedRevisionRefs: codec.NonNilSlice[model.RevisionID]{testProcRevA, testProcRevB},
			},
		},
		EvidenceRefs:     codec.NonNilSlice[string]{testDigest1, testDigest2},
		SourceCohortRefs: codec.NonNilSlice[string]{testDigest1, testDigest2},
		Eligibility:      model.EligibilityManualRequired,
		Status:           model.ProposalStatusPending,
		ReviewReason:     &mergeReason,
	}
	mergeView := &governance.ProposalReviewView{
		Frontier:                120,
		Proposal:                mergeProp,
		BaseProcedure:           baseProc,
		ConfirmationDigest:      testDigestHex,
		MergeAndAcceptEligible:  true,
		WebAcceptAvailable:      true,
		WebDispositionAvailable: true,
		WebEditAvailable:        true,
	}
	mergeVM := env.srv.buildProposalReviewData(context.Background(), mergeView, "")
	mergeHTML, err := env.srv.renderTemplate("proposal_review.html", mergeVM)
	if err != nil {
		t.Fatalf("render merge proposal_review.html: %v", err)
	}
	for _, must := range []string{
		"拟合并的精确修订",
		`data-revision="` + testProcRevA + `"`,
		`data-revision="` + testProcRevB + `"`,
		`data-kind="procedure_revision"`,
		"合并后排障流程",
		"原生能力覆盖",
		"data-procedure-usage",
		"确认合并并接受",
		`data-proposal-accept="merge"`,
		"深度整理：merged duplicate workflows",
		"适用场景（Description）",
		"技术参数与 IR（高级）",
	} {
		if !strings.Contains(mergeHTML, must) {
			t.Errorf("merge HTML missing %q", must)
		}
	}
	if strings.Index(mergeHTML, "适用场景（Description）") >= strings.Index(mergeHTML, "<h3>步骤</h3>") {
		t.Errorf("expected Description before 步骤")
	}
	if strings.Index(mergeHTML, "适用阶段") >= strings.Index(mergeHTML, "<h3>步骤</h3>") {
		t.Errorf("expected 适用阶段 before 步骤")
	}
}

func TestDeepDreamJobLabelsProposalHistoryAtomReviewAndSeedCreation(t *testing.T) {
	env := newTestEnv(t, nil)
	seedRepoAndWorktree(t, env.store, filepath.Join(env.dir, "EverTrace"))

	// Seed digest + episode so source_digests pills resolve episode_label.
	epRevID := newUUIDv7String()
	epID := "ep:" + newUUIDv7String()
	ep := model.WorkEpisode{
		EpisodeID:       model.WorkEpisodeID(epID),
		RevisionID:      model.RevisionID(epRevID),
		TaskID:          testTaskID,
		WorkstreamID:    model.WorkstreamID("ws:" + newUUIDv7String()),
		LifecycleStatus: model.EpisodeClosed,
		BoundaryStatus:  model.BoundaryConfirmed,
		PhaseContract: model.PhaseContract{
			PhaseKind:  model.PhaseVerify,
			PhaseLabel: "修复 LLM 预算核算",
			LocalGoal:  "确保每日预算准确",
		},
	}
	rawEp, _ := codec.MarshalCanonical(ep)
	epIDObj := model.WorkEpisodeID(epID)
	epRevObj := model.RevisionID(epRevID)
	dig := model.SemanticDigest{
		SemanticDigestID:  testDigest1,
		EpisodeID:         &epIDObj,
		EpisodeRevisionID: &epRevObj,
		Status:            model.DigestStatusLLMEnriched,
		CreatedAtUS:       1_700_000_000_000_000,
	}
	rawDig, _ := codec.MarshalCanonical(dig)
	_ = env.store.WithWriteTx(context.Background(), func(tx *store.Tx) error {
		if err := tx.UpsertWorkEpisode(store.WorkEpisode{
			RevisionID: epRevID, EpisodeID: epID, IsCurrent: true, TaskID: testTaskID,
			WorkstreamID: ep.WorkstreamID.String(), LifecycleStatus: "closed", BoundaryStatus: "confirmed",
			SourceWatermark: 1, SemanticWatermark: 1, PayloadJSON: string(rawEp),
		}); err != nil {
			return err
		}
		return tx.UpsertSemanticDigest(store.SemanticDigest{
			SemanticDigestID: testDigest1, EpisodeID: &epID, Status: "llm_enriched", TriggerKind: "episode_finalization",
			FromWatermark: 0, ToWatermark: 1, CreatedAtUS: 1_700_000_000_000_000, PayloadJSON: string(rawDig),
		})
	})

	// 1. Jobs & Job Detail labels for deep_dream_v1 and procedure_distillation_v1.
	jobsHTML, err := env.srv.renderTemplate("jobs.html", JobsData{
		MainJobs: []JobListItemView{
			{JobID: testJobID, Kind: "deep_dream_v1", State: "succeeded", Status: PresentJobStatus("succeeded", nil, 0), TargetRevision: testRepoID, Attempt: 1, TerminalReason: "completed"},
			{JobID: "019d0000-0000-7000-8000-0000000000ab", Kind: "procedure_distillation_v1", State: "queued", Status: PresentJobStatus("queued", nil, 0), TargetRevision: testRepoID},
		},
	})
	if err != nil {
		t.Fatalf("render jobs.html: %v", err)
	}
	if !strings.Contains(jobsHTML, ">深度整理</span>") || !strings.Contains(jobsHTML, ">方法提炼</span>") {
		t.Errorf("jobs.html missing Deep Dream / Procedure Distillation labels: %s", jobsHTML)
	}
	jobDetailHTML, err := env.srv.renderTemplate("job_detail.html", JobDetailData{
		Job:    &JobDetailView{JobID: testJobID, Kind: "deep_dream_v1", Attempt: 1, ModelID: "test-model", TerminalReason: "completed", TargetRevision: testRepoID, AlgorithmRevision: 1},
		Status: PresentJobStatus("succeeded", nil, 0),
	})
	if err != nil || !strings.Contains(jobDetailHTML, "<h2>深度整理</h2>") {
		t.Errorf("job_detail.html missing Deep Dream heading: %v", err)
	}

	// 2. Proposal history for DeepDreamDescriptive & deep_dream_merged.
	ddMerged := "deep_dream_merged"
	histProp := model.RevisionProposal{
		ProposalID:         testPropID,
		ProposalRevisionID: testPropRevID,
		TargetKind:         model.ProposalTargetAtom,
		Operation:          model.ProposalOpCreate,
		Status:             model.ProposalStatusAccepted,
		ReviewReason:       &ddMerged,
		SourceCohortRefs:   codec.NonNilSlice[string]{testDigest1, testDigest2},
		EvidenceRefs:       codec.NonNilSlice[string]{testDigest1, testDigest2},
		Acceptance: &model.ProposalAcceptance{
			ReviewerIdentity:           "deep_dream_v1:" + testJobID,
			AcceptanceEventRef:         testJobID,
			ReviewedProposalRevisionID: "019d0000-0000-7000-8000-000000000009",
			AcceptedTarget:             model.AcceptedProposalTarget{Kind: model.AcceptedTargetAtom, AtomID: testAtomID, AtomRevisionID: testAtomRevID},
			AuthorityBasis: model.ProposalAcceptanceAuthority{
				Kind:              model.AcceptanceAuthorityDeepDreamDescriptive,
				JobID:             testJobID,
				CorroboratingRefs: codec.NonNilSlice[string]{testDigest1, testDigest2},
			},
			AcceptedAtUS: 1_700_000_000_000_000,
		},
	}
	histHTML, err := env.srv.renderTemplate("proposal_history.html", buildProposalHistoryData(histProp, "仓库：EverTrace", nil))
	if err != nil {
		t.Fatalf("render proposal_history.html: %v", err)
	}
	for _, must := range []string{"data-deep-dream-automatic-audit", "深度整理自动接受", "深度整理已合并", testJobID, testDigest1, testDigest2} {
		if !strings.Contains(histHTML, must) {
			t.Errorf("proposal_history.html missing %q", must)
		}
	}

	// 3. Index toolbar has #deep-dream-trigger & #deep-dream-status, zero inline on*=.
	indexHTML, err := env.srv.renderTemplate("index.html", IndexPageData{SearchForm: buildSearchFormData()})
	if err != nil {
		t.Fatalf("render index.html: %v", err)
	}
	for _, must := range []string{`id="deep-dream-trigger"`, `>深度整理</button>`, `id="deep-dream-status"`, `role="status"`} {
		if !strings.Contains(indexHTML, must) {
			t.Errorf("index.html missing %q", must)
		}
	}
	if regexp.MustCompile(`(?i)<[^>]*\son[a-z]+\s*=`).MatchString(indexHTML) {
		t.Errorf("index.html contains inline event handler")
	}

	// 4. Atom review shows resolved repo name, phase applicability, source_digests pills, collapsed technical IR.
	atomDraft := model.AtomDraft{
		Kind:              model.AtomKindFact,
		EpistemicStatus:   model.EpistemicUnverified,
		Scope:             model.RepositoryScope(testRepoID),
		ApplicabilityExpr: model.ApplicabilityConstraint(model.ConstraintEq("phase_kind", model.TextValue("verify"))),
		ValidityInterval:  model.ValidityInterval{ValidFromUS: 1_700_000_000_000_000},
		Provenance:        codec.NonNilSlice[model.AtomProvenance]{model.ProvenanceLlmDerived},
		EvidenceRefs:      codec.NonNilSlice[string]{"obs:0001"},
		Value: model.AtomValue{
			Subject:    "EverTrace 后台调度器配置重载",
			Text:       "在 EverTrace 中修改 config.toml 淘汰旧任务时，必须重启服务执行一次 tick。",
			Predicate:  "需重启执行 tick 才淘汰旧任务",
			Qualifiers: codec.NonNilSlice[model.SemanticQualifier]{{Name: "适用场景", Value: "修改 config.toml"}},
		},
	}
	atomProp := &model.RevisionProposal{
		ProposalID:         testPropID,
		ProposalRevisionID: testPropRevID,
		TargetKind:         model.ProposalTargetAtom,
		Operation:          model.ProposalOpCreate,
		Status:             model.ProposalStatusPending,
		Eligibility:        model.EligibilityManualRequired,
		EvidenceRefs:       codec.NonNilSlice[string]{testDigest1},
		SourceCohortRefs:   codec.NonNilSlice[string]{"obs:0001"},
		Payload:            model.ProposalPayload{Kind: model.ProposalTargetAtom, Atom: &model.AtomProposalPayload{Operation: model.ProposalOpCreate, Draft: &atomDraft}},
	}
	atomVM := env.srv.buildProposalReviewData(context.Background(), &governance.ProposalReviewView{
		Frontier:                120,
		Proposal:                atomProp,
		ConfirmationDigest:      testDigestHex,
		PlainAcceptEligible:     true,
		WebAcceptAvailable:      true,
		WebDispositionAvailable: true,
	}, "")
	atomHTML, err := env.srv.renderTemplate("proposal_review.html", atomVM)
	if err != nil {
		t.Fatalf("render atom review: %v", err)
	}
	for _, must := range []string{"仓库：EverTrace", "阶段：验证", "适用场景", "修复 LLM 预算核算", "结构化字段与技术详情（高级）"} {
		if !strings.Contains(atomHTML, must) {
			t.Errorf("atom review missing %q", must)
		}
	}
	if strings.Contains(atomHTML, `<details class="compact-meta" open>`+"\n    <summary>结构化字段与技术详情（高级）</summary>") {
		t.Errorf("repository-scoped atom review technical details should stay collapsed")
	}

	// 5. proposal_creation.html renders procedure_seed option + build preset + API validates & creates seed!
	createHTML, err := env.srv.renderTemplate("proposal_creation.html", ProposalCreationData{
		Scope:        map[string]any{"kind": "repository", "repository_instance_id": testRepoID},
		ScopeKind:    "repository",
		ScopeDisplay: "仓库：EverTrace",
		Reference:    testRepoID,
		Frontier:     "42",
		RequestID:    testJobID,
	})
	if err != nil {
		t.Fatalf("render proposal_creation.html: %v", err)
	}
	for _, must := range []string{`value="procedure_seed"`, `data-seed-preset="build"`, "适用场景（Description）"} {
		if !strings.Contains(createHTML, must) {
			t.Errorf("proposal_creation.html missing %q", must)
		}
	}

	cookie, csrf := env.login()
	code, resp, _ := env.postJSON(cookie, csrf, "/api/proposal-creation", map[string]any{
		"request_id": newUUIDv7String(),
		"frontier":   "1",
		"scope":      map[string]any{"kind": "repository", "repository_instance_id": testRepoID},
		"kind":       "procedure_seed",
		"content": map[string]any{
			"kind":        "workflow",
			"title":       "本地发布流程",
			"description": "发布本地二进制时启用，不用于仅跑单测。",
			"excludes":    []string{"仅跑单测", "  "},
		},
	})
	if code != 200 || resp["status"] != "applied" {
		t.Fatalf("procedure_seed creation failed: %d %v", code, resp)
	}
}

func ptrRev(r model.RevisionID) *model.RevisionID { return &r }
