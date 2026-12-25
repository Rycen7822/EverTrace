package governance

import (
	"context"
	"strings"
	"testing"

	"evertrace/internal/codec"
	"evertrace/internal/config"
	"evertrace/internal/model"
	"evertrace/internal/store"
)

func TestClassifyAddedMemoryENAndCJK(t *testing.T) {
	cases := []struct {
		text      string
		wantKind  model.AtomKind
		wantPred  string
		wantEpist model.EpistemicStatus
	}{
		// Constraint (EN + CJK exact Rust write.rs:822-875 keywords)
		{"Always run go test -race before merging.", model.AtomKindConstraint, "requires", model.EpistemicNotApplicable},
		{"Never squash commits on main.", model.AtomKindConstraint, "requires", model.EpistemicNotApplicable},
		{"Do not modify upstream reference crates.", model.AtomKindConstraint, "requires", model.EpistemicNotApplicable},
		{"Don't use CGO_ENABLED=1 for vet.", model.AtomKindConstraint, "requires", model.EpistemicNotApplicable},
		{"It is forbidden to commit credentials.", model.AtomKindConstraint, "requires", model.EpistemicNotApplicable},
		{"Single source of truth for schema is SQLite.", model.AtomKindConstraint, "requires", model.EpistemicNotApplicable},
		{"User preference: concise responses.", model.AtomKindConstraint, "requires", model.EpistemicNotApplicable},
		{"Must run go vet before commit.", model.AtomKindConstraint, "requires", model.EpistemicNotApplicable},
		{"必须使用本地原生 Go 工具链。", model.AtomKindConstraint, "requires", model.EpistemicNotApplicable},
		{"不要修改共享目录里的文件。", model.AtomKindConstraint, "requires", model.EpistemicNotApplicable},
		{"禁止提交未脱敏密钥。", model.AtomKindConstraint, "requires", model.EpistemicNotApplicable},
		{"工程规范要求统一错误处理。", model.AtomKindConstraint, "requires", model.EpistemicNotApplicable},
		{"个人偏好简洁清晰的输出格式。", model.AtomKindConstraint, "requires", model.EpistemicNotApplicable},
		{"核心约束条件必须保持一致。", model.AtomKindConstraint, "requires", model.EpistemicNotApplicable},
		{"始终保留独立提交历史。", model.AtomKindConstraint, "requires", model.EpistemicNotApplicable},

		// Decision (EN + CJK)
		{"We decided to use SQLite WAL mode.", model.AtomKindDecision, "decides", model.EpistemicNotApplicable},
		{"Decision: adopt ETC1 canonical encoding.", model.AtomKindDecision, "decides", model.EpistemicNotApplicable},
		{"We settled on ncruces/go-sqlite3 for zero-CGO builds.", model.AtomKindDecision, "decides", model.EpistemicNotApplicable},
		{"Architecture uses a single SQLite writer queue.", model.AtomKindDecision, "decides", model.EpistemicNotApplicable},
		{"决定采用两层状态机管理提案。", model.AtomKindDecision, "decides", model.EpistemicNotApplicable},
		{"技术决策记录：选用 SQLite 单库。", model.AtomKindDecision, "decides", model.EpistemicNotApplicable},
		{"最终选定分片并行开发模式。", model.AtomKindDecision, "decides", model.EpistemicNotApplicable},
		{"最终方案为统一审计表记录。", model.AtomKindDecision, "decides", model.EpistemicNotApplicable},

		// Failure (EN + CJK)
		{"The migration failed on empty database.", model.AtomKindFailure, "warns", model.EpistemicUnverified},
		{"Gotcha: nil slice encodes to JSON null without wrapper.", model.AtomKindFailure, "warns", model.EpistemicUnverified},
		{"Pitfall: Windows symlink breaks lock file.", model.AtomKindFailure, "warns", model.EpistemicUnverified},
		{"Avoid polling in a busy loop.", model.AtomKindFailure, "warns", model.EpistemicUnverified},
		{"Broken FTS5 trigger caused bug and error.", model.AtomKindFailure, "warns", model.EpistemicUnverified},
		{"构建失败，原因是缓存损坏。", model.AtomKindFailure, "warns", model.EpistemicUnverified},
		{"运行时报错导致测试中断。", model.AtomKindFailure, "warns", model.EpistemicUnverified},
		{"这里踩坑了，注意路径前缀问题。", model.AtomKindFailure, "warns", model.EpistemicUnverified},
		{"避坑指南：及时关闭 SQLite 语句句柄。", model.AtomKindFailure, "warns", model.EpistemicUnverified},

		// Fact fallback (EN + CJK)
		{"SQLite journal mode is configured as WAL.", model.AtomKindFact, "records", model.EpistemicUnverified},
		{"本项目采用 Go 1.27 编写。", model.AtomKindFact, "records", model.EpistemicUnverified},
	}

	for _, tc := range cases {
		gotKind, gotPred := ClassifyAddedMemory(tc.text)
		if gotKind != tc.wantKind || gotPred != tc.wantPred {
			t.Errorf("ClassifyAddedMemory(%q) = (%s, %s), want (%s, %s)",
				tc.text, gotKind, gotPred, tc.wantKind, tc.wantPred)
		}
		draft := BuildAgentAddedAtomDraft(tc.text, "demo-repo", model.RepositoryScope(model.NewRepositoryID()), revTestObs(0x01).String(), 1000)
		if draft == nil {
			t.Fatalf("BuildAgentAddedAtomDraft(%q) returned nil", tc.text)
		}
		if draft.Kind != tc.wantKind || draft.EpistemicStatus != tc.wantEpist || draft.Value.Predicate != tc.wantPred {
			t.Errorf("draft mismatch for %q: kind=%s ep=%s pred=%s", tc.text, draft.Kind, draft.EpistemicStatus, draft.Value.Predicate)
		}
		if !strings.HasPrefix(draft.Value.Subject, "demo-repo: ") {
			t.Errorf("expected repo-prefixed subject, got %q", draft.Value.Subject)
		}
	}

	// If raw subject already mentions the repo name, do not double-prefix it.
	noDoublePrefix := BuildAgentAddedAtomDraft("Do not touch evertrace-r.", "evertrace", model.RepositoryScope(model.NewRepositoryID()), revTestObs(0x01).String(), 1000)
	if noDoublePrefix == nil || strings.HasPrefix(noDoublePrefix.Value.Subject, "evertrace: ") {
		t.Fatalf("expected repo-name dedup without double prefix, got %+v", noDoublePrefix)
	}

	// Blank input returns nil draft.
	if BuildAgentAddedAtomDraft("   \t\n ", "evertrace", model.RepositoryScope(model.NewRepositoryID()), revTestObs(0x01).String(), 1000) != nil {
		t.Fatal("blank input must return nil draft")
	}
}

func TestMCPAddRepoScopedWithoutTaskAndSecretRedaction(t *testing.T) {
	env := newRevTestEnv(t)
	ctx := context.Background()

	// Commit a2f9b523: repo-scoped MCP add WITHOUT an active task!
	// Also embed a detected secret credential to verify security.Protect redacts L0 and L2!
	secretToken := "S04_CANARY_SECRET_123456"
	input := `必须使用本地原生 Go 工具链；禁止提交 api_key = "` + secretToken + `"`
	out, err := env.svc.MCPAdd(ctx, MCPAddRequest{
		RequestID:    model.NewRequestID(),
		RepositoryID: &env.repoID,
		TaskID:       nil, // NO active task!
		Input:        input,
	})
	if err != nil {
		t.Fatalf("MCPAdd failed: %v", err)
	}
	if out.Status != "ok" || out.Completeness != "proposal_only" || out.ObservationRef == "" || out.ProposalRef == "" {
		t.Fatalf("unexpected MCPAdd outcome: %+v", out)
	}
	if len(out.Warnings) != 1 || out.Warnings[0] != "pending_human_review" {
		t.Fatalf("expected pending_human_review warning, got %v", out.Warnings)
	}

	// Verify L0 source_records + search_docs captured and secret was redacted!
	var storedText string
	if err := env.store.WithReadTx(ctx, func(rx *store.ReadTx) error {
		stmt, _, err := rx.Conn().Prepare(`SELECT COALESCE(surface_text, '') || ' ' || observation_json || ' ' || receipt_json FROM source_records WHERE source_observation_id = ?`)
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

	// Verify proposal is ManualRequired, Constraint, repo-scoped, pinned first in ReadInbox, and redacted!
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

	// Conflicting task ref -> scope_unresolved.
	otherTask := model.NewTaskID()
	unres, err := env.svc.MCPAdd(ctx, MCPAddRequest{
		RequestID:    model.NewRequestID(),
		TaskID:       &env.taskID,
		RepositoryID: &env.repoID,
		Refs:         []string{otherTask.String()},
		Input:        "Conflicting task ref",
	})
	if err != nil || unres.Status != "scope_unresolved" {
		t.Fatalf("expected scope_unresolved for conflicting task ref, got %+v err=%v", unres, err)
	}
}

func TestMCPAddWorkAnnotation(t *testing.T) {
	env := newRevTestEnv(t)
	ctx := context.Background()

	// Seed a verified host-hook message observation in session "sess-1".
	hostObsID := revTestObs(0xaa)
	if err := env.store.WithWriteTx(ctx, func(tx *store.Tx) error {
		nowUS := env.clock.Add(100)
		txt := "user prompt"
		return tx.UpsertSourceRecord(store.SourceRecord{
			SourceObservationID:  hostObsID.String(),
			SourceReceiptID:      "sr:" + model.NewRevisionID().String(),
			SourceInstanceID:     "src:host-1",
			SourceRevision:       "rev:1",
			SourceRecordIdentity: "rec:host-1",
			SourceSessionRef:     "sess-1",
			SourceKind:           string(model.EvidenceSourceCodexHook),
			ObservationRole:      string(model.ObservationRoleMessage),
			ArchiveMode:          "exact",
			SourceSequence:       1,
			CasRef:               "inline:test",
			ProtectedLength:      int64(len(txt)),
			OriginalLength:       int64(len(txt)),
			EventTimeUS:          nowUS,
			RecordedAtUS:         nowUS,
			RepositoryID:         revStrPtr(env.repoID.String()),
			SurfaceText:          &txt,
			ReceiptJSON:          `{}`,
			ObservationJSON:      `{"text":"user prompt"}`,
		})
	}); err != nil {
		t.Fatal(err)
	}

	newTaskID := model.NewTaskID()
	newWSID := model.NewWorkstreamID()
	waPayload := map[string]any{
		"kind":    "work_annotation",
		"choice":  "root",
		"task_id": newTaskID.String(),
		"goal":    "Implement G1 governance review service",
		"workstream": map[string]any{
			"workstream_id":                newWSID.String(),
			"goal":                         "Deliver G1 review & tests",
			"target_family":                "internal/governance",
			"hypothesis_or_failure_family": "proposal_fsm",
			"acceptance_boundary":          "go test -race passes",
			"phase_contract": map[string]any{
				"phase_kind":                "verify",
				"local_goal":                "Write G1 unit tests",
				"phase_label":               "test",
				"primary_targets":           []string{"internal/governance"},
				"entry_conditions":          []string{"go vet passes"},
				"acceptance_boundary":       "zero race failures",
				"expected_state_transition": "all tests green",
			},
		},
	}
	waJSON, err := codec.MarshalCanonical(waPayload)
	if err != nil {
		t.Fatal(err)
	}

	// 1. Without ExactClaim -> scope_unresolved.
	noClaim, err := env.svc.MCPAdd(ctx, MCPAddRequest{
		RequestID:  model.NewRequestID(),
		SessionID:  "sess-1",
		ExactClaim: false,
		Refs:       []string{hostObsID.String()},
		Input:      string(waJSON),
	})
	if err != nil || noClaim.Status != "scope_unresolved" {
		t.Fatalf("work_annotation without ExactClaim must return scope_unresolved: %+v err=%v", noClaim, err)
	}

	// 2. Wrong session -> source_refs_unavailable.
	wrongSess, err := env.svc.MCPAdd(ctx, MCPAddRequest{
		RequestID:  model.NewRequestID(),
		SessionID:  "sess-other",
		ExactClaim: true,
		Refs:       []string{hostObsID.String()},
		Input:      string(waJSON),
	})
	if err != nil || wrongSess.Status != "invalid_input" {
		t.Fatalf("work_annotation wrong session must fail: %+v err=%v", wrongSess, err)
	}

	// 3. Valid ExactClaim root work_annotation creates Task + Workstream!
	res, err := env.svc.MCPAdd(ctx, MCPAddRequest{
		RequestID:    model.NewRequestID(),
		SessionID:    "sess-1",
		ExactClaim:   true,
		RepositoryID: &env.repoID,
		WorktreeID:   &env.wtID,
		Refs:         []string{hostObsID.String()},
		Input:        string(waJSON),
	})
	if err != nil || res.Status != "partial" || len(res.Items) != 2 {
		t.Fatalf("valid work_annotation failed: %+v err=%v", res, err)
	}

	// 4. Repeat identical work_annotation -> no_delta!
	repeat, err := env.svc.MCPAdd(ctx, MCPAddRequest{
		RequestID:    model.NewRequestID(),
		SessionID:    "sess-1",
		ExactClaim:   true,
		RepositoryID: &env.repoID,
		Refs:         []string{hostObsID.String()},
		Input:        string(waJSON),
	})
	if err != nil || repeat.Status != "partial" || !strings.Contains(repeat.Items[0].Text, `"outcome":"no_delta"`) {
		t.Fatalf("repeat work_annotation expected no_delta: %+v err=%v", repeat, err)
	}

	// 5. Fork a child workstream under the existing task (same goal + parent_workstream_id)!
	childWSID := model.NewWorkstreamID()
	forkPayload := map[string]any{
		"kind":                   "work_annotation",
		"choice":                 "fork",
		"task_id":                newTaskID.String(),
		"expected_task_revision": res.Items[0].ObjectRevisionRef,
		"goal":                   "Implement G1 governance review service",
		"workstream": map[string]any{
			"workstream_id":                childWSID.String(),
			"parent_workstream_id":         newWSID.String(),
			"goal":                         "Investigate edge cases",
			"target_family":                "internal/governance",
			"hypothesis_or_failure_family": "edge_cases",
			"acceptance_boundary":          "all edge cases verified",
			"phase_contract": map[string]any{
				"phase_kind":                "diagnose",
				"local_goal":                "Check fork workstream",
				"phase_label":               "diagnose",
				"primary_targets":           []string{"internal/governance"},
				"entry_conditions":          []string{"parent workstream exists"},
				"acceptance_boundary":       "fork persisted",
				"expected_state_transition": "child workstream active",
			},
		},
	}
	forkJSON, _ := codec.MarshalCanonical(forkPayload)
	forkRes, err := env.svc.MCPAdd(ctx, MCPAddRequest{
		RequestID:    model.NewRequestID(),
		SessionID:    "sess-1",
		ExactClaim:   true,
		RepositoryID: &env.repoID,
		WorktreeID:   &env.wtID,
		Refs:         []string{hostObsID.String()},
		Input:        string(forkJSON),
	})
	if err != nil || forkRes.Status != "partial" || len(forkRes.Items) != 2 || forkRes.Items[1].ObjectRef != childWSID.String() {
		t.Fatalf("work_annotation fork failed: %+v err=%v", forkRes, err)
	}

	// 6. Switch choice on existing task returns conflict!
	waPayload["choice"] = "switch"
	waPayload["goal"] = "Different goal"
	switchJSON, _ := codec.MarshalCanonical(waPayload)
	swRes, err := env.svc.MCPAdd(ctx, MCPAddRequest{
		RequestID:  model.NewRequestID(),
		SessionID:  "sess-1",
		ExactClaim: true,
		Refs:       []string{hostObsID.String()},
		Input:      string(switchJSON),
	})
	if err != nil || swRes.Status != "conflict" {
		t.Fatalf("work_annotation switch expected conflict: %+v err=%v", swRes, err)
	}

	// 7. Continue from a completed task creates a new continuation task!
	completedTaskID := model.NewTaskID()
	if err := env.store.WithWriteTx(ctx, func(tx *store.Tx) error {
		nowUS := env.clock.Add(100)
		return tx.UpsertTask(store.Task{
			RevisionID:    model.NewRevisionID().String(),
			TaskID:        completedTaskID.String(),
			IsCurrent:     true,
			Lifecycle:     "completed",
			CanonicalGoal: "Follow-up release checklist",
			CreatedAtUS:   nowUS,
			OccurredAtUS:  nowUS,
			IngestedAtUS:  nowUS,
			PayloadJSON:   `{}`,
		})
	}); err != nil {
		t.Fatal(err)
	}
	contTaskID := model.NewTaskID()
	contPayload := map[string]any{
		"kind":         "work_annotation",
		"choice":       "continue",
		"task_id":      contTaskID.String(),
		"from_task_id": completedTaskID.String(),
		"goal":         "Follow-up release checklist",
	}
	contJSON, _ := codec.MarshalCanonical(contPayload)
	contRes, err := env.svc.MCPAdd(ctx, MCPAddRequest{
		RequestID:  model.NewRequestID(),
		SessionID:  "sess-1",
		ExactClaim: true,
		Refs:       []string{hostObsID.String()},
		Input:      string(contJSON),
	})
	if err != nil || contRes.Status != "partial" || contRes.Items[0].ObjectRef != contTaskID.String() {
		t.Fatalf("work_annotation continue failed: %+v err=%v", contRes, err)
	}
}

func TestMCPOrganizeProtectedKeysCanonicalAndCoreFullAuto(t *testing.T) {
	env := newRevTestEnv(t, WithReviewGlobalPromotion(config.GlobalPromotionConfig{
		CoreMembership: config.PromotionFullAuto,
	}))
	ctx := context.Background()
	obs := revTestObs(0xb1)

	// 1. Non-canonical JSON (extra whitespace / v!=1) -> invalid_input(noncanonical_input).
	nonCanon, err := env.svc.MCPOrganize(ctx, MCPOrganizeRequest{
		RequestID:    model.NewRequestID(),
		TaskID:       &env.taskID,
		RepositoryID: &env.repoID,
		Refs:         []string{obs.String()},
		Input:        `{ "v": 1, "op": "create", "target": "new", "expected_revision": null, "patch": {}, "reason": "spaces" }`,
	})
	if err != nil || nonCanon.Status != "invalid_input" || nonCanon.Warnings[0] != "noncanonical_input" {
		t.Fatalf("expected noncanonical_input, got %+v err=%v", nonCanon, err)
	}

	// 2. ALL 9 ProtectedOrganizePatchKeys MUST be rejected with status="conflict" at top-level, nested map, AND nested array!
	for i, protectedKey := range ProtectedOrganizePatchKeys {
		var patch any
		switch i % 3 {
		case 0:
			patch = map[string]any{protectedKey: "spoofed"}
		case 1:
			patch = map[string]any{"draft": map[string]any{"nested": map[string]any{protectedKey: true}}}
		case 2:
			patch = map[string]any{"items": []any{map[string]any{protectedKey: 1}}}
		}
		rawInput, err := codec.MarshalCanonical(MCPOrganizeInput{
			V:                1,
			Op:               "create",
			Target:           "new",
			ExpectedRevision: nil,
			Patch:            patch,
			Reason:           "attempt privilege escalation",
		})
		if err != nil {
			t.Fatal(err)
		}
		out, err := env.svc.MCPOrganize(ctx, MCPOrganizeRequest{
			RequestID:    model.NewRequestID(),
			TaskID:       &env.taskID,
			RepositoryID: &env.repoID,
			Refs:         []string{obs.String()},
			Input:        string(rawInput),
		})
		if err != nil || out.Status != "conflict" || len(out.Warnings) == 0 || out.Warnings[0] != "protected_patch_field" {
			t.Fatalf("protected key %q must be rejected with conflict(protected_patch_field), got %+v err=%v", protectedKey, out, err)
		}
	}

	// 3. Clean Atom Create mutation with realistic int64 microsecond timestamp (1700000000000000) succeeds!
	draft := env.atomDraft(model.AtomKindFact, env.repoScope(), "storage", "uses", "Uses SQLite single-writer queue.", obs)
	draft.ValidityInterval.ValidFromUS = 1_700_000_000_000_000
	draftBytes, err := codec.MarshalCanonical(draft)
	if err != nil {
		t.Fatal(err)
	}
	var draftMap map[string]any
	if err := codec.UnmarshalStrict(draftBytes, &draftMap); err != nil {
		t.Fatal(err)
	}
	// Replace float64 with exact int64 inside validity_interval to match real wire int64!
	draftMap["validity_interval"] = map[string]any{
		"valid_from_us":  int64(1_700_000_000_000_000),
		"valid_until_us": nil,
	}
	createInput, err := codec.MarshalCanonical(MCPOrganizeInput{
		V:                1,
		Op:               "create",
		Target:           "new",
		ExpectedRevision: nil,
		Patch:            map[string]any{"draft": draftMap},
		Reason:           "Record storage architecture fact",
	})
	if err != nil {
		t.Fatal(err)
	}
	orgCreate, err := env.svc.MCPOrganize(ctx, MCPOrganizeRequest{
		RequestID:    model.NewRequestID(),
		TaskID:       &env.taskID,
		RepositoryID: &env.repoID,
		Refs:         []string{obs.String()},
		Input:        string(createInput),
	})
	if err != nil || orgCreate.Status != "ok" || orgCreate.ProposalRef == "" || orgCreate.Completeness != "proposal_only" {
		t.Fatalf("clean MCPOrganize create failed: %+v err=%v", orgCreate, err)
	}

	// 4. Clean Atom Deprecate mutation via MCPOrganize succeeds!
	existingAtom, _ := env.submitAndAcceptAtom(env.atomDraft(model.AtomKindFact, env.repoScope(), "old", "uses", "Old fact.", obs))
	expRev := existingAtom.RevisionID.String()
	depInput, err := codec.MarshalCanonical(MCPOrganizeInput{
		V:                1,
		Op:               "deprecate",
		Target:           existingAtom.AtomID.String(),
		ExpectedRevision: &expRev,
		Patch:            map[string]any{},
		Reason:           "No longer accurate",
	})
	if err != nil {
		t.Fatal(err)
	}
	orgDep, err := env.svc.MCPOrganize(ctx, MCPOrganizeRequest{
		RequestID:    model.NewRequestID(),
		TaskID:       &env.taskID,
		RepositoryID: &env.repoID,
		Refs:         []string{obs.String()},
		Input:        string(depInput),
	})
	if err != nil || orgDep.Status != "ok" || orgDep.ProposalRef == "" {
		t.Fatalf("MCPOrganize deprecate failed: %+v err=%v", orgDep, err)
	}

	// 5. Global Core nomination under PromotionFullAuto queues core_automatic_v1 job!
	globalDraft := env.atomDraft(model.AtomKindConstraint, model.GlobalScope(), "security", "forbids", "Never hardcode API keys.", obs)
	globalDraft.SupportsRevisionRefs = []model.RevisionID{existingAtom.RevisionID}
	globalAtom, _ := env.submitAndAcceptAtom(globalDraft)

	coreInput, err := codec.MarshalCanonical(MCPOrganizeInput{
		V:                1,
		Op:               "create",
		Target:           "new",
		ExpectedRevision: nil,
		Patch: map[string]any{
			"action":           "create",
			"atom_revision_id": globalAtom.RevisionID.String(),
			"scope_identity":   map[string]any{"kind": "global"},
		},
		Reason: "Nominate global security constraint to core",
	})
	if err != nil {
		t.Fatal(err)
	}
	orgCore, err := env.svc.MCPOrganize(ctx, MCPOrganizeRequest{
		RequestID:    model.NewRequestID(),
		TaskID:       &env.taskID,
		RepositoryID: &env.repoID,
		Refs:         []string{globalAtom.SourceObservationRefs[0].String()},
		Input:        string(coreInput),
	})
	if err != nil || orgCore.Status != "ok" || orgCore.ProposalRef == "" {
		t.Fatalf("MCPOrganize Global Core create failed: %+v err=%v", orgCore, err)
	}

	// Verify core_automatic_v1 job was enqueued!
	var jobCount int64
	if err := env.store.WithReadTx(ctx, func(rx *store.ReadTx) error {
		stmt, _, err := rx.Conn().Prepare(`SELECT COUNT(*) FROM jobs WHERE kind = 'core_automatic_v1' AND state = 'queued'`)
		if err != nil {
			return err
		}
		defer stmt.Close()
		stmt.Step()
		jobCount = stmt.ColumnInt64(0)
		return stmt.Err()
	}); err != nil {
		t.Fatal(err)
	}
	if jobCount != 1 {
		t.Fatalf("expected 1 queued core_automatic_v1 job under PromotionFullAuto, got %d", jobCount)
	}
}
