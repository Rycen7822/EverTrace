package governance

import (
	"bytes"
	"context"
	"encoding/json"
	"strings"
	"testing"

	"evertrace/internal/codec"
	"evertrace/internal/config"
	"evertrace/internal/model"
	"evertrace/internal/security"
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

func TestMCPAddIdempotencyReplayAndMismatchConflict(t *testing.T) {
	env := newRevTestEnv(t)
	ctx := context.Background()

	type dbSnap struct {
		sources, searchDocs, proposals, audits int64
		frontier                               uint64
	}
	snapshot := func() dbSnap {
		var s dbSnap
		if err := env.store.WithReadTx(ctx, func(rx *store.ReadTx) error {
			var err error
			if s.sources, err = opsQuerySingleInt64(rx.Conn(), `SELECT COUNT(*) FROM source_records`); err != nil {
				return err
			}
			if s.searchDocs, err = opsQuerySingleInt64(rx.Conn(), `SELECT COUNT(*) FROM search_docs`); err != nil {
				return err
			}
			if s.proposals, err = opsQuerySingleInt64(rx.Conn(), `SELECT COUNT(*) FROM proposals`); err != nil {
				return err
			}
			if s.audits, err = opsQuerySingleInt64(rx.Conn(), `SELECT COUNT(*) FROM governance_audit_events`); err != nil {
				return err
			}
			s.frontier, err = revGetFrontier(rx)
			return err
		}); err != nil {
			t.Fatal(err)
		}
		return s
	}

	reqID := model.NewRequestID()
	req := MCPAddRequest{
		RequestID:    reqID,
		RepositoryID: &env.repoID,
		Input:        "Decision: first immutable note for MCPAdd idempotency.",
	}

	first, err := env.svc.MCPAdd(ctx, req)
	if err != nil || first.Status != "ok" || first.Completeness != "proposal_only" || first.ProposalRef == "" {
		t.Fatalf("first MCPAdd failed: %+v err=%v", first, err)
	}
	afterFirst := snapshot()

	// 1. Exact identical retry replays saved MCPActionOutcome cleanly without mutating store or seq_counter!
	replay, err := env.svc.MCPAdd(ctx, req)
	if err != nil {
		t.Fatalf("identical MCPAdd retry returned error: %v", err)
	}
	if replay.Status != first.Status ||
		replay.Scope != first.Scope ||
		replay.Completeness != first.Completeness ||
		replay.ObservationRef != first.ObservationRef ||
		replay.ProposalRef != first.ProposalRef ||
		replay.AuditRef != first.AuditRef ||
		len(replay.Items) != len(first.Items) ||
		replay.Items[0] != first.Items[0] {
		t.Fatalf("MCPAdd replay outcome mismatch:\n got=%+v\nwant=%+v", replay, first)
	}
	if afterReplay := snapshot(); afterReplay != afterFirst {
		t.Fatalf("identical MCPAdd retry mutated SQLite or seq_counter: before=%+v after=%+v", afterFirst, afterReplay)
	}

	// 2. Reused request_id with mismatched input fails closed with conflict without mutating SQLite!
	mismatchInput := req
	mismatchInput.Input = "Decision: completely different note reusing same request_id."
	conf1, err := env.svc.MCPAdd(ctx, mismatchInput)
	if err != nil || conf1.Status != "conflict" || len(conf1.Warnings) == 0 || conf1.Warnings[0] != "idempotency_conflict" {
		t.Fatalf("expected conflict(idempotency_conflict) on mismatched input, got %+v err=%v", conf1, err)
	}
	if afterConf1 := snapshot(); afterConf1 != afterFirst {
		t.Fatalf("mismatched MCPAdd retry mutated SQLite: before=%+v after=%+v", afterFirst, afterConf1)
	}

	// 3. Reused request_id with mismatched task anchor fails closed with conflict without mutating SQLite!
	mismatchTask := req
	mismatchTask.TaskID = &env.taskID
	conf2, err := env.svc.MCPAdd(ctx, mismatchTask)
	if err != nil || conf2.Status != "conflict" || len(conf2.Warnings) == 0 || conf2.Warnings[0] != "idempotency_conflict" {
		t.Fatalf("expected conflict(idempotency_conflict) on mismatched task, got %+v err=%v", conf2, err)
	}
	if afterConf2 := snapshot(); afterConf2 != afterFirst {
		t.Fatalf("mismatched task MCPAdd retry mutated SQLite: before=%+v after=%+v", afterFirst, afterConf2)
	}

	// 4. Reused request_id across different action (create_atom -> mcp_add) fails closed with conflict!
	authReqID := model.NewRequestID()
	authRes, err := env.svc.CreateAtom(ctx, CreateAtomReq{
		RequestID: authReqID,
		Scope:     env.repoScope(),
		Kind:      HumanCreateClaim,
		Content: model.WebAtomEdit{
			Text:      "Claim occupying authReqID.",
			Subject:   "claim",
			Predicate: "notes",
		},
	})
	if err != nil || authRes.Status != ReviewStatusApplied {
		t.Fatalf("seed CreateAtom failed: %+v err=%v", authRes, err)
	}
	afterAuth := snapshot()
	conf3, err := env.svc.MCPAdd(ctx, MCPAddRequest{
		RequestID:    authReqID,
		RepositoryID: &env.repoID,
		Input:        "Cross-action request_id reuse.",
	})
	if err != nil || conf3.Status != "conflict" || len(conf3.Warnings) == 0 || conf3.Warnings[0] != "idempotency_conflict" {
		t.Fatalf("expected conflict(idempotency_conflict) on cross-action reuse, got %+v err=%v", conf3, err)
	}
	if afterConf3 := snapshot(); afterConf3 != afterAuth {
		t.Fatalf("cross-action MCPAdd conflict mutated SQLite: before=%+v after=%+v", afterAuth, afterConf3)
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

func TestMCPAddWorkAnnotationAtomicRollbackOnFailure(t *testing.T) {
	env := newRevTestEnv(t)
	ctx := context.Background()

	// Seed a verified host-hook message observation in session "sess-atomic".
	hostObsID := revTestObs(0xf1)
	if err := env.store.WithWriteTx(ctx, func(tx *store.Tx) error {
		nowUS := env.clock.Add(100)
		txt := "user prompt"
		return tx.UpsertSourceRecord(store.SourceRecord{
			SourceObservationID:  hostObsID.String(),
			SourceReceiptID:      "sr:" + model.NewRevisionID().String(),
			SourceInstanceID:     "src:host-atomic",
			SourceRevision:       "rev:1",
			SourceRecordIdentity: "rec:host-atomic",
			SourceSessionRef:     "sess-atomic",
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

	type dbCounts struct {
		tasks, workstreams, sources, searchDocs, audits int64
		frontier                                        uint64
	}
	snapshot := func() dbCounts {
		var c dbCounts
		if err := env.store.WithReadTx(ctx, func(rx *store.ReadTx) error {
			var err error
			c.tasks, err = opsQuerySingleInt64(rx.Conn(), `SELECT COUNT(*) FROM tasks`)
			if err != nil {
				return err
			}
			c.workstreams, err = opsQuerySingleInt64(rx.Conn(), `SELECT COUNT(*) FROM workstreams`)
			if err != nil {
				return err
			}
			c.sources, err = opsQuerySingleInt64(rx.Conn(), `SELECT COUNT(*) FROM source_records`)
			if err != nil {
				return err
			}
			c.searchDocs, err = opsQuerySingleInt64(rx.Conn(), `SELECT COUNT(*) FROM search_docs`)
			if err != nil {
				return err
			}
			c.audits, err = opsQuerySingleInt64(rx.Conn(), `SELECT COUNT(*) FROM governance_audit_events`)
			if err != nil {
				return err
			}
			c.frontier, err = revGetFrontier(rx)
			return err
		}); err != nil {
			t.Fatal(err)
		}
		return c
	}

	validPhase := map[string]any{
		"phase_kind":                "verify",
		"local_goal":                "Verify atomicity",
		"phase_label":               "verify",
		"primary_targets":           []string{"internal/governance"},
		"entry_conditions":          []string{"clean state"},
		"acceptance_boundary":       "atomic rollback",
		"expected_state_transition": "all or nothing",
	}

	before := snapshot()

	// 1. New task + new workstream carrying a bogus expected_revision -> invalid_input, ZERO persisted rows!
	badNewTaskID := model.NewTaskID()
	badWSID := model.NewWorkstreamID()
	badExpRev := model.NewRevisionID().String()
	badPayload, _ := codec.MarshalCanonical(map[string]any{
		"kind":    "work_annotation",
		"choice":  "root",
		"task_id": badNewTaskID.String(),
		"goal":    "Must not partially commit task",
		"workstream": map[string]any{
			"workstream_id":                badWSID.String(),
			"expected_revision":            badExpRev,
			"goal":                         "Invalid workstream",
			"target_family":                "internal/governance",
			"hypothesis_or_failure_family": "atomicity",
			"acceptance_boundary":          "none",
			"phase_contract":               validPhase,
		},
	})
	res1, err := env.svc.MCPAdd(ctx, MCPAddRequest{
		RequestID:    model.NewRequestID(),
		SessionID:    "sess-atomic",
		ExactClaim:   true,
		RepositoryID: &env.repoID,
		WorktreeID:   &env.wtID,
		Refs:         []string{hostObsID.String()},
		Input:        string(badPayload),
	})
	if err != nil || res1.Status != "invalid_input" || len(res1.Warnings) == 0 || res1.Warnings[0] != "invalid_workstream_target" {
		t.Fatalf("expected invalid_input(invalid_workstream_target), got %+v err=%v", res1, err)
	}
	if after := snapshot(); after != before {
		t.Fatalf("failed work_annotation committed partial rows: before=%+v after=%+v", before, after)
	}

	// 2. New task + workstream with invalid PhaseContract -> invalid_input, ZERO persisted rows!
	badPhasePayload, _ := codec.MarshalCanonical(map[string]any{
		"kind":    "work_annotation",
		"choice":  "root",
		"task_id": model.NewTaskID().String(),
		"goal":    "Must not commit on bad phase contract",
		"workstream": map[string]any{
			"workstream_id":                model.NewWorkstreamID().String(),
			"goal":                         "Bad phase",
			"target_family":                "internal/governance",
			"hypothesis_or_failure_family": "atomicity",
			"acceptance_boundary":          "none",
			"phase_contract": map[string]any{
				"phase_kind":                "not_a_real_phase",
				"local_goal":                "Bad",
				"phase_label":               "bad",
				"primary_targets":           []string{"x"},
				"entry_conditions":          []string{"y"},
				"acceptance_boundary":       "z",
				"expected_state_transition": "w",
			},
		},
	})
	res2, err := env.svc.MCPAdd(ctx, MCPAddRequest{
		RequestID:    model.NewRequestID(),
		SessionID:    "sess-atomic",
		ExactClaim:   true,
		RepositoryID: &env.repoID,
		Refs:         []string{hostObsID.String()},
		Input:        string(badPhasePayload),
	})
	if err != nil || res2.Status != "invalid_input" {
		t.Fatalf("expected invalid_input for bad phase contract, got %+v err=%v", res2, err)
	}
	if after := snapshot(); after != before {
		t.Fatalf("bad phase_contract committed partial rows: before=%+v after=%+v", before, after)
	}

	// 3. Existing task goal update + stale workstream expected_revision -> conflict, existing task unchanged!
	goodTaskID := model.NewTaskID()
	goodWSID := model.NewWorkstreamID()
	goodPayload, _ := codec.MarshalCanonical(map[string]any{
		"kind":    "work_annotation",
		"choice":  "root",
		"task_id": goodTaskID.String(),
		"goal":    "Original task goal",
		"workstream": map[string]any{
			"workstream_id":                goodWSID.String(),
			"goal":                         "Original ws goal",
			"target_family":                "internal/governance",
			"hypothesis_or_failure_family": "atomicity",
			"acceptance_boundary":          "clean",
			"phase_contract":               validPhase,
		},
	})
	created, err := env.svc.MCPAdd(ctx, MCPAddRequest{
		RequestID:    model.NewRequestID(),
		SessionID:    "sess-atomic",
		ExactClaim:   true,
		RepositoryID: &env.repoID,
		WorktreeID:   &env.wtID,
		Refs:         []string{hostObsID.String()},
		Input:        string(goodPayload),
	})
	if err != nil || created.Status != "partial" || len(created.Items) != 2 {
		t.Fatalf("seed work_annotation failed: %+v err=%v", created, err)
	}
	mid := snapshot()

	conflictPayload, _ := codec.MarshalCanonical(map[string]any{
		"kind":                   "work_annotation",
		"choice":                 "root",
		"task_id":                goodTaskID.String(),
		"expected_task_revision": created.Items[0].ObjectRevisionRef,
		"goal":                   "Updated goal that must roll back on ws conflict",
		"workstream": map[string]any{
			"workstream_id":                goodWSID.String(),
			"expected_revision":            model.NewRevisionID().String(),
			"goal":                         "Stale ws update",
			"target_family":                "internal/governance",
			"hypothesis_or_failure_family": "atomicity",
			"acceptance_boundary":          "clean",
			"phase_contract":               validPhase,
		},
	})
	res3, err := env.svc.MCPAdd(ctx, MCPAddRequest{
		RequestID:    model.NewRequestID(),
		SessionID:    "sess-atomic",
		ExactClaim:   true,
		RepositoryID: &env.repoID,
		WorktreeID:   &env.wtID,
		Refs:         []string{hostObsID.String()},
		Input:        string(conflictPayload),
	})
	if err != nil || res3.Status != "conflict" {
		t.Fatalf("expected conflict on stale workstream revision, got %+v err=%v", res3, err)
	}
	if after := snapshot(); after != mid {
		t.Fatalf("conflicted work_annotation mutated store: mid=%+v after=%+v", mid, after)
	}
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

func assertNoSecretLeaksInStore(t *testing.T, ctx context.Context, st *store.Store, canaries []string) {
	t.Helper()
	queries := []struct {
		table string
		sql   string
	}{
		{"proposals", `SELECT proposal_revision_id, payload_json FROM proposals`},
		{"atoms", `SELECT revision_id, payload_json FROM atoms`},
		{"procedures", `SELECT revision_id, payload_json FROM procedures`},
		{"search_docs", `SELECT doc_id, text FROM search_docs`},
		{"governance_audit_events", `SELECT audit_id, payload_json FROM governance_audit_events`},
		{
			"source_records",
			`SELECT source_observation_id,
			        COALESCE(surface_text, '') || ' ' || observation_json || ' ' || receipt_json || ' ' || COALESCE(surface_json, '')
			 FROM source_records`,
		},
	}
	if err := st.WithReadTx(ctx, func(rx *store.ReadTx) error {
		for _, q := range queries {
			stmt, _, err := rx.Conn().Prepare(q.sql)
			if err != nil {
				return err
			}
			for stmt.Step() {
				id := stmt.ColumnText(0)
				body := stmt.ColumnText(1)
				for _, canary := range canaries {
					if strings.Contains(body, canary) {
						stmt.Close()
						t.Fatalf("raw secret canary %q leaked into %s row %s: %s", canary, q.table, id, body)
					}
				}
			}
			err = stmt.Err()
			stmt.Close()
			if err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		t.Fatalf("scan store for secret leaks: %v", err)
	}
}

func decodeJSONMapWithNumbers(t *testing.T, v any) map[string]any {
	t.Helper()
	raw, err := codec.MarshalCanonical(v)
	if err != nil {
		t.Fatalf("MarshalCanonical: %v", err)
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var out map[string]any
	if err := dec.Decode(&out); err != nil {
		t.Fatalf("Decode: %v", err)
	}
	return out
}

func acceptPendingProposal(t *testing.T, env *revTestEnv, propRef string) {
	t.Helper()
	ctx := context.Background()
	propID, err := model.ParseRevisionProposalID(propRef)
	if err != nil {
		t.Fatalf("ParseRevisionProposalID(%q): %v", propRef, err)
	}
	var propRevID model.RevisionID
	if err := env.store.WithReadTx(ctx, func(rx *store.ReadTx) error {
		p, _, err := revGetCurrentProposal(rx, propID)
		if err != nil {
			return err
		}
		propRevID = p.ProposalRevisionID
		return nil
	}); err != nil {
		t.Fatalf("read proposal %s: %v", propID, err)
	}
	view, err := env.svc.ReadProposalReview(ctx, ProposalReviewQuery{
		ProposalID:         propID,
		ExpectedRevisionID: propRevID,
	})
	if err != nil || !view.WebAcceptAvailable {
		t.Fatalf("ReadProposalReview(%s): view=%+v err=%v", propID, view, err)
	}
	acc, err := env.svc.AcceptProposal(ctx, AcceptProposalReq{
		RequestID:          model.NewRequestID(),
		ReviewedFrontier:   view.Frontier,
		ProposalID:         propID,
		ExpectedRevisionID: view.Proposal.ProposalRevisionID,
		ExpectedDigest:     view.ConfirmationDigest,
	})
	if err != nil || acc.Status != ReviewStatusApplied {
		t.Fatalf("AcceptProposal(%s): acc=%+v err=%v", propID, acc, err)
	}
}

func TestMCPOrganizeS04SecretRedaction(t *testing.T) {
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
		cCue          = "S04_ORG_CUE_BEARER_88990011"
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
		cProcAlign    = "S04_ORG_PROC_ALIGN_22223333"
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
		cQualVal, cQualPair, cAppA, cAppB, cCue, cSmuggle,
		cCreateReason, cRefCanary, cEvRefFail, cReplText,
		cSplitA, cSplitB, cProcTitle, cProcSummary, cProcWhen,
		cProcExpr, cProcAlign, cProcStage, cProcBranch, cProcAvoid,
		cProcDone, cProcPitfall, cProcEvRef, cDepAtom, cDepProc, cDepCore,
	}

	pemBlock := func(body string) string {
		return "-----BEGIN PRIVATE KEY-----\n" + body + "\n-----END PRIVATE KEY-----"
	}

	// 1. Create atom via MCPOrganize with secrets in every text field, qualifier,
	//    applicability_expr, future_cue_lifecycle_exprs, smuggled patch.reason, reason, and refs.
	objVal := `password="` + cAtomObj + `"`
	createDraft := env.atomDraft(
		model.AtomKindConstraint,
		env.repoScope(),
		"Authorization: Bearer "+cAtomSubj,
		"token="+cAtomPred,
		`api_key = "`+cAtomText+`" and `+pemBlock(cAtomPEM),
		obs,
	)
	createDraft.Value.Object = &objVal
	createDraft.Value.Qualifiers = codec.NonNilSlice[model.SemanticQualifier]{
		{Name: "api_key", Value: cQualPair},
		{Name: "note", Value: "secret_key=" + cQualVal},
	}
	createDraft.ApplicabilityExpr = model.ApplicabilityConstraint(model.ConstraintIn(
		model.FieldFailureSignature,
		model.TextValue("api_key="+cAppA),
		model.TextValue("api_key="+cAppB),
	))
	createDraft.FutureCueLifecycleExprs = &model.FutureCueLifecycleExprs{
		SuppressExpr: model.ConstraintEq(
			model.FieldFailureSignature,
			model.TextValue("Authorization: Bearer "+cCue),
		),
		ResolveExpr: model.ConstraintEq(model.FieldRevisionActive, model.BoolValue(false)),
	}
	createInput, err := codec.MarshalCanonical(MCPOrganizeInput{
		V:      1,
		Op:     "create",
		Target: "new",
		Patch: map[string]any{
			"draft":  decodeJSONMapWithNumbers(t, createDraft),
			"reason": "credential=" + cSmuggle,
		},
		Reason: `api_key = "` + cCreateReason + `"`,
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
	if err != nil || orgCreate.Status != "ok" || orgCreate.ProposalRef == "" {
		t.Fatalf("MCPOrganize create atom failed: %+v err=%v", orgCreate, err)
	}

	// Verify redacted markers are actually persisted in proposals.payload_json, then accept it!
	createPropID, _ := model.ParseRevisionProposalID(orgCreate.ProposalRef)
	if err := env.store.WithReadTx(ctx, func(rx *store.ReadTx) error {
		p, _, err := revGetCurrentProposal(rx, createPropID)
		if err != nil {
			return err
		}
		d := p.Payload.Atom.Draft
		if !strings.Contains(d.Value.Text, security.RedactionToken) {
			t.Fatalf("expected [REDACTED] in atom text, got %q", d.Value.Text)
		}
		if !strings.Contains(d.Value.Subject, security.RedactionToken) {
			t.Fatalf("expected [REDACTED] in atom subject, got %q", d.Value.Subject)
		}
		if len(d.Value.Qualifiers) != 2 || d.Value.Qualifiers[0].Value != security.RedactionToken {
			t.Fatalf("expected api_key qualifier value redacted, got %+v", d.Value.Qualifiers)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	acceptPendingProposal(t, env, orgCreate.ProposalRef)

	// 1b. Secret passed via req.Refs is also redacted before persisting in proposals.payload_json.
	refDraft := env.atomDraft(model.AtomKindFact, env.repoScope(), "refs-check", "records", "clean draft text", obs)
	refInput, err := codec.MarshalCanonical(MCPOrganizeInput{
		V:      1,
		Op:     "create",
		Target: "new",
		Patch:  map[string]any{"draft": decodeJSONMapWithNumbers(t, refDraft)},
		Reason: "check req.Refs redaction",
	})
	if err != nil {
		t.Fatal(err)
	}
	orgRef, err := env.svc.MCPOrganize(ctx, MCPOrganizeRequest{
		RequestID:    model.NewRequestID(),
		TaskID:       &env.taskID,
		RepositoryID: &env.repoID,
		Refs:         []string{obs.String(), "api_key=" + cRefCanary},
		Input:        string(refInput),
	})
	if err != nil || orgRef.Status != "ok" || orgRef.ProposalRef == "" {
		t.Fatalf("MCPOrganize create with secret ref failed: %+v err=%v", orgRef, err)
	}

	// 2. Secret smuggled inside AtomDraft.EvidenceRefs fails closed (invalid_patch, 0 leaks).
	badEvDraft := env.atomDraft(model.AtomKindFact, env.repoScope(), "cfg", "records", "clean text", obs)
	badEvDraft.EvidenceRefs = codec.NonNilSlice[string]{"api_key:" + cEvRefFail}
	badEvInput, err := codec.MarshalCanonical(MCPOrganizeInput{
		V:      1,
		Op:     "create",
		Target: "new",
		Patch:  map[string]any{"draft": decodeJSONMapWithNumbers(t, badEvDraft)},
		Reason: "attempt evidence_refs secret",
	})
	if err != nil {
		t.Fatal(err)
	}
	badEvOut, err := env.svc.MCPOrganize(ctx, MCPOrganizeRequest{
		RequestID:    model.NewRequestID(),
		TaskID:       &env.taskID,
		RepositoryID: &env.repoID,
		Refs:         []string{obs.String()},
		Input:        string(badEvInput),
	})
	if err != nil || badEvOut.Status != "invalid_input" {
		t.Fatalf("expected secret evidence_refs to fail closed, got %+v err=%v", badEvOut, err)
	}

	// 3. Replace atom and Split atom via MCPOrganize.
	baseAtom, _ := env.submitAndAcceptAtom(
		env.atomDraft(model.AtomKindFact, env.repoScope(), "svc", "records", "Original clean fact.", obs),
	)
	baseRev := baseAtom.RevisionID.String()

	replDraft := env.atomDraft(
		model.AtomKindFact,
		env.repoScope(),
		"svc",
		"records",
		`Updated with api_key = "`+cReplText+`"`,
		obs,
	)
	replInput, err := codec.MarshalCanonical(MCPOrganizeInput{
		V:                1,
		Op:               "replace",
		Target:           baseAtom.AtomID.String(),
		ExpectedRevision: &baseRev,
		Patch:            map[string]any{"draft": decodeJSONMapWithNumbers(t, replDraft)},
		Reason:           "replace atom with secret",
	})
	if err != nil {
		t.Fatal(err)
	}
	orgRepl, err := env.svc.MCPOrganize(ctx, MCPOrganizeRequest{
		RequestID:    model.NewRequestID(),
		TaskID:       &env.taskID,
		RepositoryID: &env.repoID,
		Refs:         []string{obs.String()},
		Input:        string(replInput),
	})
	if err != nil || orgRepl.Status != "ok" || orgRepl.ProposalRef == "" {
		t.Fatalf("MCPOrganize replace atom failed: %+v err=%v", orgRepl, err)
	}

	splitDraftA := env.atomDraft(model.AtomKindFact, env.repoScope(), "svc-a", "records", "Authorization: Bearer "+cSplitA, obs)
	splitDraftB := env.atomDraft(model.AtomKindFact, env.repoScope(), "svc-b", "records", "api_key="+cSplitB, obs)
	splitInput, err := codec.MarshalCanonical(MCPOrganizeInput{
		V:                1,
		Op:               "split",
		Target:           baseAtom.AtomID.String(),
		ExpectedRevision: &baseRev,
		Patch: map[string]any{
			"drafts": []any{
				decodeJSONMapWithNumbers(t, splitDraftA),
				decodeJSONMapWithNumbers(t, splitDraftB),
			},
		},
		Reason: "split atom with secrets",
	})
	if err != nil {
		t.Fatal(err)
	}
	orgSplit, err := env.svc.MCPOrganize(ctx, MCPOrganizeRequest{
		RequestID:    model.NewRequestID(),
		TaskID:       &env.taskID,
		RepositoryID: &env.repoID,
		Refs:         []string{obs.String()},
		Input:        string(splitInput),
	})
	if err != nil || orgSplit.Status != "ok" || orgSplit.ProposalRef == "" {
		t.Fatalf("MCPOrganize split atom failed: %+v err=%v", orgSplit, err)
	}

	// 4. Replace procedure via MCPOrganize with secrets across every ProcedureDraft field, then accept!
	baseProc, _ := env.submitAndAcceptProcedure(
		env.procDraft(env.repoScope(), "Base runbook", "Original summary", nil, obs.String()),
	)
	procRev := baseProc.Revision.RevisionID.String()
	procDraft := env.procDraft(
		env.repoScope(),
		`Title api_key = "`+cProcTitle+`"`,
		"Summary Authorization: Bearer "+cProcSummary,
		nil,
		"ref api_key="+cProcEvRef,
	)
	procDraft.When = model.ProcedureWhen{
		Goals:    codec.NonNilSlice[string]{"goal api_key=" + cProcWhen},
		Targets:  codec.NonNilSlice[string]{"target token=" + cProcWhen},
		Signals:  codec.NonNilSlice[string]{"signal password=" + cProcWhen},
		Stage:    "stage credential=" + cProcWhen,
		Requires: codec.NonNilSlice[string]{"req secret_key=" + cProcWhen},
		Excludes: codec.NonNilSlice[string]{"excl apikey=" + cProcWhen},
	}
	procDraft.ApplicabilityExpr = model.ConstraintEq(model.FieldFailureSignature, model.TextValue("api_key="+cProcExpr))
	procDraft.AvoidExpr = model.ConstraintEq(model.FieldEnvironmentProfile, model.TextValue("token="+cProcExpr))
	procDraft.CompletionExpr = model.ConstraintEq(model.FieldToolchain, model.TextValue("password="+cProcExpr))
	procDraft.Actions = model.ProcedureActions{
		Stages: codec.NonNilSlice[string]{"run api_key=" + cProcStage},
		Branches: codec.NonNilSlice[model.ProcedureBranch]{
			{
				Label:     "branch Authorization: Bearer " + cProcBranch,
				Condition: model.ConstraintEq(model.FieldFailureSignature, model.TextValue("token="+cProcBranch)),
				Stages:    codec.NonNilSlice[string]{"branch step password=" + cProcBranch},
			},
		},
		Avoid: codec.NonNilSlice[string]{"avoid secret_key=" + cProcAvoid},
	}
	procDraft.StageAlignment = &model.ProcedureStageAlignment{
		Main: codec.NonNilSlice[model.ProcedureStepAlignment]{
			{
				Entry:     model.ConstraintEq(model.FieldFailureSignature, model.TextValue("api_key="+cProcAlign)),
				Progress:  model.ConstraintEq(model.FieldToolchain, model.TextValue("token="+cProcAlign)),
				Completed: model.ConstraintEq(model.FieldEnvironmentProfile, model.TextValue("password="+cProcAlign)),
			},
		},
		Branches: codec.NonNilSlice[model.ProcedureBranchAlignment]{
			{
				AtMainStep: 0,
				Steps: codec.NonNilSlice[model.ProcedureStepAlignment]{
					{
						Entry:     model.ConstraintEq(model.FieldFailureSignature, model.TextValue("credential="+cProcAlign)),
						Progress:  model.ConstraintEq(model.FieldRevisionActive, model.BoolValue(true)),
						Completed: model.ConstraintEq(model.FieldRevisionActive, model.BoolValue(false)),
					},
				},
			},
		},
	}
	procDraft.Done = model.ProcedureDone{
		Success: codec.NonNilSlice[string]{"ok api_key=" + cProcDone},
		Abort:   codec.NonNilSlice[string]{"abort Authorization: Bearer " + cProcDone},
		Verify:  codec.NonNilSlice[string]{"verify token=" + cProcDone},
	}
	procDraft.Pitfalls = codec.NonNilSlice[string]{"pitfall password=" + cProcPitfall}

	procReplInput, err := codec.MarshalCanonical(MCPOrganizeInput{
		V:                1,
		Op:               "replace",
		Target:           baseProc.Revision.ProcedureID.String(),
		ExpectedRevision: &procRev,
		Patch:            map[string]any{"draft": decodeJSONMapWithNumbers(t, procDraft)},
		Reason:           "replace procedure with secrets",
	})
	if err != nil {
		t.Fatal(err)
	}
	orgProcRepl, err := env.svc.MCPOrganize(ctx, MCPOrganizeRequest{
		RequestID:    model.NewRequestID(),
		TaskID:       &env.taskID,
		RepositoryID: &env.repoID,
		Refs:         []string{obs.String()},
		Input:        string(procReplInput),
	})
	if err != nil || orgProcRepl.Status != "ok" || orgProcRepl.ProposalRef == "" {
		t.Fatalf("MCPOrganize replace procedure failed: %+v err=%v", orgProcRepl, err)
	}
	acceptPendingProposal(t, env, orgProcRepl.ProposalRef)

	// 5. Deprecate atom (PEM block in reason) and Deprecate procedure (api_key in reason).
	depAtomInput, err := codec.MarshalCanonical(MCPOrganizeInput{
		V:                1,
		Op:               "deprecate",
		Target:           baseAtom.AtomID.String(),
		ExpectedRevision: &baseRev,
		Patch:            map[string]any{},
		Reason:           "Retire atom: " + pemBlock(cDepAtom),
	})
	if err != nil {
		t.Fatal(err)
	}
	orgDepAtom, err := env.svc.MCPOrganize(ctx, MCPOrganizeRequest{
		RequestID:    model.NewRequestID(),
		TaskID:       &env.taskID,
		RepositoryID: &env.repoID,
		Refs:         []string{obs.String()},
		Input:        string(depAtomInput),
	})
	if err != nil || orgDepAtom.Status != "ok" || orgDepAtom.ProposalRef == "" {
		t.Fatalf("MCPOrganize deprecate atom failed: %+v err=%v", orgDepAtom, err)
	}

	var curProcRev string
	if err := env.store.WithReadTx(ctx, func(rx *store.ReadTx) error {
		cur, err := revGetCurrentProcedure(rx, baseProc.Revision.ProcedureID)
		if err != nil {
			return err
		}
		curProcRev = cur.Revision.RevisionID.String()
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	depProcInput, err := codec.MarshalCanonical(MCPOrganizeInput{
		V:                1,
		Op:               "deprecate",
		Target:           baseProc.Revision.ProcedureID.String(),
		ExpectedRevision: &curProcRev,
		Patch:            map[string]any{},
		Reason:           `Retire procedure with api_key = "` + cDepProc + `"`,
	})
	if err != nil {
		t.Fatal(err)
	}
	orgDepProc, err := env.svc.MCPOrganize(ctx, MCPOrganizeRequest{
		RequestID:    model.NewRequestID(),
		TaskID:       &env.taskID,
		RepositoryID: &env.repoID,
		Refs:         []string{obs.String()},
		Input:        string(depProcInput),
	})
	if err != nil || orgDepProc.Status != "ok" || orgDepProc.ProposalRef == "" {
		t.Fatalf("MCPOrganize deprecate procedure failed: %+v err=%v", orgDepProc, err)
	}

	// 6. Core membership deprecate reason redaction.
	coreDraft := env.atomDraft(model.AtomKindConstraint, env.repoScope(), "core-s04", "requires", "Clean core rule.", obs)
	coreAtom, _ := env.submitAndAcceptAtom(coreDraft)
	coreCreateIn, err := codec.MarshalCanonical(MCPOrganizeInput{
		V:      1,
		Op:     "create",
		Target: "new",
		Patch: map[string]any{
			"action":           "create",
			"atom_revision_id": coreAtom.RevisionID.String(),
			"scope_identity":   map[string]any{"kind": "repository", "id": env.repoID.String()},
		},
		Reason: "Nominate clean repo core rule",
	})
	if err != nil {
		t.Fatal(err)
	}
	orgCoreCreate, err := env.svc.MCPOrganize(ctx, MCPOrganizeRequest{
		RequestID:    model.NewRequestID(),
		TaskID:       &env.taskID,
		RepositoryID: &env.repoID,
		Refs:         []string{coreAtom.SourceObservationRefs[0].String()},
		Input:        string(coreCreateIn),
	})
	if err != nil || orgCoreCreate.Status != "ok" || orgCoreCreate.ProposalRef == "" {
		t.Fatalf("MCPOrganize core create failed: %+v err=%v", orgCoreCreate, err)
	}
	acceptPendingProposal(t, env, orgCoreCreate.ProposalRef)

	var cmID, cmRev string
	if err := env.store.WithReadTx(ctx, func(rx *store.ReadTx) error {
		stmt, _, err := rx.Conn().Prepare(
			`SELECT core_membership_id, membership_revision_id FROM core_memberships WHERE is_current = 1 AND active = 1 LIMIT 1`,
		)
		if err != nil {
			return err
		}
		defer stmt.Close()
		if !stmt.Step() {
			t.Fatal("expected active core membership")
		}
		cmID = stmt.ColumnText(0)
		cmRev = stmt.ColumnText(1)
		return stmt.Err()
	}); err != nil {
		t.Fatal(err)
	}
	depCoreInput, err := codec.MarshalCanonical(MCPOrganizeInput{
		V:                1,
		Op:               "deprecate",
		Target:           cmID,
		ExpectedRevision: &cmRev,
		Patch: map[string]any{
			"action":           "deprecate",
			"atom_revision_id": coreAtom.RevisionID.String(),
			"scope_identity":   map[string]any{"kind": "repository", "id": env.repoID.String()},
		},
		Reason: "Remove core member Authorization: Bearer " + cDepCore,
	})
	if err != nil {
		t.Fatal(err)
	}
	orgDepCore, err := env.svc.MCPOrganize(ctx, MCPOrganizeRequest{
		RequestID:    model.NewRequestID(),
		TaskID:       &env.taskID,
		RepositoryID: &env.repoID,
		Refs:         []string{coreAtom.SourceObservationRefs[0].String()},
		Input:        string(depCoreInput),
	})
	if err != nil || orgDepCore.Status != "ok" || orgDepCore.ProposalRef == "" {
		t.Fatalf("MCPOrganize deprecate core failed: %+v err=%v", orgDepCore, err)
	}

	// Verify ZERO raw secret leaks across proposals, atoms, procedures, search_docs, audit, and source_records!
	assertNoSecretLeaksInStore(t, ctx, env.store, canaries)
}

func TestMCPOrganizeScopeIsolationAndProcedureBaseValidation(t *testing.T) {
	env := newRevTestEnv(t)
	ctx := context.Background()
	obs := revTestObs(0xe1)

	// Seed 4 additional repos: another trusted repo, disabled repo, trust-revoked repo, purged repo.
	repoOther := model.NewRepositoryID()
	repoDisabled := model.NewRepositoryID()
	repoRevoked := model.NewRepositoryID()
	repoPurged := model.NewRepositoryID()
	otherTask := model.NewTaskID()

	if err := env.store.WithWriteTx(ctx, func(tx *store.Tx) error {
		nowUS := env.clock.Add(100)
		for i, r := range []struct {
			id       model.RepositoryID
			disabled bool
			revoked  bool
			path     string
		}{
			{repoOther, false, false, "/tmp/evertrace-other"},
			{repoDisabled, true, false, "/tmp/evertrace-disabled"},
			{repoRevoked, false, true, "/tmp/evertrace-revoked"},
			{repoPurged, false, false, "/tmp/evertrace-purged"},
		} {
			if err := tx.UpsertRepository(store.Repository{
				RepositoryID:       r.id.String(),
				RepositoryRevision: 1,
				ObjectFormat:       "sha1",
				CommonDirDev:       1,
				CommonDirIno:       int64(100 + i),
				CurrentPath:        r.path,
				UserDisabled:       r.disabled,
				TrustRevoked:       r.revoked,
				RecordedAtUS:       nowUS,
				PayloadJSON:        `{}`,
			}); err != nil {
				return err
			}
		}
		return tx.UpsertTask(store.Task{
			RevisionID:    model.NewRevisionID().String(),
			TaskID:        otherTask.String(),
			IsCurrent:     true,
			Lifecycle:     "active",
			CanonicalGoal: "Other task",
			CreatedAtUS:   nowUS,
			OccurredAtUS:  nowUS,
			IngestedAtUS:  nowUS,
			PayloadJSON:   `{}`,
		})
	}); err != nil {
		t.Fatal(err)
	}

	// Seed active atoms & procedures in each external/blocked repo BEFORE setting purged flag.
	seedInRepo := func(rid model.RepositoryID, tag string) (model.Atom, revProcedureWithState) {
		sc := model.RepositoryScope(rid)
		a := model.Atom{
			AtomID:             model.NewAtomID(),
			RevisionID:         model.NewRevisionID(),
			Kind:               model.AtomKindFact,
			EpistemicStatus:    model.EpistemicUnverified,
			LifecycleStatus:    model.AtomLifecycleActive,
			Authority:          model.AuthorityAgentInferred,
			Value:              env.atomDraft(model.AtomKindFact, sc, tag, "records", "Fact in "+tag, obs).Value,
			Scope:              sc,
			ConditionIRVersion: 1,
			ApplicabilityExpr:  model.ApplicabilityAlways(),
			ValidityInterval:   model.ValidityInterval{ValidFromUS: 1_000_000},
			Provenance:         codec.NonNilSlice[model.AtomProvenance]{model.ProvenanceAgentClaimed},
			SourceObservationRefs: codec.NonNilSlice[model.SourceObservationID]{
				obs,
			},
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

	atomOther, procOther := seedInRepo(repoOther, "other")
	atomDisabled, procDisabled := seedInRepo(repoDisabled, "disabled")
	atomRevoked, procRevoked := seedInRepo(repoRevoked, "revoked")
	atomPurged, procPurged := seedInRepo(repoPurged, "purged")

	// Mark repoPurged as purged in scope_purges.
	if err := env.store.WithWriteTx(ctx, func(tx *store.Tx) error {
		return opsExecSQL(tx.Conn(), `
			INSERT INTO scope_purges (
				repository_id, repository_revision, stage, confirmation_frontier,
				deletion_generation, next_ordinal, purge_job_id, terminal_audit_ref,
				recorded_at_us, updated_seq, payload_json
			) VALUES (?, 1, 'purged', ?, 1, 0, ?, NULL, ?, ?, '{}')
		`, repoPurged.String(), tx.Seq(), model.NewJobID().String(), env.clock.Add(100), tx.Seq())
	}); err != nil {
		t.Fatal(err)
	}

	// Seed an active local atom & procedure in trusted repoA (env.repoID).
	localAtom, _ := env.submitAndAcceptAtom(
		env.atomDraft(model.AtomKindFact, env.repoScope(), "local", "records", "Local fact", obs),
	)
	localProc, _ := env.submitAndAcceptProcedure(
		env.procDraft(env.repoScope(), "Local proc", "Local summary", nil, obs.String()),
	)

	countProposals := func() int64 {
		var n int64
		if err := env.store.WithReadTx(ctx, func(rx *store.ReadTx) error {
			stmt, _, err := rx.Conn().Prepare(`SELECT COUNT(*) FROM proposals`)
			if err != nil {
				return err
			}
			defer stmt.Close()
			stmt.Step()
			n = stmt.ColumnInt64(0)
			return stmt.Err()
		}); err != nil {
			t.Fatal(err)
		}
		return n
	}
	beforeProps := countProposals()

	runOrg := func(req MCPOrganizeRequest, in MCPOrganizeInput) *MCPActionOutcome {
		t.Helper()
		raw, err := codec.MarshalCanonical(in)
		if err != nil {
			t.Fatal(err)
		}
		req.RequestID = model.NewRequestID()
		req.Input = string(raw)
		if len(req.Refs) == 0 {
			req.Refs = []string{obs.String()}
		}
		out, err := env.svc.MCPOrganize(ctx, req)
		if err != nil {
			t.Fatalf("MCPOrganize unexpected error: %v", err)
		}
		return out
	}
	assertDenied := func(label string, out *MCPActionOutcome, wantStatuses ...string) {
		t.Helper()
		for _, ws := range wantStatuses {
			if out.Status == ws {
				return
			}
		}
		t.Fatalf("%s: expected status in %v, got %+v", label, wantStatuses, out)
	}

	trustedReq := MCPOrganizeRequest{TaskID: &env.taskID, RepositoryID: &env.repoID}

	// 1. From trusted repoA, creating atoms in other/disabled/revoked/purged repos or otherTask is blocked.
	for name, sc := range map[string]model.Scope{
		"other":      model.RepositoryScope(repoOther),
		"disabled":   model.RepositoryScope(repoDisabled),
		"revoked":    model.RepositoryScope(repoRevoked),
		"purged":     model.RepositoryScope(repoPurged),
		"other_wt":   model.WorktreeScope(repoRevoked, model.NewWorktreeID()),
		"other_task": model.TaskScope(otherTask),
	} {
		d := env.atomDraft(model.AtomKindFact, sc, "escape", "records", "Escape attempt "+name, obs)
		out := runOrg(trustedReq, MCPOrganizeInput{
			V:      1,
			Op:     "create",
			Target: "new",
			Patch:  map[string]any{"draft": decodeJSONMapWithNumbers(t, d)},
			Reason: "cross-scope create " + name,
		})
		assertDenied("create_in_"+name, out, "scope_unresolved", "untrusted")
	}

	// 2. From trusted repoA, deprecating or replacing existing atoms/procedures in blocked or external repos fails.
	for name, pair := range map[string]struct {
		a model.Atom
		p revProcedureWithState
	}{
		"other":    {atomOther, procOther},
		"disabled": {atomDisabled, procDisabled},
		"revoked":  {atomRevoked, procRevoked},
		"purged":   {atomPurged, procPurged},
	} {
		aRev := pair.a.RevisionID.String()
		outDepA := runOrg(trustedReq, MCPOrganizeInput{
			V:                1,
			Op:               "deprecate",
			Target:           pair.a.AtomID.String(),
			ExpectedRevision: &aRev,
			Patch:            map[string]any{},
			Reason:           "deprecate blocked atom " + name,
		})
		assertDenied("deprecate_atom_"+name, outDepA, "scope_unresolved", "untrusted")

		replDraft := env.atomDraft(model.AtomKindFact, pair.a.Scope, "esc", "records", "Mutated "+name, obs)
		outReplA := runOrg(trustedReq, MCPOrganizeInput{
			V:                1,
			Op:               "replace",
			Target:           pair.a.AtomID.String(),
			ExpectedRevision: &aRev,
			Patch:            map[string]any{"draft": decodeJSONMapWithNumbers(t, replDraft)},
			Reason:           "replace blocked atom " + name,
		})
		assertDenied("replace_atom_"+name, outReplA, "scope_unresolved", "untrusted")

		pRev := pair.p.Revision.RevisionID.String()
		outDepP := runOrg(trustedReq, MCPOrganizeInput{
			V:                1,
			Op:               "deprecate",
			Target:           pair.p.Revision.ProcedureID.String(),
			ExpectedRevision: &pRev,
			Patch:            map[string]any{},
			Reason:           "deprecate blocked proc " + name,
		})
		assertDenied("deprecate_proc_"+name, outDepP, "scope_unresolved", "untrusted")

		replProc := env.procDraft(pair.p.Revision.Draft.Scope, "Mutated "+name, "Summary", nil, obs.String())
		outReplP := runOrg(trustedReq, MCPOrganizeInput{
			V:                1,
			Op:               "replace",
			Target:           pair.p.Revision.ProcedureID.String(),
			ExpectedRevision: &pRev,
			Patch:            map[string]any{"draft": decodeJSONMapWithNumbers(t, replProc)},
			Reason:           "replace blocked proc " + name,
		})
		assertDenied("replace_proc_"+name, outReplP, "scope_unresolved", "untrusted")
	}

	// 3. Replacing a local repoA atom with a draft targeting repoRevoked is blocked.
	localAtomRev := localAtom.RevisionID.String()
	escapeMoveDraft := env.atomDraft(model.AtomKindFact, model.RepositoryScope(repoRevoked), "local", "records", "Moved", obs)
	outMove := runOrg(trustedReq, MCPOrganizeInput{
		V:                1,
		Op:               "replace",
		Target:           localAtom.AtomID.String(),
		ExpectedRevision: &localAtomRev,
		Patch:            map[string]any{"draft": decodeJSONMapWithNumbers(t, escapeMoveDraft)},
		Reason:           "attempt scope migration to revoked repo",
	})
	assertDenied("move_atom_to_revoked", outMove, "scope_unresolved", "untrusted")

	// 4. Caller anchored directly on a disabled/revoked/purged repo gets status="untrusted".
	for name, rid := range map[string]model.RepositoryID{
		"disabled": repoDisabled,
		"revoked":  repoRevoked,
		"purged":   repoPurged,
	} {
		rCopy := rid
		d := env.atomDraft(model.AtomKindFact, model.RepositoryScope(rid), "blocked", "records", "Direct "+name, obs)
		out := runOrg(MCPOrganizeRequest{RepositoryID: &rCopy}, MCPOrganizeInput{
			V:      1,
			Op:     "create",
			Target: "new",
			Patch:  map[string]any{"draft": decodeJSONMapWithNumbers(t, d)},
			Reason: "direct call on " + name,
		})
		assertDenied("direct_anchor_"+name, out, "untrusted")
	}

	// 5. Non-create procedure proposals with nonexistent target or stale base_revision_id are rejected!
	missingProcID := model.NewProcedureID()
	fakeRev := model.NewRevisionID().String()
	outMissingProc := runOrg(trustedReq, MCPOrganizeInput{
		V:                1,
		Op:               "deprecate",
		Target:           missingProcID.String(),
		ExpectedRevision: &fakeRev,
		Patch:            map[string]any{},
		Reason:           "deprecate missing procedure",
	})
	assertDenied("missing_procedure_deprecate", outMissingProc, "conflict")

	staleProcDraft := env.procDraft(env.repoScope(), "Stale replace", "Stale summary", nil, obs.String())
	outStaleProc := runOrg(trustedReq, MCPOrganizeInput{
		V:                1,
		Op:               "replace",
		Target:           localProc.Revision.ProcedureID.String(),
		ExpectedRevision: &fakeRev,
		Patch:            map[string]any{"draft": decodeJSONMapWithNumbers(t, staleProcDraft)},
		Reason:           "replace procedure with stale base revision",
	})
	assertDenied("stale_procedure_replace", outStaleProc, "conflict")

	// Direct SubmitProposal check on revValidateProposalTargetBase for non-create procedure proposal.
	procTarget := model.ProposalTargetID{Kind: model.ProposalTargetProcedure, ProcedureID: localProc.Revision.ProcedureID}
	staleRevID := model.NewRevisionID()
	if _, err := env.svc.SubmitProposal(ctx, SubmitProposalRequest{
		TargetKind:     model.ProposalTargetProcedure,
		TargetID:       &procTarget,
		BaseRevisionID: &staleRevID,
		Operation:      model.ProposalOpDeprecate,
		Payload: model.ProposalPayload{
			Kind: model.ProposalTargetProcedure,
			Procedure: &model.ProcedureProposalPayload{
				Operation: model.ProposalOpDeprecate,
				Reason:    "stale direct submit",
			},
		},
		EvidenceRefs:     []string{obs.String()},
		SourceCohortRefs: []string{obs.String()},
		Eligibility:      model.EligibilityManualRequired,
		CreatedBy:        model.ProposalCreatedByAgent,
	}); err == nil {
		t.Fatal("expected SubmitProposal to reject stale procedure base_revision_id")
	}

	// Confirm ZERO unauthorized or invalid proposals were persisted!
	if afterProps := countProposals(); afterProps != beforeProps {
		t.Fatalf("expected 0 new proposals after rejected organize calls, delta=%d", afterProps-beforeProps)
	}
}

func rejectPendingProposal(t *testing.T, env *revTestEnv, propRef string) {
	t.Helper()
	ctx := context.Background()
	propID, err := model.ParseRevisionProposalID(propRef)
	if err != nil {
		t.Fatalf("ParseRevisionProposalID(%q): %v", propRef, err)
	}
	var propRevID model.RevisionID
	if err := env.store.WithReadTx(ctx, func(rx *store.ReadTx) error {
		p, _, err := revGetCurrentProposal(rx, propID)
		if err != nil {
			return err
		}
		propRevID = p.ProposalRevisionID
		return nil
	}); err != nil {
		t.Fatalf("read proposal %s: %v", propID, err)
	}
	view, err := env.svc.ReadProposalReview(ctx, ProposalReviewQuery{
		ProposalID:         propID,
		ExpectedRevisionID: propRevID,
	})
	if err != nil || !view.WebDispositionAvailable {
		t.Fatalf("ReadProposalReview(%s): view=%+v err=%v", propID, view, err)
	}
	disp, err := env.svc.DisposeProposal(ctx, DisposeProposalReq{
		RequestID:          model.NewRequestID(),
		ReviewedFrontier:   view.Frontier,
		ProposalID:         propID,
		ExpectedRevisionID: view.Proposal.ProposalRevisionID,
		ExpectedDigest:     view.ConfirmationDigest,
	})
	if err != nil || disp.Status != ReviewStatusApplied {
		t.Fatalf("DisposeProposal(%s): disp=%+v err=%v", propID, disp, err)
	}
}

func assertSameMCPOutcome(t *testing.T, label string, got, want *MCPActionOutcome) {
	t.Helper()
	if got == nil || want == nil {
		t.Fatalf("%s: nil outcome got=%v want=%v", label, got, want)
	}
	sameStrings := func(a, b []string) bool {
		if len(a) != len(b) {
			return false
		}
		for i := range a {
			if a[i] != b[i] {
				return false
			}
		}
		return true
	}
	sameItems := len(got.Items) == len(want.Items)
	for i := 0; sameItems && i < len(got.Items); i++ {
		if got.Items[i] != want.Items[i] {
			sameItems = false
		}
	}
	if got.Status != want.Status ||
		got.Scope != want.Scope ||
		got.Freshness != want.Freshness ||
		got.Completeness != want.Completeness ||
		got.ObservationRef != want.ObservationRef ||
		got.ProposalRef != want.ProposalRef ||
		got.AuditRef != want.AuditRef ||
		!sameStrings(got.Warnings, want.Warnings) ||
		!sameStrings(got.NextRefs, want.NextRefs) ||
		!sameItems {
		t.Fatalf("%s outcome mismatch:\n got=%+v\nwant=%+v", label, got, want)
	}
}

func TestMCPOrganizeIdempotencyReplayAndMismatchConflict(t *testing.T) {
	env := newRevTestEnv(t, WithReviewGlobalPromotion(config.GlobalPromotionConfig{
		CoreMembership: config.PromotionFullAuto,
	}))
	ctx := context.Background()
	obs1 := revTestObs(0xd1)
	obs2 := revTestObs(0xd2)

	type dbSnap struct {
		proposals, jobs, audits int64
		frontier                uint64
	}
	snapshot := func() dbSnap {
		var s dbSnap
		if err := env.store.WithReadTx(ctx, func(rx *store.ReadTx) error {
			var err error
			if s.proposals, err = opsQuerySingleInt64(rx.Conn(), `SELECT COUNT(*) FROM proposals`); err != nil {
				return err
			}
			if s.jobs, err = opsQuerySingleInt64(rx.Conn(), `SELECT COUNT(*) FROM jobs`); err != nil {
				return err
			}
			if s.audits, err = opsQuerySingleInt64(rx.Conn(), `SELECT COUNT(*) FROM governance_audit_events`); err != nil {
				return err
			}
			s.frontier, err = revGetFrontier(rx)
			return err
		}); err != nil {
			t.Fatal(err)
		}
		return s
	}

	mustMarshal := func(in MCPOrganizeInput) string {
		t.Helper()
		raw, err := codec.MarshalCanonical(in)
		if err != nil {
			t.Fatalf("MarshalCanonical: %v", err)
		}
		return string(raw)
	}

	// 1. Exact identical MCPOrganize retry replays full outcome while open AND after accepted!
	draft1 := env.atomDraft(model.AtomKindFact, env.repoScope(), "org-idem", "records", "Idempotent organize fact.", obs1)
	orgInput1 := mustMarshal(MCPOrganizeInput{
		V:      1,
		Op:     "create",
		Target: "new",
		Patch:  map[string]any{"draft": decodeJSONMapWithNumbers(t, draft1)},
		Reason: "create idempotent fact",
	})
	req1 := MCPOrganizeRequest{
		RequestID:    model.NewRequestID(),
		TaskID:       &env.taskID,
		RepositoryID: &env.repoID,
		WorktreeID:   &env.wtID,
		Refs:         []string{obs1.String()},
		Input:        orgInput1,
	}
	first, err := env.svc.MCPOrganize(ctx, req1)
	if err != nil || first.Status != "ok" || first.Completeness != "proposal_only" ||
		first.ProposalRef == "" || first.AuditRef == "" || len(first.Items) != 1 {
		t.Fatalf("first MCPOrganize failed: %+v err=%v", first, err)
	}
	afterFirst := snapshot()

	replayOpen, err := env.svc.MCPOrganize(ctx, req1)
	if err != nil {
		t.Fatalf("identical open MCPOrganize retry returned error: %v", err)
	}
	assertSameMCPOutcome(t, "open retry", replayOpen, first)
	if afterReplay := snapshot(); afterReplay != afterFirst {
		t.Fatalf("open MCPOrganize retry mutated DB or seq_counter: before=%+v after=%+v", afterFirst, afterReplay)
	}

	// Accept the proposal, then verify exact identical retry STILL replays without error or seq_counter bump!
	acceptPendingProposal(t, env, first.ProposalRef)
	afterAccept := snapshot()
	replayAccepted, err := env.svc.MCPOrganize(ctx, req1)
	if err != nil {
		t.Fatalf("identical post-accept MCPOrganize retry returned error: %v", err)
	}
	assertSameMCPOutcome(t, "post-accept retry", replayAccepted, first)
	if afterReplay := snapshot(); afterReplay != afterAccept {
		t.Fatalf("post-accept MCPOrganize retry mutated DB or seq_counter: before=%+v after=%+v", afterAccept, afterReplay)
	}

	// 2. Exact identical retry AFTER proposal is rejected ALSO replays cleanly without error or seq_counter bump!
	draftRej := env.atomDraft(model.AtomKindFact, env.repoScope(), "org-rej", "records", "Rejected organize fact.", obs1)
	reqRej := MCPOrganizeRequest{
		RequestID:    model.NewRequestID(),
		TaskID:       &env.taskID,
		RepositoryID: &env.repoID,
		Refs:         []string{obs1.String()},
		Input: mustMarshal(MCPOrganizeInput{
			V:      1,
			Op:     "create",
			Target: "new",
			Patch:  map[string]any{"draft": decodeJSONMapWithNumbers(t, draftRej)},
			Reason: "create rejected fact",
		}),
	}
	firstRej, err := env.svc.MCPOrganize(ctx, reqRej)
	if err != nil || firstRej.Status != "ok" || firstRej.ProposalRef == "" {
		t.Fatalf("rejected-case seed MCPOrganize failed: %+v err=%v", firstRej, err)
	}
	rejectPendingProposal(t, env, firstRej.ProposalRef)
	afterReject := snapshot()
	replayRejected, err := env.svc.MCPOrganize(ctx, reqRej)
	if err != nil {
		t.Fatalf("identical post-reject MCPOrganize retry returned error: %v", err)
	}
	assertSameMCPOutcome(t, "post-reject retry", replayRejected, firstRej)
	if afterReplay := snapshot(); afterReplay != afterReject {
		t.Fatalf("post-reject MCPOrganize retry mutated DB or seq_counter: before=%+v after=%+v", afterReject, afterReplay)
	}

	// 3. Reused request_id with mismatched payload/reason/refs/anchor returns structured conflict (NO raw ErrConflict)!
	mismatchDraft := env.atomDraft(model.AtomKindFact, env.repoScope(), "org-idem", "records", "Different fact text.", obs1)
	mismatches := []struct {
		name string
		req  MCPOrganizeRequest
	}{
		{
			name: "different_draft_text",
			req: MCPOrganizeRequest{
				RequestID:    req1.RequestID,
				TaskID:       &env.taskID,
				RepositoryID: &env.repoID,
				WorktreeID:   &env.wtID,
				Refs:         []string{obs1.String()},
				Input: mustMarshal(MCPOrganizeInput{
					V:      1,
					Op:     "create",
					Target: "new",
					Patch:  map[string]any{"draft": decodeJSONMapWithNumbers(t, mismatchDraft)},
					Reason: "create idempotent fact",
				}),
			},
		},
		{
			name: "different_reason",
			req: MCPOrganizeRequest{
				RequestID:    req1.RequestID,
				TaskID:       &env.taskID,
				RepositoryID: &env.repoID,
				WorktreeID:   &env.wtID,
				Refs:         []string{obs1.String()},
				Input: mustMarshal(MCPOrganizeInput{
					V:      1,
					Op:     "create",
					Target: "new",
					Patch:  map[string]any{"draft": decodeJSONMapWithNumbers(t, draft1)},
					Reason: "altered reason reusing same request_id",
				}),
			},
		},
		{
			name: "different_refs",
			req: MCPOrganizeRequest{
				RequestID:    req1.RequestID,
				TaskID:       &env.taskID,
				RepositoryID: &env.repoID,
				WorktreeID:   &env.wtID,
				Refs:         []string{obs1.String(), obs2.String()},
				Input:        orgInput1,
			},
		},
		{
			name: "different_task_id",
			req: MCPOrganizeRequest{
				RequestID:    req1.RequestID,
				TaskID:       nil,
				RepositoryID: &env.repoID,
				WorktreeID:   &env.wtID,
				Refs:         []string{obs1.String()},
				Input:        orgInput1,
			},
		},
		{
			name: "different_cwd_only",
			req: MCPOrganizeRequest{
				RequestID:    req1.RequestID,
				TaskID:       &env.taskID,
				RepositoryID: &env.repoID,
				WorktreeID:   &env.wtID,
				CwdOnly:      true,
				Refs:         []string{obs1.String()},
				Input:        orgInput1,
			},
		},
	}
	beforeMismatch := snapshot()
	for _, tc := range mismatches {
		got, err := env.svc.MCPOrganize(ctx, tc.req)
		if err != nil {
			t.Fatalf("mismatch %s returned raw error: %v", tc.name, err)
		}
		if got.Status != "conflict" || len(got.Warnings) == 0 || got.Warnings[0] != "idempotency_conflict" {
			t.Fatalf("mismatch %s expected conflict(idempotency_conflict), got %+v", tc.name, got)
		}
		if after := snapshot(); after != beforeMismatch {
			t.Fatalf("mismatch %s mutated DB or seq_counter: before=%+v after=%+v", tc.name, beforeMismatch, after)
		}
	}

	// 4. Cross-action reuse (MCPAdd -> MCPOrganize) returns structured conflict(idempotency_conflict), zero seq_counter bump!
	addReqID := model.NewRequestID()
	addOut, err := env.svc.MCPAdd(ctx, MCPAddRequest{
		RequestID:    addReqID,
		RepositoryID: &env.repoID,
		Input:        "Decision: occupy addReqID for cross-action organize check.",
	})
	if err != nil || addOut.Status != "ok" {
		t.Fatalf("seed MCPAdd failed: %+v err=%v", addOut, err)
	}
	afterAdd := snapshot()
	crossOut, err := env.svc.MCPOrganize(ctx, MCPOrganizeRequest{
		RequestID:    addReqID,
		TaskID:       &env.taskID,
		RepositoryID: &env.repoID,
		WorktreeID:   &env.wtID,
		Refs:         []string{obs1.String()},
		Input:        orgInput1,
	})
	if err != nil {
		t.Fatalf("cross-action MCPAdd->MCPOrganize returned raw error: %v", err)
	}
	if crossOut.Status != "conflict" || len(crossOut.Warnings) == 0 || crossOut.Warnings[0] != "idempotency_conflict" {
		t.Fatalf("cross-action expected conflict(idempotency_conflict), got %+v", crossOut)
	}
	if after := snapshot(); after != afterAdd {
		t.Fatalf("cross-action conflict mutated DB or seq_counter: before=%+v after=%+v", afterAdd, after)
	}

	// 5. Deprecate retry after acceptance replays cleanly; mismatched deprecate patch returns conflict!
	depTarget, _ := env.submitAndAcceptAtom(
		env.atomDraft(model.AtomKindFact, env.repoScope(), "dep-idem", "records", "Deprecatable fact.", obs1),
	)
	depRev := depTarget.RevisionID.String()
	depReq := MCPOrganizeRequest{
		RequestID:    model.NewRequestID(),
		TaskID:       &env.taskID,
		RepositoryID: &env.repoID,
		Refs:         []string{obs1.String()},
		Input: mustMarshal(MCPOrganizeInput{
			V:                1,
			Op:               "deprecate",
			Target:           depTarget.AtomID.String(),
			ExpectedRevision: &depRev,
			Patch:            map[string]any{},
			Reason:           "retire obsolete fact",
		}),
	}
	firstDep, err := env.svc.MCPOrganize(ctx, depReq)
	if err != nil || firstDep.Status != "ok" || firstDep.ProposalRef == "" {
		t.Fatalf("deprecate MCPOrganize failed: %+v err=%v", firstDep, err)
	}
	acceptPendingProposal(t, env, firstDep.ProposalRef)
	afterDepAcc := snapshot()
	replayDep, err := env.svc.MCPOrganize(ctx, depReq)
	if err != nil {
		t.Fatalf("post-accept deprecate retry returned error: %v", err)
	}
	assertSameMCPOutcome(t, "post-accept deprecate retry", replayDep, firstDep)
	if after := snapshot(); after != afterDepAcc {
		t.Fatalf("post-accept deprecate retry mutated DB or seq_counter: before=%+v after=%+v", afterDepAcc, after)
	}
	depMismatch := depReq
	depMismatch.Input = mustMarshal(MCPOrganizeInput{
		V:                1,
		Op:               "deprecate",
		Target:           depTarget.AtomID.String(),
		ExpectedRevision: &depRev,
		Patch:            map[string]any{"extra": "changed"},
		Reason:           "retire obsolete fact",
	})
	depConf, err := env.svc.MCPOrganize(ctx, depMismatch)
	if err != nil || depConf.Status != "conflict" || len(depConf.Warnings) == 0 || depConf.Warnings[0] != "idempotency_conflict" {
		t.Fatalf("expected conflict on mismatched deprecate patch, got %+v err=%v", depConf, err)
	}
	if after := snapshot(); after != afterDepAcc {
		t.Fatalf("deprecate mismatch mutated DB or seq_counter: before=%+v after=%+v", afterDepAcc, after)
	}

	// 6. Global Core nomination (PromotionFullAuto) replays cleanly while open AND after accepted (zero duplicate jobs)!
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
		Input: mustMarshal(MCPOrganizeInput{
			V:      1,
			Op:     "create",
			Target: "new",
			Patch: map[string]any{
				"action":           "create",
				"atom_revision_id": globalAtom.RevisionID.String(),
				"scope_identity":   map[string]any{"kind": "global"},
			},
			Reason: "nominate global core constraint",
		}),
	}
	firstCore, err := env.svc.MCPOrganize(ctx, coreReq)
	if err != nil || firstCore.Status != "ok" || firstCore.ProposalRef == "" {
		t.Fatalf("core MCPOrganize failed: %+v err=%v", firstCore, err)
	}
	afterCore := snapshot()
	replayCoreOpen, err := env.svc.MCPOrganize(ctx, coreReq)
	if err != nil {
		t.Fatalf("open core retry returned error: %v", err)
	}
	assertSameMCPOutcome(t, "open core retry", replayCoreOpen, firstCore)
	if after := snapshot(); after != afterCore {
		t.Fatalf("open core retry mutated DB or seq_counter: before=%+v after=%+v", afterCore, after)
	}
	acceptPendingProposal(t, env, firstCore.ProposalRef)
	afterCoreAcc := snapshot()
	replayCoreAcc, err := env.svc.MCPOrganize(ctx, coreReq)
	if err != nil {
		t.Fatalf("post-accept core retry returned error: %v", err)
	}
	assertSameMCPOutcome(t, "post-accept core retry", replayCoreAcc, firstCore)
	if after := snapshot(); after != afterCoreAcc {
		t.Fatalf("post-accept core retry mutated DB or seq_counter: before=%+v after=%+v", afterCoreAcc, after)
	}
}

func TestMCPOrganizeDeniedInvalidAndNoDeltaDoNotBumpSeqCounter(t *testing.T) {
	env := newRevTestEnv(t)
	ctx := context.Background()
	obs := revTestObs(0xd9)

	repoOther := model.NewRepositoryID()
	repoDisabled := model.NewRepositoryID()
	repoRevoked := model.NewRepositoryID()
	repoPurged := model.NewRepositoryID()

	if err := env.store.WithWriteTx(ctx, func(tx *store.Tx) error {
		nowUS := env.clock.Add(100)
		for i, r := range []struct {
			id       model.RepositoryID
			disabled bool
			revoked  bool
			path     string
		}{
			{repoOther, false, false, "/tmp/evertrace-org-other"},
			{repoDisabled, true, false, "/tmp/evertrace-org-disabled"},
			{repoRevoked, false, true, "/tmp/evertrace-org-revoked"},
			{repoPurged, false, false, "/tmp/evertrace-org-purged"},
		} {
			if err := tx.UpsertRepository(store.Repository{
				RepositoryID:       r.id.String(),
				RepositoryRevision: 1,
				ObjectFormat:       "sha1",
				CommonDirDev:       1,
				CommonDirIno:       int64(200 + i),
				CurrentPath:        r.path,
				UserDisabled:       r.disabled,
				TrustRevoked:       r.revoked,
				RecordedAtUS:       nowUS,
				PayloadJSON:        `{}`,
			}); err != nil {
				return err
			}
		}
		return opsExecSQL(tx.Conn(), `
			INSERT INTO scope_purges (
				repository_id, repository_revision, stage, confirmation_frontier,
				deletion_generation, next_ordinal, purge_job_id, terminal_audit_ref,
				recorded_at_us, updated_seq, payload_json
			) VALUES (?, 1, 'purged', ?, 1, 0, ?, NULL, ?, ?, '{}')
		`, repoPurged.String(), tx.Seq(), model.NewJobID().String(), nowUS, tx.Seq())
	}); err != nil {
		t.Fatal(err)
	}

	// Seed one open proposal to test duplicate no_delta rollback with a fresh request_id.
	openDraft := env.atomDraft(model.AtomKindFact, env.repoScope(), "open-dup", "records", "Open duplicate target.", obs)
	openInputBytes, err := codec.MarshalCanonical(MCPOrganizeInput{
		V:      1,
		Op:     "create",
		Target: "new",
		Patch:  map[string]any{"draft": decodeJSONMapWithNumbers(t, openDraft)},
		Reason: "seed open proposal",
	})
	if err != nil {
		t.Fatal(err)
	}
	seedOut, err := env.svc.MCPOrganize(ctx, MCPOrganizeRequest{
		RequestID:    model.NewRequestID(),
		TaskID:       &env.taskID,
		RepositoryID: &env.repoID,
		Refs:         []string{obs.String()},
		Input:        string(openInputBytes),
	})
	if err != nil || seedOut.Status != "ok" || seedOut.ProposalRef == "" {
		t.Fatalf("seed open proposal failed: %+v err=%v", seedOut, err)
	}

	readFrontier := func() uint64 {
		var f uint64
		if err := env.store.WithReadTx(ctx, func(rx *store.ReadTx) error {
			var err error
			f, err = revGetFrontier(rx)
			return err
		}); err != nil {
			t.Fatal(err)
		}
		return f
	}
	mustMarshal := func(in MCPOrganizeInput) string {
		t.Helper()
		raw, err := codec.MarshalCanonical(in)
		if err != nil {
			t.Fatal(err)
		}
		return string(raw)
	}

	baseline := readFrontier()

	otherDraft := env.atomDraft(model.AtomKindFact, model.RepositoryScope(repoOther), "x", "records", "Cross-repo fact.", obs)
	disabledDraft := env.atomDraft(model.AtomKindFact, model.RepositoryScope(repoDisabled), "x", "records", "Disabled repo fact.", obs)
	revokedDraft := env.atomDraft(model.AtomKindFact, model.RepositoryScope(repoRevoked), "x", "records", "Revoked repo fact.", obs)
	purgedDraft := env.atomDraft(model.AtomKindFact, model.RepositoryScope(repoPurged), "x", "records", "Purged repo fact.", obs)
	fakeAtomID := model.NewAtomID().String()
	fakeRev := model.NewRevisionID().String()

	cases := []struct {
		name             string
		req              MCPOrganizeRequest
		wantStatus       string
		wantCompleteness string
	}{
		{
			name: "denied_disabled_repo",
			req: MCPOrganizeRequest{
				RequestID:    model.NewRequestID(),
				RepositoryID: &repoDisabled,
				Refs:         []string{obs.String()},
				Input: mustMarshal(MCPOrganizeInput{
					V: 1, Op: "create", Target: "new",
					Patch:  map[string]any{"draft": decodeJSONMapWithNumbers(t, disabledDraft)},
					Reason: "disabled repo call",
				}),
			},
			wantStatus: "untrusted",
		},
		{
			name: "denied_revoked_repo",
			req: MCPOrganizeRequest{
				RequestID:    model.NewRequestID(),
				RepositoryID: &repoRevoked,
				Refs:         []string{obs.String()},
				Input: mustMarshal(MCPOrganizeInput{
					V: 1, Op: "create", Target: "new",
					Patch:  map[string]any{"draft": decodeJSONMapWithNumbers(t, revokedDraft)},
					Reason: "revoked repo call",
				}),
			},
			wantStatus: "untrusted",
		},
		{
			name: "denied_purged_repo",
			req: MCPOrganizeRequest{
				RequestID:    model.NewRequestID(),
				RepositoryID: &repoPurged,
				Refs:         []string{obs.String()},
				Input: mustMarshal(MCPOrganizeInput{
					V: 1, Op: "create", Target: "new",
					Patch:  map[string]any{"draft": decodeJSONMapWithNumbers(t, purgedDraft)},
					Reason: "purged repo call",
				}),
			},
			wantStatus: "untrusted",
		},
		{
			name: "denied_cross_repo",
			req: MCPOrganizeRequest{
				RequestID:    model.NewRequestID(),
				TaskID:       &env.taskID,
				RepositoryID: &env.repoID,
				Refs:         []string{obs.String()},
				Input: mustMarshal(MCPOrganizeInput{
					V: 1, Op: "create", Target: "new",
					Patch:  map[string]any{"draft": decodeJSONMapWithNumbers(t, otherDraft)},
					Reason: "cross-repo call",
				}),
			},
			wantStatus: "scope_unresolved",
		},
		{
			name: "invalid_pre_tx_noncanonical",
			req: MCPOrganizeRequest{
				RequestID:    model.NewRequestID(),
				TaskID:       &env.taskID,
				RepositoryID: &env.repoID,
				Refs:         []string{obs.String()},
				Input:        `{ "v": 1, "op": "create", "target": "new", "expected_revision": null, "patch": {}, "reason": "spaces" }`,
			},
			wantStatus: "invalid_input",
		},
		{
			name: "invalid_in_tx_core_unavailable",
			req: MCPOrganizeRequest{
				RequestID:    model.NewRequestID(),
				TaskID:       &env.taskID,
				RepositoryID: &env.repoID,
				CwdOnly:      true,
				Refs:         []string{obs.String()},
				Input: mustMarshal(MCPOrganizeInput{
					V: 1, Op: "create", Target: "new",
					Patch: map[string]any{
						"action":           "create",
						"atom_revision_id": fakeRev,
						"scope_identity":   map[string]any{"kind": "global"},
					},
					Reason: "cwd_only core nomination rejected in tx",
				}),
			},
			wantStatus: "invalid_input",
		},
		{
			name: "conflict_in_tx_missing_target",
			req: MCPOrganizeRequest{
				RequestID:    model.NewRequestID(),
				TaskID:       &env.taskID,
				RepositoryID: &env.repoID,
				Refs:         []string{obs.String()},
				Input: mustMarshal(MCPOrganizeInput{
					V: 1, Op: "deprecate", Target: fakeAtomID, ExpectedRevision: &fakeRev,
					Patch:  map[string]any{},
					Reason: "deprecate missing atom",
				}),
			},
			wantStatus: "conflict",
		},
		{
			name: "no_delta_duplicate_new_request_id",
			req: MCPOrganizeRequest{
				RequestID:    model.NewRequestID(),
				TaskID:       &env.taskID,
				RepositoryID: &env.repoID,
				Refs:         []string{obs.String()},
				Input:        string(openInputBytes),
			},
			wantStatus:       "ok",
			wantCompleteness: "no_delta",
		},
	}

	for _, tc := range cases {
		out, err := env.svc.MCPOrganize(ctx, tc.req)
		if err != nil {
			t.Fatalf("%s returned unexpected error: %v", tc.name, err)
		}
		if out.Status != tc.wantStatus {
			t.Fatalf("%s: status=%q, want %q (out=%+v)", tc.name, out.Status, tc.wantStatus, out)
		}
		if tc.wantCompleteness != "" && out.Completeness != tc.wantCompleteness {
			t.Fatalf("%s: completeness=%q, want %q (out=%+v)", tc.name, out.Completeness, tc.wantCompleteness, out)
		}
		if after := readFrontier(); after != baseline {
			t.Fatalf("%s bumped store_meta.seq_counter: before=%d after=%d", tc.name, baseline, after)
		}
	}
}

func TestMCPAddWorkAnnotationBlockedAndPurgedRepoDenied(t *testing.T) {
	env := newRevTestEnv(t)
	ctx := context.Background()

	repoDisabled := model.NewRepositoryID()
	repoRevoked := model.NewRepositoryID()
	repoPurged := model.NewRepositoryID()
	wtDisabled := model.NewWorktreeID()
	wtRevoked := model.NewWorktreeID()
	wtPurged := model.NewWorktreeID()

	obsUnbound := revTestObs(0xe2)
	obsActive := revTestObs(0xe3)
	obsDisabled := revTestObs(0xe4)
	obsRevoked := revTestObs(0xe5)
	obsPurged := revTestObs(0xe6)

	taskByWS := model.NewTaskID()
	taskByMembership := model.NewTaskID()
	taskCompletedRevoked := model.NewTaskID()

	if err := env.store.WithWriteTx(ctx, func(tx *store.Tx) error {
		nowUS := env.clock.Add(100)
		for i, r := range []struct {
			id       model.RepositoryID
			wt       model.WorktreeID
			disabled bool
			revoked  bool
			path     string
		}{
			{repoDisabled, wtDisabled, true, false, "/tmp/evertrace-wa-disabled"},
			{repoRevoked, wtRevoked, false, true, "/tmp/evertrace-wa-revoked"},
			{repoPurged, wtPurged, false, false, "/tmp/evertrace-wa-purged"},
		} {
			if err := tx.UpsertRepository(store.Repository{
				RepositoryID:       r.id.String(),
				RepositoryRevision: 1,
				ObjectFormat:       "sha1",
				CommonDirDev:       1,
				CommonDirIno:       int64(300 + i),
				CurrentPath:        r.path,
				UserDisabled:       r.disabled,
				TrustRevoked:       r.revoked,
				RecordedAtUS:       nowUS,
				PayloadJSON:        `{}`,
			}); err != nil {
				return err
			}
			if r.id != repoPurged {
				p := r.path
				if err := tx.UpsertWorktree(store.Worktree{
					WorktreeID:       r.wt.String(),
					WorktreeRevision: 1,
					IsCurrent:        true,
					RepositoryID:     r.id.String(),
					Kind:             "main",
					Lifecycle:        "active",
					CurrentPath:      &p,
					RecordedAtUS:     nowUS,
					PayloadJSON:      `{}`,
				}); err != nil {
					return err
				}
			}
		}

		seedObs := func(id model.SourceObservationID, tag string, repoID *model.RepositoryID) error {
			txt := "prompt " + tag
			return tx.UpsertSourceRecord(store.SourceRecord{
				SourceObservationID:  id.String(),
				SourceReceiptID:      "sr:" + model.NewRevisionID().String(),
				SourceInstanceID:     "src:wa-" + tag,
				SourceRevision:       "rev:1",
				SourceRecordIdentity: "rec:wa-" + tag,
				SourceSessionRef:     "sess-wa-acl",
				SourceKind:           string(model.EvidenceSourceCodexHook),
				ObservationRole:      string(model.ObservationRoleMessage),
				ArchiveMode:          "exact",
				SourceSequence:       1,
				CasRef:               "inline:" + tag,
				ProtectedLength:      int64(len(txt)),
				OriginalLength:       int64(len(txt)),
				EventTimeUS:          nowUS,
				RecordedAtUS:         nowUS,
				RepositoryID:         revOptIDStr(repoID),
				SurfaceText:          &txt,
				ReceiptJSON:          `{}`,
				ObservationJSON:      `{"text":"prompt"}`,
			})
		}
		if err := seedObs(obsUnbound, "unbound", nil); err != nil {
			return err
		}
		if err := seedObs(obsActive, "active", &env.repoID); err != nil {
			return err
		}
		if err := seedObs(obsDisabled, "disabled", &repoDisabled); err != nil {
			return err
		}
		if err := seedObs(obsRevoked, "revoked", &repoRevoked); err != nil {
			return err
		}
		if err := seedObs(obsPurged, "purged", &repoPurged); err != nil {
			return err
		}

		// Task linked via workstream to disabled repo.
		if err := tx.UpsertTask(store.Task{
			RevisionID:    model.NewRevisionID().String(),
			TaskID:        taskByWS.String(),
			IsCurrent:     true,
			Lifecycle:     "active",
			CanonicalGoal: "Old disabled goal",
			CreatedAtUS:   nowUS,
			OccurredAtUS:  nowUS,
			IngestedAtUS:  nowUS,
			PayloadJSON:   `{}`,
		}); err != nil {
			return err
		}
		if err := tx.UpsertWorkstream(store.Workstream{
			RevisionID:   model.NewRevisionID().String(),
			WorkstreamID: model.NewWorkstreamID().String(),
			IsCurrent:    true,
			TaskID:       taskByWS.String(),
			RepositoryID: revStrPtr(repoDisabled.String()),
			Status:       "active",
			PayloadJSON:  `{}`,
		}); err != nil {
			return err
		}

		// Task linked via payload_json.scope_memberships to purged repo.
		memBytes, _ := codec.MarshalCanonical(map[string]any{
			"scope_memberships": []map[string]any{
				{"repository_instance_id": repoPurged.String()},
			},
		})
		if err := tx.UpsertTask(store.Task{
			RevisionID:    model.NewRevisionID().String(),
			TaskID:        taskByMembership.String(),
			IsCurrent:     true,
			Lifecycle:     "active",
			CanonicalGoal: "Purged membership task",
			CreatedAtUS:   nowUS,
			OccurredAtUS:  nowUS,
			IngestedAtUS:  nowUS,
			PayloadJSON:   string(memBytes),
		}); err != nil {
			return err
		}

		// Completed continuation source task linked via scope_memberships to revoked repo.
		revBytes, _ := codec.MarshalCanonical(map[string]any{
			"scope_memberships": []map[string]any{
				{"repository_instance_id": repoRevoked.String()},
			},
		})
		if err := tx.UpsertTask(store.Task{
			RevisionID:    model.NewRevisionID().String(),
			TaskID:        taskCompletedRevoked.String(),
			IsCurrent:     true,
			Lifecycle:     "completed",
			CanonicalGoal: "Closed revoked goal",
			CreatedAtUS:   nowUS,
			OccurredAtUS:  nowUS,
			IngestedAtUS:  nowUS,
			PayloadJSON:   string(revBytes),
		}); err != nil {
			return err
		}

		return opsExecSQL(tx.Conn(), `
			INSERT INTO scope_purges (
				repository_id, repository_revision, stage, confirmation_frontier,
				deletion_generation, next_ordinal, purge_job_id, terminal_audit_ref,
				recorded_at_us, updated_seq, payload_json
			) VALUES (?, 1, 'purged', ?, 1, 0, ?, NULL, ?, ?, '{}')
		`, repoPurged.String(), tx.Seq(), model.NewJobID().String(), nowUS, tx.Seq())
	}); err != nil {
		t.Fatal(err)
	}

	type dbSnap struct {
		tasks, workstreams, sources, searchDocs, audits int64
		frontier                                        uint64
	}
	snapshot := func() dbSnap {
		var s dbSnap
		if err := env.store.WithReadTx(ctx, func(rx *store.ReadTx) error {
			var err error
			if s.tasks, err = opsQuerySingleInt64(rx.Conn(), `SELECT COUNT(*) FROM tasks`); err != nil {
				return err
			}
			if s.workstreams, err = opsQuerySingleInt64(rx.Conn(), `SELECT COUNT(*) FROM workstreams`); err != nil {
				return err
			}
			if s.sources, err = opsQuerySingleInt64(rx.Conn(), `SELECT COUNT(*) FROM source_records`); err != nil {
				return err
			}
			if s.searchDocs, err = opsQuerySingleInt64(rx.Conn(), `SELECT COUNT(*) FROM search_docs`); err != nil {
				return err
			}
			if s.audits, err = opsQuerySingleInt64(rx.Conn(), `SELECT COUNT(*) FROM governance_audit_events`); err != nil {
				return err
			}
			s.frontier, err = revGetFrontier(rx)
			return err
		}); err != nil {
			t.Fatal(err)
		}
		return s
	}

	makeRootJSON := func(tid model.TaskID, goal string) string {
		raw, err := codec.MarshalCanonical(map[string]any{
			"kind":    "work_annotation",
			"choice":  "root",
			"task_id": tid.String(),
			"goal":    goal,
			"workstream": map[string]any{
				"workstream_id":                model.NewWorkstreamID().String(),
				"goal":                         "Must not persist",
				"target_family":                "internal/governance",
				"hypothesis_or_failure_family": "acl",
				"acceptance_boundary":          "denied",
				"phase_contract": map[string]any{
					"phase_kind":                "verify",
					"local_goal":                "Denied test",
					"phase_label":               "verify",
					"primary_targets":           []string{"internal/governance"},
					"entry_conditions":          []string{"blocked"},
					"acceptance_boundary":       "denied",
					"expected_state_transition": "none",
				},
			},
		})
		if err != nil {
			t.Fatal(err)
		}
		return string(raw)
	}

	contJSON, err := codec.MarshalCanonical(map[string]any{
		"kind":         "work_annotation",
		"choice":       "continue",
		"task_id":      model.NewTaskID().String(),
		"from_task_id": taskCompletedRevoked.String(),
		"goal":         "Closed revoked goal",
	})
	if err != nil {
		t.Fatal(err)
	}

	baseline := snapshot()

	cases := []struct {
		name       string
		req        MCPAddRequest
		wantStatus string
	}{
		{
			name: "req_repo_disabled",
			req: MCPAddRequest{
				RequestID:    model.NewRequestID(),
				SessionID:    "sess-wa-acl",
				ExactClaim:   true,
				RepositoryID: &repoDisabled,
				WorktreeID:   &wtDisabled,
				Refs:         []string{obsUnbound.String()},
				Input:        makeRootJSON(model.NewTaskID(), "Disabled repo annotation"),
			},
			wantStatus: "untrusted",
		},
		{
			name: "req_repo_revoked",
			req: MCPAddRequest{
				RequestID:    model.NewRequestID(),
				SessionID:    "sess-wa-acl",
				ExactClaim:   true,
				RepositoryID: &repoRevoked,
				WorktreeID:   &wtRevoked,
				Refs:         []string{obsUnbound.String()},
				Input:        makeRootJSON(model.NewTaskID(), "Revoked repo annotation"),
			},
			wantStatus: "untrusted",
		},
		{
			name: "req_repo_purged",
			req: MCPAddRequest{
				RequestID:    model.NewRequestID(),
				SessionID:    "sess-wa-acl",
				ExactClaim:   true,
				RepositoryID: &repoPurged,
				Refs:         []string{obsUnbound.String()},
				Input:        makeRootJSON(model.NewTaskID(), "Purged repo annotation"),
			},
			wantStatus: "untrusted",
		},
		{
			name: "req_wt_only_disabled",
			req: MCPAddRequest{
				RequestID:  model.NewRequestID(),
				SessionID:  "sess-wa-acl",
				ExactClaim: true,
				WorktreeID: &wtDisabled,
				Refs:       []string{obsUnbound.String()},
				Input:      makeRootJSON(model.NewTaskID(), "Disabled wt annotation"),
			},
			wantStatus: "untrusted",
		},
		{
			name: "req_wt_only_purged_missing",
			req: MCPAddRequest{
				RequestID:  model.NewRequestID(),
				SessionID:  "sess-wa-acl",
				ExactClaim: true,
				WorktreeID: &wtPurged,
				Refs:       []string{obsUnbound.String()},
				Input:      makeRootJSON(model.NewTaskID(), "Purged wt annotation"),
			},
			wantStatus: "untrusted",
		},
		{
			name: "root_source_disabled_repo",
			req: MCPAddRequest{
				RequestID:  model.NewRequestID(),
				SessionID:  "sess-wa-acl",
				ExactClaim: true,
				Refs:       []string{obsDisabled.String()},
				Input:      makeRootJSON(model.NewTaskID(), "Disabled root obs"),
			},
			wantStatus: "untrusted",
		},
		{
			name: "root_source_revoked_repo",
			req: MCPAddRequest{
				RequestID:  model.NewRequestID(),
				SessionID:  "sess-wa-acl",
				ExactClaim: true,
				Refs:       []string{obsRevoked.String()},
				Input:      makeRootJSON(model.NewTaskID(), "Revoked root obs"),
			},
			wantStatus: "untrusted",
		},
		{
			name: "root_source_purged_repo",
			req: MCPAddRequest{
				RequestID:  model.NewRequestID(),
				SessionID:  "sess-wa-acl",
				ExactClaim: true,
				Refs:       []string{obsPurged.String()},
				Input:      makeRootJSON(model.NewTaskID(), "Purged root obs"),
			},
			wantStatus: "untrusted",
		},
		{
			name: "existing_task_workstream_disabled_repo",
			req: MCPAddRequest{
				RequestID:    model.NewRequestID(),
				SessionID:    "sess-wa-acl",
				ExactClaim:   true,
				RepositoryID: &env.repoID,
				Refs:         []string{obsActive.String()},
				Input:        makeRootJSON(taskByWS, "Attempt hijack disabled task"),
			},
			wantStatus: "scope_unresolved",
		},
		{
			name: "existing_task_membership_purged_repo",
			req: MCPAddRequest{
				RequestID:    model.NewRequestID(),
				SessionID:    "sess-wa-acl",
				ExactClaim:   true,
				RepositoryID: &env.repoID,
				Refs:         []string{obsActive.String()},
				Input:        makeRootJSON(taskByMembership, "Attempt hijack purged task"),
			},
			wantStatus: "scope_unresolved",
		},
		{
			name: "continuation_from_revoked_task",
			req: MCPAddRequest{
				RequestID:    model.NewRequestID(),
				SessionID:    "sess-wa-acl",
				ExactClaim:   true,
				RepositoryID: &env.repoID,
				Refs:         []string{obsActive.String()},
				Input:        string(contJSON),
			},
			wantStatus: "scope_unresolved",
		},
	}

	for _, tc := range cases {
		out, err := env.svc.MCPAdd(ctx, tc.req)
		if err != nil {
			t.Fatalf("%s returned error: %v", tc.name, err)
		}
		if out.Status != tc.wantStatus {
			t.Fatalf("%s: status=%q, want %q (out=%+v)", tc.name, out.Status, tc.wantStatus, out)
		}
		if after := snapshot(); after != baseline {
			t.Fatalf("%s mutated DB or bumped seq_counter: before=%+v after=%+v", tc.name, baseline, after)
		}
	}
}

func TestMCPAddWorkAnnotationIdempotencyReplayAndMismatchConflict(t *testing.T) {
	env := newRevTestEnv(t)
	ctx := context.Background()

	obs1 := revTestObs(0xfa)
	obs2 := revTestObs(0xfb)
	if err := env.store.WithWriteTx(ctx, func(tx *store.Tx) error {
		nowUS := env.clock.Add(100)
		for i, id := range []model.SourceObservationID{obs1, obs2} {
			txt := "user prompt"
			tag := "wa-idem-1"
			if i == 1 {
				tag = "wa-idem-2"
			}
			if err := tx.UpsertSourceRecord(store.SourceRecord{
				SourceObservationID:  id.String(),
				SourceReceiptID:      "sr:" + model.NewRevisionID().String(),
				SourceInstanceID:     "src:" + tag,
				SourceRevision:       "rev:1",
				SourceRecordIdentity: "rec:" + tag,
				SourceSessionRef:     "sess-wa-idem",
				SourceKind:           string(model.EvidenceSourceCodexHook),
				ObservationRole:      string(model.ObservationRoleMessage),
				ArchiveMode:          "exact",
				SourceSequence:       int64(i + 1),
				CasRef:               "inline:" + tag,
				ProtectedLength:      int64(len(txt)),
				OriginalLength:       int64(len(txt)),
				EventTimeUS:          nowUS,
				RecordedAtUS:         nowUS,
				RepositoryID:         revStrPtr(env.repoID.String()),
				WorktreeID:           revStrPtr(env.wtID.String()),
				SurfaceText:          &txt,
				ReceiptJSON:          `{}`,
				ObservationJSON:      `{"text":"user prompt"}`,
			}); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}

	type dbSnap struct {
		tasks, workstreams, sources, searchDocs, audits int64
		frontier                                        uint64
	}
	snapshot := func() dbSnap {
		var s dbSnap
		if err := env.store.WithReadTx(ctx, func(rx *store.ReadTx) error {
			var err error
			if s.tasks, err = opsQuerySingleInt64(rx.Conn(), `SELECT COUNT(*) FROM tasks`); err != nil {
				return err
			}
			if s.workstreams, err = opsQuerySingleInt64(rx.Conn(), `SELECT COUNT(*) FROM workstreams`); err != nil {
				return err
			}
			if s.sources, err = opsQuerySingleInt64(rx.Conn(), `SELECT COUNT(*) FROM source_records`); err != nil {
				return err
			}
			if s.searchDocs, err = opsQuerySingleInt64(rx.Conn(), `SELECT COUNT(*) FROM search_docs`); err != nil {
				return err
			}
			if s.audits, err = opsQuerySingleInt64(rx.Conn(), `SELECT COUNT(*) FROM governance_audit_events`); err != nil {
				return err
			}
			s.frontier, err = revGetFrontier(rx)
			return err
		}); err != nil {
			t.Fatal(err)
		}
		return s
	}

	taskID := model.NewTaskID()
	wsID := model.NewWorkstreamID()
	waBytes, err := codec.MarshalCanonical(map[string]any{
		"kind":    "work_annotation",
		"choice":  "root",
		"task_id": taskID.String(),
		"goal":    "Idempotent work annotation goal",
		"workstream": map[string]any{
			"workstream_id":                wsID.String(),
			"goal":                         "Idempotent stream goal",
			"target_family":                "internal/governance",
			"hypothesis_or_failure_family": "idempotency",
			"acceptance_boundary":          "replays cleanly",
			"phase_contract": map[string]any{
				"phase_kind":                "verify",
				"local_goal":                "Verify replay",
				"phase_label":               "verify",
				"primary_targets":           []string{"internal/governance"},
				"entry_conditions":          []string{"db open"},
				"acceptance_boundary":       "zero duplicate rows",
				"expected_state_transition": "replayed",
			},
		},
	})
	if err != nil {
		t.Fatal(err)
	}

	req1 := MCPAddRequest{
		RequestID:    model.NewRequestID(),
		SessionID:    "sess-wa-idem",
		ExactClaim:   true,
		RepositoryID: &env.repoID,
		WorktreeID:   &env.wtID,
		Refs:         []string{obs1.String()},
		Input:        string(waBytes),
	}
	first, err := env.svc.MCPAdd(ctx, req1)
	if err != nil || first.Status != "partial" || first.ObservationRef == "" || first.AuditRef == "" || len(first.Items) != 2 {
		t.Fatalf("first work_annotation failed: %+v err=%v", first, err)
	}
	afterFirst := snapshot()

	// 1. Exact identical retry replays full outcome (preserving ObservationRef/AuditRef/recorded_agent_claim) with 0 delta!
	replay1, err := env.svc.MCPAdd(ctx, req1)
	if err != nil {
		t.Fatalf("identical work_annotation retry returned error: %v", err)
	}
	assertSameMCPOutcome(t, "work_annotation immediate retry", replay1, first)
	if after := snapshot(); after != afterFirst {
		t.Fatalf("identical work_annotation retry mutated DB or seq_counter: before=%+v after=%+v", afterFirst, after)
	}

	// 2. Update the task to a new revision, then retry original req1: STILL replays original outcome cleanly!
	updateBytes, _ := codec.MarshalCanonical(map[string]any{
		"kind":                   "work_annotation",
		"choice":                 "root",
		"task_id":                taskID.String(),
		"expected_task_revision": first.Items[0].ObjectRevisionRef,
		"goal":                   "Updated work annotation goal",
	})
	updated, err := env.svc.MCPAdd(ctx, MCPAddRequest{
		RequestID:    model.NewRequestID(),
		SessionID:    "sess-wa-idem",
		ExactClaim:   true,
		RepositoryID: &env.repoID,
		WorktreeID:   &env.wtID,
		Refs:         []string{obs1.String()},
		Input:        string(updateBytes),
	})
	if err != nil || updated.Status != "partial" || updated.Items[0].ObjectRevisionRef == first.Items[0].ObjectRevisionRef {
		t.Fatalf("task update work_annotation failed: %+v err=%v", updated, err)
	}
	afterUpdate := snapshot()
	replayAfterUpdate, err := env.svc.MCPAdd(ctx, req1)
	if err != nil {
		t.Fatalf("post-update work_annotation retry returned error: %v", err)
	}
	assertSameMCPOutcome(t, "work_annotation post-update retry", replayAfterUpdate, first)
	if after := snapshot(); after != afterUpdate {
		t.Fatalf("post-update work_annotation retry mutated DB or seq_counter: before=%+v after=%+v", afterUpdate, after)
	}

	// 3. Reused request_id with mismatched task_id / goal / refs / anchor returns structured conflict (NO raw ErrConflict)!
	otherTaskBytes, _ := codec.MarshalCanonical(map[string]any{
		"kind":    "work_annotation",
		"choice":  "root",
		"task_id": model.NewTaskID().String(),
		"goal":    "Different task reusing req1.RequestID",
	})
	mismatches := []struct {
		name string
		req  MCPAddRequest
	}{
		{
			name: "different_task_id",
			req: MCPAddRequest{
				RequestID:    req1.RequestID,
				SessionID:    "sess-wa-idem",
				ExactClaim:   true,
				RepositoryID: &env.repoID,
				WorktreeID:   &env.wtID,
				Refs:         []string{obs1.String()},
				Input:        string(otherTaskBytes),
			},
		},
		{
			name: "different_refs",
			req: MCPAddRequest{
				RequestID:    req1.RequestID,
				SessionID:    "sess-wa-idem",
				ExactClaim:   true,
				RepositoryID: &env.repoID,
				WorktreeID:   &env.wtID,
				Refs:         []string{obs2.String()},
				Input:        string(waBytes),
			},
		},
		{
			name: "different_worktree_anchor",
			req: MCPAddRequest{
				RequestID:    req1.RequestID,
				SessionID:    "sess-wa-idem",
				ExactClaim:   true,
				RepositoryID: &env.repoID,
				WorktreeID:   nil,
				Refs:         []string{obs1.String()},
				Input:        string(waBytes),
			},
		},
	}
	for _, tc := range mismatches {
		got, err := env.svc.MCPAdd(ctx, tc.req)
		if err != nil {
			t.Fatalf("mismatch %s returned raw error: %v", tc.name, err)
		}
		if got.Status != "conflict" || len(got.Warnings) == 0 || got.Warnings[0] != "idempotency_conflict" {
			t.Fatalf("mismatch %s expected conflict(idempotency_conflict), got %+v", tc.name, got)
		}
		if after := snapshot(); after != afterUpdate {
			t.Fatalf("mismatch %s mutated DB or seq_counter: before=%+v after=%+v", tc.name, afterUpdate, after)
		}
	}

	// 4. Cross-action reuse (MCPAdd memory note -> work_annotation) returns structured conflict(idempotency_conflict)!
	noteReqID := model.NewRequestID()
	noteOut, err := env.svc.MCPAdd(ctx, MCPAddRequest{
		RequestID:    noteReqID,
		RepositoryID: &env.repoID,
		Input:        "Decision: occupy noteReqID before work_annotation reuse.",
	})
	if err != nil || noteOut.Status != "ok" {
		t.Fatalf("seed MCPAdd note failed: %+v err=%v", noteOut, err)
	}
	afterNote := snapshot()
	crossOut, err := env.svc.MCPAdd(ctx, MCPAddRequest{
		RequestID:    noteReqID,
		SessionID:    "sess-wa-idem",
		ExactClaim:   true,
		RepositoryID: &env.repoID,
		WorktreeID:   &env.wtID,
		Refs:         []string{obs1.String()},
		Input:        string(otherTaskBytes),
	})
	if err != nil {
		t.Fatalf("cross-action note->work_annotation returned raw error: %v", err)
	}
	if crossOut.Status != "conflict" || len(crossOut.Warnings) == 0 || crossOut.Warnings[0] != "idempotency_conflict" {
		t.Fatalf("cross-action expected conflict(idempotency_conflict), got %+v", crossOut)
	}
	if after := snapshot(); after != afterNote {
		t.Fatalf("cross-action conflict mutated DB or seq_counter: before=%+v after=%+v", afterNote, after)
	}

	// 5. After repo is revoked, exact retry of req1 MUST be denied (never replay revoked repo metadata)!
	if err := env.store.WithWriteTx(ctx, func(tx *store.Tx) error {
		return opsExecSQL(tx.Conn(), `UPDATE repositories SET trust_revoked = 1 WHERE repository_id = ?`, env.repoID.String())
	}); err != nil {
		t.Fatal(err)
	}
	afterRevoke := snapshot()
	revokedReplay, err := env.svc.MCPAdd(ctx, req1)
	if err != nil {
		t.Fatalf("post-revoke work_annotation retry returned raw error: %v", err)
	}
	if revokedReplay.Status != "untrusted" {
		t.Fatalf("post-revoke retry expected untrusted, got %+v", revokedReplay)
	}
	if after := snapshot(); after != afterRevoke {
		t.Fatalf("post-revoke retry mutated DB or seq_counter: before=%+v after=%+v", afterRevoke, after)
	}
}
