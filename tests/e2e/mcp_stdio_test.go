//go:build linux

package e2e_test

import (
	"context"
	"encoding/json"
	"path/filepath"
	"testing"
	"time"

	"evertrace/core/codec"
	"evertrace/core/model"
	"evertrace/edge/ipc"
	"evertrace/storage/store"
	"evertrace/tests/testkit"
)

func TestMcpStdioRealCompiledDaemonPostStdoutReturnedAndBrokenPipe(t *testing.T) {
	bins := testkit.BuildBinaries(t)
	env := testkit.NewEnv(t)
	env.WriteConfig(t, "[llm]\nenabled = false\n")

	repoDir := filepath.Join(env.Root, "ws-repo")
	testkit.InitGitRepo(t, repoDir).CommitFile(t, "README.md", []byte("# real mcp stdio e2e\n"), "init")

	codexRoot := testkit.NewCodexFixtureRoot(t, env.HomeDir)
	e2eWriteCodexTrust(t, codexRoot.CodexHome, repoDir, "trusted")

	repoID, wtID, laneID := model.NewRepositoryID(), model.NewWorktreeID(), model.NewExecutionLaneID()
	taskID, taskRev := model.NewTaskID(), model.NewRevisionID()
	wsID, wsRev := model.NewWorkstreamID(), model.NewRevisionID()
	epID, epRev := model.NewWorkEpisodeID(), model.NewRevisionID()
	opID, bindID := model.NewOperationID(), model.NewWorkBindingRevisionID()
	atomID, atomRev := model.NewAtomID(), model.NewRevisionID()
	procID, procRev := model.NewProcedureID(), model.NewRevisionID()
	nowUS := time.Now().UTC().UnixMicro()
	sessionID, canaryToken := "real-daemon-mcp-sess", "real_daemon_stdio_flush_token"

	obsID, err := model.DeriveSourceObservationID("src:e2e", "rev:1", atomID.String())
	if err != nil {
		t.Fatal(err)
	}
	ep := model.WorkEpisode{
		EpisodeID: epID, RevisionID: epRev, RevisionGeneration: 1,
		TaskID: taskID, WorkstreamID: wsID, RepositoryInstanceID: &repoID, WorktreeInstanceID: &wtID,
		PhaseContract: model.PhaseContract{
			LocalGoal: "verify real daemon mcp stdio", PhaseKind: model.PhaseImplement, PhaseLabel: "implement",
			PrimaryTargets: codec.NonNilSlice[string]{"tests/e2e"}, EntryConditions: codec.NonNilSlice[string]{"bound"},
			AcceptanceBoundary: "tests pass", ExpectedStateTransition: "verified",
		},
		SessionIDs: codec.NonNilSlice[string]{sessionID}, LifecycleStatus: model.EpisodeOpen,
		BoundaryStatus: model.BoundaryProvisional, SourceWatermark: 10,
	}
	procDraft := model.ProcedureDraft{
		Title: "Real Daemon Flush Runbook", Summary: "Runbook for " + canaryToken,
		Kind: model.ProcedureKindWorkflow, ConditionIRVersion: 1, Scope: model.RepositoryScope(repoID),
		When: model.ProcedureWhen{
			Stage: "implement", Goals: codec.NonNilSlice[string]{canaryToken}, Signals: codec.NonNilSlice[string]{canaryToken},
			Targets: codec.NonNilSlice[string]{"tests/e2e"}, Requires: codec.NonNilSlice[string]{}, Excludes: codec.NonNilSlice[string]{},
		},
		Actions: model.ProcedureActions{
			Stages:   codec.NonNilSlice[string]{"Verify " + canaryToken + " stdout flush"},
			Branches: codec.NonNilSlice[model.ProcedureBranch]{}, Avoid: codec.NonNilSlice[string]{"premature confirmation"},
		},
		Done: model.ProcedureDone{
			Success: codec.NonNilSlice[string]{"all checks green"}, Abort: codec.NonNilSlice[string]{"abort on broken pipe"},
			Verify: codec.NonNilSlice[string]{"go test -race"},
		},
		Pitfalls:          codec.NonNilSlice[string]{"confirming before stdout flush"},
		ApplicabilityExpr: model.ConstraintEq(model.FieldRevisionActive, model.BoolValue(true)),
		AvoidExpr:         model.ConstraintNot(model.ConstraintEq(model.FieldRevisionActive, model.BoolValue(true))),
		CompletionExpr:    model.ConstraintEq(model.FieldVerifierState, model.TextValue(string(model.VerifierPassed))),
		EvidenceRefs:      codec.NonNilSlice[string]{"obs:real-seed"},
	}

	e2eWithStore(t, env.DataDir, func(tx *store.Tx) error {
		repoStr, wtStr, epStr, taskStr, wsStr := repoID.String(), wtID.String(), epID.String(), taskID.String(), wsID.String()
		if err := e2eSeedRepo(tx, repoStr, repoDir, 1, 2001, nowUS, ""); err != nil {
			return err
		}
		if err := e2eSeedWorktree(tx, wtStr, repoStr, "main", repoDir, nowUS, ""); err != nil {
			return err
		}
		taskJSON, _ := json.Marshal(map[string]any{
			"task_id": taskStr, "revision_id": taskRev.String(), "lifecycle": "active",
			"canonical_goal": "verify real daemon mcp stdio", "request_root_refs": []string{"req:e2e-root"},
		})
		if err := tx.UpsertTask(store.Task{
			RevisionID: taskRev.String(), TaskID: taskStr, IsCurrent: true, Lifecycle: "active",
			CanonicalGoal: "verify real daemon mcp stdio", CreatedAtUS: nowUS, OccurredAtUS: nowUS, IngestedAtUS: nowUS,
			PayloadJSON: string(taskJSON),
		}); err != nil {
			return err
		}
		wsJSON, _ := json.Marshal(map[string]any{
			"workstream_id": wsStr, "task_id": taskStr, "status": "active",
			"execution_lane_ids": []string{laneID.String()}, "active_episode_id": epStr,
			"repository_instance_id": repoStr, "active_worktree_instance_id": wtStr,
		})
		if err := tx.UpsertWorkstream(store.Workstream{
			RevisionID: wsRev.String(), WorkstreamID: wsStr, IsCurrent: true, TaskID: taskStr,
			RepositoryID: &repoStr, WorktreeID: &wtStr, Status: "active", PayloadJSON: string(wsJSON),
		}); err != nil {
			return err
		}
		epJSON, _ := json.Marshal(ep)
		if err := tx.UpsertWorkEpisode(store.WorkEpisode{
			RevisionID: epRev.String(), EpisodeID: epStr, IsCurrent: true, TaskID: taskStr, WorkstreamID: wsStr,
			RepositoryID: &repoStr, WorktreeID: &wtStr, LifecycleStatus: "open", BoundaryStatus: "provisional",
			SourceWatermark: 10, OccurredAtUS: nowUS, IngestedAtUS: nowUS, PayloadJSON: string(epJSON),
		}, sessionID); err != nil {
			return err
		}
		bindJSON, _ := json.Marshal(map[string]any{
			"work_binding_revision_id": bindID.String(), "operation_id": opID.String(), "assignment_status": "resolved",
			"task_id": taskStr, "workstream_id": wsStr, "episode_id": epStr, "scope_effect_refs": []string{},
		})
		if err := tx.UpsertWorkBinding(store.WorkBinding{
			RecordID: bindID.String(), RecordKind: "work_binding", ObjectID: opID.String(), RevisionID: bindID.String(),
			Generation: 1, IsCurrent: true, PrimaryTaskID: &taskStr, PrimaryWorkstreamID: &wsStr, EpisodeID: &epStr,
			RepositoryID: &repoStr, WorktreeID: &wtStr, ResolutionState: "resolved", RecordedAtUS: nowUS, PayloadJSON: string(bindJSON),
		}); err != nil {
			return err
		}
		if err := e2eSeedAtom(tx, e2eAtomSpec{
			AtomID: atomID.String(), RevID: atomRev.String(), IsCurrent: true,
			Epistemic: model.EpistemicUnverified, RepoID: repoStr, Subject: "e2e", Predicate: "verifies",
			Text: "Fact about " + canaryToken, ObsRef: obsID.String(), CreatedUS: nowUS,
			IndexDoc: true, ContentTrust: model.ContentTrustUserStatement, SearchSeq: 1,
		}); err != nil {
			return err
		}
		procJSON, _ := json.Marshal(model.ProcedureRevision{
			ProcedureID: procID, RevisionID: procRev, RevisionGeneration: 1, Draft: procDraft, CreatedAtUS: nowUS,
		})
		if err := tx.UpsertProcedure(store.Procedure{
			RevisionID: procRev.String(), ProcedureID: procID.String(), IsCurrent: true, ScopeKind: "repository",
			RepositoryID: &repoStr, PublicationState: string(model.ProcedureActiveStable),
			Title: procDraft.Title, Summary: procDraft.Summary, CreatedAtUS: nowUS, OccurredAtUS: nowUS, IngestedAtUS: nowUS,
			PayloadJSON: string(procJSON),
		}); err != nil {
			return err
		}
		_, err := tx.UpsertSearchDoc(store.SearchDoc{
			DocID: "obj:" + procRev.String(), RowVariant: "object", CandidateID: strPtr(procRev.String()),
			SourceRef: strPtr(procID.String()), ObjectKind: strPtr("procedure_revision"),
			Currentness: strPtr("current"), Lifecycle: strPtr("active"),
			InstructionAuthority: string(model.InstructionAuthorityNone),
			ContentTrust:         strPtr(string(model.ContentTrustUntrustedSourceContent)),
			RepositoryID:         &repoStr, EventTimeUS: nowUS, RecordedAtUS: nowUS, SourceSequence: 2,
			TimeDomain: "event_time", RetrievalCompleteness: "complete",
			Text: procDraft.Title + " " + canaryToken + " runbook",
		})
		return err
	})

	daemonProc := testkit.StartDaemon(t, env, testkit.DaemonOptions{Env: []string{"CODEX_HOME=" + codexRoot.CodexHome}})
	hookHarness := testkit.NewHookHarness(t, env)
	bind := func(toolUseID, action, input string) model.McpToolInput {
		return e2eBindMCPInput(t, hookHarness, repoDir, sessionID, "codex", toolUseID, "turn-real-1", action, input, nil)
	}

	e2eRunBrokenPipeMCP(t, env, bins.Require(t, "evertrace-mcp"), repoDir, bind("tool-broken-pipe", "search", canaryToken))

	boundSearch := bind("tool-healthy-flush", "search", canaryToken)
	boundGet := bind("tool-healthy-get", "get", atomID.String())
	drv := testkit.StartMcpStdioDriver(t, env, testkit.McpDriverOptions{
		Binary: bins.Require(t, "evertrace-mcp"), ConfigPath: env.ConfigPath, Cwd: repoDir,
	})
	if _, err := drv.Initialize("2025-11-25"); err != nil {
		t.Fatalf("Initialize: %v", err)
	}
	searchResp, err := drv.CallTool(2, boundSearch)
	if err != nil || searchResp.Error != nil {
		t.Fatalf("search CallTool failed: resp=%+v err=%v", searchResp, err)
	}
	searchEnv, searchErr := e2eDecodeMCPEnvelope(t, searchResp)
	if searchErr || searchEnv.Status != ipc.McpStatusOk || len(searchEnv.Items.Procedures) != 1 {
		t.Fatalf("unexpected search envelope: err=%v env=%+v", searchErr, searchEnv)
	}

	getResp, err := drv.CallTool(3, boundGet)
	if err != nil || getResp.Error != nil {
		t.Fatalf("get CallTool failed: resp=%+v err=%v", getResp, err)
	}
	if err := drv.CloseStdin(); err != nil {
		t.Fatalf("CloseStdin: %v", err)
	}
	if err := drv.Wait(5 * time.Second); err != nil {
		t.Fatalf("evertrace-mcp exit failed: %v stderr=%q", err, drv.Stderr())
	}
	getEnv, getErr := e2eDecodeMCPEnvelope(t, getResp)
	if getErr || getEnv.Status != ipc.McpStatusOk || len(getEnv.Items.Evidence) == 0 {
		t.Fatalf("unexpected get envelope: err=%v env=%+v", getErr, getEnv)
	}
	if health, err := daemonProc.Health(context.Background()); err != nil || !health.Validate() {
		t.Fatalf("daemon health after MCP E2E: health=%+v err=%v", health, err)
	}
}
