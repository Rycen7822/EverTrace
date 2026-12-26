package mcpsvc

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"evertrace/internal/codec"
	"evertrace/internal/config"
	"evertrace/internal/governance"
	"evertrace/internal/hostwire"
	"evertrace/internal/ipc"
	"evertrace/internal/mcp"
	"evertrace/internal/model"
	"evertrace/internal/procedure"
	"evertrace/internal/recall"
	"evertrace/internal/repo"
	"evertrace/internal/security"
	"evertrace/internal/store"
)

type svcTestEnv struct {
	t         *testing.T
	dataDir   string
	codexDir  string
	repoAPath string
	repoBPath string
	repoA     model.RepositoryID
	wtA       model.WorktreeID
	repoB     model.RepositoryID
	wtB       model.WorktreeID
	st        *store.Store
	key       *security.DeviceKey
	clk       *fakeClock
	bindings  *McpBindingAuthority
	svc       *McpActionService
}

func writePrivateFile(t *testing.T, path string, data []byte) {
	t.Helper()
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatalf("mkdir %s: %v", dir, err)
	}
	_ = os.Chmod(dir, 0o700)
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatalf("write %s: %v", path, err)
	}
	_ = os.Chmod(path, 0o600)
}

func writeCodexTrustConfig(t *testing.T, codexDir string, entries map[string]string) {
	t.Helper()
	var b strings.Builder
	for path, level := range entries {
		b.WriteString("[projects.\"")
		b.WriteString(path)
		b.WriteString("\"]\ntrust_level = \"")
		b.WriteString(level)
		b.WriteString("\"\n\n")
	}
	writePrivateFile(t, filepath.Join(codexDir, "config.toml"), []byte(b.String()))
	repo.ResetTrustCaches()
}

func newSvcTestEnv(t *testing.T) *svcTestEnv {
	t.Helper()
	root := t.TempDir()
	_ = os.Chmod(root, 0o700)
	dataDir := filepath.Join(root, "data")
	codexDir := filepath.Join(root, "codex")
	repoAPath := filepath.Join(root, "repo-a")
	repoBPath := filepath.Join(root, "repo-b")
	for _, d := range []string{dataDir, codexDir, repoAPath, repoBPath} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatalf("mkdir %s: %v", d, err)
		}
		_ = os.Chmod(d, 0o700)
	}

	writeCodexTrustConfig(t, codexDir, map[string]string{
		repoAPath: "trusted",
		repoBPath: "trusted",
	})

	st, err := store.Open(dataDir)
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })

	keyDir := filepath.Join(dataDir, "keys")
	key, err := security.NewDeviceKeyStore(keyDir).LoadOrCreate()
	if err != nil {
		t.Fatalf("LoadOrCreate key: %v", err)
	}

	clk := newFakeClock(time.Now().UTC())
	bindings, err := NewBindingAuthority(key, WithBindingClock(clk.Now))
	if err != nil {
		t.Fatalf("NewBindingAuthority: %v", err)
	}

	repoA := model.NewRepositoryID()
	wtA := model.NewWorktreeID()
	repoB := model.NewRepositoryID()
	wtB := model.NewWorktreeID()

	ctx := context.Background()
	if err := st.WithWriteTx(ctx, func(tx *store.Tx) error {
		nowUS := clk.Now().UnixMicro()
		for _, item := range []struct {
			rid  model.RepositoryID
			wid  model.WorktreeID
			path string
			ino  int64
		}{
			{repoA, wtA, repoAPath, 1001},
			{repoB, wtB, repoBPath, 1002},
		} {
			if err := tx.UpsertRepository(store.Repository{
				RepositoryID:       item.rid.String(),
				RepositoryRevision: 1,
				ObjectFormat:       "sha1",
				CommonDirDev:       1,
				CommonDirIno:       item.ino,
				CurrentPath:        item.path,
				RecordedAtUS:       nowUS,
				PayloadJSON:        `{"repository_id":"` + item.rid.String() + `"}`,
			}); err != nil {
				return err
			}
			p := item.path
			if err := tx.UpsertWorktree(store.Worktree{
				WorktreeID:       item.wid.String(),
				WorktreeRevision: 1,
				IsCurrent:        true,
				RepositoryID:     item.rid.String(),
				Kind:             "main",
				Lifecycle:        "active",
				CurrentPath:      &p,
				RecordedAtUS:     nowUS,
				PayloadJSON:      `{"worktree_id":"` + item.wid.String() + `"}`,
			}); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		t.Fatalf("seed repos/worktrees: %v", err)
	}

	cfg := config.DefaultConfig()
	auth := repo.NewCurrentConfigAuthority(codexDir, "", "")
	svc, err := NewActionService(ServiceConfig{
		Store:         st,
		Bindings:      bindings,
		Config:        &cfg,
		DeviceKey:     key,
		ReadAuthority: auth,
		Clock:         clk.Now,
	})
	if err != nil {
		t.Fatalf("NewActionService: %v", err)
	}

	return &svcTestEnv{
		t:         t,
		dataDir:   dataDir,
		codexDir:  codexDir,
		repoAPath: repoAPath,
		repoBPath: repoBPath,
		repoA:     repoA,
		wtA:       wtA,
		repoB:     repoB,
		wtB:       wtB,
		st:        st,
		key:       key,
		clk:       clk,
		bindings:  bindings,
		svc:       svc,
	}
}

type activeWorkChain struct {
	sessionID string
	agentID   string
	laneID    model.ExecutionLaneID
	taskID    model.TaskID
	wsID      model.WorkstreamID
	epID      model.WorkEpisodeID
	epRevID   model.RevisionID
	cpKey     string
	bindingID model.WorkBindingRevisionID
	opID      model.OperationID
}

func (e *svcTestEnv) seedActiveWorkChain(
	sessionID, agentID string,
	repoID *model.RepositoryID,
	wtID *model.WorktreeID,
	cpReason model.CheckpointReason,
	contCand bool,
	openLoops []string,
) activeWorkChain {
	e.t.Helper()
	laneID := model.NewExecutionLaneID()
	taskID := model.NewTaskID()
	taskRev := model.NewRevisionID()
	wsID := model.NewWorkstreamID()
	wsRev := model.NewRevisionID()
	epID := model.NewWorkEpisodeID()
	epRev := model.NewRevisionID()
	opID := model.NewOperationID()
	bindID := model.NewWorkBindingRevisionID()
	nowUS := e.clk.Now().UnixMicro()

	phase := model.PhaseContract{
		LocalGoal:               "implement feature",
		PhaseKind:               model.PhaseImplement,
		PhaseLabel:              "implement",
		PrimaryTargets:          codec.NonNilSlice[string]{"internal/mcpsvc"},
		EntryConditions:         codec.NonNilSlice[string]{"bound"},
		AcceptanceBoundary:      "tests pass",
		ExpectedStateTransition: "verified",
	}

	cp := procedure.WorkCheckpointRecord{
		EpisodeID:             epID,
		EpisodeRevisionID:     epRev,
		SourceWatermark:       10,
		ActiveAttemptIDs:      []model.AttemptID{},
		AttemptRevisionRefs:   []procedure.CheckpointAttemptRef{},
		PhaseContract:         phase,
		OpenLoops:             openLoops,
		VerifierState:         model.VerifierUnverified,
		VerifierRefs:          []string{},
		CreatedReason:         cpReason,
		ContinuationCandidate: contCand,
		AlgorithmRevision:     1,
	}
	cpKey := cp.StableKey()

	ep := model.WorkEpisode{
		EpisodeID:                  epID,
		RevisionID:                 epRev,
		RevisionGeneration:         1,
		TaskID:                     taskID,
		WorkstreamID:               wsID,
		RepositoryInstanceID:       repoID,
		WorktreeInstanceID:         wtID,
		PhaseContract:              phase,
		SessionIDs:                 codec.NonNilSlice[string]{sessionID},
		ExecutionLaneIDs:           codec.NonNilSlice[model.ExecutionLaneID]{laneID},
		LifecycleStatus:            model.EpisodeOpen,
		BoundaryStatus:             model.BoundaryProvisional,
		SelectedAttemptIDs:         codec.NonNilSlice[model.AttemptID]{},
		CompetingAttemptGroupIDs:   codec.NonNilSlice[model.CompetingAttemptGroupID]{},
		CheckpointRefs:             codec.NonNilSlice[string]{cpKey},
		SegmentationCorrectionRefs: codec.NonNilSlice[model.RevisionID]{},
		SourceWatermark:            10,
		ConfirmationWatermark:      0,
	}

	laneJSON, _ := json.Marshal(map[string]any{
		"execution_lane_id":    laneID.String(),
		"host_session_id":      sessionID,
		"agent_id":             agentID,
		"host_lane_key":        "main",
		"status":               "active",
		"adapter_manifest_ids": []string{"codex-local-v1"},
		"operation_ids":        []string{opID.String()},
	})
	wsPayloadMap := map[string]any{
		"workstream_id":      wsID.String(),
		"task_id":            taskID.String(),
		"status":             "active",
		"execution_lane_ids": []string{laneID.String()},
		"active_episode_id":  epID.String(),
	}
	if repoID != nil {
		wsPayloadMap["repository_instance_id"] = repoID.String()
	}
	if wtID != nil {
		wsPayloadMap["active_worktree_instance_id"] = wtID.String()
	}
	wsJSON, _ := json.Marshal(wsPayloadMap)
	epJSON, _ := json.Marshal(ep)
	cpJSON, _ := json.Marshal(cp)
	taskJSON, _ := json.Marshal(map[string]any{
		"task_id":           taskID.String(),
		"revision_id":       taskRev.String(),
		"lifecycle":         "active",
		"canonical_goal":    "implement feature",
		"request_root_refs": []string{"req:root-1"},
	})
	bindJSON, _ := json.Marshal(map[string]any{
		"work_binding_revision_id": bindID.String(),
		"operation_id":             opID.String(),
		"assignment_status":        "resolved",
		"task_id":                  taskID.String(),
		"workstream_id":            wsID.String(),
		"episode_id":               epID.String(),
		"scope_effect_refs":        []string{},
	})

	var repoStr, wtStr *string
	if repoID != nil {
		s := repoID.String()
		repoStr = &s
	}
	if wtID != nil {
		s := wtID.String()
		wtStr = &s
	}

	ctx := context.Background()
	if err := e.st.WithWriteTx(ctx, func(tx *store.Tx) error {
		if err := tx.UpsertCaptureLane(store.CaptureLane{
			ExecutionLaneID: laneID.String(),
			LaneRevision:    1,
			Status:          "active",
			LaneJSON:        string(laneJSON),
		}); err != nil {
			return err
		}
		if err := tx.UpsertTask(store.Task{
			RevisionID:    taskRev.String(),
			TaskID:        taskID.String(),
			IsCurrent:     true,
			Lifecycle:     "active",
			CanonicalGoal: "implement feature",
			CreatedAtUS:   nowUS,
			OccurredAtUS:  nowUS,
			IngestedAtUS:  nowUS,
			PayloadJSON:   string(taskJSON),
		}); err != nil {
			return err
		}
		if err := tx.UpsertWorkstream(store.Workstream{
			RevisionID:   wsRev.String(),
			WorkstreamID: wsID.String(),
			IsCurrent:    true,
			TaskID:       taskID.String(),
			RepositoryID: repoStr,
			WorktreeID:   wtStr,
			Status:       "active",
			PayloadJSON:  string(wsJSON),
		}); err != nil {
			return err
		}
		if err := tx.UpsertWorkEpisode(store.WorkEpisode{
			RevisionID:      epRev.String(),
			EpisodeID:       epID.String(),
			IsCurrent:       true,
			TaskID:          taskID.String(),
			WorkstreamID:    wsID.String(),
			RepositoryID:    repoStr,
			WorktreeID:      wtStr,
			LifecycleStatus: "open",
			BoundaryStatus:  "provisional",
			SourceWatermark: 10,
			OccurredAtUS:    nowUS,
			IngestedAtUS:    nowUS,
			PayloadJSON:     string(epJSON),
		}, sessionID); err != nil {
			return err
		}
		if err := tx.UpsertWorkCheckpoint(store.WorkCheckpoint{
			CheckpointKey:     cpKey,
			EpisodeRevisionID: epRev.String(),
			PayloadJSON:       string(cpJSON),
		}); err != nil {
			return err
		}
		taskStr := taskID.String()
		wsStr := wsID.String()
		epStr := epID.String()
		return tx.UpsertWorkBinding(store.WorkBinding{
			RecordID:            bindID.String(),
			RecordKind:          "work_binding",
			ObjectID:            opID.String(),
			RevisionID:          bindID.String(),
			Generation:          1,
			IsCurrent:           true,
			PrimaryTaskID:       &taskStr,
			PrimaryWorkstreamID: &wsStr,
			EpisodeID:           &epStr,
			RepositoryID:        repoStr,
			WorktreeID:          wtStr,
			ResolutionState:     "resolved",
			RecordedAtUS:        nowUS,
			PayloadJSON:         string(bindJSON),
		})
	}); err != nil {
		e.t.Fatalf("seedActiveWorkChain: %v", err)
	}

	return activeWorkChain{
		sessionID: sessionID,
		agentID:   agentID,
		laneID:    laneID,
		taskID:    taskID,
		wsID:      wsID,
		epID:      epID,
		epRevID:   epRev,
		cpKey:     cpKey,
		bindingID: bindID,
		opID:      opID,
	}
}

func (e *svcTestEnv) seedSearchDocAtom(repoID model.RepositoryID, text string, authority model.AtomAuthority, kind model.AtomKind) (model.AtomID, model.RevisionID) {
	e.t.Helper()
	atomID := model.NewAtomID()
	revID := model.NewRevisionID()
	obsID, _ := model.DeriveSourceObservationID("src:seed", "rev:1", atomID.String())
	nowUS := e.clk.Now().UnixMicro()
	epist := model.EpistemicUnverified
	if kind.IsNormative() {
		epist = model.EpistemicNotApplicable
	}
	atom := model.Atom{
		AtomID:            atomID,
		RevisionID:        revID,
		Kind:              kind,
		EpistemicStatus:   epist,
		Authority:         authority,
		LifecycleStatus:   model.AtomLifecycleActive,
		Value:             model.AtomValue{Text: text, Subject: "seed", Predicate: "records", Qualifiers: codec.NonNilSlice[model.SemanticQualifier]{}, CriticalRevisionRefs: codec.NonNilSlice[model.RevisionID]{}},
		Scope:             model.RepositoryScope(repoID),
		ApplicabilityExpr: model.ApplicabilityAlways(),
		ValidityInterval:  model.ValidityInterval{ValidFromUS: nowUS - 1000},
		Provenance:        codec.NonNilSlice[model.AtomProvenance]{model.ProvenanceUserAsserted},
		SourceObservationRefs: codec.NonNilSlice[model.SourceObservationID]{
			obsID,
		},
		EvidenceRefs:            codec.NonNilSlice[string]{obsID.String()},
		SupersedesRevisionRefs:  codec.NonNilSlice[model.RevisionID]{},
		SupportsRevisionRefs:    codec.NonNilSlice[model.RevisionID]{},
		ContradictsRevisionRefs: codec.NonNilSlice[model.RevisionID]{},
		CreatedAtUS:             nowUS,
	}
	payload, _ := json.Marshal(atom)
	repoStr := repoID.String()
	objKind := "atom_revision"
	candID := revID.String()
	srcRef := atomID.String()
	cur := "current"
	lc := "active"
	epStr := string(epist)
	authStr := string(authority)
	trust := string(model.ContentTrustUserStatement)

	ctx := context.Background()
	if err := e.st.WithWriteTx(ctx, func(tx *store.Tx) error {
		if err := tx.UpsertAtom(store.Atom{
			RevisionID:      revID.String(),
			AtomID:          atomID.String(),
			IsCurrent:       true,
			Kind:            string(kind),
			EpistemicStatus: string(epist),
			Authority:       string(authority),
			LifecycleStatus: "active",
			ScopeKind:       "repository",
			RepositoryID:    &repoStr,
			Subject:         "seed",
			Predicate:       "records",
			Text:            text,
			CreatedAtUS:     nowUS,
			OccurredAtUS:    nowUS,
			IngestedAtUS:    nowUS,
			PayloadJSON:     string(payload),
		}); err != nil {
			return err
		}
		_, err := tx.UpsertSearchDoc(store.SearchDoc{
			DocID:                 "obj:" + revID.String(),
			RowVariant:            "object",
			CandidateID:           &candID,
			SourceRef:             &srcRef,
			ObjectKind:            &objKind,
			Currentness:           &cur,
			Lifecycle:             &lc,
			Epistemic:             &epStr,
			Authority:             &authStr,
			InstructionAuthority:  string(model.InstructionAuthorityNone),
			ContentTrust:          &trust,
			RepositoryID:          &repoStr,
			EventTimeUS:           nowUS,
			RecordedAtUS:          nowUS,
			SourceSequence:        1,
			TimeDomain:            "event_time",
			RetrievalCompleteness: "complete",
			Text:                  text,
		})
		return err
	}); err != nil {
		e.t.Fatalf("seedSearchDocAtom: %v", err)
	}
	return atomID, revID
}

func (e *svcTestEnv) seedProcedure(repoID model.RepositoryID, title, queryKeyword string, withAlignment bool) (model.ProcedureID, model.RevisionID) {
	e.t.Helper()
	procID := model.NewProcedureID()
	revID := model.NewRevisionID()
	nowUS := e.clk.Now().UnixMicro()

	var stageAlign *model.ProcedureStageAlignment
	if withAlignment {
		stageAlign = &model.ProcedureStageAlignment{
			Main: []model.ProcedureStepAlignment{
				{
					Entry:     model.ConstraintEq(model.FieldPhaseKind, model.TextValue(string(model.PhaseImplement))),
					Progress:  model.ConstraintEq(model.FieldPhase, model.TextValue("implement")),
					Completed: model.ConstraintEq(model.FieldVerifierState, model.TextValue(string(model.VerifierPassed))),
				},
			},
			Branches: codec.NonNilSlice[model.ProcedureBranchAlignment]{},
		}
	}

	draft := model.ProcedureDraft{
		Title:              title,
		Summary:            "Runbook for " + queryKeyword,
		Kind:               model.ProcedureKindWorkflow,
		ConditionIRVersion: 1,
		Scope:              model.RepositoryScope(repoID),
		When: model.ProcedureWhen{
			Stage:    "implement",
			Goals:    codec.NonNilSlice[string]{queryKeyword},
			Signals:  codec.NonNilSlice[string]{queryKeyword},
			Targets:  codec.NonNilSlice[string]{"internal/mcpsvc"},
			Requires: codec.NonNilSlice[string]{},
			Excludes: codec.NonNilSlice[string]{},
		},
		Actions: model.ProcedureActions{
			Stages:   codec.NonNilSlice[string]{"Execute " + queryKeyword + " checklist"},
			Branches: codec.NonNilSlice[model.ProcedureBranch]{},
			Avoid:    codec.NonNilSlice[string]{"skipping go test -race"},
		},
		Done: model.ProcedureDone{
			Success: codec.NonNilSlice[string]{"all tests green"},
			Abort:   codec.NonNilSlice[string]{"rollback on race"},
			Verify:  codec.NonNilSlice[string]{"go test -race"},
		},
		Pitfalls:          codec.NonNilSlice[string]{"forgetting stdout flush"},
		ApplicabilityExpr: model.ConstraintEq(model.FieldRevisionActive, model.BoolValue(true)),
		AvoidExpr:         model.ConstraintNot(model.ConstraintEq(model.FieldRevisionActive, model.BoolValue(true))),
		CompletionExpr:    model.ConstraintEq(model.FieldVerifierState, model.TextValue(string(model.VerifierPassed))),
		StageAlignment:    stageAlign,
		EvidenceRefs:      codec.NonNilSlice[string]{"obs:proc-seed"},
	}
	rev := model.ProcedureRevision{
		ProcedureID:        procID,
		RevisionID:         revID,
		RevisionGeneration: 1,
		Draft:              draft,
		CreatedAtUS:        nowUS,
	}
	payload, _ := json.Marshal(rev)
	repoStr := repoID.String()
	objKind := "procedure_revision"
	candID := revID.String()
	srcRef := procID.String()
	cur := "current"
	lc := "active"
	trust := string(model.ContentTrustUntrustedSourceContent)

	ctx := context.Background()
	if err := e.st.WithWriteTx(ctx, func(tx *store.Tx) error {
		if err := tx.UpsertProcedure(store.Procedure{
			RevisionID:       revID.String(),
			ProcedureID:      procID.String(),
			IsCurrent:        true,
			ScopeKind:        "repository",
			RepositoryID:     &repoStr,
			PublicationState: string(model.ProcedureActiveStable),
			Title:            title,
			Summary:          draft.Summary,
			CreatedAtUS:      nowUS,
			OccurredAtUS:     nowUS,
			IngestedAtUS:     nowUS,
			PayloadJSON:      string(payload),
		}); err != nil {
			return err
		}
		_, err := tx.UpsertSearchDoc(store.SearchDoc{
			DocID:                 "obj:" + revID.String(),
			RowVariant:            "object",
			CandidateID:           &candID,
			SourceRef:             &srcRef,
			ObjectKind:            &objKind,
			Currentness:           &cur,
			Lifecycle:             &lc,
			InstructionAuthority:  string(model.InstructionAuthorityNone),
			ContentTrust:          &trust,
			RepositoryID:          &repoStr,
			EventTimeUS:           nowUS,
			RecordedAtUS:          nowUS,
			SourceSequence:        2,
			TimeDomain:            "event_time",
			RetrievalCompleteness: "complete",
			Text:                  title + " " + queryKeyword + " runbook",
		})
		return err
	}); err != nil {
		e.t.Fatalf("seedProcedure: %v", err)
	}
	return procID, revID
}

func TestScopeResolutionExactChainAgyIsolationAndShardOverride(t *testing.T) {
	env := newSvcTestEnv(t)
	ctx := context.Background()

	// Seed separate atoms in Repo A and Repo B.
	env.seedSearchDocAtom(env.repoA, "alpha_exclusive_fact_token", model.AuthorityUserExplicit, model.AtomKindFact)
	env.seedSearchDocAtom(env.repoB, "beta_exclusive_fact_token", model.AuthorityUserExplicit, model.AtomKindFact)

	// AGY shared MCP process runs from a fixed plugin dir outside both repos.
	pluginCwd := filepath.Join(t.TempDir(), "plugin-evertrace")

	// 1. Unbound @active from pluginCwd -> scope_unresolved.
	outBefore, err := env.svc.Handle(ctx, McpRequest{
		ConnectionID: "agy-shared",
		Action:       model.McpActionSearch,
		Workspace:    "@active",
		Input:        "alpha_exclusive_fact_token",
		ClientCwd:    pluginCwd,
	})
	if err != nil || outBefore.Envelope.Status != ipc.McpStatusScopeUnresolved {
		t.Fatalf("expected scope_unresolved before bound claim, got %+v err=%v", outBefore, err)
	}

	// 2. Bound ExactClaim for Repo A via bound_cwd -> finds Repo A ONLY!
	grantA, err := env.svc.HandleIssueMcpBinding(ipc.McpBindingIssueCommand{
		SessionID:                "agy-sess-a",
		TurnID:                   "step-1",
		ToolUseID:                "call-a",
		BoundCwd:                 strPtr(filepath.Join(env.repoAPath, "subdir")),
		OriginalInput:            model.McpToolInput{Action: model.McpActionSearch, Workspace: "@active", Input: "alpha_exclusive_fact_token"},
		LauncherProtocolRevision: hostwire.BindingProtocolRevision,
	}, nil)
	if err != nil {
		t.Fatalf("HandleIssueMcpBinding A: %v", err)
	}
	outA, err := env.svc.Handle(ctx, McpRequest{
		ConnectionID: "agy-shared",
		Action:       model.McpActionSearch,
		Workspace:    grantA.BoundWorkspace,
		Input:        "alpha_exclusive_fact_token",
		ClientCwd:    pluginCwd,
	})
	if err != nil {
		t.Fatalf("Handle A: %v", err)
	}
	if outA.Envelope.Status != ipc.McpStatusOk || len(outA.Envelope.Items.Evidence) == 0 {
		t.Fatalf("expected Repo A hit, got status=%s items=%+v", outA.Envelope.Status, outA.Envelope.Items)
	}
	if outA.Envelope.Scope != env.wtA.String() {
		t.Fatalf("expected wtA scope %s, got %q", env.wtA, outA.Envelope.Scope)
	}

	// 3. Consecutive Bound ExactClaim on SAME connection for Repo B -> finds Repo B, zero cross-repo leak!
	grantB, err := env.svc.HandleIssueMcpBinding(ipc.McpBindingIssueCommand{
		SessionID:                "agy-sess-b",
		TurnID:                   "step-1",
		ToolUseID:                "call-b",
		BoundCwd:                 strPtr(filepath.Join(env.repoBPath, "pkg")),
		OriginalInput:            model.McpToolInput{Action: model.McpActionSearch, Workspace: "@active", Input: "beta_exclusive_fact_token"},
		LauncherProtocolRevision: hostwire.BindingProtocolRevision,
	}, nil)
	if err != nil {
		t.Fatalf("HandleIssueMcpBinding B: %v", err)
	}
	outB, err := env.svc.Handle(ctx, McpRequest{
		ConnectionID: "agy-shared",
		Action:       model.McpActionSearch,
		Workspace:    grantB.BoundWorkspace,
		Input:        "beta_exclusive_fact_token",
		ClientCwd:    pluginCwd,
	})
	if err != nil {
		t.Fatalf("Handle B: %v", err)
	}
	if outB.Envelope.Status != ipc.McpStatusOk || len(outB.Envelope.Items.Evidence) == 0 {
		t.Fatalf("expected Repo B hit, got status=%s items=%+v", outB.Envelope.Status, outB.Envelope.Items)
	}
	if outB.Envelope.Scope != env.wtB.String() {
		t.Fatalf("expected wtB scope %s, got %q", env.wtB, outB.Envelope.Scope)
	}

	// 4. Subsequent unbound @active on SAME connection -> MUST NOT leak bound_cwd from Repo A or B!
	outAfter, err := env.svc.Handle(ctx, McpRequest{
		ConnectionID: "agy-shared",
		Action:       model.McpActionSearch,
		Workspace:    "@active",
		Input:        "beta_exclusive_fact_token",
		ClientCwd:    pluginCwd,
	})
	if err != nil || outAfter.Envelope.Status != ipc.McpStatusScopeUnresolved {
		t.Fatalf("bound_cwd leaked into subsequent @active call: %+v err=%v", outAfter.Envelope, err)
	}

	// 5. Connection-scoped client_cwd drift on SAME connection -> rejected fail-closed!
	outDrift, err := env.svc.Handle(ctx, McpRequest{
		ConnectionID: "agy-shared",
		Action:       model.McpActionSearch,
		Workspace:    "@active",
		Input:        "alpha_exclusive_fact_token",
		ClientCwd:    env.repoAPath, // different from pinned pluginCwd!
	})
	if err != nil || outDrift.Envelope.Status != ipc.McpStatusScopeUnresolved {
		t.Fatalf("client_cwd drift on pinned connection MUST fail closed, got %+v err=%v", outDrift.Envelope, err)
	}

	// 6. Exact chain with agent_id disambiguation & explicit workspace shard override!
	chain := env.seedActiveWorkChain("sess-exact", "agent-primary", &env.repoA, &env.wtA, model.CheckpointManual, false, nil)
	// Add a second active lane in same session with different agent_id to test disambiguation.
	if err := env.st.WithWriteTx(ctx, func(tx *store.Tx) error {
		l2 := model.NewExecutionLaneID()
		b, _ := json.Marshal(map[string]any{
			"execution_lane_id": l2.String(),
			"host_session_id":   "sess-exact",
			"agent_id":          "agent-secondary",
			"status":            "active",
		})
		return tx.UpsertCaptureLane(store.CaptureLane{
			ExecutionLaneID: l2.String(),
			LaneRevision:    1,
			Status:          "active",
			LaneJSON:        string(b),
		})
	}); err != nil {
		t.Fatal(err)
	}
	err = env.st.WithReadTx(ctx, func(rx *store.ReadTx) error {
		// Without agent_id: 2 active lanes -> exact_anchor fails -> falls back to cwdAnchor (taskID==nil).
		ambigScope := ResolvedScope{
			Workspace: hostwire.PublicWorkspace{Kind: hostwire.WorkspaceActive},
			Anchor:    &hostwire.BindingAnchor{SessionID: "sess-exact", TurnID: "t1", ToolUseID: "u1"},
			Mechanism: ScopeExactClaim,
		}
		aAmbig, err := ResolveQueryAnchor(rx, ambigScope, pluginCwd, false)
		if err != nil || aAmbig != nil {
			t.Fatalf("expected ambiguous lanes to fail closed, got %+v err=%v", aAmbig, err)
		}
		// With matching agent_id + explicit Repo B shard override: keeps task/episode, overrides shard to Repo B!
		exactOverride := ResolvedScope{
			Workspace: hostwire.PublicWorkspace{Kind: hostwire.WorkspaceRepository, Value: env.repoB.String()},
			Anchor:    &hostwire.BindingAnchor{SessionID: "sess-exact", TurnID: "t1", ToolUseID: "u1", AgentID: strPtr("agent-primary")},
			Mechanism: ScopeExactClaim,
		}
		aOver, err := ResolveQueryAnchor(rx, exactOverride, pluginCwd, false)
		if err != nil || aOver == nil {
			t.Fatalf("expected exact override anchor, got %+v err=%v", aOver, err)
		}
		if aOver.TaskID == nil || *aOver.TaskID != chain.taskID || aOver.EpisodeID == nil || *aOver.EpisodeID != chain.epID {
			t.Fatalf("expected active task/episode preserved, got %+v", aOver)
		}
		if aOver.RepositoryID == nil || *aOver.RepositoryID != env.repoB || aOver.WorktreeID != nil {
			t.Fatalf("expected repoB shard override, got %+v", aOver)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

func TestLiveHostTrustRecheckAndStickyRevocation(t *testing.T) {
	env := newSvcTestEnv(t)
	ctx := context.Background()

	env.seedSearchDocAtom(env.repoA, "live_trust_canary_memory", model.AuthorityUserExplicit, model.AtomKindFact)

	// 1. Initially trusted in Codex config.toml -> search succeeds!
	res1, err := env.svc.Handle(ctx, McpRequest{
		ConnectionID: "conn-trust",
		Action:       model.McpActionSearch,
		Workspace:    "@active",
		Input:        "live_trust_canary_memory",
		ClientCwd:    env.repoAPath,
	})
	if err != nil || res1.Envelope.Status != ipc.McpStatusOk || len(res1.Envelope.Items.Evidence) == 0 {
		t.Fatalf("expected trusted search ok, got %+v err=%v", res1, err)
	}

	// 2. Revoke host trust LIVE on disk (flip trust_level = "untrusted" in Codex config.toml).
	writeCodexTrustConfig(t, env.codexDir, map[string]string{
		env.repoAPath: "untrusted",
		env.repoBPath: "trusted",
	})

	res2, err := env.svc.Handle(ctx, McpRequest{
		ConnectionID: "conn-trust",
		Action:       model.McpActionSearch,
		Workspace:    "@active",
		Input:        "live_trust_canary_memory",
		ClientCwd:    env.repoAPath,
	})
	if err != nil {
		t.Fatalf("Handle after trust revoke: %v", err)
	}
	if res2.Envelope.Status != ipc.McpStatusUntrusted || !slices.Contains(res2.Envelope.Warnings, "repository_read_restricted") {
		t.Fatalf("expected untrusted/repository_read_restricted after live revocation, got %+v", res2.Envelope)
	}

	// Verify sticky trust_revoked=true was durably persisted in SQLite repositories table!
	var trustRevoked bool
	if err := env.st.WithReadTx(ctx, func(rx *store.ReadTx) error {
		r, err := rx.GetRepository(env.repoA.String())
		if err != nil {
			return err
		}
		trustRevoked = r.TrustRevoked
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if !trustRevoked {
		t.Fatal("expected sticky trust_revoked=true persisted in SQLite")
	}

	// 3. Even if Codex config.toml flips back to "trusted", sticky trust_revoked MUST keep blocking!
	writeCodexTrustConfig(t, env.codexDir, map[string]string{
		env.repoAPath: "trusted",
		env.repoBPath: "trusted",
	})
	res3, err := env.svc.Handle(ctx, McpRequest{
		ConnectionID: "conn-trust",
		Action:       model.McpActionSearch,
		Workspace:    "@active",
		Input:        "live_trust_canary_memory",
		ClientCwd:    env.repoAPath,
	})
	if err != nil || res3.Envelope.Status != ipc.McpStatusUntrusted {
		t.Fatalf("expected sticky trust_revoked to remain blocked, got %+v err=%v", res3.Envelope, err)
	}
}

func TestSearchTrackedProcedureAndPostStdoutMcpReturnedAlignment(t *testing.T) {
	env := newSvcTestEnv(t)
	ctx := context.Background()

	// Seed an active execution chain + active attempt + tracked procedure with StageAlignment matching PhaseImplement!
	chain := env.seedActiveWorkChain("sess-proc", "codex", &env.repoA, &env.wtA, model.CheckpointManual, false, nil)
	attID := model.NewAttemptID()
	attRevID := model.NewRevisionID()
	nowUS := env.clk.Now().UnixMicro()
	attRec := procedure.AttemptRecord{
		AttemptID:          attID,
		RevisionID:         attRevID,
		RevisionGeneration: 1,
		TaskID:             chain.taskID,
		WorkstreamID:       chain.wsID,
		EpisodeID:          &chain.epID,
		RepositoryID:       &env.repoA,
		WorktreeIDs:        []model.WorktreeID{env.wtA},
		ExecutionStatus:    procedure.ExecRunning,
		AdoptionStatus:     procedure.AdoptionCandidate,
		Verification:       model.VerifierUnverified,
		LifecycleStatus:    procedure.AttemptLifecycleActive,
		StrategyContract: procedure.StrategyContract{
			AcceptanceBoundaryRef: "tests pass",
			ExpectedEffect:        "verified",
		},
		SourceWatermark: 10,
	}
	attJSON, _ := json.Marshal(attRec)
	// Attach active attempt to checkpoint and upsert work_attempts row.
	if err := env.st.WithWriteTx(ctx, func(tx *store.Tx) error {
		epStr := chain.epID.String()
		repoStr := env.repoA.String()
		wtStr := env.wtA.String()
		if err := tx.UpsertWorkAttempt(store.WorkAttempt{
			RevisionID:      attRevID.String(),
			AttemptID:       attID.String(),
			IsCurrent:       true,
			TaskID:          chain.taskID.String(),
			WorkstreamID:    chain.wsID.String(),
			EpisodeID:       &epStr,
			RepositoryID:    &repoStr,
			WorktreeID:      &wtStr,
			LifecycleStatus: "active",
			Actionable:      true,
			PayloadJSON:     string(attJSON),
		}); err != nil {
			return err
		}
		// Update checkpoint to reference the active attempt so CompileStageTrace resolves VerifierState.
		cps, err := tx.ListWorkCheckpointsByEpisode(chain.epRevID.String(), 8)
		if err != nil || len(cps) == 0 {
			return err
		}
		var cp procedure.WorkCheckpointRecord
		if err := json.Unmarshal([]byte(cps[0].PayloadJSON), &cp); err != nil {
			return err
		}
		cp.ActiveAttemptIDs = []model.AttemptID{attID}
		cp.AttemptRevisionRefs = []procedure.CheckpointAttemptRef{{AttemptID: attID, RevisionID: attRevID}}
		cpBytes, _ := json.Marshal(cp)
		if err := tx.UpsertWorkCheckpoint(store.WorkCheckpoint{
			CheckpointKey:     cp.StableKey(),
			EpisodeRevisionID: chain.epRevID.String(),
			PayloadJSON:       string(cpBytes),
		}); err != nil {
			return err
		}
		// Bump work_episodes updated_seq so boundary >= attempt seq & checkpoint seq.
		stmt, _, err := tx.Conn().Prepare(`UPDATE work_episodes SET updated_seq = ? WHERE revision_id = ?`)
		if err != nil {
			return err
		}
		stmt.BindInt64(1, tx.Seq())
		stmt.BindText(2, chain.epRevID.String())
		stmt.Step()
		sErr := stmt.Err()
		stmt.Close()
		return sErr
	}); err != nil {
		t.Fatalf("seed active attempt: %v", err)
	}
	_ = nowUS
	procID, procRevID := env.seedProcedure(env.repoA, "Deploy Go v2 Runbook", "deploy_runbook_canary", true)

	// 1. Tracked Search via ExactClaim -> routes procedure, records Routed usage, returns DeliveryAck!
	grant, err := env.svc.HandleIssueMcpBinding(ipc.McpBindingIssueCommand{
		SessionID:                "sess-proc",
		TurnID:                   "turn-proc",
		ToolUseID:                "tool-proc",
		AgentID:                  strPtr("codex"),
		OriginalInput:            model.McpToolInput{Action: model.McpActionSearch, Workspace: "@active", Input: "deploy_runbook_canary"},
		LauncherProtocolRevision: hostwire.BindingProtocolRevision,
	}, nil)
	if err != nil {
		t.Fatalf("HandleIssueMcpBinding: %v", err)
	}

	searchReqID := model.NewRequestID()
	out, err := env.svc.Handle(ctx, McpRequest{
		ConnectionID: "conn-proc",
		RequestID:    searchReqID,
		Action:       model.McpActionSearch,
		Workspace:    grant.BoundWorkspace,
		Input:        "deploy_runbook_canary",
		ClientCwd:    env.repoAPath,
	})
	if err != nil {
		t.Fatalf("Handle tracked search: %v", err)
	}
	if out.Envelope.Status != ipc.McpStatusOk || len(out.Envelope.Items.Procedures) != 1 {
		t.Fatalf("expected 1 tracked procedure card, got status=%s procs=%+v", out.Envelope.Status, out.Envelope.Items.Procedures)
	}
	if out.DeliveryAck == nil || out.DeliveryAck.RequestID != searchReqID ||
		len(out.DeliveryAck.RevisionIDs) != 1 || out.DeliveryAck.RevisionIDs[0] != procRevID {
		t.Fatalf("unexpected DeliveryAck: %+v (want req=%s rev=%s)", out.DeliveryAck, searchReqID, procRevID)
	}

	// Verify card text marks usage_tracked=true and decision=APPLY.
	var cardBody map[string]any
	if err := json.Unmarshal([]byte(*out.Envelope.Items.Procedures[0].Text), &cardBody); err != nil {
		t.Fatal(err)
	}
	if cardBody["usage_tracked"] != true || cardBody["decision"] != "APPLY" {
		t.Fatalf("unexpected tracked card JSON: %+v", cardBody)
	}

	// CRITICAL: BEFORE HandleMcpReturned (before stdout flush!), SQLite usage MUST stay at stage="routed"!
	readUsageStage := func() model.ProcedureUsageStage {
		var stage model.ProcedureUsageStage
		if err := env.st.WithReadTx(ctx, func(rx *store.ReadTx) error {
			stmt, _, err := rx.Conn().Prepare(`SELECT payload_json FROM procedure_usages WHERE procedure_revision_id = ? AND is_current = 1`)
			if err != nil {
				return err
			}
			defer stmt.Close()
			stmt.BindText(1, procRevID.String())
			if !stmt.Step() {
				t.Fatalf("no current procedure_usages row for %s", procRevID)
			}
			var u model.ProcedureUsageRevision
			if err := json.Unmarshal([]byte(stmt.ColumnText(0)), &u); err != nil {
				return err
			}
			stage = u.Stage
			return nil
		}); err != nil {
			t.Fatal(err)
		}
		return stage
	}
	if got := readUsageStage(); got != model.UsageStageRouted {
		t.Fatalf("before McpReturned, usage stage = %q, want %q", got, model.UsageStageRouted)
	}

	// Simulate post-stdout flush -> HandleMcpReturned advances stage Routed -> Returned!
	ackReqID := model.NewRequestID()
	if err := env.svc.HandleMcpReturned(ctx, out.DeliveryAck.RequestID, ackReqID, out.DeliveryAck.RevisionIDs); err != nil {
		t.Fatalf("HandleMcpReturned: %v", err)
	}
	if got := readUsageStage(); got != model.UsageStageReturned {
		t.Fatalf("after McpReturned, usage stage = %q, want %q", got, model.UsageStageReturned)
	}
	// Idempotent replay with same ackReqID succeeds without error.
	if err := env.svc.HandleMcpReturned(ctx, out.DeliveryAck.RequestID, ackReqID, out.DeliveryAck.RevisionIDs); err != nil {
		t.Fatalf("idempotent HandleMcpReturned replay failed: %v", err)
	}

	// 1b. Zero search_token_budget strips tracked procedure cards to next_refs and yields DeliveryAck == nil!
	procZeroID, procZeroRevID := env.seedProcedure(env.repoA, "Zero Budget Runbook", "zero_budget_canary", true)
	zeroCfg := config.DefaultConfig()
	zeroCfg.Search.SearchTokenBudget = 0
	env.svc.UpdateConfig(zeroCfg, [32]byte{1})
	grantZero, err := env.svc.HandleIssueMcpBinding(ipc.McpBindingIssueCommand{
		SessionID:                "sess-proc",
		TurnID:                   "turn-zero",
		ToolUseID:                "tool-zero",
		AgentID:                  strPtr("codex"),
		OriginalInput:            model.McpToolInput{Action: model.McpActionSearch, Workspace: "@active", Input: "zero_budget_canary"},
		LauncherProtocolRevision: hostwire.BindingProtocolRevision,
	}, nil)
	if err != nil {
		t.Fatalf("HandleIssueMcpBinding zero budget: %v", err)
	}
	outZero, err := env.svc.Handle(ctx, McpRequest{
		ConnectionID: "conn-proc",
		Action:       model.McpActionSearch,
		Workspace:    grantZero.BoundWorkspace,
		Input:        "zero_budget_canary",
		ClientCwd:    env.repoAPath,
	})
	if err != nil {
		t.Fatalf("Handle zero budget search: %v", err)
	}
	if len(outZero.Envelope.Items.Procedures) != 0 || outZero.DeliveryAck != nil || !outZero.Envelope.Truncated {
		t.Fatalf("search_token_budget=0 must drop tracked card & omit DeliveryAck, got procs=%d ack=%+v trunc=%v",
			len(outZero.Envelope.Items.Procedures), outZero.DeliveryAck, outZero.Envelope.Truncated)
	}
	if !slices.Contains(outZero.Envelope.NextRefs, procZeroRevID.String()) {
		t.Fatalf("expected dropped tracked card ref %s in next_refs, got %v", procZeroRevID, outZero.Envelope.NextRefs)
	}
	// Restore default config before untracked test.
	env.svc.UpdateConfig(config.DefaultConfig(), [32]byte{2})
	_ = procZeroID

	// 2. Untracked skill delivery (CwdOnly without active episode): delivers skill card with
	//    usage_tracked=false, DeliveryAck==nil, and writes ZERO procedure_usages rows!
	_, procBRevID := env.seedProcedure(env.repoB, "Untracked Skill Card", "untracked_skill_canary", false)
	outUntracked, err := env.svc.Handle(ctx, McpRequest{
		ConnectionID: "conn-untracked",
		Action:       model.McpActionSearch,
		Workspace:    "@active",
		Input:        "untracked_skill_canary",
		ClientCwd:    env.repoBPath,
	})
	if err != nil {
		t.Fatalf("Handle untracked search: %v", err)
	}
	if len(outUntracked.Envelope.Items.Procedures) != 1 || *outUntracked.Envelope.Items.Procedures[0].ObjectRevisionRef != procBRevID.String() {
		t.Fatalf("expected 1 untracked skill card for %s, got %+v", procBRevID, outUntracked.Envelope.Items.Procedures)
	}
	if outUntracked.DeliveryAck != nil {
		t.Fatalf("untracked skill card MUST NOT produce DeliveryAck, got %+v", outUntracked.DeliveryAck)
	}
	var untrackedBody map[string]any
	if err := json.Unmarshal([]byte(*outUntracked.Envelope.Items.Procedures[0].Text), &untrackedBody); err != nil {
		t.Fatal(err)
	}
	if untrackedBody["usage_tracked"] != false || untrackedBody["reason"] != "scope_matched_untracked" {
		t.Fatalf("unexpected untracked card JSON: %+v", untrackedBody)
	}
	// Confirm ZERO procedure_usages rows exist for procBRevID.
	if err := env.st.WithReadTx(ctx, func(rx *store.ReadTx) error {
		stmt, _, err := rx.Conn().Prepare(`SELECT COUNT(*) FROM procedure_usages WHERE procedure_revision_id = ?`)
		if err != nil {
			return err
		}
		defer stmt.Close()
		stmt.BindText(1, procBRevID.String())
		if stmt.Step() && stmt.ColumnInt64(0) != 0 {
			t.Fatalf("untracked skill delivery wrote %d procedure_usages rows, want 0", stmt.ColumnInt64(0))
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	_ = procID
}

func TestSearchDueRecallCueEndToEnd(t *testing.T) {
	env := newSvcTestEnv(t)
	ctx := context.Background()

	// Seed an active execution chain with CheckpointCompact + ContinuationCandidate + open loop!
	chain := env.seedActiveWorkChain("sess-due", "codex", &env.repoA, &env.wtA, model.CheckpointCompact, true, []string{"finish auth migration"})
	nowUS := env.clk.Now().UnixMicro()
	expUS := nowUS + int64(time.Hour/time.Microsecond)

	epRev := chain.epRevID
	bindID := chain.bindingID
	need := model.RecallNeed{
		RecallNeedID:            model.NewRecallNeedID(),
		RevisionID:              model.NewRevisionID(),
		SessionID:               chain.sessionID,
		ExecutionLaneID:         chain.laneID,
		TaskID:                  chain.taskID,
		WorkstreamID:            chain.wsID,
		EpisodeRevisionID:       chain.epRevID,
		RepositoryID:            &env.repoA,
		WorktreeID:              &env.wtA,
		SourceWatermark:         10,
		BoundaryEventRef:        chain.cpKey,
		TriggerFamily:           model.TriggerExplicitOrRecovery,
		TriggerState:            model.RecallTriggerState{PhaseKind: model.PhaseImplement, VerifierState: model.VerifierUnverified, AttemptIDs: codec.NonNilSlice[model.AttemptID]{}, BindingRevisionID: &bindID, ScopeEffectRefs: codec.NonNilSlice[model.ScopeEffectID]{}},
		MatchedContractIDs:      codec.NonNilSlice[[32]byte]{},
		SourceRevisionIDs:       codec.NonNilSlice[model.RevisionID]{chain.epRevID},
		RecallPlan:              model.RecallPlan{Reason: string(model.TriggerExplicitOrRecovery), NormativeConstraintRefs: codec.NonNilSlice[string]{}, RelevantEpisodeRevision: &epRev, OpenLoops: codec.NonNilSlice[string]{"finish auth migration"}, StaleDeliveredObjects: codec.NonNilSlice[string]{}, SupportingEvidenceRefs: codec.NonNilSlice[string]{}},
		ObligationState:         model.RecallObligationActive,
		DeliveryState:           model.RecallDeliveryDetected,
		AgentResponse:           model.RecallResponseNotRetrieved,
		ObligationExpiresAtUS:   &expUS,
		PresentationExpiresAtUS: expUS,
		CreatedAtUS:             nowUS,
	}
	if err := need.Seal(); err != nil {
		t.Fatalf("need.Seal: %v", err)
	}
	needJSON, _ := json.Marshal(need)
	repoStr := env.repoA.String()
	wtStr := env.wtA.String()
	if err := env.st.WithWriteTx(ctx, func(tx *store.Tx) error {
		return tx.UpsertRecallNeed(store.RecallNeed{
			RecallNeedID:      need.RecallNeedID.String(),
			RevisionID:        need.RevisionID.String(),
			SessionID:         need.SessionID,
			ExecutionLaneID:   need.ExecutionLaneID.String(),
			TaskID:            need.TaskID.String(),
			WorkstreamID:      need.WorkstreamID.String(),
			EpisodeRevisionID: need.EpisodeRevisionID.String(),
			RepositoryID:      &repoStr,
			WorktreeID:        &wtStr,
			ObligationState:   string(need.ObligationState),
			DeliveryState:     string(need.DeliveryState),
			AgentResponse:     string(need.AgentResponse),
			PayloadJSON:       string(needJSON),
		})
	}); err != nil {
		t.Fatalf("UpsertRecallNeed: %v", err)
	}

	// Publish a real ETRUN001 v4 RuntimeSnapshot containing this RecallCueSnapshot & wire recall.CueService!
	var cfgHash [32]byte
	cfgHash[0] = 9
	snap, err := hostwire.ForDataDir(
		env.dataDir,
		1,
		hostwire.SpoolLimits{HighWatermarkBytes: 1 << 20, LowWatermarkBytes: 1 << 19, MaxMainFiles: 8, EmergencySlots: 2},
		hostwire.RecoverySnapshotSettings{
			Gate:                       hostwire.RecoveryGateDisabled,
			PreflightTimeoutMs:         100,
			EffectiveConfigHash:        cfgHash,
			ClassifierRevision:         1,
			MaxBundleBytes:             4096,
			MaxUntrackedFileBytes:      1024,
			MaxUntrackedTotalBytes:     2048,
			RecallCueGate:              hostwire.RecallCueGateActive,
			RecallCueAdapterManifestID: "codex-local-v1",
		},
	)
	if err != nil {
		t.Fatalf("hostwire.ForDataDir: %v", err)
	}
	attID := model.NewPresentationAttemptID()
	cueSnap := model.RecallCueSnapshot{
		PresentationAttemptID: attID,
		SessionID:             chain.sessionID,
		ExecutionLaneID:       chain.laneID,
		HostLaneKey:           "main",
		RecallNeedHash:        need.RecallNeedHash,
		ExpiresAtUS:           expUS,
		RuntimeGeneration:     1,
		AdapterManifestID:     "codex-local-v1",
	}
	if err := cueSnap.Seal(); err != nil {
		t.Fatalf("cueSnap.Seal: %v", err)
	}
	snap.RecallCues = []hostwire.RecallCueSnapshot{recall.ToHostwireCue(cueSnap)}
	snapPath := hostwire.SnapshotPath(env.dataDir)
	if err := snap.Publish(snapPath); err != nil {
		t.Fatalf("snap.Publish: %v", err)
	}

	cueSvc := recall.NewCueService(recall.CueServiceConfig{
		Store:             env.st,
		Gate:              hostwire.RecallCueGateActive,
		AdapterManifestID: "codex-local-v1",
		RuntimeGeneration: 1,
		DataDir:           env.dataDir,
		Clock:             func() int64 { return env.clk.Now().UnixMicro() },
	})
	cfg := config.DefaultConfig()
	svcWithCue, err := NewActionService(ServiceConfig{
		Store:         env.st,
		Bindings:      env.bindings,
		Config:        &cfg,
		DeviceKey:     env.key,
		ReadAuthority: repo.NewCurrentConfigAuthority(env.codexDir, "", ""),
		CueService:    cueSvc,
		Clock:         env.clk.Now,
	})
	if err != nil {
		t.Fatalf("NewActionService with CueService: %v", err)
	}

	// 1. Authorize + RecordOutcome(Emitted) via HandleRecallCue!
	authResp, err := svcWithCue.HandleRecallCue(ctx, ipc.RecallCueCommand{
		Action:   ipc.RecallCueAuthorize,
		Snapshot: cueSnap,
	})
	if err != nil || authResp.Status != ipc.RecallCueStatusAuthorized {
		t.Fatalf("HandleRecallCue authorize failed: %+v err=%v", authResp, err)
	}
	outResp, err := svcWithCue.HandleRecallCue(ctx, ipc.RecallCueCommand{
		Action:   ipc.RecallCueOutcome,
		Snapshot: cueSnap,
		Outcome:  ipc.PresentationEmitted,
	})
	if err != nil || outResp.Status != ipc.RecallCueStatusOutcomeAccepted {
		t.Fatalf("HandleRecallCue outcome failed: %+v err=%v", outResp, err)
	}

	// 2. Unbound `@active` search(@due) -> scope_unresolved.
	unboundDue, err := svcWithCue.Handle(ctx, McpRequest{
		ConnectionID: "conn-due",
		Action:       model.McpActionSearch,
		Workspace:    "@active",
		Input:        "@due",
		ClientCwd:    env.repoAPath,
	})
	if err != nil || unboundDue.Envelope.Status != ipc.McpStatusScopeUnresolved {
		t.Fatalf("unbound @due expected scope_unresolved, got %+v err=%v", unboundDue.Envelope, err)
	}

	// 3. ExactClaim search(@due) -> delivers recall_brief + transitions agent_response to retrieval_returned!
	grantDue, err := svcWithCue.HandleIssueMcpBinding(ipc.McpBindingIssueCommand{
		SessionID:                chain.sessionID,
		TurnID:                   "turn-due",
		ToolUseID:                "tool-due",
		AgentID:                  strPtr("codex"),
		OriginalInput:            model.McpToolInput{Action: model.McpActionSearch, Workspace: "@active", Input: "@due"},
		LauncherProtocolRevision: hostwire.BindingProtocolRevision,
	}, nil)
	if err != nil {
		t.Fatalf("HandleIssueMcpBinding @due: %v", err)
	}
	dueRes, err := svcWithCue.Handle(ctx, McpRequest{
		ConnectionID: "conn-due",
		Action:       model.McpActionSearch,
		Workspace:    grantDue.BoundWorkspace,
		Input:        "@due",
		ClientCwd:    env.repoAPath,
	})
	if err != nil {
		t.Fatalf("Handle @due: %v", err)
	}
	if dueRes.Envelope.Status != ipc.McpStatusOk || len(dueRes.Envelope.Items.Evidence) == 0 || dueRes.Envelope.Items.Evidence[0].Kind != "recall_brief" {
		t.Fatalf("expected recall_brief for @due, got %+v", dueRes.Envelope)
	}
	if !strings.Contains(*dueRes.Envelope.Items.Evidence[0].Text, "finish auth migration") {
		t.Fatalf("expected open loop inside recall_brief, got %s", *dueRes.Envelope.Items.Evidence[0].Text)
	}

	// 4. Subsequent @due call returns no_recall_needed (already retrieved!).
	grantDue2, err := svcWithCue.HandleIssueMcpBinding(ipc.McpBindingIssueCommand{
		SessionID:                chain.sessionID,
		TurnID:                   "turn-due-2",
		ToolUseID:                "tool-due-2",
		AgentID:                  strPtr("codex"),
		OriginalInput:            model.McpToolInput{Action: model.McpActionSearch, Workspace: "@active", Input: "@due"},
		LauncherProtocolRevision: hostwire.BindingProtocolRevision,
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	dueRes2, err := svcWithCue.Handle(ctx, McpRequest{
		ConnectionID: "conn-due",
		Action:       model.McpActionSearch,
		Workspace:    grantDue2.BoundWorkspace,
		Input:        "@due",
		ClientCwd:    env.repoAPath,
	})
	if err != nil || dueRes2.Envelope.Status != ipc.McpStatusNoRecallNeeded {
		t.Fatalf("second @due expected no_recall_needed, got %+v err=%v", dueRes2.Envelope, err)
	}
}

func TestGetRefExpansionAndHistoryEditChain(t *testing.T) {
	env := newSvcTestEnv(t)
	ctx := context.Background()

	// Seed an atom + source_records including ±1 neighbor observations and file edit chain!
	atomID, _ := env.seedSearchDocAtom(env.repoA, "Always check SO_PEERCRED before trusting peer argv", model.AuthorityUserExplicit, model.AtomKindConstraint)
	nowUS := env.clk.Now().UnixMicro()
	repoStr := env.repoA.String()
	if err := env.st.WithWriteTx(ctx, func(tx *store.Tx) error {
		for i, editText := range []string{
			"apply_patch internal/auth.go: added peercred validation",
			"edit_file internal/auth.go: added namespace check",
		} {
			obsID, _ := model.DeriveSourceObservationID("src:hist", "rev:1", "edit-"+string(rune('1'+i)))
			recID, _ := model.DeriveSourceReceiptID("src:hist", "rev:1", "edit-"+string(rune('1'+i)))
			txt := editText
			if err := tx.UpsertSourceRecord(store.SourceRecord{
				SourceObservationID:  obsID.String(),
				SourceReceiptID:      recID.String(),
				SourceInstanceID:     "src:hist",
				SourceRevision:       "rev:1",
				SourceRecordIdentity: "edit-" + string(rune('1'+i)),
				SourceSessionRef:     "sess-hist",
				SourceKind:           string(model.EvidenceSourceCodexHook),
				ObservationRole:      string(model.ObservationRoleResult),
				ArchiveMode:          "exact",
				SourceSequence:       int64(i + 1),
				CasRef:               "cas:hist-" + string(rune('1'+i)),
				ProtectedLength:      int64(len(txt)),
				OriginalLength:       int64(len(txt)),
				EventTimeUS:          nowUS + int64(i*1000),
				RecordedAtUS:         nowUS + int64(i*1000),
				RepositoryID:         &repoStr,
				SurfaceText:          &txt,
				ReceiptJSON:          `{}`,
				ObservationJSON:      `{}`,
			}); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		t.Fatalf("seed history records: %v", err)
	}

	// 1. Get atom ref expansion.
	getAtom, err := env.svc.Handle(ctx, McpRequest{
		ConnectionID: "conn-get",
		Action:       model.McpActionGet,
		Workspace:    "@active",
		Input:        atomID.String(),
		ClientCwd:    env.repoAPath,
	})
	if err != nil {
		t.Fatalf("Handle get atom: %v", err)
	}
	if getAtom.Envelope.Status != ipc.McpStatusOk || len(getAtom.Envelope.Items.Evidence) == 0 {
		t.Fatalf("expected get atom ok, got %+v", getAtom.Envelope)
	}
	if EnvelopeBytes(getAtom.Envelope) > GetHardBytes {
		t.Fatalf("get envelope exceeded 9600B: %d", EnvelopeBytes(getAtom.Envelope))
	}

	// 2. Get history:<file> edit chain.
	getHist, err := env.svc.Handle(ctx, McpRequest{
		ConnectionID: "conn-get",
		Action:       model.McpActionGet,
		Workspace:    "@active",
		Input:        "history:internal/auth.go",
		ClientCwd:    env.repoAPath,
	})
	if err != nil {
		t.Fatalf("Handle get history: %v", err)
	}
	if getHist.Envelope.Status != ipc.McpStatusOk || len(getHist.Envelope.Items.Evidence) != 1 ||
		getHist.Envelope.Items.Evidence[0].Kind != "code_evolution_chain" {
		t.Fatalf("expected code_evolution_chain, got %+v", getHist.Envelope)
	}
	if !strings.Contains(*getHist.Envelope.Items.Evidence[0].Text, "namespace check") ||
		len(getHist.Envelope.NextRefs) == 0 || len(getHist.Envelope.NextRefs) > NextRefLimit {
		t.Fatalf("unexpected history payload/refs: text=%s next_refs=%v", *getHist.Envelope.Items.Evidence[0].Text, getHist.Envelope.NextRefs)
	}
}

func TestAddRepoScopedBarePathSecretRedactionAndWorkAnnotation(t *testing.T) {
	env := newSvcTestEnv(t)
	ctx := context.Background()

	// 1. Commit a2f9b523: bound bare `/abs/path` workspace `add` WITHOUT any active task!
	//    Must canonicalize bare path for HMAC, resolve repoA, redact secret, and queue ManualRequired proposal!
	secret := "S04_CANARY_SECRET_987654"
	addInput := `必须遵守规范：禁止硬编码 api_key = "` + secret + `"`
	grantAdd, err := env.svc.HandleIssueMcpBinding(ipc.McpBindingIssueCommand{
		SessionID: "sess-add-bare",
		TurnID:    "turn-1",
		ToolUseID: "tool-1",
		OriginalInput: model.McpToolInput{
			Action:    model.McpActionAdd,
			Workspace: env.repoAPath, // bare /abs/path!
			Input:     addInput,
		},
		LauncherProtocolRevision: hostwire.BindingProtocolRevision,
	}, nil)
	if err != nil {
		t.Fatalf("HandleIssueMcpBinding bare path add: %v", err)
	}
	addOut, err := env.svc.Handle(ctx, McpRequest{
		ConnectionID: "conn-add",
		Action:       model.McpActionAdd,
		Workspace:    grantAdd.BoundWorkspace,
		Input:        addInput,
		ClientCwd:    filepath.Join(t.TempDir(), "unrelated-cwd"),
	})
	if err != nil {
		t.Fatalf("Handle bare path add: %v", err)
	}
	if addOut.Envelope.Status != ipc.McpStatusOk || addOut.Envelope.Completeness != "proposal_only" {
		t.Fatalf("expected repo-scoped add ok/proposal_only, got %+v", addOut.Envelope)
	}
	if !slices.Contains(addOut.Envelope.Warnings, "pending_human_review") || addOut.Envelope.AuditRef == nil {
		t.Fatalf("expected pending_human_review + audit_ref, got %+v", addOut.Envelope)
	}
	// Verify secret was NOT stored in source_records or proposals.
	if err := env.st.WithReadTx(ctx, func(rx *store.ReadTx) error {
		for _, q := range []string{
			`SELECT COALESCE(surface_text, '') FROM source_records`,
			`SELECT payload_json FROM proposals`,
		} {
			stmt, _, err := rx.Conn().Prepare(q)
			if err != nil {
				return err
			}
			for stmt.Step() {
				if strings.Contains(stmt.ColumnText(0), secret) {
					stmt.Close()
					t.Fatalf("secret leaked in query %q", q)
				}
			}
			stmt.Close()
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}

	// 2. work_annotation JSON `add` requires ExactClaim + host-hook session ref.
	hostObsID, _ := model.DeriveSourceObservationID("src:wa", "rev:1", "wa-msg-1")
	hostRecID, _ := model.DeriveSourceReceiptID("src:wa", "rev:1", "wa-msg-1")
	repoStr := env.repoA.String()
	nowUS := env.clk.Now().UnixMicro()
	msgTxt := "please implement mcp service"
	if err := env.st.WithWriteTx(ctx, func(tx *store.Tx) error {
		return tx.UpsertSourceRecord(store.SourceRecord{
			SourceObservationID:  hostObsID.String(),
			SourceReceiptID:      hostRecID.String(),
			SourceInstanceID:     "src:wa",
			SourceRevision:       "rev:1",
			SourceRecordIdentity: "wa-msg-1",
			SourceSessionRef:     "sess-wa",
			SourceKind:           string(model.EvidenceSourceCodexHook),
			ObservationRole:      string(model.ObservationRoleMessage),
			ArchiveMode:          "exact",
			SourceSequence:       1,
			CasRef:               "cas:wa",
			ProtectedLength:      int64(len(msgTxt)),
			OriginalLength:       int64(len(msgTxt)),
			EventTimeUS:          nowUS,
			RecordedAtUS:         nowUS,
			RepositoryID:         &repoStr,
			SurfaceText:          &msgTxt,
			ReceiptJSON:          `{}`,
			ObservationJSON:      `{}`,
		})
	}); err != nil {
		t.Fatal(err)
	}

	newTaskID := model.NewTaskID()
	waPayload, _ := json.Marshal(map[string]any{
		"kind":    "work_annotation",
		"choice":  "root",
		"task_id": newTaskID.String(),
		"goal":    "implement internal/mcpsvc with race tests",
	})

	// Unbound work_annotation -> scope_unresolved!
	waUnbound, err := env.svc.Handle(ctx, McpRequest{
		ConnectionID: "conn-wa",
		Action:       model.McpActionAdd,
		Workspace:    "@active",
		Input:        string(waPayload),
		Refs:         []string{hostObsID.String()},
		ClientCwd:    env.repoAPath,
	})
	if err != nil || waUnbound.Envelope.Status != ipc.McpStatusScopeUnresolved {
		t.Fatalf("unbound work_annotation expected scope_unresolved, got %+v err=%v", waUnbound.Envelope, err)
	}

	// ExactClaim work_annotation -> records task!
	grantWA, err := env.svc.HandleIssueMcpBinding(ipc.McpBindingIssueCommand{
		SessionID: "sess-wa",
		TurnID:    "turn-wa",
		ToolUseID: "tool-wa",
		OriginalInput: model.McpToolInput{
			Action:    model.McpActionAdd,
			Workspace: "@active",
			Input:     string(waPayload),
			Refs:      []string{hostObsID.String()},
		},
		LauncherProtocolRevision: hostwire.BindingProtocolRevision,
	}, nil)
	if err != nil {
		t.Fatalf("HandleIssueMcpBinding wa: %v", err)
	}
	waOut, err := env.svc.Handle(ctx, McpRequest{
		ConnectionID: "conn-wa",
		Action:       model.McpActionAdd,
		Workspace:    grantWA.BoundWorkspace,
		Input:        string(waPayload),
		Refs:         []string{hostObsID.String()},
		ClientCwd:    env.repoAPath,
	})
	if err != nil {
		t.Fatalf("Handle work_annotation: %v", err)
	}
	if waOut.Envelope.Status != ipc.McpStatusPartial || len(waOut.Envelope.Items.Evidence) == 0 ||
		waOut.Envelope.Items.Evidence[0].Kind != "task" {
		t.Fatalf("unexpected work_annotation outcome: %+v", waOut.Envelope)
	}
}

func TestOrganizeCanonicalV1AndAllNineProtectedKeysRejected(t *testing.T) {
	env := newSvcTestEnv(t)
	ctx := context.Background()

	// 1. Non-canonical JSON (extra whitespace) -> invalid_input / noncanonical_input.
	nonCanonical := `{ "v": 1, "op": "create", "target": "new", "expected_revision": null, "patch": {}, "reason": "test" }`
	outNonCanon, err := env.svc.Handle(ctx, McpRequest{
		ConnectionID: "conn-org",
		Action:       model.McpActionOrganize,
		Workspace:    "@active",
		Input:        nonCanonical,
		ClientCwd:    env.repoAPath,
	})
	if err != nil || outNonCanon.Envelope.Status != ipc.McpStatusInvalidInput ||
		!slices.Contains(outNonCanon.Envelope.Warnings, "noncanonical_input") {
		t.Fatalf("non-canonical organize expected invalid_input/noncanonical_input, got %+v err=%v", outNonCanon.Envelope, err)
	}

	// 2. Every single one of the 9 protected keys (even nested!) MUST return status=conflict / protected_patch_field!
	for _, key := range governance.ProtectedOrganizePatchKeys {
		orgInput := governance.MCPOrganizeInput{
			V:      1,
			Op:     "create",
			Target: "new",
			Patch: map[string]any{
				"nested": map[string]any{
					key: "forged_value",
				},
			},
			Reason: "attempt privilege escalation",
		}
		canonBytes, err := codec.MarshalCanonical(orgInput)
		if err != nil {
			t.Fatal(err)
		}
		outProt, err := env.svc.Handle(ctx, McpRequest{
			ConnectionID: "conn-org",
			Action:       model.McpActionOrganize,
			Workspace:    "@active",
			Input:        string(canonBytes),
			ClientCwd:    env.repoAPath,
		})
		if err != nil {
			t.Fatalf("organize protected key %q error: %v", key, err)
		}
		if outProt.Envelope.Status != ipc.McpStatusConflict ||
			!slices.Contains(outProt.Envelope.Warnings, "protected_patch_field") {
			t.Fatalf("protected key %q expected conflict/protected_patch_field, got %+v", key, outProt.Envelope)
		}
	}

	// 3. Valid canonical v1 organize create queues ManualRequired proposal cleanly!
	obsID, _ := model.DeriveSourceObservationID("src:org", "rev:1", "org-1")
	draft := model.AtomDraft{
		Kind:            model.AtomKindFact,
		EpistemicStatus: model.EpistemicUnverified,
		Value: model.AtomValue{
			Text:                 "Use Go 1.27 native toolchain",
			Subject:              "toolchain",
			Predicate:            "records",
			Qualifiers:           codec.NonNilSlice[model.SemanticQualifier]{},
			CriticalRevisionRefs: codec.NonNilSlice[model.RevisionID]{},
		},
		Scope:                   model.RepositoryScope(env.repoA),
		ApplicabilityExpr:       model.ApplicabilityAlways(),
		ValidityInterval:        model.ValidityInterval{ValidFromUS: env.clk.Now().UnixMicro()},
		Provenance:              codec.NonNilSlice[model.AtomProvenance]{model.ProvenanceAgentClaimed},
		SourceObservationRefs:   codec.NonNilSlice[model.SourceObservationID]{},
		EvidenceRefs:            codec.NonNilSlice[string]{obsID.String()},
		SupersedesRevisionRefs:  codec.NonNilSlice[model.RevisionID]{},
		SupportsRevisionRefs:    codec.NonNilSlice[model.RevisionID]{},
		ContradictsRevisionRefs: codec.NonNilSlice[model.RevisionID]{},
	}
	draftBytes, _ := codec.MarshalCanonical(draft)
	var draftMap any
	_ = json.Unmarshal(draftBytes, &draftMap)

	validOrg := governance.MCPOrganizeInput{
		V:      1,
		Op:     "create",
		Target: "new",
		Patch:  map[string]any{"draft": draftMap},
		Reason: "canonical organize create test",
	}
	validBytes, err := codec.MarshalCanonical(validOrg)
	if err != nil {
		t.Fatal(err)
	}
	outValid, err := env.svc.Handle(ctx, McpRequest{
		ConnectionID: "conn-org",
		Action:       model.McpActionOrganize,
		Workspace:    "@active",
		Input:        string(validBytes),
		Refs:         []string{obsID.String()},
		ClientCwd:    env.repoAPath,
	})
	if err != nil {
		t.Fatalf("Handle valid organize: %v", err)
	}
	if outValid.Envelope.Status != ipc.McpStatusOk || outValid.Envelope.Completeness != "proposal_only" ||
		outValid.Envelope.AuditRef == nil {
		t.Fatalf("unexpected valid organize outcome: %+v", outValid.Envelope)
	}
}

func TestConcurrentMcpServiceRaceStress(t *testing.T) {
	env := newSvcTestEnv(t)
	ctx := context.Background()

	atomID, _ := env.seedSearchDocAtom(env.repoA, "concurrent_race_memory_signal", model.AuthorityUserExplicit, model.AtomKindFact)
	env.seedProcedure(env.repoA, "Concurrent Skill", "concurrent_race_memory_signal", false)

	var wg sync.WaitGroup
	for i := range 8 {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			connID := "race-conn-" + string(rune('a'+idx))
			for j := range 4 {
				// Bound search
				g, err := env.svc.HandleIssueMcpBinding(ipc.McpBindingIssueCommand{
					SessionID:                "sess-race-" + string(rune('a'+idx)),
					TurnID:                   "turn-1",
					ToolUseID:                "tool-" + string(rune('0'+j)),
					BoundCwd:                 strPtr(env.repoAPath),
					OriginalInput:            model.McpToolInput{Action: model.McpActionSearch, Workspace: "@active", Input: "concurrent_race_memory_signal"},
					LauncherProtocolRevision: hostwire.BindingProtocolRevision,
				}, nil)
				if err != nil {
					t.Errorf("issue race: %v", err)
					return
				}
				res, err := env.svc.Handle(ctx, McpRequest{
					ConnectionID: connID,
					Action:       model.McpActionSearch,
					Workspace:    g.BoundWorkspace,
					Input:        "concurrent_race_memory_signal",
					ClientCwd:    env.repoAPath,
				})
				if err != nil || res.Envelope.Status == ipc.McpStatusScopeUnresolved {
					t.Errorf("search race failed: %+v err=%v", res, err)
					return
				}
				// Get
				getRes, err := env.svc.Handle(ctx, McpRequest{
					ConnectionID: connID,
					Action:       model.McpActionGet,
					Workspace:    "@active",
					Input:        atomID.String(),
					ClientCwd:    env.repoAPath,
				})
				if err != nil || getRes.Envelope.Status != ipc.McpStatusOk {
					t.Errorf("get race failed: %+v err=%v", getRes, err)
					return
				}
				// Add
				addRes, err := env.svc.Handle(ctx, McpRequest{
					ConnectionID: connID,
					Action:       model.McpActionAdd,
					Workspace:    env.repoAPath,
					Input:        "Decision: concurrent add note " + connID,
					ClientCwd:    env.repoAPath,
				})
				if err != nil || addRes.Envelope.Status != ipc.McpStatusOk {
					t.Errorf("add race failed: %+v err=%v", addRes, err)
					return
				}
			}
		}(i)
	}
	wg.Wait()
}

func assertStrictEnvelopeRoundtrip(t *testing.T, action model.McpAction, env *ipc.McpResultEnvelope) {
	t.Helper()
	raw, err := codec.MarshalCanonical(env)
	if err != nil {
		t.Fatalf("MarshalCanonical envelope: %v", err)
	}
	hard := SearchHardBytes
	if action == model.McpActionGet {
		hard = GetHardBytes
	}
	if len(raw) > hard {
		t.Fatalf("envelope %d bytes exceeds hard cap %d for action %s", len(raw), hard, action)
	}
	var decoded ipc.McpResultEnvelope
	if err := codec.UnmarshalStrict(raw, &decoded); err != nil {
		t.Fatalf("strict unmarshal McpResultEnvelope failed: %v\nraw=%s", err, string(raw))
	}
	if decoded.SchemaVersion != EnvelopeSchemaVersion {
		t.Fatalf("schema_version = %d, want %d", decoded.SchemaVersion, EnvelopeSchemaVersion)
	}
	if len(decoded.NextRefs) > NextRefLimit {
		t.Fatalf("next_refs = %d > %d", len(decoded.NextRefs), NextRefLimit)
	}
}

func TestObservedHostReportPolicyNormativePartitionAndStrictEnvelope(t *testing.T) {
	env := newSvcTestEnv(t)
	ctx := context.Background()

	// 1. Seed a normative constraint atom and verify it lands in NormativeConstraints!
	env.seedSearchDocAtom(env.repoA, "normative_rule_never_skip_vet", model.AuthorityUserExplicit, model.AtomKindConstraint)
	resNorm, err := env.svc.Handle(ctx, McpRequest{
		ConnectionID: "conn-norm",
		Action:       model.McpActionSearch,
		Workspace:    "@active",
		Input:        "normative_rule_never_skip_vet",
		ClientCwd:    env.repoAPath,
	})
	if err != nil {
		t.Fatalf("Handle normative search: %v", err)
	}
	assertStrictEnvelopeRoundtrip(t, model.McpActionSearch, resNorm.Envelope)
	if resNorm.Envelope.Status != ipc.McpStatusOk || len(resNorm.Envelope.Items.NormativeConstraints) != 1 {
		t.Fatalf("expected 1 normative constraint item, got status=%s items=%+v", resNorm.Envelope.Status, resNorm.Envelope.Items)
	}

	// 2. Per-request ObservedHostReport untrusted override blocks even when base authority is trusted.
	untrustedCodexDir := filepath.Join(t.TempDir(), "codex-untrusted")
	writeCodexTrustConfig(t, untrustedCodexDir, map[string]string{
		env.repoBPath: "untrusted",
	})
	grantObs, err := env.svc.HandleIssueMcpBinding(ipc.McpBindingIssueCommand{
		SessionID:                "sess-obs-override",
		TurnID:                   "turn-1",
		ToolUseID:                "tool-1",
		OriginalInput:            model.McpToolInput{Action: model.McpActionSearch, Workspace: env.repoBPath, Input: "anything"},
		LauncherProtocolRevision: hostwire.BindingProtocolRevision,
	}, &ObservedHostReport{
		HostKind:      "codex",
		ObservedRoots: repo.ObservedTrustRoots{CodexConfigRoots: []string{untrustedCodexDir}},
	})
	if err != nil {
		t.Fatalf("HandleIssueMcpBinding observed untrusted: %v", err)
	}
	resObs, err := env.svc.Handle(ctx, McpRequest{
		ConnectionID: "conn-obs",
		Action:       model.McpActionSearch,
		Workspace:    grantObs.BoundWorkspace,
		Input:        "anything",
		ClientCwd:    env.repoAPath,
	})
	if err != nil {
		t.Fatalf("Handle observed untrusted: %v", err)
	}
	assertStrictEnvelopeRoundtrip(t, model.McpActionSearch, resObs.Envelope)
	if resObs.Envelope.Status != ipc.McpStatusUntrusted {
		t.Fatalf("expected untrusted from ObservedHostReport override, got %+v", resObs.Envelope)
	}

	// 3. SessionImport.ExcludePaths blocks repoA via Stage-1 SessionImportPolicy.
	cfgExcl := config.DefaultConfig()
	cfgExcl.SessionImport.ExcludePaths = []string{env.repoAPath}
	env.svc.UpdateConfig(cfgExcl, [32]byte{5})
	resExcl, err := env.svc.Handle(ctx, McpRequest{
		ConnectionID: "conn-norm",
		Action:       model.McpActionSearch,
		Workspace:    "@active",
		Input:        "normative_rule_never_skip_vet",
		ClientCwd:    env.repoAPath,
	})
	if err != nil {
		t.Fatalf("Handle excluded path: %v", err)
	}
	assertStrictEnvelopeRoundtrip(t, model.McpActionSearch, resExcl.Envelope)
	if resExcl.Envelope.Status != ipc.McpStatusUntrusted {
		t.Fatalf("expected untrusted under SessionImport.ExcludePaths, got %+v", resExcl.Envelope)
	}

	// 4. Closed episode successor NEVER revives open predecessor in ResolveQueryAnchor!
	chain := env.seedActiveWorkChain("sess-closed-ep", "codex", &env.repoA, &env.wtA, model.CheckpointManual, false, nil)
	if err := env.st.WithWriteTx(ctx, func(tx *store.Tx) error {
		closedRev := model.NewRevisionID()
		pred := chain.epRevID
		closedEp := model.WorkEpisode{
			EpisodeID:                  chain.epID,
			RevisionID:                 closedRev,
			PredecessorRevisionID:      &pred,
			RevisionGeneration:         2,
			TaskID:                     chain.taskID,
			WorkstreamID:               chain.wsID,
			RepositoryInstanceID:       &env.repoA,
			WorktreeInstanceID:         &env.wtA,
			SessionIDs:                 codec.NonNilSlice[string]{chain.sessionID},
			ExecutionLaneIDs:           codec.NonNilSlice[model.ExecutionLaneID]{chain.laneID},
			LifecycleStatus:            model.EpisodeClosed,
			BoundaryStatus:             model.BoundaryConfirmed,
			SourceWatermark:            10,
			ConfirmationWatermark:      10,
			SelectedAttemptIDs:         codec.NonNilSlice[model.AttemptID]{},
			CompetingAttemptGroupIDs:   codec.NonNilSlice[model.CompetingAttemptGroupID]{},
			CheckpointRefs:             codec.NonNilSlice[string]{chain.cpKey},
			SegmentationCorrectionRefs: codec.NonNilSlice[model.RevisionID]{},
		}
		b, _ := json.Marshal(closedEp)
		repoStr := env.repoA.String()
		wtStr := env.wtA.String()
		return tx.UpsertWorkEpisode(store.WorkEpisode{
			RevisionID:      closedRev.String(),
			EpisodeID:       chain.epID.String(),
			IsCurrent:       true,
			TaskID:          chain.taskID.String(),
			WorkstreamID:    chain.wsID.String(),
			RepositoryID:    &repoStr,
			WorktreeID:      &wtStr,
			LifecycleStatus: "closed",
			BoundaryStatus:  "confirmed",
			SourceWatermark: 10,
			OccurredAtUS:    env.clk.Now().UnixMicro(),
			IngestedAtUS:    env.clk.Now().UnixMicro(),
			PayloadJSON:     string(b),
		}, chain.sessionID)
	}); err != nil {
		t.Fatal(err)
	}
	if err := env.st.WithReadTx(ctx, func(rx *store.ReadTx) error {
		closedScope := ResolvedScope{
			Workspace: hostwire.PublicWorkspace{Kind: hostwire.WorkspaceActive},
			Anchor:    &hostwire.BindingAnchor{SessionID: chain.sessionID, TurnID: "t1", ToolUseID: "u1", AgentID: strPtr("codex")},
			Mechanism: ScopeExactClaim,
		}
		anc, err := ResolveQueryAnchor(rx, closedScope, filepath.Join(t.TempDir(), "outside"), false)
		if err != nil || anc != nil {
			t.Fatalf("closed episode revived open predecessor unexpectedly: anc=%+v err=%v", anc, err)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}

func TestEndToEndStdioFlushMcpReturnedAndBrokenPipe(t *testing.T) {
	env := newSvcTestEnv(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	// Seed active chain + active attempt + tracked procedure.
	chain := env.seedActiveWorkChain("sess-e2e-ret", "codex", &env.repoA, &env.wtA, model.CheckpointManual, false, nil)
	attID := model.NewAttemptID()
	attRevID := model.NewRevisionID()
	attRec := procedure.AttemptRecord{
		AttemptID:          attID,
		RevisionID:         attRevID,
		RevisionGeneration: 1,
		TaskID:             chain.taskID,
		WorkstreamID:       chain.wsID,
		EpisodeID:          &chain.epID,
		RepositoryID:       &env.repoA,
		WorktreeIDs:        []model.WorktreeID{env.wtA},
		ExecutionStatus:    procedure.ExecRunning,
		AdoptionStatus:     procedure.AdoptionCandidate,
		Verification:       model.VerifierUnverified,
		LifecycleStatus:    procedure.AttemptLifecycleActive,
		StrategyContract:   procedure.StrategyContract{AcceptanceBoundaryRef: "tests pass", ExpectedEffect: "verified"},
		SourceWatermark:    10,
	}
	attJSON, _ := json.Marshal(attRec)
	if err := env.st.WithWriteTx(ctx, func(tx *store.Tx) error {
		epStr := chain.epID.String()
		repoStr := env.repoA.String()
		wtStr := env.wtA.String()
		if err := tx.UpsertWorkAttempt(store.WorkAttempt{
			RevisionID:      attRevID.String(),
			AttemptID:       attID.String(),
			IsCurrent:       true,
			TaskID:          chain.taskID.String(),
			WorkstreamID:    chain.wsID.String(),
			EpisodeID:       &epStr,
			RepositoryID:    &repoStr,
			WorktreeID:      &wtStr,
			LifecycleStatus: "active",
			Actionable:      true,
			PayloadJSON:     string(attJSON),
		}); err != nil {
			return err
		}
		cps, err := tx.ListWorkCheckpointsByEpisode(chain.epRevID.String(), 8)
		if err != nil || len(cps) == 0 {
			return err
		}
		var cp procedure.WorkCheckpointRecord
		if err := json.Unmarshal([]byte(cps[0].PayloadJSON), &cp); err != nil {
			return err
		}
		cp.ActiveAttemptIDs = []model.AttemptID{attID}
		cp.AttemptRevisionRefs = []procedure.CheckpointAttemptRef{{AttemptID: attID, RevisionID: attRevID}}
		cpBytes, _ := json.Marshal(cp)
		if err := tx.UpsertWorkCheckpoint(store.WorkCheckpoint{
			CheckpointKey:     cp.StableKey(),
			EpisodeRevisionID: chain.epRevID.String(),
			PayloadJSON:       string(cpBytes),
		}); err != nil {
			return err
		}
		stmt, _, err := tx.Conn().Prepare(`UPDATE work_episodes SET updated_seq = ? WHERE revision_id = ?`)
		if err != nil {
			return err
		}
		stmt.BindInt64(1, tx.Seq())
		stmt.BindText(2, chain.epRevID.String())
		stmt.Step()
		sErr := stmt.Err()
		stmt.Close()
		return sErr
	}); err != nil {
		t.Fatal(err)
	}
	_, procRevID := env.seedProcedure(env.repoA, "E2E Stdio Flush Runbook", "e2e_stdio_flush_canary", true)

	// Short /tmp socket dir to stay well under Linux UNIX_PATH_MAX = 108.
	sockRoot, err := os.MkdirTemp("/tmp", "et-mcpsvc-*")
	if err != nil {
		t.Fatalf("MkdirTemp: %v", err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(sockRoot) })
	_ = os.Chmod(sockRoot, 0o700)

	udsSrv, err := ipc.BindServer(sockRoot, ipc.DefaultServerOptions("test-v2"))
	if err != nil {
		t.Fatalf("ipc.BindServer: %v", err)
	}
	defer udsSrv.Close()

	var (
		ackMu    sync.Mutex
		ackCount int
	)
	srvDone := make(chan error, 1)
	go func() {
		srvDone <- udsSrv.Serve(ctx, ipc.Handlers{
			Handle: func(hctx context.Context, cc *ipc.ConnContext, reqID model.RequestID, cmd ipc.Command) (ipc.Response, error) {
				if cmd.Kind != ipc.CommandMcpCall || cmd.McpCall == nil {
					return ipc.Response{}, model.NewError(model.ErrorInvalidInput, "unexpected cmd")
				}
				outcome, err := env.svc.HandleMcpCall(hctx, "uds-"+string(rune('0'+cc.ConnID)), reqID, *cmd.McpCall, cc.PeerCred)
				if err != nil {
					return ipc.Response{}, err
				}
				return ipc.Response{Kind: ipc.ResponseMcpResult, McpResult: outcome.Envelope}, nil
			},
			McpReturn: func(hctx context.Context, _ *ipc.ConnContext, reqID model.RequestID, origReqID model.RequestID, revs []model.RevisionID) error {
				if err := env.svc.HandleMcpReturned(hctx, origReqID, reqID, revs); err != nil {
					return err
				}
				ackMu.Lock()
				ackCount++
				ackMu.Unlock()
				return nil
			},
		})
	}()

	readStage := func() model.ProcedureUsageStage {
		var stg model.ProcedureUsageStage
		if err := env.st.WithReadTx(ctx, func(rx *store.ReadTx) error {
			stmt, _, err := rx.Conn().Prepare(`SELECT payload_json FROM procedure_usages WHERE procedure_revision_id = ? AND is_current = 1`)
			if err != nil {
				return err
			}
			defer stmt.Close()
			stmt.BindText(1, procRevID.String())
			if !stmt.Step() {
				return nil
			}
			var u model.ProcedureUsageRevision
			if err := json.Unmarshal([]byte(stmt.ColumnText(0)), &u); err != nil {
				return err
			}
			stg = u.Stage
			return nil
		}); err != nil {
			t.Fatal(err)
		}
		return stg
	}

	initLines := `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-11-25","clientInfo":{"name":"test","version":"1"},"capabilities":{}}}` + "\n" +
		`{"jsonrpc":"2.0","method":"notifications/initialized"}` + "\n"

	// Phase A: Broken stdout -> evertrace-mcp MUST NOT send McpReturned, so SQLite usage stays "routed"!
	grantBroken, err := env.svc.HandleIssueMcpBinding(ipc.McpBindingIssueCommand{
		SessionID:                chain.sessionID,
		TurnID:                   "turn-broken",
		ToolUseID:                "tool-broken",
		AgentID:                  strPtr("codex"),
		OriginalInput:            model.McpToolInput{Action: model.McpActionSearch, Workspace: "@active", Input: "e2e_stdio_flush_canary"},
		LauncherProtocolRevision: hostwire.BindingProtocolRevision,
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	callBroken, _ := json.Marshal(map[string]any{
		"jsonrpc": "2.0",
		"id":      2,
		"method":  "tools/call",
		"params": map[string]any{
			"name": "evertrace",
			"arguments": map[string]any{
				"action":    "search",
				"workspace": grantBroken.BoundWorkspace,
				"input":     "e2e_stdio_flush_canary",
			},
		},
	})
	// Initialize cleanly, then swap to failingWriter on tools/call via a 1-response-allowed writer.
	allowFirstLine := &failAfterNWriter{allow: 1}
	mcpBroken := mcp.NewServer(mcp.Options{SocketPath: udsSrv.SocketPath(), ClientCwd: env.repoAPath, BuildVersion: "test-v2"})
	errBroken := mcpBroken.Serve(ctx, strings.NewReader(initLines+string(callBroken)+"\n"), allowFirstLine)
	_ = mcpBroken.Close()
	if errBroken == nil {
		t.Fatal("expected broken stdout error on second response line")
	}
	if got := readStage(); got != model.UsageStageRouted {
		t.Fatalf("broken stdout MUST leave usage stage=%q, got %q", model.UsageStageRouted, got)
	}
	ackMu.Lock()
	if ackCount != 0 {
		t.Fatalf("broken stdout sent %d McpReturned acks, want 0", ackCount)
	}
	ackMu.Unlock()

	// Phase B: Healthy stdout flush -> evertrace-mcp sends McpReturned AFTER flush -> stage advances to "returned"!
	grantOK, err := env.svc.HandleIssueMcpBinding(ipc.McpBindingIssueCommand{
		SessionID:                chain.sessionID,
		TurnID:                   "turn-ok",
		ToolUseID:                "tool-ok",
		AgentID:                  strPtr("codex"),
		OriginalInput:            model.McpToolInput{Action: model.McpActionSearch, Workspace: "@active", Input: "e2e_stdio_flush_canary"},
		LauncherProtocolRevision: hostwire.BindingProtocolRevision,
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	callOK, _ := json.Marshal(map[string]any{
		"jsonrpc": "2.0",
		"id":      3,
		"method":  "tools/call",
		"params": map[string]any{
			"name": "evertrace",
			"arguments": map[string]any{
				"action":    "search",
				"workspace": grantOK.BoundWorkspace,
				"input":     "e2e_stdio_flush_canary",
			},
		},
	})
	var stdoutBuf bytes.Buffer
	mcpOK := mcp.NewServer(mcp.Options{SocketPath: udsSrv.SocketPath(), ClientCwd: env.repoAPath, BuildVersion: "test-v2"})
	if err := mcpOK.Serve(ctx, strings.NewReader(initLines+string(callOK)+"\n"), &stdoutBuf); err != nil {
		t.Fatalf("healthy mcp.Serve: %v", err)
	}
	_ = mcpOK.Close()

	if got := readStage(); got != model.UsageStageReturned {
		t.Fatalf("after healthy stdout flush, usage stage = %q, want %q", got, model.UsageStageReturned)
	}
	ackMu.Lock()
	if ackCount != 1 {
		t.Fatalf("expected exactly 1 McpReturned ack after flush, got %d", ackCount)
	}
	ackMu.Unlock()

	cancel()
	<-srvDone
}

type failAfterNWriter struct {
	allow int
	count int
}

func (w *failAfterNWriter) Write(p []byte) (int, error) {
	w.count++
	if w.count > w.allow {
		return 0, errors.New("broken pipe")
	}
	return len(p), nil
}

// hookedLiveAccessChecker wraps *liveReadAuthorizer while implementing
// governance.TxReviewAccessChecker so tests can deterministically synchronize
// an active WithWriteTx (holding writerMu) against a concurrent fence.Lock()
// caller (QuiesceForBackup / Store.Close) right before executing the in-tx check.
type hookedLiveAccessChecker struct {
	inner     *liveReadAuthorizer
	beforeTx  func()
	inTxCalls atomic.Int64
}

var _ governance.TxReviewAccessChecker = (*hookedLiveAccessChecker)(nil)

func (h *hookedLiveAccessChecker) CanAccessRepository(ctx context.Context, repoID model.RepositoryID) (bool, error) {
	return h.inner.CanAccessRepository(ctx, repoID)
}

func (h *hookedLiveAccessChecker) CanAccessScope(ctx context.Context, scope model.Scope) (bool, error) {
	return h.inner.CanAccessScope(ctx, scope)
}

func (h *hookedLiveAccessChecker) CanAccessRepositoryInTx(ctx context.Context, r store.Reader, repoID model.RepositoryID) (bool, error) {
	h.inTxCalls.Add(1)
	if h.beforeTx != nil {
		h.beforeTx()
	}
	return h.inner.CanAccessRepositoryInTx(ctx, r, repoID)
}

func (h *hookedLiveAccessChecker) CanAccessScopeInTx(ctx context.Context, r store.Reader, scope model.Scope) (bool, error) {
	if scope.RepositoryID != "" {
		return h.CanAccessRepositoryInTx(ctx, r, scope.RepositoryID)
	}
	return h.inner.CanAccessScopeInTx(ctx, r, scope)
}

func TestLiveReadAuthorizerNoNestedReadTxDeadlock(t *testing.T) {
	env := newSvcTestEnv(t)
	ctx := context.Background()

	cfg, cfgHash := env.svc.configSnapshot()
	liveAuth := env.svc.buildLiveAuthorizer(ResolvedScope{}, cfg)
	reviewSvc := env.svc.buildReviewService(cfg, cfgHash, liveAuth)

	// Seed a pending repository-scoped proposal via CreateAtom so ReadProposalReview
	// exercises revCanAccessScope -> liveReadAuthorizer inside WithReadTx.
	reqID := model.NewRequestID()
	created, err := reviewSvc.CreateAtom(ctx, governance.CreateAtomReq{
		RequestID: reqID,
		Scope:     model.RepositoryScope(env.repoA),
		Kind:      governance.HumanCreateConstraint,
		Content: model.WebAtomEdit{
			Text:      "Never open a nested WithReadTx inside revCanAccessScope.",
			Subject:   "governance",
			Predicate: "requires",
		},
	})
	if err != nil || created.Status != governance.ReviewStatusApplied {
		t.Fatalf("CreateAtom failed: res=%+v err=%v", created, err)
	}
	propRevID, err := model.ParseRevisionID(created.CurrentRevisionRef)
	if err != nil {
		t.Fatal(err)
	}
	var propID model.RevisionProposalID
	if err := env.st.WithReadTx(ctx, func(rx *store.ReadTx) error {
		stmt, _, err := rx.Conn().Prepare(`SELECT proposal_id FROM proposals WHERE proposal_revision_id = ?`)
		if err != nil {
			return err
		}
		defer stmt.Close()
		stmt.BindText(1, propRevID.String())
		if !stmt.Step() {
			return errors.New("created proposal not found")
		}
		pid, err := model.ParseRevisionProposalID(stmt.ColumnText(0))
		if err != nil {
			return err
		}
		propID = pid
		return stmt.Err()
	}); err != nil {
		t.Fatal(err)
	}

	// 1. Deterministic 3-held / 1-free reader pool permit check (default cap=4):
	//    If ReadProposalReview or ReadCreationScope opened a nested WithReadTx via
	//    liveReadAuthorizer, it would need a 2nd permit and deadlock immediately!
	heldReady := make(chan struct{}, 3)
	releaseHeld := make(chan struct{})
	var heldWG sync.WaitGroup
	for range 3 {
		heldWG.Add(1)
		go func() {
			defer heldWG.Done()
			_ = env.st.WithReadTx(ctx, func(_ *store.ReadTx) error {
				heldReady <- struct{}{}
				<-releaseHeld
				return nil
			})
		}()
	}
	for range 3 {
		<-heldReady
	}

	readCtx, cancelRead := context.WithTimeout(ctx, 5*time.Second)
	defer cancelRead()

	view, err := reviewSvc.ReadProposalReview(readCtx, governance.ProposalReviewQuery{
		ProposalID:         propID,
		ExpectedRevisionID: propRevID,
	})
	if err != nil || view.AccessDenied || view.Proposal == nil {
		close(releaseHeld)
		heldWG.Wait()
		t.Fatalf("ReadProposalReview with 3/4 reader permits held failed: view=%+v err=%v", view, err)
	}
	chk, err := reviewSvc.ReadCreationScope(readCtx, model.RepositoryScope(env.repoA))
	if err != nil || !chk.Available {
		close(releaseHeld)
		heldWG.Wait()
		t.Fatalf("ReadCreationScope with 3/4 reader permits held failed: chk=%+v err=%v", chk, err)
	}
	close(releaseHeld)
	heldWG.Wait()

	// 2. Concurrent burst (>=12 goroutines > 4-reader pool cap) across ReadProposalReview
	//    and ReadCreationScope using liveReadAuthorizer.
	burstCtx, cancelBurst := context.WithTimeout(ctx, 15*time.Second)
	defer cancelBurst()

	start := make(chan struct{})
	var wg sync.WaitGroup
	errCh := make(chan error, 32)
	for i := range 12 {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			<-start
			for range 10 {
				if idx%2 == 0 {
					v, err := reviewSvc.ReadProposalReview(burstCtx, governance.ProposalReviewQuery{
						ProposalID:         propID,
						ExpectedRevisionID: propRevID,
					})
					if err != nil {
						errCh <- err
						return
					}
					if v.AccessDenied || v.Proposal == nil {
						errCh <- errors.New("unexpected ReadProposalReview access denial or missing proposal")
						return
					}
				} else {
					c, err := reviewSvc.ReadCreationScope(burstCtx, model.RepositoryScope(env.repoA))
					if err != nil {
						errCh <- err
						return
					}
					if !c.Available {
						errCh <- errors.New("unexpected ReadCreationScope unavailable")
						return
					}
				}
			}
		}(i)
	}
	close(start)

	done := make(chan struct{})
	go func() {
		wg.Wait()
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(15 * time.Second):
		t.Fatal("deadlock detected in concurrent ReadProposalReview / ReadCreationScope burst")
	}
	close(errCh)
	for err := range errCh {
		t.Fatalf("burst worker failed: %v", err)
	}
}

func TestLiveReadAuthorizerWriteTxConcurrentWithQuiesceAndClose(t *testing.T) {
	ctx := context.Background()

	// Helper to seed an active local atom + active local procedure for CorrectAtom / SuspendProcedure.
	seedTargets := func(t *testing.T, env *svcTestEnv, reviewSvc *governance.ReviewService) (model.AtomID, model.RevisionID, model.RevisionID) {
		t.Helper()
		atomReqID := model.NewRequestID()
		aRes, err := reviewSvc.CreateAtom(ctx, governance.CreateAtomReq{
			RequestID: atomReqID,
			Scope:     model.RepositoryScope(env.repoA),
			Kind:      governance.HumanCreateClaim,
			Content:   model.WebAtomEdit{Text: "Initial atom for fence contention test.", Subject: "lock", Predicate: "avoids"},
		})
		if err != nil || aRes.Status != governance.ReviewStatusApplied {
			t.Fatalf("seed CreateAtom: res=%+v err=%v", aRes, err)
		}
		aPropRev, _ := model.ParseRevisionID(aRes.CurrentRevisionRef)
		var aPropID model.RevisionProposalID
		if err := env.st.WithReadTx(ctx, func(rx *store.ReadTx) error {
			stmt, _, err := rx.Conn().Prepare(`SELECT proposal_id FROM proposals WHERE proposal_revision_id = ?`)
			if err != nil {
				return err
			}
			defer stmt.Close()
			stmt.BindText(1, aPropRev.String())
			if !stmt.Step() {
				return errors.New("atom proposal missing")
			}
			aPropID, err = model.ParseRevisionProposalID(stmt.ColumnText(0))
			return err
		}); err != nil {
			t.Fatal(err)
		}
		aView, err := reviewSvc.ReadProposalReview(ctx, governance.ProposalReviewQuery{
			ProposalID:         aPropID,
			ExpectedRevisionID: aPropRev,
		})
		if err != nil || !aView.WebAcceptAvailable {
			t.Fatalf("read atom proposal: view=%+v err=%v", aView, err)
		}
		if acc, err := reviewSvc.AcceptProposal(ctx, governance.AcceptProposalReq{
			RequestID:          model.NewRequestID(),
			ReviewedFrontier:   aView.Frontier,
			ProposalID:         aPropID,
			ExpectedRevisionID: aPropRev,
			ExpectedDigest:     aView.ConfirmationDigest,
		}); err != nil || acc.Status != governance.ReviewStatusApplied {
			t.Fatalf("accept atom: acc=%+v err=%v", acc, err)
		}
		var atomID model.AtomID
		var atomRev model.RevisionID
		if err := env.st.WithReadTx(ctx, func(rx *store.ReadTx) error {
			stmt, _, err := rx.Conn().Prepare(`SELECT atom_id, revision_id FROM atoms WHERE is_current = 1 LIMIT 1`)
			if err != nil {
				return err
			}
			defer stmt.Close()
			if !stmt.Step() {
				return errors.New("accepted atom missing")
			}
			atomID, err = model.ParseAtomID(stmt.ColumnText(0))
			if err != nil {
				return err
			}
			atomRev, err = model.ParseRevisionID(stmt.ColumnText(1))
			return err
		}); err != nil {
			t.Fatal(err)
		}

		procReqID := model.NewRequestID()
		pRes, err := reviewSvc.CreateProcedureSeed(ctx, governance.CreateProcedureSeedReq{
			RequestID:    procReqID,
			RepositoryID: env.repoA,
			Kind:         model.ProcedureKindWorkflow,
			Title:        "Fence Contention Runbook",
			Description:  "Verify SuspendProcedure does not invert writerMu->fence.",
			Stage:        "verify",
			Goals:        []string{"Verify lock order"},
			Stages:       []string{"Check store lock order"},
		})
		if err != nil || pRes.Status != governance.ReviewStatusApplied {
			t.Fatalf("seed CreateProcedureSeed: res=%+v err=%v", pRes, err)
		}
		pPropRev, _ := model.ParseRevisionID(pRes.CurrentRevisionRef)
		var pPropID model.RevisionProposalID
		if err := env.st.WithReadTx(ctx, func(rx *store.ReadTx) error {
			stmt, _, err := rx.Conn().Prepare(`SELECT proposal_id FROM proposals WHERE proposal_revision_id = ?`)
			if err != nil {
				return err
			}
			defer stmt.Close()
			stmt.BindText(1, pPropRev.String())
			if !stmt.Step() {
				return errors.New("proc proposal missing")
			}
			pPropID, err = model.ParseRevisionProposalID(stmt.ColumnText(0))
			return err
		}); err != nil {
			t.Fatal(err)
		}
		pView, err := reviewSvc.ReadProposalReview(ctx, governance.ProposalReviewQuery{
			ProposalID:         pPropID,
			ExpectedRevisionID: pPropRev,
		})
		if err != nil || !pView.WebAcceptAvailable {
			t.Fatalf("read proc proposal: view=%+v err=%v", pView, err)
		}
		if acc, err := reviewSvc.AcceptProposal(ctx, governance.AcceptProposalReq{
			RequestID:          model.NewRequestID(),
			ReviewedFrontier:   pView.Frontier,
			ProposalID:         pPropID,
			ExpectedRevisionID: pPropRev,
			ExpectedDigest:     pView.ConfirmationDigest,
		}); err != nil || acc.Status != governance.ReviewStatusApplied {
			t.Fatalf("accept proc: acc=%+v err=%v", acc, err)
		}
		var procRev model.RevisionID
		if err := env.st.WithReadTx(ctx, func(rx *store.ReadTx) error {
			stmt, _, err := rx.Conn().Prepare(`SELECT revision_id FROM procedures WHERE is_current = 1 LIMIT 1`)
			if err != nil {
				return err
			}
			defer stmt.Close()
			if !stmt.Step() {
				return errors.New("accepted procedure missing")
			}
			procRev, err = model.ParseRevisionID(stmt.ColumnText(0))
			return err
		}); err != nil {
			t.Fatal(err)
		}
		return atomID, atomRev, procRev
	}

	// Part 1: Deterministic AB-BA lock-order inversion test!
	// Inside WithWriteTx (writerMu held), start QuiesceForBackup (acquires fence.Lock()
	// and blocks on writerMu.Lock()), then run liveReadAuthorizer.CanAccessRepositoryInTx.
	// Before BUG-039 fix, this deterministically deadlocked forever on fence.RLock()!
	t.Run("deterministic_writerMu_vs_quiesce_fence_lock", func(t *testing.T) {
		env := newSvcTestEnv(t)
		cfg, cfgHash := env.svc.configSnapshot()
		liveAuth := env.svc.buildLiveAuthorizer(ResolvedScope{}, cfg)

		var once sync.Once
		inWriteTx := make(chan struct{})
		quiesceLaunched := make(chan struct{})
		hooked := &hookedLiveAccessChecker{
			inner: liveAuth,
			beforeTx: func() {
				once.Do(func() {
					close(inWriteTx)
					<-quiesceLaunched
					// Allow QuiesceForBackup to acquire fence.Lock() and park on writerMu.Lock().
					time.Sleep(20 * time.Millisecond)
				})
			},
		}
		reviewSvc := governance.NewReviewService(
			env.st,
			governance.WithReviewClock(env.clk.Now),
			governance.WithReviewDeviceKey(env.key),
			governance.WithReviewConfigHash(cfgHash),
			governance.WithReviewGlobalPromotion(cfg.GlobalPromotion),
			governance.WithReviewAccessChecker(hooked),
		)

		quiesceErrCh := make(chan error, 1)
		go func() {
			<-inWriteTx
			close(quiesceLaunched)
			_, err := env.st.QuiesceForBackup(ctx, store.BackupOptions{
				JobID:             "det-fence-inversion",
				SpaceReserveBytes: 1,
			})
			quiesceErrCh <- err
		}()

		addErrCh := make(chan error, 1)
		go func() {
			out, err := reviewSvc.MCPAdd(ctx, governance.MCPAddRequest{
				RequestID:    model.NewRequestID(),
				RepositoryID: &env.repoA,
				Input:        "Decision: deterministic fence lock inversion check.",
			})
			if err != nil {
				addErrCh <- err
				return
			}
			if out == nil || out.Status != "ok" {
				addErrCh <- errors.New("expected ok MCPAdd outcome")
				return
			}
			addErrCh <- nil
		}()

		select {
		case err := <-addErrCh:
			if err != nil {
				t.Fatalf("MCPAdd failed under QuiesceForBackup fence.Lock(): %v", err)
			}
		case <-time.After(10 * time.Second):
			t.Fatal("AB-BA DEADLOCK: MCPAdd (WithWriteTx) blocked on fence.RLock() while QuiesceForBackup held fence.Lock()")
		}
		select {
		case err := <-quiesceErrCh:
			if err != nil && !errors.Is(err, store.ErrBackupWALBusy) {
				t.Fatalf("QuiesceForBackup failed: %v", err)
			}
		case <-time.After(10 * time.Second):
			t.Fatal("QuiesceForBackup hung waiting for writerMu")
		}
		if hooked.inTxCalls.Load() == 0 {
			t.Fatal("expected CanAccessRepositoryInTx to be invoked")
		}
	})

	// Part 2: Concurrent MCPAdd + CorrectAtom + SuspendProcedure + ReadCreationScope
	//         racing against repeated Store.QuiesceForBackup() under -race!
	t.Run("concurrent_write_ops_with_quiesce_for_backup", func(t *testing.T) {
		env := newSvcTestEnv(t)
		cfg, cfgHash := env.svc.configSnapshot()
		liveAuth := env.svc.buildLiveAuthorizer(ResolvedScope{}, cfg)
		reviewSvc := env.svc.buildReviewService(cfg, cfgHash, liveAuth)

		atomID, atomRev, procRev := seedTargets(t, env, reviewSvc)

		runCtx, cancel := context.WithTimeout(ctx, 15*time.Second)
		defer cancel()

		start := make(chan struct{})
		var wg sync.WaitGroup
		errCh := make(chan error, 32)

		// 2 MCPAdd writers
		for w := range 2 {
			wg.Add(1)
			go func(worker int) {
				defer wg.Done()
				<-start
				for i := range 12 {
					out, err := reviewSvc.MCPAdd(runCtx, governance.MCPAddRequest{
						RequestID:    model.NewRequestID(),
						RepositoryID: &env.repoA,
						Input:        "Decision: concurrent mcp_add w=" + strconv.Itoa(worker) + " i=" + strconv.Itoa(i),
					})
					if err != nil {
						errCh <- err
						return
					}
					if out == nil || out.Status != "ok" {
						errCh <- errors.New("unexpected MCPAdd non-ok status")
						return
					}
				}
			}(w)
		}

		// 2 CorrectAtom writers (each enters WithWriteTx -> revCanAccessScope)
		for w := range 2 {
			wg.Add(1)
			go func(worker int) {
				defer wg.Done()
				<-start
				for i := range 12 {
					res, err := reviewSvc.CorrectAtom(runCtx, governance.CorrectAtomReq{
						RequestID:      model.NewRequestID(),
						AtomID:         atomID,
						BaseRevisionID: atomRev,
						Content: model.WebAtomEdit{
							Text:      "Corrected atom w=" + strconv.Itoa(worker) + " i=" + strconv.Itoa(i),
							Subject:   "lock",
							Predicate: "avoids",
						},
					})
					if err != nil {
						errCh <- err
						return
					}
					if res == nil || (res.Status != governance.ReviewStatusApplied && res.Status != governance.ReviewStatusConflict) {
						errCh <- errors.New("unexpected CorrectAtom result")
						return
					}
				}
			}(w)
		}

		// 2 SuspendProcedure writers (1st applies, subsequent calls still enter WithWriteTx -> revCanAccessScope -> NoDelta)
		for range 2 {
			wg.Add(1)
			go func() {
				defer wg.Done()
				<-start
				for range 12 {
					res, err := reviewSvc.SuspendProcedure(runCtx, governance.SuspendProcedureReq{
						RequestID:           model.NewRequestID(),
						ProcedureRevisionID: procRev,
					})
					if err != nil {
						errCh <- err
						return
					}
					if res == nil || (res.Status != governance.ReviewStatusApplied && res.Status != governance.ReviewStatusNoDelta) {
						errCh <- errors.New("unexpected SuspendProcedure result")
						return
					}
				}
			}()
		}

		// 4 concurrent ReadCreationScope readers
		for range 4 {
			wg.Add(1)
			go func() {
				defer wg.Done()
				<-start
				for range 15 {
					chk, err := reviewSvc.ReadCreationScope(runCtx, model.RepositoryScope(env.repoA))
					if err != nil {
						errCh <- err
						return
					}
					if !chk.Available {
						errCh <- errors.New("unexpected ReadCreationScope unavailable")
						return
					}
				}
			}()
		}

		// Concurrent QuiesceForBackup acquiring fence.Lock() -> writerMu.Lock()
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			for i := range 6 {
				_, err := env.st.QuiesceForBackup(runCtx, store.BackupOptions{
					JobID:             "stress-quiesce-" + strconv.Itoa(i),
					SpaceReserveBytes: 1,
				})
				if err != nil && !errors.Is(err, store.ErrBackupWALBusy) {
					errCh <- err
					return
				}
			}
		}()

		close(start)
		done := make(chan struct{})
		go func() {
			wg.Wait()
			close(done)
		}()
		select {
		case <-done:
		case <-time.After(15 * time.Second):
			t.Fatal("DEADLOCK detected between MCPAdd/CorrectAtom/SuspendProcedure and Store.QuiesceForBackup")
		}
		close(errCh)
		for err := range errCh {
			t.Fatalf("concurrent quiesce worker error: %v", err)
		}
	})

	// Part 3: Concurrent MCPAdd + CorrectAtom + SuspendProcedure + ReadCreationScope
	//         racing against Store.Close() (fence.Lock() -> writerMu.Lock())!
	t.Run("concurrent_write_ops_with_store_close", func(t *testing.T) {
		env := newSvcTestEnv(t)
		cfg, cfgHash := env.svc.configSnapshot()
		liveAuth := env.svc.buildLiveAuthorizer(ResolvedScope{}, cfg)
		reviewSvc := env.svc.buildReviewService(cfg, cfgHash, liveAuth)

		atomID, atomRev, procRev := seedTargets(t, env, reviewSvc)

		// First deterministic check: start st.Close() while WithWriteTx holds writerMu.
		var once sync.Once
		inWriteTx := make(chan struct{})
		closeLaunched := make(chan struct{})
		hooked := &hookedLiveAccessChecker{
			inner: liveAuth,
			beforeTx: func() {
				once.Do(func() {
					close(inWriteTx)
					<-closeLaunched
					time.Sleep(20 * time.Millisecond)
				})
			},
		}
		hookedSvc := governance.NewReviewService(
			env.st,
			governance.WithReviewClock(env.clk.Now),
			governance.WithReviewDeviceKey(env.key),
			governance.WithReviewConfigHash(cfgHash),
			governance.WithReviewGlobalPromotion(cfg.GlobalPromotion),
			governance.WithReviewAccessChecker(hooked),
		)

		var wg sync.WaitGroup
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, _ = hookedSvc.SuspendProcedure(ctx, governance.SuspendProcedureReq{
				RequestID:           model.NewRequestID(),
				ProcedureRevisionID: procRev,
			})
		}()

		// Also run concurrent MCPAdd, CorrectAtom, and ReadCreationScope alongside Close().
		for range 2 {
			wg.Add(1)
			go func() {
				defer wg.Done()
				for i := range 20 {
					_, err := reviewSvc.MCPAdd(ctx, governance.MCPAddRequest{
						RequestID:    model.NewRequestID(),
						RepositoryID: &env.repoA,
						Input:        "Decision: close race " + strconv.Itoa(i),
					})
					if errors.Is(err, store.ErrStoreClosed) {
						return
					}
				}
			}()
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := range 20 {
				_, err := reviewSvc.CorrectAtom(ctx, governance.CorrectAtomReq{
					RequestID:      model.NewRequestID(),
					AtomID:         atomID,
					BaseRevisionID: atomRev,
					Content:        model.WebAtomEdit{Text: "Close race correct " + strconv.Itoa(i), Subject: "lock", Predicate: "avoids"},
				})
				if errors.Is(err, store.ErrStoreClosed) {
					return
				}
			}
		}()
		wg.Add(1)
		go func() {
			defer wg.Done()
			for range 20 {
				_, err := reviewSvc.ReadCreationScope(ctx, model.RepositoryScope(env.repoA))
				if errors.Is(err, store.ErrStoreClosed) {
					return
				}
			}
		}()

		closeDone := make(chan error, 1)
		go func() {
			<-inWriteTx
			close(closeLaunched)
			closeDone <- env.st.Close()
		}()

		select {
		case err := <-closeDone:
			if err != nil {
				t.Fatalf("Store.Close failed: %v", err)
			}
		case <-time.After(10 * time.Second):
			t.Fatal("AB-BA DEADLOCK: Store.Close() hung against concurrent WithWriteTx->revCanAccessScope")
		}

		workersDone := make(chan struct{})
		go func() {
			wg.Wait()
			close(workersDone)
		}()
		select {
		case <-workersDone:
		case <-time.After(10 * time.Second):
			t.Fatal("workers hung after Store.Close()")
		}
	})
}
