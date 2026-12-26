package mcp

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"evertrace/app/governance"
	"evertrace/core/codec"
	"evertrace/core/config"
	"evertrace/core/model"
	"evertrace/core/security"
	"evertrace/edge/ipc"
	"evertrace/edge/mcpstdio"
	"evertrace/edge/wire"
	"evertrace/hosts/repo"
	"evertrace/storage/store"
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
	bindings  *BindingAuthority
	svc       *Service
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

	key, err := security.NewDeviceKeyStore(filepath.Join(dataDir, "keys")).LoadOrCreate()
	if err != nil {
		t.Fatalf("LoadOrCreate key: %v", err)
	}

	clk := newFakeClock(time.Now().UTC())
	bindings, err := NewBindingAuthority(key, WithBindingClock(clk.Now))
	if err != nil {
		t.Fatalf("NewBindingAuthority: %v", err)
	}

	repoA, wtA := model.NewRepositoryID(), model.NewWorktreeID()
	repoB, wtB := model.NewRepositoryID(), model.NewWorktreeID()

	if err := st.WithWriteTx(context.Background(), func(tx *store.Tx) error {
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
				RepositoryID: item.rid.String(), RepositoryRevision: 1, ObjectFormat: "sha1",
				CommonDirDev: 1, CommonDirIno: item.ino, CurrentPath: item.path,
				RecordedAtUS: nowUS, PayloadJSON: `{"repository_id":"` + item.rid.String() + `"}`,
			}); err != nil {
				return err
			}
			p := item.path
			if err := tx.UpsertWorktree(store.Worktree{
				WorktreeID: item.wid.String(), WorktreeRevision: 1, IsCurrent: true,
				RepositoryID: item.rid.String(), Kind: "main", Lifecycle: "active",
				CurrentPath: &p, RecordedAtUS: nowUS, PayloadJSON: `{"worktree_id":"` + item.wid.String() + `"}`,
			}); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		t.Fatalf("seed repos/worktrees: %v", err)
	}

	cfg := config.DefaultConfig()
	svc, err := NewService(ServiceConfig{
		Store:         st,
		Bindings:      bindings,
		Config:        &cfg,
		DeviceKey:     key,
		ReadAuthority: repo.NewCurrentConfigAuthority(codexDir, "", ""),
		Clock:         clk.Now,
	})
	if err != nil {
		t.Fatalf("NewService: %v", err)
	}

	return &svcTestEnv{
		t: t, dataDir: dataDir, codexDir: codexDir,
		repoAPath: repoAPath, repoBPath: repoBPath,
		repoA: repoA, wtA: wtA, repoB: repoB, wtB: wtB,
		st: st, key: key, clk: clk, bindings: bindings, svc: svc,
	}
}

func (e *svcTestEnv) mustHandle(req Request) *ipc.McpResultEnvelope {
	e.t.Helper()
	out, err := e.svc.Handle(context.Background(), req)
	if err != nil {
		e.t.Fatalf("Handle(%s %q): %v", req.Action, req.Workspace, err)
	}
	return out.Envelope
}

func (e *svcTestEnv) mustIssue(cmd ipc.McpBindingIssueCommand, obs *ObservedHostReport) ipc.McpBindingIssuedResponse {
	e.t.Helper()
	if cmd.LauncherProtocolRevision == 0 {
		cmd.LauncherProtocolRevision = wire.BindingProtocolRevision
	}
	g, err := e.svc.HandleIssueMcpBinding(cmd, obs)
	if err != nil {
		e.t.Fatalf("HandleIssueMcpBinding(%s/%s): %v", cmd.SessionID, cmd.ToolUseID, err)
	}
	return g
}

func (e *svcTestEnv) seedSourceRecord(
	inst, recIdent, sessRef string,
	kind model.EvidenceSourceKind,
	role model.ObservationRole,
	casRef, text string,
	seq, atUS int64,
) model.SourceObservationID {
	e.t.Helper()
	obsID, _ := model.DeriveSourceObservationID(inst, "rev:1", recIdent)
	recID, _ := model.DeriveSourceReceiptID(inst, "rev:1", recIdent)
	repoStr := e.repoA.String()
	txt := text
	if err := e.st.WithWriteTx(context.Background(), func(tx *store.Tx) error {
		return tx.UpsertSourceRecord(store.SourceRecord{
			SourceObservationID: obsID.String(), SourceReceiptID: recID.String(),
			SourceInstanceID: inst, SourceRevision: "rev:1", SourceRecordIdentity: recIdent,
			SourceSessionRef: sessRef, SourceKind: string(kind), ObservationRole: string(role),
			ArchiveMode: "exact", SourceSequence: seq, CasRef: casRef,
			ProtectedLength: int64(len(txt)), OriginalLength: int64(len(txt)),
			EventTimeUS: atUS, RecordedAtUS: atUS, RepositoryID: &repoStr,
			SurfaceText: &txt, ReceiptJSON: `{}`, ObservationJSON: `{}`,
		})
	}); err != nil {
		e.t.Fatalf("seedSourceRecord(%s): %v", recIdent, err)
	}
	return obsID
}

type activeWorkChain struct {
	sessionID string
	agentID   string
	laneID    model.ExecutionLaneID
	taskID    model.TaskID
	wsID      model.WorkstreamID
	epID      model.WorkEpisodeID
	epRevID   model.RevisionID
	bindingID model.WorkBindingRevisionID
	opID      model.OperationID
}

func (e *svcTestEnv) seedActiveWorkChain(
	sessionID, agentID string,
	repoID *model.RepositoryID,
	wtID *model.WorktreeID,
) activeWorkChain {
	e.t.Helper()
	laneID := model.NewExecutionLaneID()
	taskID, taskRev := model.NewTaskID(), model.NewRevisionID()
	wsID, wsRev := model.NewWorkstreamID(), model.NewRevisionID()
	epID, epRev := model.NewWorkEpisodeID(), model.NewRevisionID()
	opID, bindID := model.NewOperationID(), model.NewWorkBindingRevisionID()
	nowUS := e.clk.Now().UnixMicro()

	ep := model.WorkEpisode{
		EpisodeID: epID, RevisionID: epRev, RevisionGeneration: 1,
		TaskID: taskID, WorkstreamID: wsID,
		RepositoryInstanceID: repoID, WorktreeInstanceID: wtID,
		PhaseContract: model.PhaseContract{
			LocalGoal: "implement feature", PhaseKind: model.PhaseImplement, PhaseLabel: "implement",
			PrimaryTargets:     codec.NonNilSlice[string]{"internal/mcp"},
			EntryConditions:    codec.NonNilSlice[string]{"bound"},
			AcceptanceBoundary: "tests pass", ExpectedStateTransition: "verified",
		},
		SessionIDs:      codec.NonNilSlice[string]{sessionID},
		LifecycleStatus: model.EpisodeOpen, BoundaryStatus: model.BoundaryProvisional,
		SourceWatermark: 10, ConfirmationWatermark: 0,
	}

	wsPayloadMap := map[string]any{
		"workstream_id": wsID.String(), "task_id": taskID.String(), "status": "active",
		"execution_lane_ids": []string{laneID.String()}, "active_episode_id": epID.String(),
	}
	var repoStr, wtStr *string
	if repoID != nil {
		s := repoID.String()
		repoStr = &s
		wsPayloadMap["repository_instance_id"] = s
	}
	if wtID != nil {
		s := wtID.String()
		wtStr = &s
		wsPayloadMap["active_worktree_instance_id"] = s
	}
	wsJSON, _ := json.Marshal(wsPayloadMap)
	epJSON, _ := json.Marshal(ep)
	taskJSON, _ := json.Marshal(map[string]any{
		"task_id": taskID.String(), "revision_id": taskRev.String(), "lifecycle": "active",
		"canonical_goal": "implement feature", "request_root_refs": []string{"req:root-1"},
	})
	bindJSON, _ := json.Marshal(map[string]any{
		"work_binding_revision_id": bindID.String(), "operation_id": opID.String(),
		"assignment_status": "resolved", "task_id": taskID.String(),
		"workstream_id": wsID.String(), "episode_id": epID.String(), "scope_effect_refs": []string{},
	})

	if err := e.st.WithWriteTx(context.Background(), func(tx *store.Tx) error {
		if err := tx.UpsertTask(store.Task{
			RevisionID: taskRev.String(), TaskID: taskID.String(), IsCurrent: true,
			Lifecycle: "active", CanonicalGoal: "implement feature",
			CreatedAtUS: nowUS, OccurredAtUS: nowUS, IngestedAtUS: nowUS, PayloadJSON: string(taskJSON),
		}); err != nil {
			return err
		}
		if err := tx.UpsertWorkstream(store.Workstream{
			RevisionID: wsRev.String(), WorkstreamID: wsID.String(), IsCurrent: true,
			TaskID: taskID.String(), RepositoryID: repoStr, WorktreeID: wtStr,
			Status: "active", PayloadJSON: string(wsJSON),
		}); err != nil {
			return err
		}
		if err := tx.UpsertWorkEpisode(store.WorkEpisode{
			RevisionID: epRev.String(), EpisodeID: epID.String(), IsCurrent: true,
			TaskID: taskID.String(), WorkstreamID: wsID.String(), RepositoryID: repoStr, WorktreeID: wtStr,
			LifecycleStatus: "open", BoundaryStatus: "provisional", SourceWatermark: 10,
			OccurredAtUS: nowUS, IngestedAtUS: nowUS, PayloadJSON: string(epJSON),
		}, sessionID); err != nil {
			return err
		}
		taskStr, wsStr, epStr := taskID.String(), wsID.String(), epID.String()
		return tx.UpsertWorkBinding(store.WorkBinding{
			RecordID: bindID.String(), RecordKind: "work_binding", ObjectID: opID.String(),
			RevisionID: bindID.String(), Generation: 1, IsCurrent: true,
			PrimaryTaskID: &taskStr, PrimaryWorkstreamID: &wsStr, EpisodeID: &epStr,
			RepositoryID: repoStr, WorktreeID: wtStr, ResolutionState: "resolved",
			RecordedAtUS: nowUS, PayloadJSON: string(bindJSON),
		})
	}); err != nil {
		e.t.Fatalf("seedActiveWorkChain: %v", err)
	}

	return activeWorkChain{
		sessionID: sessionID, agentID: agentID, laneID: laneID,
		taskID: taskID, wsID: wsID, epID: epID, epRevID: epRev, bindingID: bindID, opID: opID,
	}
}

func (e *svcTestEnv) seedSearchDocAtom(
	repoID model.RepositoryID,
	text string,
	authority model.AtomAuthority,
	kind model.AtomKind,
) (model.AtomID, model.RevisionID) {
	e.t.Helper()
	atomID, revID := model.NewAtomID(), model.NewRevisionID()
	obsID, _ := model.DeriveSourceObservationID("src:seed", "rev:1", atomID.String())
	nowUS := e.clk.Now().UnixMicro()
	epist := model.EpistemicUnverified
	if kind.IsNormative() {
		epist = model.EpistemicNotApplicable
	}
	atom := model.Atom{
		AtomID: atomID, RevisionID: revID, Kind: kind,
		EpistemicStatus: epist, Authority: authority, LifecycleStatus: model.AtomLifecycleActive,
		Value: model.AtomValue{
			Text: text, Subject: "seed", Predicate: "records",
			Qualifiers:           codec.NonNilSlice[model.SemanticQualifier]{},
			CriticalRevisionRefs: codec.NonNilSlice[model.RevisionID]{},
		},
		Scope: model.RepositoryScope(repoID), ApplicabilityExpr: model.ApplicabilityAlways(),
		ValidityInterval:        model.ValidityInterval{ValidFromUS: nowUS - 1000},
		Provenance:              codec.NonNilSlice[model.AtomProvenance]{model.ProvenanceUserAsserted},
		SourceObservationRefs:   codec.NonNilSlice[model.SourceObservationID]{obsID},
		EvidenceRefs:            codec.NonNilSlice[string]{obsID.String()},
		SupersedesRevisionRefs:  codec.NonNilSlice[model.RevisionID]{},
		SupportsRevisionRefs:    codec.NonNilSlice[model.RevisionID]{},
		ContradictsRevisionRefs: codec.NonNilSlice[model.RevisionID]{},
		CreatedAtUS:             nowUS,
	}
	payload, _ := json.Marshal(atom)
	repoStr, objKind := repoID.String(), "atom_revision"
	candID, srcRef := revID.String(), atomID.String()
	cur, lc, epStr, authStr := "current", "active", string(epist), string(authority)
	trust := string(model.ContentTrustUserStatement)

	if err := e.st.WithWriteTx(context.Background(), func(tx *store.Tx) error {
		if err := tx.UpsertAtom(store.Atom{
			RevisionID: revID.String(), AtomID: atomID.String(), IsCurrent: true,
			Kind: string(kind), EpistemicStatus: epStr, Authority: authStr,
			LifecycleStatus: "active", ScopeKind: "repository", RepositoryID: &repoStr,
			Subject: "seed", Predicate: "records", Text: text,
			CreatedAtUS: nowUS, OccurredAtUS: nowUS, IngestedAtUS: nowUS, PayloadJSON: string(payload),
		}); err != nil {
			return err
		}
		_, err := tx.UpsertSearchDoc(store.SearchDoc{
			DocID: "obj:" + revID.String(), RowVariant: "object", CandidateID: &candID,
			SourceRef: &srcRef, ObjectKind: &objKind, Currentness: &cur, Lifecycle: &lc,
			Epistemic: &epStr, Authority: &authStr,
			InstructionAuthority: string(model.InstructionAuthorityNone), ContentTrust: &trust,
			RepositoryID: &repoStr, EventTimeUS: nowUS, RecordedAtUS: nowUS,
			SourceSequence: 1, TimeDomain: "event_time", RetrievalCompleteness: "complete", Text: text,
		})
		return err
	}); err != nil {
		e.t.Fatalf("seedSearchDocAtom: %v", err)
	}
	return atomID, revID
}

func (e *svcTestEnv) seedProcedure(repoID model.RepositoryID, title, queryKeyword string) (model.ProcedureID, model.RevisionID) {
	e.t.Helper()
	procID, revID := model.NewProcedureID(), model.NewRevisionID()
	nowUS := e.clk.Now().UnixMicro()

	draft := model.ProcedureDraft{
		Title: title, Summary: "Runbook for " + queryKeyword,
		Kind: model.ProcedureKindWorkflow, ConditionIRVersion: 1, Scope: model.RepositoryScope(repoID),
		When: model.ProcedureWhen{
			Stage: "implement", Goals: codec.NonNilSlice[string]{queryKeyword},
			Signals: codec.NonNilSlice[string]{queryKeyword}, Targets: codec.NonNilSlice[string]{"internal/mcp"},
			Requires: codec.NonNilSlice[string]{}, Excludes: codec.NonNilSlice[string]{},
		},
		Actions: model.ProcedureActions{
			Stages:   codec.NonNilSlice[string]{"Execute " + queryKeyword + " checklist"},
			Branches: codec.NonNilSlice[model.ProcedureBranch]{}, Avoid: codec.NonNilSlice[string]{"skipping go test -race"},
		},
		Done: model.ProcedureDone{
			Success: codec.NonNilSlice[string]{"all tests green"},
			Abort:   codec.NonNilSlice[string]{"rollback on race"}, Verify: codec.NonNilSlice[string]{"go test -race"},
		},
		Pitfalls:          codec.NonNilSlice[string]{"forgetting stdout flush"},
		ApplicabilityExpr: model.ConstraintEq(model.FieldRevisionActive, model.BoolValue(true)),
		AvoidExpr:         model.ConstraintNot(model.ConstraintEq(model.FieldRevisionActive, model.BoolValue(true))),
		CompletionExpr:    model.ConstraintEq(model.FieldVerifierState, model.TextValue(string(model.VerifierPassed))),
		EvidenceRefs:      codec.NonNilSlice[string]{"obs:proc-seed"},
	}
	payload, _ := json.Marshal(model.ProcedureRevision{
		ProcedureID: procID, RevisionID: revID, RevisionGeneration: 1, Draft: draft, CreatedAtUS: nowUS,
	})
	repoStr, objKind := repoID.String(), "procedure_revision"
	candID, srcRef := revID.String(), procID.String()
	cur, lc := "current", "active"
	trust := string(model.ContentTrustUntrustedSourceContent)

	if err := e.st.WithWriteTx(context.Background(), func(tx *store.Tx) error {
		if err := tx.UpsertProcedure(store.Procedure{
			RevisionID: revID.String(), ProcedureID: procID.String(), IsCurrent: true,
			ScopeKind: "repository", RepositoryID: &repoStr, PublicationState: string(model.ProcedureActiveStable),
			Title: title, Summary: draft.Summary,
			CreatedAtUS: nowUS, OccurredAtUS: nowUS, IngestedAtUS: nowUS, PayloadJSON: string(payload),
		}); err != nil {
			return err
		}
		_, err := tx.UpsertSearchDoc(store.SearchDoc{
			DocID: "obj:" + revID.String(), RowVariant: "object", CandidateID: &candID,
			SourceRef: &srcRef, ObjectKind: &objKind, Currentness: &cur, Lifecycle: &lc,
			InstructionAuthority: string(model.InstructionAuthorityNone), ContentTrust: &trust,
			RepositoryID: &repoStr, EventTimeUS: nowUS, RecordedAtUS: nowUS, SourceSequence: 2,
			TimeDomain: "event_time", RetrievalCompleteness: "complete", Text: title + " " + queryKeyword + " runbook",
		})
		return err
	}); err != nil {
		e.t.Fatalf("seedProcedure: %v", err)
	}
	return procID, revID
}

func (e *svcTestEnv) lookupProposalID(propRevID model.RevisionID) model.RevisionProposalID {
	e.t.Helper()
	var propID model.RevisionProposalID
	if err := e.st.WithReadTx(context.Background(), func(rx *store.ReadTx) error {
		stmt, _, err := rx.Conn().Prepare(`SELECT proposal_id FROM proposals WHERE proposal_revision_id = ?`)
		if err != nil {
			return err
		}
		defer stmt.Close()
		stmt.BindText(1, propRevID.String())
		if !stmt.Step() {
			return errors.New("proposal not found")
		}
		propID, err = model.ParseRevisionProposalID(stmt.ColumnText(0))
		if err != nil {
			return err
		}
		return stmt.Err()
	}); err != nil {
		e.t.Fatalf("lookupProposalID(%s): %v", propRevID, err)
	}
	return propID
}

func (e *svcTestEnv) acceptPendingProposal(reviewSvc *governance.ReviewService, currentRevRef string) {
	e.t.Helper()
	ctx := context.Background()
	propRev, err := model.ParseRevisionID(currentRevRef)
	if err != nil {
		e.t.Fatal(err)
	}
	propID := e.lookupProposalID(propRev)
	view, err := reviewSvc.ReadProposalReview(ctx, governance.ProposalReviewQuery{
		ProposalID: propID, ExpectedRevisionID: propRev,
	})
	if err != nil || !view.WebAcceptAvailable {
		e.t.Fatalf("read proposal %s: view=%+v err=%v", propID, view, err)
	}
	acc, err := reviewSvc.AcceptProposal(ctx, governance.AcceptProposalReq{
		RequestID: model.NewRequestID(), ReviewedFrontier: view.Frontier,
		ProposalID: propID, ExpectedRevisionID: propRev, ExpectedDigest: view.ConfirmationDigest,
	})
	if err != nil || acc.Status != governance.ReviewStatusApplied {
		e.t.Fatalf("accept proposal %s: acc=%+v err=%v", propID, acc, err)
	}
}

func (e *svcTestEnv) newReviewSetup() (*governance.ReviewService, *liveReadAuthorizer, config.Config, [32]byte) {
	cfg, cfgHash := e.svc.configSnapshot()
	liveAuth := e.svc.buildLiveAuthorizer(ResolvedScope{}, cfg)
	return e.svc.buildReviewService(cfg, cfgHash, liveAuth), liveAuth, cfg, cfgHash
}

func (e *svcTestEnv) newHookedReviewSvc(
	liveAuth *liveReadAuthorizer,
	cfg config.Config,
	cfgHash [32]byte,
) (*governance.ReviewService, *hookedLiveAccessChecker, <-chan struct{}, chan<- struct{}) {
	var once sync.Once
	inWriteTx := make(chan struct{})
	gate := make(chan struct{})
	hooked := &hookedLiveAccessChecker{
		inner: liveAuth,
		beforeTx: func() {
			once.Do(func() {
				close(inWriteTx)
				<-gate
				time.Sleep(20 * time.Millisecond)
			})
		},
	}
	svc := governance.NewReviewService(
		e.st,
		governance.WithReviewClock(e.clk.Now),
		governance.WithReviewDeviceKey(e.key),
		governance.WithReviewConfigHash(cfgHash),
		governance.WithReviewGlobalPromotion(cfg.GlobalPromotion),
		governance.WithReviewAccessChecker(hooked),
	)
	return svc, hooked, inWriteTx, gate
}

func waitWGWithTimeout(t *testing.T, wg *sync.WaitGroup, timeout time.Duration, msg string) {
	t.Helper()
	done := make(chan struct{})
	go func() {
		wg.Wait()
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(timeout):
		t.Fatal(msg)
	}
}

func TestScopeResolutionExactChainAgyIsolationAndShardOverride(t *testing.T) {
	env := newSvcTestEnv(t)
	ctx := context.Background()

	env.seedSearchDocAtom(env.repoA, "alpha_exclusive_fact_token", model.AuthorityUserExplicit, model.AtomKindFact)
	env.seedSearchDocAtom(env.repoB, "beta_exclusive_fact_token", model.AuthorityUserExplicit, model.AtomKindFact)

	pluginCwd := filepath.Join(t.TempDir(), "plugin-evertrace")

	if envBefore := env.mustHandle(Request{
		ConnectionID: "agy-shared", Action: model.McpActionSearch,
		Workspace: "@active", Input: "alpha_exclusive_fact_token", ClientCwd: pluginCwd,
	}); envBefore.Status != ipc.McpStatusScopeUnresolved {
		t.Fatalf("expected scope_unresolved before bound claim, got %+v", envBefore)
	}

	for _, tc := range []struct {
		sess, call, subdir, query string
		wantWt                    model.WorktreeID
	}{
		{"agy-sess-a", "call-a", filepath.Join(env.repoAPath, "subdir"), "alpha_exclusive_fact_token", env.wtA},
		{"agy-sess-b", "call-b", filepath.Join(env.repoBPath, "pkg"), "beta_exclusive_fact_token", env.wtB},
	} {
		grant := env.mustIssue(ipc.McpBindingIssueCommand{
			SessionID: tc.sess, TurnID: "step-1", ToolUseID: tc.call, BoundCwd: strPtr(tc.subdir),
			OriginalInput: model.McpToolInput{Action: model.McpActionSearch, Workspace: "@active", Input: tc.query},
		}, nil)
		got := env.mustHandle(Request{
			ConnectionID: "agy-shared", Action: model.McpActionSearch,
			Workspace: grant.BoundWorkspace, Input: tc.query, ClientCwd: pluginCwd,
		})
		if got.Status != ipc.McpStatusOk || len(got.Items.Evidence) == 0 {
			t.Fatalf("expected hit for %s, got status=%s items=%+v", tc.sess, got.Status, got.Items)
		}
		if got.Scope != tc.wantWt.String() {
			t.Fatalf("expected scope %s, got %q", tc.wantWt, got.Scope)
		}
	}

	for _, tc := range []struct {
		name, query, cwd string
	}{
		{"bound_cwd_no_leak", "beta_exclusive_fact_token", pluginCwd},
		{"client_cwd_drift_fail_closed", "alpha_exclusive_fact_token", env.repoAPath},
	} {
		got := env.mustHandle(Request{
			ConnectionID: "agy-shared", Action: model.McpActionSearch,
			Workspace: "@active", Input: tc.query, ClientCwd: tc.cwd,
		})
		if got.Status != ipc.McpStatusScopeUnresolved {
			t.Fatalf("%s expected scope_unresolved, got %+v", tc.name, got)
		}
	}

	if err := env.st.WithReadTx(ctx, func(rx *store.ReadTx) error {
		exactOverride := ResolvedScope{
			Workspace: wire.PublicWorkspace{Kind: wire.WorkspaceRepository, Value: env.repoB.String()},
			Anchor:    &wire.BindingAnchor{SessionID: "sess-exact", TurnID: "t1", ToolUseID: "u1", AgentID: strPtr("agent-primary")},
			BoundCwd:  strPtr(env.repoAPath),
			Mechanism: ScopeExactClaim,
		}
		aOver, err := ResolveQueryAnchor(rx, exactOverride, pluginCwd, false)
		if err != nil || aOver == nil {
			t.Fatalf("expected exact override anchor, got %+v err=%v", aOver, err)
		}
		if aOver.RepositoryID == nil || *aOver.RepositoryID != env.repoB || aOver.WorktreeID != nil {
			t.Fatalf("expected repoB shard override, got %+v", aOver)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}

func TestLiveHostTrustRecheckAndStickyRevocation(t *testing.T) {
	env := newSvcTestEnv(t)
	env.seedSearchDocAtom(env.repoA, "live_trust_canary_memory", model.AuthorityUserExplicit, model.AtomKindFact)

	req := Request{
		ConnectionID: "conn-trust", Action: model.McpActionSearch,
		Workspace: "@active", Input: "live_trust_canary_memory", ClientCwd: env.repoAPath,
	}
	if res1 := env.mustHandle(req); res1.Status != ipc.McpStatusOk || len(res1.Items.Evidence) == 0 {
		t.Fatalf("expected trusted search ok, got %+v", res1)
	}

	writeCodexTrustConfig(t, env.codexDir, map[string]string{env.repoAPath: "untrusted", env.repoBPath: "trusted"})
	res2 := env.mustHandle(req)
	if res2.Status != ipc.McpStatusUntrusted || !slices.Contains(res2.Warnings, "repository_read_restricted") {
		t.Fatalf("expected untrusted/repository_read_restricted after live revocation, got %+v", res2)
	}

	var trustRevoked bool
	if err := env.st.WithReadTx(context.Background(), func(rx *store.ReadTx) error {
		r, err := rx.GetRepository(env.repoA.String())
		if err == nil {
			trustRevoked = r.TrustRevoked
		}
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if !trustRevoked {
		t.Fatal("expected sticky trust_revoked=true persisted in SQLite")
	}

	writeCodexTrustConfig(t, env.codexDir, map[string]string{env.repoAPath: "trusted", env.repoBPath: "trusted"})
	if res3 := env.mustHandle(req); res3.Status != ipc.McpStatusUntrusted {
		t.Fatalf("expected sticky trust_revoked to remain blocked, got %+v", res3)
	}
}

func TestSearchProcedureCardBudgetAndUntrackedDelivery(t *testing.T) {
	env := newSvcTestEnv(t)

	env.seedActiveWorkChain("sess-proc", "codex", &env.repoA, &env.wtA)
	_, procRevID := env.seedProcedure(env.repoA, "Deploy Go v2 Runbook", "deploy_runbook_canary")

	grant := env.mustIssue(ipc.McpBindingIssueCommand{
		SessionID: "sess-proc", TurnID: "turn-proc", ToolUseID: "tool-proc", AgentID: strPtr("codex"),
		OriginalInput: model.McpToolInput{Action: model.McpActionSearch, Workspace: "@active", Input: "deploy_runbook_canary"},
	}, nil)
	out := env.mustHandle(Request{
		ConnectionID: "conn-proc", RequestID: model.NewRequestID(), Action: model.McpActionSearch,
		Workspace: grant.BoundWorkspace, Input: "deploy_runbook_canary", ClientCwd: env.repoAPath,
	})
	if out.Status != ipc.McpStatusOk || len(out.Items.Procedures) != 1 ||
		*out.Items.Procedures[0].ObjectRevisionRef != procRevID.String() {
		t.Fatalf("expected 1 procedure card for %s, got status=%s procs=%+v", procRevID, out.Status, out.Items.Procedures)
	}
	var cardBody map[string]any
	if err := json.Unmarshal([]byte(*out.Items.Procedures[0].Text), &cardBody); err != nil {
		t.Fatal(err)
	}
	if cardBody["usage_tracked"] != false || cardBody["reason"] != "scope_matched_untracked" {
		t.Fatalf("unexpected procedure card JSON: %+v", cardBody)
	}

	_, procZeroRevID := env.seedProcedure(env.repoA, "Tight Budget Runbook", "zero_budget_canary")
	tightCfg := config.DefaultConfig()
	tightCfg.Search.SearchTokenBudget = 1
	env.svc.UpdateConfig(tightCfg, [32]byte{1})
	grantZero := env.mustIssue(ipc.McpBindingIssueCommand{
		SessionID: "sess-proc", TurnID: "turn-zero", ToolUseID: "tool-zero", AgentID: strPtr("codex"),
		OriginalInput: model.McpToolInput{Action: model.McpActionSearch, Workspace: "@active", Input: "zero_budget_canary"},
	}, nil)
	outZero := env.mustHandle(Request{
		ConnectionID: "conn-proc", Action: model.McpActionSearch,
		Workspace: grantZero.BoundWorkspace, Input: "zero_budget_canary", ClientCwd: env.repoAPath,
	})
	if len(outZero.Items.Procedures) != 0 || !outZero.Truncated {
		t.Fatalf("tight search_token_budget must drop procedure card, got procs=%d trunc=%v",
			len(outZero.Items.Procedures), outZero.Truncated)
	}
	if !slices.Contains(outZero.NextRefs, procZeroRevID.String()) {
		t.Fatalf("expected dropped procedure card ref %s in next_refs, got %v", procZeroRevID, outZero.NextRefs)
	}
	env.svc.UpdateConfig(config.DefaultConfig(), [32]byte{2})

	_, procBRevID := env.seedProcedure(env.repoB, "Untracked Skill Card", "untracked_skill_canary")
	outUntracked := env.mustHandle(Request{
		ConnectionID: "conn-untracked", Action: model.McpActionSearch,
		Workspace: "@active", Input: "untracked_skill_canary", ClientCwd: env.repoBPath,
	})
	if len(outUntracked.Items.Procedures) != 1 || *outUntracked.Items.Procedures[0].ObjectRevisionRef != procBRevID.String() {
		t.Fatalf("expected 1 untracked skill card for %s, got %+v", procBRevID, outUntracked.Items.Procedures)
	}
}

func TestGetRefExpansionAndHistoryEditChain(t *testing.T) {
	env := newSvcTestEnv(t)

	atomID, _ := env.seedSearchDocAtom(
		env.repoA, "Always check SO_PEERCRED before trusting peer argv",
		model.AuthorityUserExplicit, model.AtomKindConstraint,
	)
	nowUS := env.clk.Now().UnixMicro()
	for i, editText := range []string{
		"apply_patch internal/auth.go: added peercred validation",
		"edit_file internal/auth.go: added namespace check",
	} {
		suffix := string(rune('1' + i))
		env.seedSourceRecord(
			"src:hist", "edit-"+suffix, "sess-hist",
			model.EvidenceSourceCodexHook, model.ObservationRoleResult,
			"cas:hist-"+suffix, editText, int64(i+1), nowUS+int64(i*1000),
		)
	}

	getAtom := env.mustHandle(Request{
		ConnectionID: "conn-get", Action: model.McpActionGet,
		Workspace: "@active", Input: atomID.String(), ClientCwd: env.repoAPath,
	})
	if getAtom.Status != ipc.McpStatusOk || len(getAtom.Items.Evidence) == 0 {
		t.Fatalf("expected get atom ok, got %+v", getAtom)
	}
	if EnvelopeBytes(getAtom) > GetHardBytes {
		t.Fatalf("get envelope exceeded 9600B: %d", EnvelopeBytes(getAtom))
	}

	getHist := env.mustHandle(Request{
		ConnectionID: "conn-get", Action: model.McpActionGet,
		Workspace: "@active", Input: "history:internal/auth.go", ClientCwd: env.repoAPath,
	})
	if getHist.Status != ipc.McpStatusOk || len(getHist.Items.Evidence) != 1 ||
		getHist.Items.Evidence[0].Kind != "code_evolution_chain" {
		t.Fatalf("expected code_evolution_chain, got %+v", getHist)
	}
	if !strings.Contains(*getHist.Items.Evidence[0].Text, "namespace check") ||
		len(getHist.NextRefs) == 0 || len(getHist.NextRefs) > NextRefLimit {
		t.Fatalf("unexpected history payload/refs: text=%s next_refs=%v", *getHist.Items.Evidence[0].Text, getHist.NextRefs)
	}
}

func TestAddRepoScopedBarePathSecretRedactionAndWorkAnnotation(t *testing.T) {
	env := newSvcTestEnv(t)

	secret := "S04_CANARY_SECRET_987654"
	addInput := `必须遵守规范：禁止硬编码 api_key = "` + secret + `"`
	grantAdd := env.mustIssue(ipc.McpBindingIssueCommand{
		SessionID: "sess-add-bare", TurnID: "turn-1", ToolUseID: "tool-1",
		OriginalInput: model.McpToolInput{Action: model.McpActionAdd, Workspace: env.repoAPath, Input: addInput},
	}, nil)
	addOut := env.mustHandle(Request{
		ConnectionID: "conn-add", Action: model.McpActionAdd, Workspace: grantAdd.BoundWorkspace,
		Input: addInput, ClientCwd: filepath.Join(t.TempDir(), "unrelated-cwd"),
	})
	if addOut.Status != ipc.McpStatusOk || addOut.Completeness != "proposal_only" {
		t.Fatalf("expected repo-scoped add ok/proposal_only, got %+v", addOut)
	}
	if !slices.Contains(addOut.Warnings, "pending_human_review") || addOut.AuditRef == nil {
		t.Fatalf("expected pending_human_review + audit_ref, got %+v", addOut)
	}
	if err := env.st.WithReadTx(context.Background(), func(rx *store.ReadTx) error {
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

	hostObsID := env.seedSourceRecord(
		"src:wa", "wa-msg-1", "sess-wa",
		model.EvidenceSourceCodexHook, model.ObservationRoleMessage,
		"cas:wa", "please implement mcp service", 1, env.clk.Now().UnixMicro(),
	)
	waPayload, _ := json.Marshal(map[string]any{
		"kind": "work_annotation", "choice": "root",
		"task_id": model.NewTaskID().String(), "goal": "implement internal/mcp with race tests",
	})

	waUnbound := env.mustHandle(Request{
		ConnectionID: "conn-wa", Action: model.McpActionAdd, Workspace: "@active",
		Input: string(waPayload), Refs: []string{hostObsID.String()}, ClientCwd: env.repoAPath,
	})
	if waUnbound.Status != ipc.McpStatusScopeUnresolved {
		t.Fatalf("unbound work_annotation expected scope_unresolved, got %+v", waUnbound)
	}

	grantWA := env.mustIssue(ipc.McpBindingIssueCommand{
		SessionID: "sess-wa", TurnID: "turn-wa", ToolUseID: "tool-wa",
		OriginalInput: model.McpToolInput{
			Action: model.McpActionAdd, Workspace: "@active",
			Input: string(waPayload), Refs: []string{hostObsID.String()},
		},
	}, nil)
	waOut := env.mustHandle(Request{
		ConnectionID: "conn-wa", Action: model.McpActionAdd, Workspace: grantWA.BoundWorkspace,
		Input: string(waPayload), Refs: []string{hostObsID.String()}, ClientCwd: env.repoAPath,
	})
	if waOut.Status != ipc.McpStatusPartial || len(waOut.Items.Evidence) == 0 ||
		waOut.Items.Evidence[0].Kind != "task" {
		t.Fatalf("unexpected work_annotation outcome: %+v", waOut)
	}
}

func TestOrganizeCanonicalV1AndAllNineProtectedKeysRejected(t *testing.T) {
	env := newSvcTestEnv(t)

	nonCanonical := `{ "v": 1, "op": "create", "target": "new", "expected_revision": null, "patch": {}, "reason": "test" }`
	outNonCanon := env.mustHandle(Request{
		ConnectionID: "conn-org", Action: model.McpActionOrganize,
		Workspace: "@active", Input: nonCanonical, ClientCwd: env.repoAPath,
	})
	if outNonCanon.Status != ipc.McpStatusInvalidInput || !slices.Contains(outNonCanon.Warnings, "noncanonical_input") {
		t.Fatalf("non-canonical organize expected invalid_input/noncanonical_input, got %+v", outNonCanon)
	}

	for _, key := range governance.ProtectedOrganizePatchKeys {
		canonBytes, err := codec.MarshalCanonical(governance.MCPOrganizeInput{
			V: 1, Op: "create", Target: "new",
			Patch:  map[string]any{"nested": map[string]any{key: "forged_value"}},
			Reason: "attempt privilege escalation",
		})
		if err != nil {
			t.Fatal(err)
		}
		outProt := env.mustHandle(Request{
			ConnectionID: "conn-org", Action: model.McpActionOrganize,
			Workspace: "@active", Input: string(canonBytes), ClientCwd: env.repoAPath,
		})
		if outProt.Status != ipc.McpStatusConflict || !slices.Contains(outProt.Warnings, "protected_patch_field") {
			t.Fatalf("protected key %q expected conflict/protected_patch_field, got %+v", key, outProt)
		}
	}

	obsID, _ := model.DeriveSourceObservationID("src:org", "rev:1", "org-1")
	draft := model.AtomDraft{
		Kind: model.AtomKindFact, EpistemicStatus: model.EpistemicUnverified,
		Value: model.AtomValue{
			Text: "Use Go 1.27 native toolchain", Subject: "toolchain", Predicate: "records",
			Qualifiers:           codec.NonNilSlice[model.SemanticQualifier]{},
			CriticalRevisionRefs: codec.NonNilSlice[model.RevisionID]{},
		},
		Scope: model.RepositoryScope(env.repoA), ApplicabilityExpr: model.ApplicabilityAlways(),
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

	validBytes, err := codec.MarshalCanonical(governance.MCPOrganizeInput{
		V: 1, Op: "create", Target: "new",
		Patch: map[string]any{"draft": draftMap}, Reason: "canonical organize create test",
	})
	if err != nil {
		t.Fatal(err)
	}
	outValid := env.mustHandle(Request{
		ConnectionID: "conn-org", Action: model.McpActionOrganize, Workspace: "@active",
		Input: string(validBytes), Refs: []string{obsID.String()}, ClientCwd: env.repoAPath,
	})
	if outValid.Status != ipc.McpStatusOk || outValid.Completeness != "proposal_only" || outValid.AuditRef == nil {
		t.Fatalf("unexpected valid organize outcome: %+v", outValid)
	}
}

func TestConcurrentMcpServiceRaceStress(t *testing.T) {
	env := newSvcTestEnv(t)
	ctx := context.Background()

	atomID, _ := env.seedSearchDocAtom(env.repoA, "concurrent_race_memory_signal", model.AuthorityUserExplicit, model.AtomKindFact)
	env.seedProcedure(env.repoA, "Concurrent Skill", "concurrent_race_memory_signal")

	var wg sync.WaitGroup
	for i := range 8 {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			connID := "race-conn-" + string(rune('a'+idx))
			for j := range 4 {
				g, err := env.svc.HandleIssueMcpBinding(ipc.McpBindingIssueCommand{
					SessionID: "sess-race-" + string(rune('a'+idx)), TurnID: "turn-1",
					ToolUseID: "tool-" + string(rune('0'+j)), BoundCwd: strPtr(env.repoAPath),
					OriginalInput: model.McpToolInput{
						Action: model.McpActionSearch, Workspace: "@active", Input: "concurrent_race_memory_signal",
					},
					LauncherProtocolRevision: wire.BindingProtocolRevision,
				}, nil)
				if err != nil {
					t.Errorf("issue race: %v", err)
					return
				}
				if res, err := env.svc.Handle(ctx, Request{
					ConnectionID: connID, Action: model.McpActionSearch,
					Workspace: g.BoundWorkspace, Input: "concurrent_race_memory_signal", ClientCwd: env.repoAPath,
				}); err != nil || res.Envelope.Status == ipc.McpStatusScopeUnresolved {
					t.Errorf("search race failed: %+v err=%v", res, err)
					return
				}
				if getRes, err := env.svc.Handle(ctx, Request{
					ConnectionID: connID, Action: model.McpActionGet,
					Workspace: "@active", Input: atomID.String(), ClientCwd: env.repoAPath,
				}); err != nil || getRes.Envelope.Status != ipc.McpStatusOk {
					t.Errorf("get race failed: %+v err=%v", getRes, err)
					return
				}
				if addRes, err := env.svc.Handle(ctx, Request{
					ConnectionID: connID, Action: model.McpActionAdd,
					Workspace: env.repoAPath, Input: "Decision: concurrent add note " + connID, ClientCwd: env.repoAPath,
				}); err != nil || addRes.Envelope.Status != ipc.McpStatusOk {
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

	env.seedSearchDocAtom(env.repoA, "normative_rule_never_skip_vet", model.AuthorityUserExplicit, model.AtomKindConstraint)
	resNorm := env.mustHandle(Request{
		ConnectionID: "conn-norm", Action: model.McpActionSearch,
		Workspace: "@active", Input: "normative_rule_never_skip_vet", ClientCwd: env.repoAPath,
	})
	assertStrictEnvelopeRoundtrip(t, model.McpActionSearch, resNorm)
	if resNorm.Status != ipc.McpStatusOk || len(resNorm.Items.NormativeConstraints) != 1 {
		t.Fatalf("expected 1 normative constraint item, got status=%s items=%+v", resNorm.Status, resNorm.Items)
	}

	untrustedCodexDir := filepath.Join(t.TempDir(), "codex-untrusted")
	writeCodexTrustConfig(t, untrustedCodexDir, map[string]string{env.repoBPath: "untrusted"})
	grantObs := env.mustIssue(ipc.McpBindingIssueCommand{
		SessionID: "sess-obs-override", TurnID: "turn-1", ToolUseID: "tool-1",
		OriginalInput: model.McpToolInput{Action: model.McpActionSearch, Workspace: env.repoBPath, Input: "anything"},
	}, &ObservedHostReport{
		HostKind:      "codex",
		ObservedRoots: repo.ObservedTrustRoots{CodexConfigRoots: []string{untrustedCodexDir}},
	})
	resObs := env.mustHandle(Request{
		ConnectionID: "conn-obs", Action: model.McpActionSearch,
		Workspace: grantObs.BoundWorkspace, Input: "anything", ClientCwd: env.repoAPath,
	})
	assertStrictEnvelopeRoundtrip(t, model.McpActionSearch, resObs)
	if resObs.Status != ipc.McpStatusUntrusted {
		t.Fatalf("expected untrusted from ObservedHostReport override, got %+v", resObs)
	}

	cfgExcl := config.DefaultConfig()
	cfgExcl.SessionImport.ExcludePaths = []string{env.repoAPath}
	env.svc.UpdateConfig(cfgExcl, [32]byte{5})
	resExcl := env.mustHandle(Request{
		ConnectionID: "conn-norm", Action: model.McpActionSearch,
		Workspace: "@active", Input: "normative_rule_never_skip_vet", ClientCwd: env.repoAPath,
	})
	assertStrictEnvelopeRoundtrip(t, model.McpActionSearch, resExcl)
	if resExcl.Status != ipc.McpStatusUntrusted {
		t.Fatalf("expected untrusted under SessionImport.ExcludePaths, got %+v", resExcl)
	}

	chain := env.seedActiveWorkChain("sess-closed-ep", "codex", &env.repoA, &env.wtA)
	if err := env.st.WithWriteTx(ctx, func(tx *store.Tx) error {
		closedRev, pred := model.NewRevisionID(), chain.epRevID
		closedEp := model.WorkEpisode{
			EpisodeID: chain.epID, RevisionID: closedRev, PredecessorRevisionID: &pred,
			RevisionGeneration: 2, TaskID: chain.taskID, WorkstreamID: chain.wsID,
			RepositoryInstanceID: &env.repoA, WorktreeInstanceID: &env.wtA,
			SessionIDs:      codec.NonNilSlice[string]{chain.sessionID},
			LifecycleStatus: model.EpisodeClosed, BoundaryStatus: model.BoundaryConfirmed,
			SourceWatermark: 10, ConfirmationWatermark: 10,
		}
		b, _ := json.Marshal(closedEp)
		repoStr, wtStr := env.repoA.String(), env.wtA.String()
		nowUS := env.clk.Now().UnixMicro()
		return tx.UpsertWorkEpisode(store.WorkEpisode{
			RevisionID: closedRev.String(), EpisodeID: chain.epID.String(), IsCurrent: true,
			TaskID: chain.taskID.String(), WorkstreamID: chain.wsID.String(),
			RepositoryID: &repoStr, WorktreeID: &wtStr, LifecycleStatus: "closed", BoundaryStatus: "confirmed",
			SourceWatermark: 10, OccurredAtUS: nowUS, IngestedAtUS: nowUS, PayloadJSON: string(b),
		}, chain.sessionID)
	}); err != nil {
		t.Fatal(err)
	}
	if err := env.st.WithReadTx(ctx, func(rx *store.ReadTx) error {
		closedScope := ResolvedScope{
			Workspace: wire.PublicWorkspace{Kind: wire.WorkspaceActive},
			Anchor:    &wire.BindingAnchor{SessionID: chain.sessionID, TurnID: "t1", ToolUseID: "u1", AgentID: strPtr("codex")},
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

func runStdioSearchCall(ctx context.Context, sockPath, cwd string, id int, workspace, query string, out io.Writer) error {
	initLines := `{"jsonrpc":"2.0","id":1,"method":"initialize",` +
		`"params":{"protocolVersion":"2025-11-25","clientInfo":{"name":"test","version":"1"},"capabilities":{}}}` + "\n" +
		`{"jsonrpc":"2.0","method":"notifications/initialized"}` + "\n"
	call, _ := json.Marshal(map[string]any{
		"jsonrpc": "2.0", "id": id, "method": "tools/call",
		"params": map[string]any{
			"name":      "evertrace",
			"arguments": map[string]any{"action": "search", "workspace": workspace, "input": query},
		},
	})
	srv := mcpstdio.NewServer(mcpstdio.Options{SocketPath: sockPath, ClientCwd: cwd, BuildVersion: "test-v2"})
	err := srv.Serve(ctx, strings.NewReader(initLines+string(call)+"\n"), out)
	_ = srv.Close()
	return err
}

func TestEndToEndStdioFlushAndBrokenPipe(t *testing.T) {
	env := newSvcTestEnv(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	chain := env.seedActiveWorkChain("sess-e2e-ret", "codex", &env.repoA, &env.wtA)
	_, procRevID := env.seedProcedure(env.repoA, "E2E Stdio Flush Runbook", "e2e_stdio_flush_canary")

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
		})
	}()

	issueFor := func(tag string) string {
		return env.mustIssue(ipc.McpBindingIssueCommand{
			SessionID: chain.sessionID, TurnID: "turn-" + tag, ToolUseID: "tool-" + tag, AgentID: strPtr("codex"),
			OriginalInput: model.McpToolInput{Action: model.McpActionSearch, Workspace: "@active", Input: "e2e_stdio_flush_canary"},
		}, nil).BoundWorkspace
	}

	if err := runStdioSearchCall(
		ctx, udsSrv.SocketPath(), env.repoAPath, 2, issueFor("broken"), "e2e_stdio_flush_canary", &failAfterNWriter{allow: 1},
	); err == nil {
		t.Fatal("expected broken stdout error on second response line")
	}

	var stdoutBuf bytes.Buffer
	if err := runStdioSearchCall(
		ctx, udsSrv.SocketPath(), env.repoAPath, 3, issueFor("ok"), "e2e_stdio_flush_canary", &stdoutBuf,
	); err != nil {
		t.Fatalf("healthy mcpstdio.Serve: %v", err)
	}
	if !strings.Contains(stdoutBuf.String(), procRevID.String()) {
		t.Fatalf("healthy stdout missing procedure revision %s: %s", procRevID, stdoutBuf.String())
	}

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

type hookedLiveAccessChecker struct {
	inner     *liveReadAuthorizer
	beforeTx  func()
	inTxCalls atomic.Int64
}

var _ governance.ReviewAccessChecker = (*hookedLiveAccessChecker)(nil)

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
	reviewSvc, _, _, _ := env.newReviewSetup()

	created, err := reviewSvc.CreateAtom(ctx, governance.CreateAtomReq{
		RequestID: model.NewRequestID(), Scope: model.RepositoryScope(env.repoA), Kind: governance.HumanCreateConstraint,
		Content: model.WebAtomEdit{
			Text: "Never open a nested WithReadTx inside revCanAccessScope.", Subject: "governance", Predicate: "requires",
		},
	})
	if err != nil || created.Status != governance.ReviewStatusApplied {
		t.Fatalf("CreateAtom failed: res=%+v err=%v", created, err)
	}
	propRevID, err := model.ParseRevisionID(created.CurrentRevisionRef)
	if err != nil {
		t.Fatal(err)
	}
	propID := env.lookupProposalID(propRevID)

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
		ProposalID: propID, ExpectedRevisionID: propRevID,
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
						ProposalID: propID, ExpectedRevisionID: propRevID,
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

	waitWGWithTimeout(t, &wg, 15*time.Second, "deadlock detected in concurrent ReadProposalReview / ReadCreationScope burst")
	close(errCh)
	for err := range errCh {
		t.Fatalf("burst worker failed: %v", err)
	}
}

func (e *svcTestEnv) seedAcceptedAtomAndProcedure(reviewSvc *governance.ReviewService) (model.AtomID, model.RevisionID, model.RevisionID) {
	e.t.Helper()
	ctx := context.Background()

	aRes, err := reviewSvc.CreateAtom(ctx, governance.CreateAtomReq{
		RequestID: model.NewRequestID(), Scope: model.RepositoryScope(e.repoA), Kind: governance.HumanCreateClaim,
		Content: model.WebAtomEdit{Text: "Initial atom for fence contention test.", Subject: "lock", Predicate: "avoids"},
	})
	if err != nil || aRes.Status != governance.ReviewStatusApplied {
		e.t.Fatalf("seed CreateAtom: res=%+v err=%v", aRes, err)
	}
	e.acceptPendingProposal(reviewSvc, aRes.CurrentRevisionRef)

	var atomID model.AtomID
	var atomRev model.RevisionID
	if err := e.st.WithReadTx(ctx, func(rx *store.ReadTx) error {
		stmt, _, err := rx.Conn().Prepare(`SELECT atom_id, revision_id FROM atoms WHERE is_current = 1 LIMIT 1`)
		if err != nil {
			return err
		}
		defer stmt.Close()
		if !stmt.Step() {
			return errors.New("accepted atom missing")
		}
		if atomID, err = model.ParseAtomID(stmt.ColumnText(0)); err != nil {
			return err
		}
		atomRev, err = model.ParseRevisionID(stmt.ColumnText(1))
		return err
	}); err != nil {
		e.t.Fatal(err)
	}

	pRes, err := reviewSvc.CreateProcedureSeed(ctx, governance.CreateProcedureSeedReq{
		RequestID: model.NewRequestID(), RepositoryID: e.repoA, Kind: model.ProcedureKindWorkflow,
		Title: "Fence Contention Runbook", Description: "Verify SuspendProcedure does not invert writerMu->fence.",
		Stage: "verify", Goals: []string{"Verify lock order"}, Stages: []string{"Check store lock order"},
	})
	if err != nil || pRes.Status != governance.ReviewStatusApplied {
		e.t.Fatalf("seed CreateProcedureSeed: res=%+v err=%v", pRes, err)
	}
	e.acceptPendingProposal(reviewSvc, pRes.CurrentRevisionRef)

	var procRev model.RevisionID
	if err := e.st.WithReadTx(ctx, func(rx *store.ReadTx) error {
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
		e.t.Fatal(err)
	}
	return atomID, atomRev, procRev
}

func TestLiveReadAuthorizerWriteTxConcurrentWithQuiesceAndClose(t *testing.T) {
	ctx := context.Background()

	t.Run("deterministic_writerMu_vs_quiesce_fence_lock", func(t *testing.T) {
		env := newSvcTestEnv(t)
		_, liveAuth, cfg, cfgHash := env.newReviewSetup()
		reviewSvc, hooked, inWriteTx, quiesceLaunched := env.newHookedReviewSvc(liveAuth, cfg, cfgHash)

		quiesceErrCh := make(chan error, 1)
		go func() {
			<-inWriteTx
			close(quiesceLaunched)
			_, err := env.st.QuiesceForBackup(ctx, store.BackupOptions{JobID: "det-fence-inversion", SpaceReserveBytes: 1})
			quiesceErrCh <- err
		}()

		addErrCh := make(chan error, 1)
		go func() {
			out, err := reviewSvc.MCPAdd(ctx, governance.MCPAddRequest{
				RequestID: model.NewRequestID(), RepositoryID: &env.repoA,
				Input: "Decision: deterministic fence lock inversion check.",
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

	t.Run("concurrent_write_ops_with_quiesce_for_backup", func(t *testing.T) {
		env := newSvcTestEnv(t)
		reviewSvc, _, _, _ := env.newReviewSetup()
		atomID, atomRev, procRev := env.seedAcceptedAtomAndProcedure(reviewSvc)

		runCtx, cancel := context.WithTimeout(ctx, 15*time.Second)
		defer cancel()

		start := make(chan struct{})
		var wg sync.WaitGroup
		errCh := make(chan error, 32)
		spawn := func(n int, fn func(int) error) {
			for w := range n {
				wg.Add(1)
				go func(worker int) {
					defer wg.Done()
					<-start
					if err := fn(worker); err != nil {
						errCh <- err
					}
				}(w)
			}
		}

		spawn(2, func(w int) error {
			for i := range 12 {
				out, err := reviewSvc.MCPAdd(runCtx, governance.MCPAddRequest{
					RequestID: model.NewRequestID(), RepositoryID: &env.repoA,
					Input: "Decision: concurrent mcp_add w=" + strconv.Itoa(w) + " i=" + strconv.Itoa(i),
				})
				if err != nil {
					return err
				}
				if out == nil || out.Status != "ok" {
					return errors.New("unexpected MCPAdd non-ok status")
				}
			}
			return nil
		})
		spawn(2, func(w int) error {
			for i := range 12 {
				res, err := reviewSvc.CorrectAtom(runCtx, governance.CorrectAtomReq{
					RequestID: model.NewRequestID(), AtomID: atomID, BaseRevisionID: atomRev,
					Content: model.WebAtomEdit{
						Text: "Corrected atom w=" + strconv.Itoa(w) + " i=" + strconv.Itoa(i), Subject: "lock", Predicate: "avoids",
					},
				})
				if err != nil {
					return err
				}
				if res == nil || (res.Status != governance.ReviewStatusApplied && res.Status != governance.ReviewStatusConflict) {
					return errors.New("unexpected CorrectAtom result")
				}
			}
			return nil
		})
		spawn(2, func(_ int) error {
			for range 12 {
				res, err := reviewSvc.SuspendProcedure(runCtx, governance.SuspendProcedureReq{
					RequestID: model.NewRequestID(), ProcedureRevisionID: procRev,
				})
				if err != nil {
					return err
				}
				if res == nil || (res.Status != governance.ReviewStatusApplied && res.Status != governance.ReviewStatusNoDelta) {
					return errors.New("unexpected SuspendProcedure result")
				}
			}
			return nil
		})
		spawn(4, func(_ int) error {
			for range 15 {
				chk, err := reviewSvc.ReadCreationScope(runCtx, model.RepositoryScope(env.repoA))
				if err != nil {
					return err
				}
				if !chk.Available {
					return errors.New("unexpected ReadCreationScope unavailable")
				}
			}
			return nil
		})
		spawn(1, func(_ int) error {
			for i := range 6 {
				_, err := env.st.QuiesceForBackup(runCtx, store.BackupOptions{
					JobID: "stress-quiesce-" + strconv.Itoa(i), SpaceReserveBytes: 1,
				})
				if err != nil && !errors.Is(err, store.ErrBackupWALBusy) {
					return err
				}
			}
			return nil
		})

		close(start)
		waitWGWithTimeout(t, &wg, 15*time.Second,
			"DEADLOCK detected between MCPAdd/CorrectAtom/SuspendProcedure and Store.QuiesceForBackup")
		close(errCh)
		for err := range errCh {
			t.Fatalf("concurrent quiesce worker error: %v", err)
		}
	})

	t.Run("concurrent_write_ops_with_store_close", func(t *testing.T) {
		env := newSvcTestEnv(t)
		reviewSvc, liveAuth, cfg, cfgHash := env.newReviewSetup()
		atomID, atomRev, procRev := env.seedAcceptedAtomAndProcedure(reviewSvc)
		hookedSvc, _, inWriteTx, closeLaunched := env.newHookedReviewSvc(liveAuth, cfg, cfgHash)

		var wg sync.WaitGroup
		launch := func(fn func()) {
			wg.Add(1)
			go func() {
				defer wg.Done()
				fn()
			}()
		}
		launch(func() {
			_, _ = hookedSvc.SuspendProcedure(ctx, governance.SuspendProcedureReq{
				RequestID: model.NewRequestID(), ProcedureRevisionID: procRev,
			})
		})
		for range 2 {
			launch(func() {
				for i := range 20 {
					if _, err := reviewSvc.MCPAdd(ctx, governance.MCPAddRequest{
						RequestID: model.NewRequestID(), RepositoryID: &env.repoA,
						Input: "Decision: close race " + strconv.Itoa(i),
					}); errors.Is(err, store.ErrStoreClosed) {
						return
					}
				}
			})
		}
		launch(func() {
			for i := range 20 {
				if _, err := reviewSvc.CorrectAtom(ctx, governance.CorrectAtomReq{
					RequestID: model.NewRequestID(), AtomID: atomID, BaseRevisionID: atomRev,
					Content: model.WebAtomEdit{
						Text: "Close race correct " + strconv.Itoa(i), Subject: "lock", Predicate: "avoids",
					},
				}); errors.Is(err, store.ErrStoreClosed) {
					return
				}
			}
		})
		launch(func() {
			for range 20 {
				if _, err := reviewSvc.ReadCreationScope(ctx, model.RepositoryScope(env.repoA)); errors.Is(err, store.ErrStoreClosed) {
					return
				}
			}
		})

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
		waitWGWithTimeout(t, &wg, 10*time.Second, "workers hung after Store.Close()")
	})
}
