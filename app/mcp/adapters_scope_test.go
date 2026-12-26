package mcp

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"evertrace/core/codec"
	"evertrace/core/model"
	"evertrace/edge/ipc"
	"evertrace/memory/forgetting"
	"evertrace/memory/procedure"
	"evertrace/memory/search"
	"evertrace/storage/store"
)

func seedBasicAtom(
	tx *store.Tx, atomID model.AtomID, revID model.RevisionID, scopeKind string, repoID, wtID, taskID *string, text string, ts int64,
) error {
	return tx.UpsertAtom(store.Atom{
		RevisionID: revID.String(), AtomID: atomID.String(), IsCurrent: true,
		Kind: "fact", ScopeKind: scopeKind, RepositoryID: repoID, WorktreeID: wtID, TaskID: taskID,
		LifecycleStatus: "active", EpistemicStatus: "supported", Authority: "user_explicit",
		Subject: "s", Predicate: "p", Text: text,
		CreatedAtUS: ts, OccurredAtUS: ts, IngestedAtUS: ts, PayloadJSON: `{"text":` + `"` + text + `"}`,
	})
}

func TestLiveReadAuthorizerAndMcpGetCrossRepoIsolation(t *testing.T) {
	env := newSvcTestEnv(t)
	ctx := context.Background()

	atomA, revA := model.NewAtomID(), model.NewRevisionID()
	atomB, revB := model.NewAtomID(), model.NewRevisionID()
	atomGlobal, revGlobal := model.NewAtomID(), model.NewRevisionID()
	rA, rB := env.repoA.String(), env.repoB.String()

	if err := env.st.WithWriteTx(ctx, func(tx *store.Tx) error {
		for _, spec := range []struct {
			aid  model.AtomID
			rid  model.RevisionID
			sk   string
			repo *string
			text string
		}{
			{atomA, revA, "repository", &rA, "REPO_A_PRIVATE"},
			{atomB, revB, "repository", &rB, "REPO_B_PRIVATE"},
			{atomGlobal, revGlobal, "global", nil, "GLOBAL_SHARED"},
		} {
			if err := seedBasicAtom(tx, spec.aid, spec.rid, spec.sk, spec.repo, nil, nil, spec.text, 100); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		t.Fatalf("seed atoms: %v", err)
	}

	liveAuth := newLiveReadAuthorizer(env.st, env.svc.readAuthority, env.clk.Now)
	if err := env.st.WithReadTx(ctx, func(rx *store.ReadTx) error {
		for _, tc := range []struct {
			name string
			aid  model.AtomID
			rid  model.RevisionID
			repo *string
			want bool
		}{
			{"same_repo", atomA, revA, &rA, true},
			{"cross_repo", atomB, revB, &rB, false},
			{"global", atomGlobal, revGlobal, nil, true},
		} {
			ok, err := liveAuth.AuthorizeObject(ctx, rx, &env.repoA, "atom_revision", tc.aid.String(), tc.rid.String(), tc.repo)
			if err != nil || ok != tc.want {
				t.Fatalf("AuthorizeObject(%s) = (%v, %v), want %v", tc.name, ok, err, tc.want)
			}
		}
		return nil
	}); err != nil {
		t.Fatalf("WithReadTx: %v", err)
	}

	totalItems := func(items ipc.McpItems) int {
		return len(items.NormativeConstraints) + len(items.Procedures) + len(items.Evidence)
	}
	crossOut := env.mustHandle(Request{
		ConnectionID: "conn-get-iso", Action: model.McpActionGet, Workspace: env.repoA.String(), Input: atomB.String(), ClientCwd: env.repoAPath,
	})
	if crossOut.Status != ipc.McpStatusNotFound || totalItems(crossOut.Items) != 0 || !slices.Contains(crossOut.Warnings, "source_read_restricted") {
		t.Fatalf("cross-repo MCP Get leaked repoB: %+v", crossOut)
	}
	globOut := env.mustHandle(Request{
		ConnectionID: "conn-get-iso", Action: model.McpActionGet, Workspace: env.repoA.String(), Input: atomGlobal.String(), ClientCwd: env.repoAPath,
	})
	if globOut.Status != ipc.McpStatusOk || totalItems(globOut.Items) != 1 {
		t.Fatalf("global MCP Get on trusted repoA must succeed, got %+v", globOut)
	}
}

func TestDigestBridgeFiltersDormantDeletedSuppressedAndCrossRepoProcedures(t *testing.T) {
	env := newSvcTestEnv(t)
	ctx := context.Background()
	nowUS := env.clk.Now().UnixMicro()

	fgEngine, err := forgetting.New(env.st, forgetting.WithClock(env.clk.Now))
	if err != nil {
		t.Fatalf("forgetting.New: %v", err)
	}
	procSvc := procedure.NewService(env.st, procedure.WithIncludeProbationary(true))
	mcpSvc, err := NewService(ServiceConfig{
		Store: env.st, Bindings: env.bindings, DeviceKey: env.key, ReadAuthority: env.svc.readAuthority,
		Procedure: procSvc, Vitality: fgEngine, Clock: env.clk.Now,
	})
	if err != nil {
		t.Fatalf("NewService: %v", err)
	}

	rA, wA, rB, wB := env.repoA.String(), env.wtA.String(), env.repoB.String(), env.wtB.String()
	sdigID := "sdig:" + model.NewRevisionID().String()[4:]
	var obsDigest [32]byte
	obsDigest[0] = 0x55
	sharedObs := model.SourceObservationIDFromDigest(obsDigest).String()

	procActive, revActive := model.NewProcedureID(), model.NewRevisionID()
	procDeleted, revDeleted := model.NewProcedureID(), model.NewRevisionID()
	procSuppressed, revSuppressed := model.NewProcedureID(), model.NewRevisionID()
	procCrossRepo, revCrossRepo := model.NewProcedureID(), model.NewRevisionID()

	seedBridgeProc := func(
		tx *store.Tx, pid model.ProcedureID, rid model.RevisionID, scopeRepo model.RepositoryID, rPtr, wPtr *string, title string,
	) error {
		draft := model.ProcedureDraft{
			Scope: model.RepositoryScope(scopeRepo), Title: title, Summary: "Runbook " + title,
			Kind: model.ProcedureKindWorkflow, When: model.ProcedureWhen{Stage: "implement"}, ConditionIRVersion: 1,
			ApplicabilityExpr: model.ConstraintEq(model.FieldRevisionActive, model.BoolValue(true)),
			AvoidExpr:         model.ConstraintEq(model.FieldRevisionActive, model.BoolValue(false)),
			CompletionExpr:    model.ConstraintEq(model.FieldRevisionActive, model.BoolValue(false)),
			Actions:           model.ProcedureActions{Stages: codec.NonNilSlice[string]{"step 1"}},
			Done: model.ProcedureDone{
				Success: codec.NonNilSlice[string]{"ok"}, Abort: codec.NonNilSlice[string]{"abort"}, Verify: codec.NonNilSlice[string]{"verify"},
			},
			EvidenceRefs: codec.NonNilSlice[string]{sdigID, sharedObs},
		}
		b, err := json.Marshal(model.ProcedureRevision{
			ProcedureID: pid, RevisionID: rid, RevisionGeneration: 1, Draft: draft, SourceWatermark: 1, CreatedAtUS: nowUS,
		})
		if err != nil {
			return err
		}
		return tx.UpsertProcedure(store.Procedure{
			RevisionID: rid.String(), ProcedureID: pid.String(), IsCurrent: true,
			ScopeKind: "repository", RepositoryID: rPtr, WorktreeID: wPtr, PublicationState: "active_stable",
			Title: title, Summary: draft.Summary, CreatedAtUS: nowUS, OccurredAtUS: nowUS, IngestedAtUS: nowUS, PayloadJSON: string(b),
		})
	}

	if err := env.st.WithWriteTx(ctx, func(tx *store.Tx) error {
		sdigJSON, _ := json.Marshal(model.SemanticDigest{
			SemanticDigestID: model.SemanticDigestID(sdigID), RepositoryID: &env.repoA, CreatedAtUS: nowUS,
			Status: model.DigestStatusDeterministicOnly, SelectedDirectRefs: codec.NonNilSlice[string]{sharedObs},
		})
		if err := tx.UpsertSemanticDigest(store.SemanticDigest{
			SemanticDigestID: sdigID, Status: "current", TriggerKind: "episode_closed",
			FromWatermark: 1, ToWatermark: 2, RepositoryID: &rA, WorktreeID: &wA,
			CreatedAtUS: nowUS, OccurredAtUS: nowUS, IngestedAtUS: nowUS, PayloadJSON: string(sdigJSON),
		}); err != nil {
			return err
		}
		sdKind, cur, life := "semantic_digest", "current", "active"
		ctObs, ccComp := string(model.ContentTrustObserved), string(model.CaptureCompletenessComplete)
		if _, err := tx.UpsertSearchDoc(store.SearchDoc{
			DocID: sdigID, RowVariant: "object", CandidateID: &sdigID, SourceRef: &sdigID,
			ObjectKind: &sdKind, Currentness: &cur, Lifecycle: &life, InstructionAuthority: "none",
			ContentTrust: &ctObs, CaptureCompleteness: &ccComp, RepositoryID: &rA, WorktreeID: &wA,
			EventTimeUS: nowUS, RecordedAtUS: nowUS, Text: "bridge_guard_unique_digest_token",
		}); err != nil {
			return err
		}
		for _, p := range []struct {
			pid   model.ProcedureID
			rid   model.RevisionID
			repo  model.RepositoryID
			rPtr  *string
			wPtr  *string
			title string
		}{
			{procActive, revActive, env.repoA, &rA, &wA, "ACTIVE_REPOA_PROC"},
			{procDeleted, revDeleted, env.repoA, &rA, &wA, "DELETED_REPOA_PROC"},
			{procSuppressed, revSuppressed, env.repoA, &rA, &wA, "SUPPRESSED_REPOA_PROC"},
			{procCrossRepo, revCrossRepo, env.repoB, &rB, &wB, "CROSS_REPOB_PROC"},
		} {
			if err := seedBridgeProc(tx, p.pid, p.rid, p.repo, p.rPtr, p.wPtr, p.title); err != nil {
				return err
			}
		}
		delStmt, _, err := tx.Conn().Prepare(`
			INSERT INTO object_deletions (
				target_kind, target_id, phase, deletion_generation, purge_job_id,
				semantic_kind_hash, canonical_payload_hash, scope_identity_hash,
				source_derivation_guard_hash, exact_revision_ids_json,
				recorded_at_us, updated_seq, payload_json
			) VALUES ('procedure', ?, 'purged', 1, 'job:del-proc', 'h1', 'h2', 'h3', 'h4', '[]', ?, ?, '{}')`)
		if err != nil {
			return err
		}
		delStmt.BindText(1, procDeleted.String())
		delStmt.BindInt64(2, nowUS)
		delStmt.BindInt64(3, tx.Seq())
		eErr := delStmt.Exec()
		delStmt.Close()
		if eErr != nil {
			return eErr
		}
		supStmt, _, err := tx.Conn().Prepare(`INSERT INTO suppression_hashes (ref_hash, target_kind, target_id) VALUES (?, 'procedure', ?)`)
		if err != nil {
			return err
		}
		supStmt.BindText(1, "supp-hash-proc")
		supStmt.BindText(2, procSuppressed.String())
		sErr := supStmt.Exec()
		supStmt.Close()
		return sErr
	}); err != nil {
		t.Fatalf("seed bridge guard fixture: %v", err)
	}

	req := Request{
		ConnectionID: "conn-bridge-guard", RequestID: model.NewRequestID(), Action: model.McpActionSearch,
		Workspace: env.repoA.String(), Input: "bridge_guard_unique_digest_token", ClientCwd: env.repoAPath,
	}
	outActive, err := mcpSvc.Handle(ctx, req)
	if err != nil || len(outActive.Envelope.Items.Procedures) != 1 || *outActive.Envelope.Items.Procedures[0].ObjectRef != procActive.String() {
		t.Fatalf("expected only procActive bridged, got %+v err=%v", outActive, err)
	}

	if err := env.st.WithWriteTx(ctx, func(tx *store.Tx) error {
		reason := "idle_expired"
		return tx.UpsertMemoryVitality(store.MemoryVitality{
			ObjectKind: "procedure", ObjectID: procActive.String(), State: "dormant",
			DormantAtUS: &nowUS, DormantReason: &reason, FadeMultiplierBPS: 2500, UpdatedAtUS: nowUS,
		})
	}); err != nil {
		t.Fatalf("mark procActive dormant: %v", err)
	}
	req.RequestID = model.NewRequestID()
	if outDormant, err := mcpSvc.Handle(ctx, req); err != nil || len(outDormant.Envelope.Items.Procedures) != 0 {
		t.Fatalf("dormant/deleted/suppressed/cross-repo procedure leaked via bridge: %+v err=%v", outDormant, err)
	}

	adapter := &procedureRouterAdapter{procSvc: procSvc, fallbackWorktreeID: &env.wtA}
	if err := env.st.WithReadTx(ctx, func(rx *store.ReadTx) error {
		refs := map[string]struct{}{sdigID: {}, sharedObs: {}}
		if got, err := adapter.BridgeFromDigests(ctx, rx, map[string]struct{}{}, refs, 4); err != nil || len(got) != 0 {
			t.Fatalf("empty authRevs must fail closed, got %v err=%v", got, err)
		}
		gotFast, err := adapter.BridgeFromDigests(ctx, rx, map[string]struct{}{revActive.String(): {}}, refs, 4)
		if err != nil || len(gotFast) != 1 || gotFast[0] != revActive.String() {
			t.Fatalf("non-empty authRevs fast path = %v err=%v, want [%s]", gotFast, err, revActive)
		}
		if got, err := adapter.BridgeFromDigests(ctx, rx, nil, refs, 4); err != nil || len(got) != 0 {
			t.Fatalf("nil authRevs must fail closed, got %v err=%v", got, err)
		}
		return nil
	}); err != nil {
		t.Fatalf("WithReadTx direct adapter check: %v", err)
	}
}

func TestLiveReadAuthorizerNullRepoTaskAndWorktreeClosure(t *testing.T) {
	env := newSvcTestEnv(t)
	ctx := context.Background()
	nowUS := env.clk.Now().UnixMicro()

	repoDisabled, wtDisabled := model.NewRepositoryID(), model.NewWorktreeID()
	disPath := filepath.Join(filepath.Dir(env.repoAPath), "repo-disabled")
	if err := os.MkdirAll(disPath, 0o700); err != nil {
		t.Fatalf("mkdir repo-disabled: %v", err)
	}

	taskPayload, taskWorkstream := model.NewTaskID(), model.NewTaskID()
	taskEpisode, taskBinding, taskB := model.NewTaskID(), model.NewTaskID(), model.NewTaskID()
	rDis, wDis, rB, wB, wA := repoDisabled.String(), wtDisabled.String(), env.repoB.String(), env.wtB.String(), env.wtA.String()
	tPay, tWs, tEp, tBnd, tB := taskPayload.String(), taskWorkstream.String(), taskEpisode.String(), taskBinding.String(), taskB.String()

	atomPay, revPay := model.NewAtomID(), model.NewRevisionID()
	atomWtDis, revWtDis := model.NewAtomID(), model.NewRevisionID()
	atomTaskB, revTaskB := model.NewAtomID(), model.NewRevisionID()
	atomWtB, revWtB := model.NewAtomID(), model.NewRevisionID()
	atomWtA, revWtA := model.NewAtomID(), model.NewRevisionID()
	atomGlobal, revGlobal := model.NewAtomID(), model.NewRevisionID()

	type docSpec struct {
		candID, srcRef string
		wtID, taskID   *string
		text           string
	}
	specs := []docSpec{
		{revPay.String(), atomPay.String(), nil, &tPay, "live_nullrepo_canary SECRET_PAYLOAD"},
		{model.NewRevisionID().String(), model.NewAtomID().String(), nil, &tWs, "live_nullrepo_canary SECRET_WORKSTREAM"},
		{model.NewRevisionID().String(), model.NewAtomID().String(), nil, &tEp, "live_nullrepo_canary SECRET_EPISODE"},
		{model.NewRevisionID().String(), model.NewAtomID().String(), nil, &tBnd, "live_nullrepo_canary SECRET_BINDING"},
		{revWtDis.String(), atomWtDis.String(), &wDis, nil, "live_nullrepo_canary SECRET_WT_DISABLED"},
		{revTaskB.String(), atomTaskB.String(), nil, &tB, "live_nullrepo_canary REPOB_TASK_ONLY"},
		{revWtB.String(), atomWtB.String(), &wB, nil, "live_nullrepo_canary REPOB_WT_ONLY"},
		{revWtA.String(), atomWtA.String(), &wA, nil, "live_nullrepo_canary REPOA_WT_ONLY"},
		{revGlobal.String(), atomGlobal.String(), nil, nil, "live_nullrepo_canary GLOBAL_OK"},
	}

	if err := env.st.WithWriteTx(ctx, func(tx *store.Tx) error {
		if err := tx.UpsertRepository(store.Repository{
			RepositoryID: rDis, RepositoryRevision: 1, CommonDirDev: 1, CommonDirIno: 9999,
			CurrentPath: disPath, UserDisabled: true, RecordedAtUS: nowUS, PayloadJSON: `{}`,
		}); err != nil {
			return err
		}
		if err := tx.UpsertWorktree(store.Worktree{
			WorktreeID: wDis, WorktreeRevision: 1, IsCurrent: true, RepositoryID: rDis,
			Kind: "main", Lifecycle: "active", CurrentPath: &disPath, RecordedAtUS: nowUS, PayloadJSON: `{}`,
		}); err != nil {
			return err
		}
		for _, ts := range []struct{ id, goal, repo string }{{tPay, "disabled payload task", rDis}, {tB, "repoB task", rB}} {
			if err := tx.UpsertTask(store.Task{
				TaskID: ts.id, RevisionID: model.NewRevisionID().String(), IsCurrent: true, Lifecycle: "active",
				CanonicalGoal: ts.goal, OccurredAtUS: nowUS, IngestedAtUS: nowUS,
				PayloadJSON: `{"scope_memberships":[{"repository_instance_id":"` + ts.repo + `"}]}`,
			}); err != nil {
				return err
			}
		}
		if err := tx.UpsertWorkstream(store.Workstream{
			WorkstreamID: model.NewWorkstreamID().String(), RevisionID: model.NewRevisionID().String(),
			IsCurrent: true, TaskID: tWs, RepositoryID: &rDis, Status: "active", PayloadJSON: `{}`,
		}); err != nil {
			return err
		}
		if err := tx.UpsertWorkEpisode(store.WorkEpisode{
			RevisionID: model.NewRevisionID().String(), EpisodeID: model.NewWorkEpisodeID().String(),
			IsCurrent: true, TaskID: tEp, WorkstreamID: model.NewWorkstreamID().String(),
			RepositoryID: &rDis, LifecycleStatus: "open", BoundaryStatus: "stable",
			SourceWatermark: 1, Actionable: true, OccurredAtUS: nowUS, IngestedAtUS: nowUS, PayloadJSON: `{}`,
		}); err != nil {
			return err
		}
		if err := tx.UpsertWorkBinding(store.WorkBinding{
			RecordID: "wb:" + model.NewRevisionID().String()[4:], RecordKind: "work_binding",
			ObjectID: "wb:" + model.NewRevisionID().String()[4:], RevisionID: model.NewRevisionID().String(),
			Generation: 1, IsCurrent: true, PrimaryTaskID: &tBnd, WorktreeID: &wDis,
			ResolutionState: "resolved", RecordedAtUS: nowUS, PayloadJSON: `{}`,
		}); err != nil {
			return err
		}
		for _, a := range []struct {
			aid    model.AtomID
			rid    model.RevisionID
			sk     string
			wt, tk *string
			text   string
		}{
			{atomPay, revPay, "task", nil, &tPay, "SECRET_PAYLOAD"},
			{atomWtDis, revWtDis, "worktree", &wDis, nil, "SECRET_WT_DISABLED"},
			{atomTaskB, revTaskB, "task", nil, &tB, "REPOB_TASK_ONLY"},
			{atomWtB, revWtB, "worktree", &wB, nil, "REPOB_WT_ONLY"},
			{atomWtA, revWtA, "worktree", &wA, nil, "REPOA_WT_ONLY"},
			{atomGlobal, revGlobal, "global", nil, nil, "GLOBAL_OK"},
		} {
			if err := seedBasicAtom(tx, a.aid, a.rid, a.sk, nil, a.wt, a.tk, a.text, nowUS); err != nil {
				return err
			}
		}
		kind, cur, life := "atom_revision", "current", "active"
		for _, sp := range specs {
			cID, sRef := sp.candID, sp.srcRef
			if _, err := tx.UpsertSearchDoc(store.SearchDoc{
				DocID: cID, RowVariant: "object", CandidateID: &cID, SourceRef: &sRef, ObjectKind: &kind,
				Currentness: &cur, Lifecycle: &life, InstructionAuthority: "none",
				WorktreeID: sp.wtID, TaskID: sp.taskID, EventTimeUS: nowUS, RecordedAtUS: nowUS, Text: sp.text,
			}); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		t.Fatalf("seed live null-repo fixture: %v", err)
	}

	liveAuth := newLiveReadAuthorizer(env.st, env.svc.readAuthority, env.clk.Now)
	if err := env.st.WithReadTx(ctx, func(rx *store.ReadTx) error {
		cands := make([]search.SearchCandidate, 0, len(specs))
		for _, sp := range specs {
			cands = append(cands, search.SearchCandidate{
				CandidateID: sp.candID, DocID: sp.candID, SourceRef: sp.srcRef,
				RowVariant: search.CandidateObject, ObjectKind: "atom_revision", Text: sp.text,
			})
		}

		allowNil, blkNil, err := liveAuth.AuthorizeCandidates(ctx, rx, nil, cands)
		if err != nil || len(blkNil) != 5 || len(allowNil) != 4 {
			t.Fatalf("AuthorizeCandidates(nil) allow=%d blk=%d err=%v, want 4/5", len(allowNil), len(blkNil), err)
		}
		for _, c := range allowNil {
			if strings.Contains(c.Text, "SECRET_") {
				t.Fatalf("AuthorizeCandidates(nil) leaked disabled doc: %+v", c)
			}
		}

		allowA, blkA, err := liveAuth.AuthorizeCandidates(ctx, rx, &env.repoA, cands)
		if err != nil || len(allowA) != 2 || len(blkA) != 7 {
			t.Fatalf("AuthorizeCandidates(repoA) allow=%d blk=%d err=%v, want 2/7", len(allowA), len(blkA), err)
		}
		for _, c := range allowA {
			if strings.Contains(c.Text, "SECRET_") || strings.Contains(c.Text, "REPOB_") {
				t.Fatalf("AuthorizeCandidates(repoA) leaked doc: %+v", c)
			}
		}

		for _, tc := range []struct {
			name    string
			repoCtx *model.RepositoryID
			objID   string
			revID   string
			want    bool
		}{
			{"disabled_task_unbound", nil, atomPay.String(), revPay.String(), false},
			{"disabled_wt_unbound", nil, atomWtDis.String(), revWtDis.String(), false},
			{"repoB_task_from_repoA", &env.repoA, atomTaskB.String(), revTaskB.String(), false},
			{"repoB_wt_from_repoA", &env.repoA, atomWtB.String(), revWtB.String(), false},
			{"wtA_on_repoA", &env.repoA, atomWtA.String(), revWtA.String(), true},
			{"global_on_repoA", &env.repoA, atomGlobal.String(), revGlobal.String(), true},
		} {
			ok, aErr := liveAuth.AuthorizeObject(ctx, rx, tc.repoCtx, "atom_revision", tc.objID, tc.revID, nil)
			if aErr != nil || ok != tc.want {
				t.Fatalf("AuthorizeObject(%s) = (%v, %v), want %v", tc.name, ok, aErr, tc.want)
			}
		}
		if ok, err := liveAuth.CanAccessScopeInTx(ctx, rx, model.TaskScope(taskPayload)); err != nil || ok {
			t.Fatalf("CanAccessScopeInTx(disabled task) must deny: ok=%v err=%v", ok, err)
		}
		if ok, err := liveAuth.CanAccessScopeInTx(ctx, rx, model.TaskScope(taskB)); err != nil || !ok {
			t.Fatalf("CanAccessScopeInTx(trusted repoB task) must allow: ok=%v err=%v", ok, err)
		}
		return nil
	}); err != nil {
		t.Fatalf("WithReadTx live closure assertions: %v", err)
	}

	searchSvc := &search.Service{Store: env.st, Authorizer: liveAuth}
	for _, tid := range []model.TaskID{taskPayload, taskWorkstream, taskEpisode, taskBinding} {
		tidCopy := tid
		res, err := searchSvc.Search(ctx, search.SearchRequest{
			RequestID: model.NewRequestID().String(), Workspace: "@active",
			Anchor: search.QueryAnchor{Strength: search.BindingExactClaim, TaskID: &tidCopy}, Input: "live_nullrepo_canary",
		})
		if err != nil || res.Status != search.StatusUntrusted || len(res.Items) != 0 || !slices.Contains(res.Warnings, "repository_read_restricted") {
			t.Fatalf("expected StatusUntrusted/repository_read_restricted for %s, got %+v err=%v", tid, res, err)
		}
	}
}
