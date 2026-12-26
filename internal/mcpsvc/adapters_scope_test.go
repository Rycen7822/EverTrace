package mcpsvc

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"evertrace/internal/codec"
	"evertrace/internal/forgetting"
	"evertrace/internal/ipc"
	"evertrace/internal/model"
	"evertrace/internal/procedure"
	"evertrace/internal/search"
	"evertrace/internal/store"
)

// TestLiveReadAuthorizerAndMcpGetCrossRepoIsolation verifies R2-BUG-041 (#924)
// across both liveReadAuthorizer.AuthorizeObject and McpActionService.Handle(Get).
func TestLiveReadAuthorizerAndMcpGetCrossRepoIsolation(t *testing.T) {
	env := newSvcTestEnv(t)
	ctx := context.Background()

	atomA := model.NewAtomID()
	revA := model.NewRevisionID()
	atomB := model.NewAtomID()
	revB := model.NewRevisionID()
	atomGlobal := model.NewAtomID()
	revGlobal := model.NewRevisionID()
	rA, rB := env.repoA.String(), env.repoB.String()

	if err := env.st.WithWriteTx(ctx, func(tx *store.Tx) error {
		for _, a := range []store.Atom{
			{
				RevisionID: revA.String(), AtomID: atomA.String(), IsCurrent: true,
				Kind: "fact", ScopeKind: "repository", RepositoryID: &rA,
				LifecycleStatus: "active", EpistemicStatus: "supported", Authority: "user_explicit",
				Subject: "a", Predicate: "val", Text: "REPO_A_PRIVATE",
				CreatedAtUS: 100, OccurredAtUS: 100, IngestedAtUS: 100, PayloadJSON: `{"text":"REPO_A_PRIVATE"}`,
			},
			{
				RevisionID: revB.String(), AtomID: atomB.String(), IsCurrent: true,
				Kind: "fact", ScopeKind: "repository", RepositoryID: &rB,
				LifecycleStatus: "active", EpistemicStatus: "supported", Authority: "user_explicit",
				Subject: "b", Predicate: "val", Text: "REPO_B_PRIVATE",
				CreatedAtUS: 100, OccurredAtUS: 100, IngestedAtUS: 100, PayloadJSON: `{"text":"REPO_B_PRIVATE"}`,
			},
			{
				RevisionID: revGlobal.String(), AtomID: atomGlobal.String(), IsCurrent: true,
				Kind: "fact", ScopeKind: "global",
				LifecycleStatus: "active", EpistemicStatus: "supported", Authority: "user_explicit",
				Subject: "g", Predicate: "val", Text: "GLOBAL_SHARED",
				CreatedAtUS: 100, OccurredAtUS: 100, IngestedAtUS: 100, PayloadJSON: `{"text":"GLOBAL_SHARED"}`,
			},
		} {
			if err := tx.UpsertAtom(a); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		t.Fatalf("seed atoms: %v", err)
	}

	// 1. Direct liveReadAuthorizer.AuthorizeObject checks.
	liveAuth := newLiveReadAuthorizer(env.st, env.svc.readAuthority, env.clk.Now)
	if err := env.st.WithReadTx(ctx, func(rx *store.ReadTx) error {
		allowSame, err := liveAuth.AuthorizeObject(ctx, rx, &env.repoA, "atom_revision", atomA.String(), revA.String(), &rA)
		if err != nil || !allowSame {
			t.Fatalf("same-repo AuthorizeObject must allow: ok=%v err=%v", allowSame, err)
		}
		allowCross, err := liveAuth.AuthorizeObject(ctx, rx, &env.repoA, "atom_revision", atomB.String(), revB.String(), &rB)
		if err != nil || allowCross {
			t.Fatalf("cross-repo AuthorizeObject must deny: ok=%v err=%v", allowCross, err)
		}
		allowGlobal, err := liveAuth.AuthorizeObject(ctx, rx, &env.repoA, "atom_revision", atomGlobal.String(), revGlobal.String(), nil)
		if err != nil || !allowGlobal {
			t.Fatalf("global AuthorizeObject on trusted repo must allow: ok=%v err=%v", allowGlobal, err)
		}
		return nil
	}); err != nil {
		t.Fatalf("WithReadTx: %v", err)
	}

	// 2. End-to-end McpActionService.Handle(Get) from repoA MUST deny repoB atom while allowing repoA & global.
	crossOut, err := env.svc.Handle(ctx, McpRequest{
		ConnectionID: "conn-get-iso",
		RequestID:    model.NewRequestID(),
		Action:       model.McpActionGet,
		Workspace:    env.repoA.String(),
		Input:        atomB.String(),
		ClientCwd:    env.repoAPath,
	})
	if err != nil {
		t.Fatalf("Handle(Get repoB from repoA): %v", err)
	}
	totalItems := func(items ipc.McpItems) int {
		return len(items.NormativeConstraints) + len(items.Procedures) + len(items.Evidence)
	}
	if crossOut.Envelope.Status != ipc.McpStatusNotFound ||
		totalItems(crossOut.Envelope.Items) != 0 ||
		!slices.Contains(crossOut.Envelope.Warnings, "source_read_restricted") {
		t.Fatalf("cross-repo MCP Get leaked repoB: %+v", crossOut.Envelope)
	}

	globOut, err := env.svc.Handle(ctx, McpRequest{
		ConnectionID: "conn-get-iso",
		RequestID:    model.NewRequestID(),
		Action:       model.McpActionGet,
		Workspace:    env.repoA.String(),
		Input:        atomGlobal.String(),
		ClientCwd:    env.repoAPath,
	})
	if err != nil {
		t.Fatalf("Handle(Get global from repoA): %v", err)
	}
	if globOut.Envelope.Status != ipc.McpStatusOk || totalItems(globOut.Envelope.Items) != 1 {
		t.Fatalf("global MCP Get on trusted repoA must succeed, got %+v", globOut.Envelope)
	}
}

// TestDigestBridgeFiltersDormantDeletedSuppressedAndCrossRepoProcedures verifies R2-BUG-049 (#960):
//   - Active same-repo procedure bridges cleanly via matched semantic_digest;
//   - Dormant (memory_vitality state='dormant'), tombstoned (object_deletions), suppressed
//     (suppression_hashes), and cross-repo (repoB) procedures NEVER leak through BridgeFromDigests
//     in normal non-fallback MCP search;
//   - Non-nil empty authRevs fails closed in procedureRouterAdapter.BridgeFromDigests.
func TestDigestBridgeFiltersDormantDeletedSuppressedAndCrossRepoProcedures(t *testing.T) {
	env := newSvcTestEnv(t)
	ctx := context.Background()
	nowUS := env.clk.Now().UnixMicro()

	fgEngine, err := forgetting.New(env.st, forgetting.WithClock(env.clk.Now))
	if err != nil {
		t.Fatalf("forgetting.New: %v", err)
	}
	procSvc := procedure.NewService(
		env.st,
		procedure.WithClock(func() int64 { return env.clk.Now().UnixMicro() }),
		procedure.WithIncludeProbationary(true),
	)
	mcpSvc, err := NewActionService(ServiceConfig{
		Store:         env.st,
		Bindings:      env.bindings,
		DeviceKey:     env.key,
		ReadAuthority: env.svc.readAuthority,
		Procedure:     procSvc,
		Vitality:      fgEngine,
		Clock:         env.clk.Now,
	})
	if err != nil {
		t.Fatalf("NewActionService: %v", err)
	}

	rA, wA := env.repoA.String(), env.wtA.String()
	rB, wB := env.repoB.String(), env.wtB.String()
	sdigID := "sdig:" + model.NewRevisionID().String()[4:]
	var obsDigest [32]byte
	obsDigest[0] = 0x55
	sharedObs := model.SourceObservationIDFromDigest(obsDigest).String()

	procActive := model.NewProcedureID()
	revActive := model.NewRevisionID()
	procDeleted := model.NewProcedureID()
	revDeleted := model.NewRevisionID()
	procSuppressed := model.NewProcedureID()
	revSuppressed := model.NewRevisionID()
	procCrossRepo := model.NewProcedureID()
	revCrossRepo := model.NewRevisionID()

	seedProc := func(
		tx *store.Tx,
		pid model.ProcedureID,
		rid model.RevisionID,
		scopeRepo model.RepositoryID,
		rPtr, wPtr *string,
		title string,
	) error {
		draft := model.ProcedureDraft{
			Scope:              model.RepositoryScope(scopeRepo),
			Title:              title,
			Summary:            "Runbook " + title,
			Kind:               model.ProcedureKindWorkflow,
			When:               model.ProcedureWhen{Stage: "implement"},
			ConditionIRVersion: 1,
			ApplicabilityExpr:  model.ConstraintEq(model.FieldRevisionActive, model.BoolValue(true)),
			AvoidExpr:          model.ConstraintEq(model.FieldRevisionActive, model.BoolValue(false)),
			CompletionExpr:     model.ConstraintEq(model.FieldRevisionActive, model.BoolValue(false)),
			Actions:            model.ProcedureActions{Stages: codec.NonNilSlice[string]{"step 1"}},
			Done: model.ProcedureDone{
				Success: codec.NonNilSlice[string]{"ok"},
				Abort:   codec.NonNilSlice[string]{"abort"},
				Verify:  codec.NonNilSlice[string]{"verify"},
			},
			EvidenceRefs: codec.NonNilSlice[string]{sdigID, sharedObs},
		}
		revObj := model.ProcedureRevision{
			ProcedureID:        pid,
			RevisionID:         rid,
			RevisionGeneration: 1,
			Draft:              draft,
			SourceWatermark:    1,
			CreatedAtUS:        nowUS,
		}
		b, err := json.Marshal(revObj)
		if err != nil {
			return err
		}
		return tx.UpsertProcedure(store.Procedure{
			RevisionID:       rid.String(),
			ProcedureID:      pid.String(),
			IsCurrent:        true,
			ScopeKind:        "repository",
			RepositoryID:     rPtr,
			WorktreeID:       wPtr,
			PublicationState: "active_stable",
			Title:            title,
			Summary:          draft.Summary,
			CreatedAtUS:      nowUS,
			OccurredAtUS:     nowUS,
			IngestedAtUS:     nowUS,
			PayloadJSON:      string(b),
		})
	}

	if err := env.st.WithWriteTx(ctx, func(tx *store.Tx) error {
		sdigObj := model.SemanticDigest{
			SemanticDigestID:   model.SemanticDigestID(sdigID),
			RepositoryID:       &env.repoA,
			CreatedAtUS:        nowUS,
			Status:             model.DigestStatusDeterministicOnly,
			SelectedDirectRefs: codec.NonNilSlice[string]{sharedObs},
		}
		sdigJSON, _ := json.Marshal(sdigObj)
		if err := tx.UpsertSemanticDigest(store.SemanticDigest{
			SemanticDigestID: sdigID, Status: "current", TriggerKind: "episode_closed",
			FromWatermark: 1, ToWatermark: 2, RepositoryID: &rA, WorktreeID: &wA,
			CreatedAtUS: nowUS, OccurredAtUS: nowUS, IngestedAtUS: nowUS,
			PayloadJSON: string(sdigJSON),
		}); err != nil {
			return err
		}
		sdKind, cur, life := "semantic_digest", "current", "active"
		ctObs, ccComp := string(model.ContentTrustObserved), string(model.CaptureCompletenessComplete)
		if _, err := tx.UpsertSearchDoc(store.SearchDoc{
			DocID: sdigID, RowVariant: "object", CandidateID: &sdigID, SourceRef: &sdigID,
			ObjectKind: &sdKind, Currentness: &cur, Lifecycle: &life,
			InstructionAuthority: "none", ContentTrust: &ctObs, CaptureCompleteness: &ccComp,
			RepositoryID: &rA, WorktreeID: &wA, EventTimeUS: nowUS, RecordedAtUS: nowUS,
			Text: "bridge_guard_unique_digest_token",
		}); err != nil {
			return err
		}

		if err := seedProc(tx, procActive, revActive, env.repoA, &rA, &wA, "ACTIVE_REPOA_PROC"); err != nil {
			return err
		}
		if err := seedProc(tx, procDeleted, revDeleted, env.repoA, &rA, &wA, "DELETED_REPOA_PROC"); err != nil {
			return err
		}
		if err := seedProc(tx, procSuppressed, revSuppressed, env.repoA, &rA, &wA, "SUPPRESSED_REPOA_PROC"); err != nil {
			return err
		}
		if err := seedProc(tx, procCrossRepo, revCrossRepo, env.repoB, &rB, &wB, "CROSS_REPOB_PROC"); err != nil {
			return err
		}

		// Tombstone procDeleted in object_deletions.
		delStmt, _, err := tx.Conn().Prepare(`
			INSERT INTO object_deletions (
				target_kind, target_id, phase, deletion_generation, purge_job_id,
				semantic_kind_hash, canonical_payload_hash, scope_identity_hash,
				source_derivation_guard_hash, exact_revision_ids_json,
				recorded_at_us, updated_seq, payload_json
			) VALUES ('procedure', ?, 'purged', 1, 'job:del-proc', 'h1', 'h2', 'h3', 'h4', '[]', ?, ?, '{}')
		`)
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

		// Suppress procSuppressed in suppression_hashes.
		supStmt, _, err := tx.Conn().Prepare(
			`INSERT INTO suppression_hashes (ref_hash, target_kind, target_id) VALUES (?, 'procedure', ?)`,
		)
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

	// 1. Active search bridges ONLY procActive (never deleted, suppressed, or cross-repo repoB!).
	outActive, err := mcpSvc.Handle(ctx, McpRequest{
		ConnectionID: "conn-bridge-guard",
		RequestID:    model.NewRequestID(),
		Action:       model.McpActionSearch,
		Workspace:    env.repoA.String(),
		Input:        "bridge_guard_unique_digest_token",
		ClientCwd:    env.repoAPath,
	})
	if err != nil {
		t.Fatalf("Handle active bridge search: %v", err)
	}
	if len(outActive.Envelope.Items.Procedures) != 1 ||
		outActive.Envelope.Items.Procedures[0].ObjectRef == nil ||
		*outActive.Envelope.Items.Procedures[0].ObjectRef != procActive.String() {
		t.Fatalf("expected only procActive bridged, got %+v", outActive.Envelope.Items.Procedures)
	}

	// 2. Mark procActive dormant in memory_vitality + sync forgetting.Engine -> MUST NOT bridge!
	if err := env.st.WithWriteTx(ctx, func(tx *store.Tx) error {
		reason := "idle_expired"
		return tx.UpsertMemoryVitality(store.MemoryVitality{
			ObjectKind:        "procedure",
			ObjectID:          procActive.String(),
			State:             "dormant",
			DormantAtUS:       &nowUS,
			DormantReason:     &reason,
			FadeMultiplierBPS: 2500,
			UpdatedAtUS:       nowUS,
		})
	}); err != nil {
		t.Fatalf("mark procActive dormant: %v", err)
	}
	if err := fgEngine.Sync(ctx); err != nil {
		t.Fatalf("fgEngine.Sync: %v", err)
	}

	outDormant, err := mcpSvc.Handle(ctx, McpRequest{
		ConnectionID: "conn-bridge-guard",
		RequestID:    model.NewRequestID(),
		Action:       model.McpActionSearch,
		Workspace:    env.repoA.String(),
		Input:        "bridge_guard_unique_digest_token",
		ClientCwd:    env.repoAPath,
	})
	if err != nil {
		t.Fatalf("Handle dormant bridge search: %v", err)
	}
	if len(outDormant.Envelope.Items.Procedures) != 0 {
		t.Fatalf("dormant/deleted/suppressed/cross-repo procedure leaked via bridge: %+v",
			outDormant.Envelope.Items.Procedures)
	}

	// 3. Direct procedureRouterAdapter.BridgeFromDigests checks:
	//    - non-nil empty authRevs fails closed;
	//    - non-nil non-empty authRevs uses the chunked fast path without re-calling AuthorizeObject;
	//    - nil authRevs still excludes dormant, deleted, suppressed, and cross-repo procedures.
	liveAuth := newLiveReadAuthorizer(env.st, env.svc.readAuthority, env.clk.Now)
	countingAuth := &countingBridgeAuthorizer{inner: liveAuth}
	adapter := &procedureRouterAdapter{
		store:               env.st,
		procSvc:             procSvc,
		auth:                countingAuth,
		includeProbationary: true,
		fallbackWorktreeID:  &env.wtA,
		clock:               env.clk.Now,
	}
	if err := env.st.WithReadTx(ctx, func(rx *store.ReadTx) error {
		refs := map[string]struct{}{sdigID: {}, sharedObs: {}}
		gotEmpty, err := adapter.BridgeFromDigests(ctx, rx, map[string]struct{}{}, refs, 4)
		if err != nil || len(gotEmpty) != 0 {
			t.Fatalf("empty authRevs must fail closed, got %v err=%v", gotEmpty, err)
		}
		gotFast, err := adapter.BridgeFromDigests(ctx, rx, map[string]struct{}{revActive.String(): {}}, refs, 4)
		if err != nil || len(gotFast) != 1 || gotFast[0] != revActive.String() {
			t.Fatalf("non-empty authRevs fast path = %v err=%v, want [%s]", gotFast, err, revActive)
		}
		if countingAuth.objCalls != 0 {
			t.Fatalf("non-empty authRevs must skip duplicate AuthorizeObject, got %d calls", countingAuth.objCalls)
		}
		gotNil, err := adapter.BridgeFromDigests(ctx, rx, nil, refs, 4)
		if err != nil || len(gotNil) != 0 {
			t.Fatalf("nil authRevs must still filter dormant/deleted/suppressed/cross-repo, got %v err=%v",
				gotNil, err)
		}
		return nil
	}); err != nil {
		t.Fatalf("WithReadTx direct adapter check: %v", err)
	}
}

type countingBridgeAuthorizer struct {
	inner    search.ReadAuthorizer
	objCalls int
}

func (c *countingBridgeAuthorizer) BlockedRepositories(
	ctx context.Context, r *store.ReadTx, repoIDs []model.RepositoryID,
) (map[model.RepositoryID]struct{}, error) {
	return c.inner.BlockedRepositories(ctx, r, repoIDs)
}

func (c *countingBridgeAuthorizer) AuthorizeCandidates(
	ctx context.Context, r *store.ReadTx, repoCtx *model.RepositoryID, candidates []search.SearchCandidate,
) ([]search.SearchCandidate, map[string]struct{}, error) {
	return c.inner.AuthorizeCandidates(ctx, r, repoCtx, candidates)
}

func (c *countingBridgeAuthorizer) AuthorizeObject(
	ctx context.Context, r *store.ReadTx, repoCtx *model.RepositoryID,
	objectKind, objectID, revisionID string, docRepoID *string,
) (bool, error) {
	c.objCalls++
	return c.inner.AuthorizeObject(ctx, r, repoCtx, objectKind, objectID, revisionID, docRepoID)
}

// TestLiveReadAuthorizerNullRepoTaskAndWorktreeClosure verifies R2-BUG-054 (#993)
// under liveReadAuthorizer (AuthorizeCandidates, AuthorizeObject, CanAccessScopeInTx,
// and search.Service with liveReadAuthorizer):
//   - task-scoped and worktree-only docs with search_docs.repository_id IS NULL are
//     blocked when any controlling repo across worktrees/workstreams/work_episodes/
//     work_attempts/work_bindings/tasks.payload_json.scope_memberships is disabled;
//   - cross-repo worktree/task docs belonging to trusted repoB are isolated from repoA.
func TestLiveReadAuthorizerNullRepoTaskAndWorktreeClosure(t *testing.T) {
	env := newSvcTestEnv(t)
	ctx := context.Background()
	nowUS := env.clk.Now().UnixMicro()

	repoDisabled := model.NewRepositoryID()
	wtDisabled := model.NewWorktreeID()
	disPath := filepath.Join(filepath.Dir(env.repoAPath), "repo-disabled")
	if err := os.MkdirAll(disPath, 0o700); err != nil {
		t.Fatalf("mkdir repo-disabled: %v", err)
	}

	taskPayload := model.NewTaskID()
	taskWorkstream := model.NewTaskID()
	taskEpisode := model.NewTaskID()
	taskAttempt := model.NewTaskID()
	taskBinding := model.NewTaskID()
	taskB := model.NewTaskID()

	rDis, wDis := repoDisabled.String(), wtDisabled.String()
	rB, wB, wA := env.repoB.String(), env.wtB.String(), env.wtA.String()
	tPay, tWs, tEp := taskPayload.String(), taskWorkstream.String(), taskEpisode.String()
	tAtt, tBnd, tB := taskAttempt.String(), taskBinding.String(), taskB.String()

	atomPay := model.NewAtomID()
	revPay := model.NewRevisionID()
	atomWtDis := model.NewAtomID()
	revWtDis := model.NewRevisionID()
	atomTaskB := model.NewAtomID()
	revTaskB := model.NewRevisionID()
	atomWtB := model.NewAtomID()
	revWtB := model.NewRevisionID()
	atomWtA := model.NewAtomID()
	revWtA := model.NewRevisionID()
	atomGlobal := model.NewAtomID()
	revGlobal := model.NewRevisionID()

	type docSpec struct {
		candID string
		srcRef string
		wtID   *string
		taskID *string
		text   string
	}
	specs := []docSpec{
		{revPay.String(), atomPay.String(), nil, &tPay, "live_nullrepo_canary SECRET_PAYLOAD"},
		{model.NewRevisionID().String(), model.NewAtomID().String(), nil, &tWs, "live_nullrepo_canary SECRET_WORKSTREAM"},
		{model.NewRevisionID().String(), model.NewAtomID().String(), nil, &tEp, "live_nullrepo_canary SECRET_EPISODE"},
		{model.NewRevisionID().String(), model.NewAtomID().String(), nil, &tAtt, "live_nullrepo_canary SECRET_ATTEMPT"},
		{model.NewRevisionID().String(), model.NewAtomID().String(), nil, &tBnd, "live_nullrepo_canary SECRET_BINDING"},
		{revWtDis.String(), atomWtDis.String(), &wDis, nil, "live_nullrepo_canary SECRET_WT_DISABLED"},
		{revTaskB.String(), atomTaskB.String(), nil, &tB, "live_nullrepo_canary REPOB_TASK_ONLY"},
		{revWtB.String(), atomWtB.String(), &wB, nil, "live_nullrepo_canary REPOB_WT_ONLY"},
		{revWtA.String(), atomWtA.String(), &wA, nil, "live_nullrepo_canary REPOA_WT_ONLY"},
		{revGlobal.String(), atomGlobal.String(), nil, nil, "live_nullrepo_canary GLOBAL_OK"},
	}

	if err := env.st.WithWriteTx(ctx, func(tx *store.Tx) error {
		if err := tx.UpsertRepository(store.Repository{
			RepositoryID: rDis, RepositoryRevision: 1,
			CommonDirDev: 1, CommonDirIno: 9999, CurrentPath: disPath,
			UserDisabled: true, TrustRevoked: false, RecordedAtUS: nowUS, PayloadJSON: `{}`,
		}); err != nil {
			return err
		}
		if err := tx.UpsertWorktree(store.Worktree{
			WorktreeID: wDis, WorktreeRevision: 1, IsCurrent: true,
			RepositoryID: rDis, Kind: "main", Lifecycle: "active",
			CurrentPath: &disPath, RecordedAtUS: nowUS, PayloadJSON: `{}`,
		}); err != nil {
			return err
		}
		if err := tx.UpsertTask(store.Task{
			TaskID: tPay, RevisionID: model.NewRevisionID().String(), IsCurrent: true,
			Lifecycle: "active", CanonicalGoal: "disabled payload task",
			OccurredAtUS: nowUS, IngestedAtUS: nowUS,
			PayloadJSON: `{"scope_memberships":[{"repository_instance_id":"` + rDis + `"}]}`,
		}); err != nil {
			return err
		}
		if err := tx.UpsertTask(store.Task{
			TaskID: tB, RevisionID: model.NewRevisionID().String(), IsCurrent: true,
			Lifecycle: "active", CanonicalGoal: "repoB task",
			OccurredAtUS: nowUS, IngestedAtUS: nowUS,
			PayloadJSON: `{"scope_memberships":[{"repository_instance_id":"` + rB + `"}]}`,
		}); err != nil {
			return err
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
		if err := tx.UpsertWorkAttempt(store.WorkAttempt{
			RevisionID: model.NewRevisionID().String(), AttemptID: model.NewAttemptID().String(),
			IsCurrent: true, TaskID: tAtt, WorkstreamID: model.NewWorkstreamID().String(),
			RepositoryID: &rDis, LifecycleStatus: "active", Actionable: true, PayloadJSON: `{}`,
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

		for _, a := range []store.Atom{
			{
				RevisionID: revPay.String(), AtomID: atomPay.String(), IsCurrent: true,
				Kind: "fact", ScopeKind: "task", TaskID: &tPay,
				LifecycleStatus: "active", EpistemicStatus: "supported", Authority: "user_explicit",
				Subject: "s", Predicate: "p", Text: "SECRET_PAYLOAD",
				CreatedAtUS: nowUS, OccurredAtUS: nowUS, IngestedAtUS: nowUS, PayloadJSON: `{"text":"SECRET_PAYLOAD"}`,
			},
			{
				RevisionID: revWtDis.String(), AtomID: atomWtDis.String(), IsCurrent: true,
				Kind: "fact", ScopeKind: "worktree", WorktreeID: &wDis,
				LifecycleStatus: "active", EpistemicStatus: "supported", Authority: "user_explicit",
				Subject: "s", Predicate: "p", Text: "SECRET_WT_DISABLED",
				CreatedAtUS: nowUS, OccurredAtUS: nowUS, IngestedAtUS: nowUS, PayloadJSON: `{"text":"SECRET_WT_DISABLED"}`,
			},
			{
				RevisionID: revTaskB.String(), AtomID: atomTaskB.String(), IsCurrent: true,
				Kind: "fact", ScopeKind: "task", TaskID: &tB,
				LifecycleStatus: "active", EpistemicStatus: "supported", Authority: "user_explicit",
				Subject: "s", Predicate: "p", Text: "REPOB_TASK_ONLY",
				CreatedAtUS: nowUS, OccurredAtUS: nowUS, IngestedAtUS: nowUS, PayloadJSON: `{"text":"REPOB_TASK_ONLY"}`,
			},
			{
				RevisionID: revWtB.String(), AtomID: atomWtB.String(), IsCurrent: true,
				Kind: "fact", ScopeKind: "worktree", WorktreeID: &wB,
				LifecycleStatus: "active", EpistemicStatus: "supported", Authority: "user_explicit",
				Subject: "s", Predicate: "p", Text: "REPOB_WT_ONLY",
				CreatedAtUS: nowUS, OccurredAtUS: nowUS, IngestedAtUS: nowUS, PayloadJSON: `{"text":"REPOB_WT_ONLY"}`,
			},
			{
				RevisionID: revWtA.String(), AtomID: atomWtA.String(), IsCurrent: true,
				Kind: "fact", ScopeKind: "worktree", WorktreeID: &wA,
				LifecycleStatus: "active", EpistemicStatus: "supported", Authority: "user_explicit",
				Subject: "s", Predicate: "p", Text: "REPOA_WT_ONLY",
				CreatedAtUS: nowUS, OccurredAtUS: nowUS, IngestedAtUS: nowUS, PayloadJSON: `{"text":"REPOA_WT_ONLY"}`,
			},
			{
				RevisionID: revGlobal.String(), AtomID: atomGlobal.String(), IsCurrent: true,
				Kind: "fact", ScopeKind: "global",
				LifecycleStatus: "active", EpistemicStatus: "supported", Authority: "user_explicit",
				Subject: "s", Predicate: "p", Text: "GLOBAL_OK",
				CreatedAtUS: nowUS, OccurredAtUS: nowUS, IngestedAtUS: nowUS, PayloadJSON: `{"text":"GLOBAL_OK"}`,
			},
		} {
			if err := tx.UpsertAtom(a); err != nil {
				return err
			}
		}

		kind, cur, life := "atom_revision", "current", "active"
		for _, sp := range specs {
			cID, sRef := sp.candID, sp.srcRef
			if _, err := tx.UpsertSearchDoc(store.SearchDoc{
				DocID: cID, RowVariant: "object", CandidateID: &cID, SourceRef: &sRef,
				ObjectKind: &kind, Currentness: &cur, Lifecycle: &life,
				InstructionAuthority: "none", WorktreeID: sp.wtID, TaskID: sp.taskID,
				EventTimeUS: nowUS, RecordedAtUS: nowUS, Text: sp.text,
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
				CandidateID: sp.candID,
				DocID:       sp.candID,
				SourceRef:   sp.srcRef,
				RowVariant:  search.CandidateObject,
				ObjectKind:  "atom_revision",
				Text:        sp.text,
			})
		}

		allowNil, blkNil, err := liveAuth.AuthorizeCandidates(ctx, rx, nil, cands)
		if err != nil {
			return err
		}
		for _, c := range allowNil {
			if strings.Contains(c.Text, "SECRET_") {
				t.Fatalf("liveReadAuthorizer.AuthorizeCandidates(nil) leaked disabled doc: %+v", c)
			}
		}
		if len(blkNil) != 6 || len(allowNil) != 4 {
			t.Fatalf("expected 6 blocked and 4 allowed under nil repoCtx, got blk=%d allow=%d",
				len(blkNil), len(allowNil))
		}

		allowA, blkA, err := liveAuth.AuthorizeCandidates(ctx, rx, &env.repoA, cands)
		if err != nil {
			return err
		}
		for _, c := range allowA {
			if strings.Contains(c.Text, "SECRET_") || strings.Contains(c.Text, "REPOB_") {
				t.Fatalf("liveReadAuthorizer.AuthorizeCandidates(repoA) leaked doc: %+v", c)
			}
		}
		if len(allowA) != 2 || len(blkA) != 8 {
			t.Fatalf("expected 2 allowed (wtA + global) and 8 blocked under repoA, got allow=%d blk=%d",
				len(allowA), len(blkA))
		}

		for _, tc := range []struct {
			name    string
			repoCtx *model.RepositoryID
			objID   string
			revID   string
		}{
			{"disabled_task_unbound", nil, atomPay.String(), revPay.String()},
			{"disabled_wt_unbound", nil, atomWtDis.String(), revWtDis.String()},
			{"repoB_task_from_repoA", &env.repoA, atomTaskB.String(), revTaskB.String()},
			{"repoB_wt_from_repoA", &env.repoA, atomWtB.String(), revWtB.String()},
		} {
			ok, aErr := liveAuth.AuthorizeObject(ctx, rx, tc.repoCtx, "atom_revision", tc.objID, tc.revID, nil)
			if aErr != nil || ok {
				t.Fatalf("liveReadAuthorizer.AuthorizeObject(%s) must deny: ok=%v err=%v", tc.name, ok, aErr)
			}
		}
		okWtA, err := liveAuth.AuthorizeObject(ctx, rx, &env.repoA, "atom_revision", atomWtA.String(), revWtA.String(), nil)
		if err != nil || !okWtA {
			t.Fatalf("liveReadAuthorizer.AuthorizeObject(wtA on repoA) must allow: ok=%v err=%v", okWtA, err)
		}
		okGlob, err := liveAuth.AuthorizeObject(ctx, rx, &env.repoA, "atom_revision", atomGlobal.String(), revGlobal.String(), nil)
		if err != nil || !okGlob {
			t.Fatalf("liveReadAuthorizer.AuthorizeObject(global on repoA) must allow: ok=%v err=%v", okGlob, err)
		}

		scopeDisOK, err := liveAuth.CanAccessScopeInTx(ctx, rx, model.TaskScope(taskPayload))
		if err != nil || scopeDisOK {
			t.Fatalf("CanAccessScopeInTx(disabled task) must deny: ok=%v err=%v", scopeDisOK, err)
		}
		scopeBOK, err := liveAuth.CanAccessScopeInTx(ctx, rx, model.TaskScope(taskB))
		if err != nil || !scopeBOK {
			t.Fatalf("CanAccessScopeInTx(trusted repoB task) must allow: ok=%v err=%v", scopeBOK, err)
		}
		return nil
	}); err != nil {
		t.Fatalf("WithReadTx live closure assertions: %v", err)
	}

	// End-to-end search.Service with liveReadAuthorizer rejects disabled task anchor fail-closed.
	searchSvc := &search.Service{Store: env.st, Authorizer: liveAuth}
	for _, tid := range []model.TaskID{taskPayload, taskWorkstream, taskEpisode, taskAttempt, taskBinding} {
		tidCopy := tid
		res, err := searchSvc.Search(ctx, search.SearchRequest{
			RequestID: model.NewRequestID().String(),
			Workspace: "@active",
			Anchor:    search.QueryAnchor{Strength: search.BindingExactClaim, TaskID: &tidCopy},
			Input:     "live_nullrepo_canary",
		})
		if err != nil {
			t.Fatalf("Search(%s) err: %v", tid, err)
		}
		if res.Status != search.StatusUntrusted || len(res.Items) != 0 ||
			!slices.Contains(res.Warnings, "repository_read_restricted") {
			t.Fatalf("expected StatusUntrusted/repository_read_restricted for %s, got %+v", tid, res)
		}
	}
}
