package mcpsvc

import (
	"context"
	"encoding/json"
	"slices"
	"testing"

	"evertrace/internal/codec"
	"evertrace/internal/forgetting"
	"evertrace/internal/ipc"
	"evertrace/internal/model"
	"evertrace/internal/procedure"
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
	//    - nil authRevs still excludes dormant, deleted, suppressed, and cross-repo procedures.
	liveAuth := newLiveReadAuthorizer(env.st, env.svc.readAuthority, env.clk.Now)
	adapter := &procedureRouterAdapter{
		store:               env.st,
		procSvc:             procSvc,
		auth:                liveAuth,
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
