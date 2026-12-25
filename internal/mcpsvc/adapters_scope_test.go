package mcpsvc

import (
	"context"
	"slices"
	"testing"

	"evertrace/internal/ipc"
	"evertrace/internal/model"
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
