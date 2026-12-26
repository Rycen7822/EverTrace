package governance

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"evertrace/internal/model"
	"evertrace/internal/repo"
	"evertrace/internal/store"
)

type opsStubSearchBackend struct {
	calls      int
	candidates []HumanSearchCandidate
}

func (b *opsStubSearchBackend) Search(_ context.Context, _ SearchBackendRequest) (*SearchBackendResult, error) {
	b.calls++
	out := make([]HumanSearchCandidate, len(b.candidates))
	copy(out, b.candidates)
	return &SearchBackendResult{
		Layer:        "A",
		Candidates:   out,
		Completeness: RetrievalComplete,
	}, nil
}

func TestSearchFacadePostAuthRerankIsolationAndSecretRedaction(t *testing.T) {
	env := newOpsTestEnv(t)
	ctx := context.Background()
	nowUS := env.nowUS()

	// Set up a Codex config dir that marks /workspace/untrusted as untrusted
	// and /workspace/trusted as trusted.
	codexDir := filepath.Join(t.TempDir(), ".codex")
	if err := os.MkdirAll(codexDir, 0o700); err != nil {
		t.Fatalf("mkdir codexDir: %v", err)
	}
	codexTOML := `
[projects."/workspace/trusted"]
trust_level = "trusted"

[projects."/workspace/untrusted"]
trust_level = "untrusted"
`
	if err := os.WriteFile(filepath.Join(codexDir, "config.toml"), []byte(codexTOML), 0o600); err != nil {
		t.Fatalf("write codex config: %v", err)
	}
	env.svc.SetReadAuthority(repo.NewCurrentConfigAuthority(codexDir, "", ""))

	repoTrusted := opsMustRepoID(t)
	repoDisabled := opsMustRepoID(t)
	repoRevoked := opsMustRepoID(t)
	repoUntrusted := opsMustRepoID(t)
	repoPurged := opsMustRepoID(t)

	repoTrustedStr := repoTrusted.String()
	repoDisabledStr := repoDisabled.String()
	repoRevokedStr := repoRevoked.String()
	repoUntrustedStr := repoUntrusted.String()
	repoPurgedStr := repoPurged.String()

	opsSeedRepo(t, env.store, repoTrusted, "/workspace/trusted", 1, false, false, nowUS)
	opsSeedRepo(t, env.store, repoDisabled, "/workspace/trusted", 1, true, false, nowUS)
	opsSeedRepo(t, env.store, repoRevoked, "/workspace/trusted", 1, false, true, nowUS)
	opsSeedRepo(t, env.store, repoUntrusted, "/workspace/untrusted", 1, false, false, nowUS)
	opsSeedRepo(t, env.store, repoPurged, "/workspace/trusted", 1, false, false, nowUS)

	// Purge repoPurged so it has a scope_purges tombstone.
	pPrev, err := env.svc.PurgePreview(ctx, repoPurged, 1)
	if err != nil {
		t.Fatalf("PurgePreview: %v", err)
	}
	if _, err := env.svc.PurgeRepository(ctx, PurgeRepositoryRequest{
		RepositoryID:               repoPurged,
		RepositoryConfirmation:     repoPurgedStr,
		ExpectedRepositoryRevision: 1,
		ExpectedDeletionGeneration: pPrev.Preview.DeletionGeneration,
		ExpectedFrontier:           pPrev.Frontier,
		RequestID:                  opsMustRequestID(t),
	}); err != nil {
		t.Fatalf("PurgeRepository: %v", err)
	}

	// Seed 2 authorized atoms (one with an api_key secret matching security.Protect's detector!).
	rawSecretVal := "SECRET1234567890ABCDEFGHIJKLMNOP"
	rawSecret := "api_key=" + rawSecretVal
	aAuth1 := opsSeedAtom(t, env.store, opsMustAtomID(t), opsMustRevisionID(t), "repository", &repoTrusted, "user_explicit", "auth-1", "authorized alpha "+rawSecret, "", nowUS)
	aAuth2 := opsSeedAtom(t, env.store, opsMustAtomID(t), opsMustRevisionID(t), "repository", &repoTrusted, "user_explicit", "auth-2", "authorized beta", "", nowUS)

	// Seed unauthorized atoms in disabled, trust_revoked, live-untrusted repos, plus a forgotten atom and suppressed observation.
	aDisabled := opsSeedAtom(t, env.store, opsMustAtomID(t), opsMustRevisionID(t), "repository", &repoDisabled, "user_explicit", "dis", "SECRET_DISABLED_CONTENT", "", nowUS)
	aRevoked := opsSeedAtom(t, env.store, opsMustAtomID(t), opsMustRevisionID(t), "repository", &repoRevoked, "user_explicit", "rev", "SECRET_REVOKED_CONTENT", "", nowUS)
	aUntrusted := opsSeedAtom(t, env.store, opsMustAtomID(t), opsMustRevisionID(t), "repository", &repoUntrusted, "user_explicit", "untrust", "SECRET_UNTRUSTED_CONTENT", "", nowUS)

	forgottenID := opsMustAtomID(t)
	aForgotten := opsSeedAtom(t, env.store, forgottenID, opsMustRevisionID(t), "repository", &repoTrusted, "user_explicit", "forg", "SECRET_FORGOTTEN_CONTENT", "", nowUS)
	fTarget := model.ObjectDeletionTarget{Kind: model.ProposalTargetAtom, AtomID: forgottenID}
	fPrev, err := env.svc.ForgetPreview(ctx, fTarget)
	if err != nil {
		t.Fatalf("ForgetPreview: %v", err)
	}
	if _, err := env.svc.ForgetObject(ctx, ForgetObjectRequest{
		Target:                     fTarget,
		ExpectedRevisionIDs:        fPrev.Preview.ExactRevisionIDs,
		ExpectedDeletionGeneration: fPrev.Preview.DeletionGeneration,
		ExpectedFrontier:           fPrev.Frontier,
		RequestID:                  opsMustRequestID(t),
	}); err != nil {
		t.Fatalf("ForgetObject: %v", err)
	}

	// Suppressed evidence surface.
	obsSupp := "obs:" + opsMustUUIDv7(t)
	if err := env.store.WithWriteTx(ctx, func(tx *store.Tx) error {
		if err := tx.UpsertSourceRecord(store.SourceRecord{
			SourceObservationID: obsSupp, SourceReceiptID: "rec:" + opsMustUUIDv7(t),
			SourceInstanceID: "si:s", SourceRevision: "r1", SourceRecordIdentity: "s1",
			SourceSessionRef: "s1", SourceKind: "codex_session", ObservationRole: "user",
			ArchiveMode: "external_indexed", SourceSequence: 1, CasRef: "blake3:aa",
			EventTimeUS: nowUS, RecordedAtUS: nowUS, RepositoryID: &repoTrustedStr,
			SuppressionRefHash: opsPtr("supp-hash-1"),
			ReceiptJSON:        `{}`, ObservationJSON: `{}`,
		}); err != nil {
			return err
		}
		return opsExecSQL(tx.Conn(), `INSERT INTO suppression_hashes (ref_hash, target_kind, target_id) VALUES ('supp-hash-1', 'atom', 'atom:dead')`)
	}); err != nil {
		t.Fatalf("seed suppressed source record: %v", err)
	}

	// Configure a stub backend returning ALL 8 candidates (2 authorized + 6 unauthorized/ghost).
	stubBackend := &opsStubSearchBackend{
		candidates: []HumanSearchCandidate{
			{CandidateID: aDisabled.RevisionID, RowVariant: SearchVariantObject, SourceRef: aDisabled.AtomID, ObjectKind: opsPtr("atom"), RepositoryID: &repoDisabledStr, Text: aDisabled.Text},
			{CandidateID: aAuth1.RevisionID, RowVariant: SearchVariantObject, SourceRef: aAuth1.AtomID, ObjectKind: opsPtr("atom"), RepositoryID: &repoTrustedStr, Text: aAuth1.Text},
			{CandidateID: aRevoked.RevisionID, RowVariant: SearchVariantObject, SourceRef: aRevoked.AtomID, ObjectKind: opsPtr("atom"), RepositoryID: &repoRevokedStr, Text: aRevoked.Text},
			{CandidateID: aUntrusted.RevisionID, RowVariant: SearchVariantObject, SourceRef: aUntrusted.AtomID, ObjectKind: opsPtr("atom"), RepositoryID: &repoUntrustedStr, Text: aUntrusted.Text},
			{CandidateID: aForgotten.RevisionID, RowVariant: SearchVariantObject, SourceRef: aForgotten.AtomID, ObjectKind: opsPtr("atom"), RepositoryID: &repoTrustedStr, Text: aForgotten.Text},
			{CandidateID: "ghost-rev-not-in-store", RowVariant: SearchVariantObject, SourceRef: "atom:ghost", ObjectKind: opsPtr("atom"), RepositoryID: &repoPurgedStr, Text: "GHOST_PURGED"},
			{CandidateID: obsSupp, RowVariant: SearchVariantEvidenceSurface, SourceRef: obsSupp, RepositoryID: &repoTrustedStr, SuppressionRefHash: opsPtr("supp-hash-1"), Text: "SUPPRESSED_SURFACE"},
			{CandidateID: aAuth2.RevisionID, RowVariant: SearchVariantObject, SourceRef: aAuth2.AtomID, ObjectKind: opsPtr("atom"), RepositoryID: &repoTrustedStr, Text: aAuth2.Text},
		},
	}
	env.svc.SetSearchBackend(stubBackend)

	// Spy RerankFunc asserts:
	// 1. ONLY the 2 authorized candidates ever reach RerankFunc.
	// 2. Raw secret in aAuth1.Text is ALREADY redacted before RerankFunc sees it!
	// 3. Reverses authorized order AND tries maliciously injecting aDisabled back in -> Search MUST drop injected ID!
	var rerankSeenIDs []string
	var rerankSeenTexts []string
	var rerankQuery string
	env.svc.SetRerankFunc(func(_ context.Context, query string, cands []HumanSearchCandidate) ([]HumanSearchCandidate, error) {
		rerankQuery = query
		for _, c := range cands {
			rerankSeenIDs = append(rerankSeenIDs, c.CandidateID)
			rerankSeenTexts = append(rerankSeenTexts, c.Text)
		}
		// Reverse order and attempt malicious injection of unauthorized candidate!
		return []HumanSearchCandidate{
			{CandidateID: aDisabled.RevisionID, Text: "INJECTED_UNAUTHORIZED"},
			cands[1], // aAuth2 first
			cands[0], // aAuth1 second
		}, nil
	})

	page, err := env.svc.Search(ctx, HumanSearchRequest{
		Text:      "authorized " + rawSecret,
		Selection: MemoryScopeSelection{Kind: ScopeSelectionAll},
		Limit:     10,
	})
	if err != nil {
		t.Fatalf("Search: %v", err)
	}

	// 1. Spy RerankFunc saw ONLY the 2 authorized candidates, zero unauthorized!
	if len(rerankSeenIDs) != 2 || rerankSeenIDs[0] != aAuth1.RevisionID || rerankSeenIDs[1] != aAuth2.RevisionID {
		t.Fatalf("POST-GATE ISOLATION VIOLATION: RerankFunc received %v, expected ONLY [%s, %s]", rerankSeenIDs, aAuth1.RevisionID, aAuth2.RevisionID)
	}
	// 2. Raw secret value was redacted in BOTH query and candidate text before RerankFunc!
	if strings.Contains(rerankQuery, rawSecretVal) {
		t.Fatalf("SECRET LEAK: raw secret reached RerankFunc query: %q", rerankQuery)
	}
	for _, txt := range rerankSeenTexts {
		if strings.Contains(txt, rawSecretVal) {
			t.Fatalf("SECRET LEAK: raw secret reached RerankFunc candidate text: %q", txt)
		}
	}
	// 3. Malicious injection dropped; reranker's valid order (aAuth2 then aAuth1) honored!
	if len(page.Result.Candidates) != 2 ||
		page.Result.Candidates[0].CandidateID != aAuth2.RevisionID ||
		page.Result.Candidates[1].CandidateID != aAuth1.RevisionID {
		t.Fatalf("unexpected final candidates: %+v", page.Result.Candidates)
	}
	// 4. Degraded reasons record both query_redacted and source_read_restricted + partial completeness.
	if page.Result.Completeness != RetrievalPartial {
		t.Fatalf("expected partial completeness, got %s", page.Result.Completeness)
	}
	reasons := strings.Join(page.Result.DegradedReasons, ",")
	if !strings.Contains(reasons, "source_read_restricted") || !strings.Contains(reasons, "query_redacted") {
		t.Fatalf("expected source_read_restricted and query_redacted, got %v", page.Result.DegradedReasons)
	}

	// 5. Sticky trust_revoked was durably persisted for repoUntrusted!
	if err := env.store.WithReadTx(ctx, func(rx *store.ReadTx) error {
		r, err := rx.GetRepository(repoUntrustedStr)
		if err != nil {
			return err
		}
		if !r.TrustRevoked {
			t.Fatal("expected sticky trust_revoked=true persisted for untrusted repo")
		}
		return nil
	}); err != nil {
		t.Fatalf("check sticky trust_revoked: %v", err)
	}

	// 6. Pre-retrieval repository scope gate blocks disabled repo WITHOUT invoking SearchBackend or RerankFunc!
	prevCalls := stubBackend.calls
	rerankCalled := false
	env.svc.SetRerankFunc(func(_ context.Context, _ string, c []HumanSearchCandidate) ([]HumanSearchCandidate, error) {
		rerankCalled = true
		return c, nil
	})
	blockedPage, err := env.svc.Search(ctx, HumanSearchRequest{
		Text: "anything",
		Selection: MemoryScopeSelection{
			Kind:         ScopeSelectionRepository,
			RepositoryID: &repoDisabled,
		},
		Limit: 10,
	})
	if err != nil {
		t.Fatalf("Search blocked repo scope: %v", err)
	}
	if stubBackend.calls != prevCalls {
		t.Fatal("SearchBackend MUST NOT be called when scoped repository is pre-retrieval blocked")
	}
	if rerankCalled {
		t.Fatal("RerankFunc MUST NOT be called when scoped repository is pre-retrieval blocked")
	}
	if len(blockedPage.Result.Candidates) != 0 || blockedPage.Result.Completeness != RetrievalUnknown ||
		!strings.Contains(strings.Join(blockedPage.Result.DegradedReasons, ","), "source_read_restricted") {
		t.Fatalf("unexpected pre-retrieval blocked result: %+v", blockedPage.Result)
	}
}

func TestSearchFacadeDefaultFTS5CJKRecordStatesAndFrontierCursor(t *testing.T) {
	env := newOpsTestEnv(t)
	ctx := context.Background()
	nowUS := env.nowUS()

	// Seed 3 global atoms matching "部署" (CJK) + "pipeline", with different authorities & Kleene applicability.
	appLinux := model.ApplicabilityConstraint(model.ConstraintEq(model.FieldToolchain, model.TextValue("go-linux")))
	payloadLinuxBytes, err := json.Marshal(map[string]any{"applicability_expr": appLinux})
	if err != nil {
		t.Fatalf("marshal appLinux: %v", err)
	}

	appMac := model.ApplicabilityConstraint(model.ConstraintEq(model.FieldToolchain, model.TextValue("swift-macos")))
	payloadMacBytes, err := json.Marshal(map[string]any{"applicability_expr": appMac})
	if err != nil {
		t.Fatalf("marshal appMac: %v", err)
	}

	payloadAlwaysBytes, err := json.Marshal(map[string]any{"applicability_expr": model.ApplicabilityAlways()})
	if err != nil {
		t.Fatalf("marshal appAlways: %v", err)
	}

	a1 := opsSeedAtom(t, env.store, opsMustAtomID(t), opsMustRevisionID(t), "global", nil, "user_explicit", "deploy-1", "部署 pipeline linux rule alpha", string(payloadLinuxBytes), nowUS)
	a2 := opsSeedAtom(t, env.store, opsMustAtomID(t), opsMustRevisionID(t), "global", nil, "agent_inferred", "deploy-2", "部署 pipeline macos rule beta", string(payloadMacBytes), nowUS+1000)
	a3 := opsSeedAtom(t, env.store, opsMustAtomID(t), opsMustRevisionID(t), "global", nil, "user_explicit", "deploy-3", "部署 pipeline general gamma", string(payloadAlwaysBytes), nowUS+2000)
	opsSeedSearchDocForAtom(t, env.store, a1)
	opsSeedSearchDocForAtom(t, env.store, a2)
	opsSeedSearchDocForAtom(t, env.store, a3)

	// Default built-in FTS5 backend with CJK query + pagination (limit=2 -> page 1 has 2 hits + 56-hex cursor, page 2 has 1 hit).
	p1, err := env.svc.Search(ctx, HumanSearchRequest{
		Text:      "部署 pipeline",
		Selection: MemoryScopeSelection{Kind: ScopeSelectionAll},
		Limit:     10,
		Paging:    &HumanSearchPaging{Limit: 2},
	})
	if err != nil {
		t.Fatalf("Search page1: %v", err)
	}
	if len(p1.HitWindow) != 2 || p1.HitPage == nil || p1.HitPage.NextCursor == nil {
		t.Fatalf("expected 2 hits + NextCursor, got hits=%d page=%+v", len(p1.HitWindow), p1.HitPage)
	}
	if len(*p1.HitPage.NextCursor) != 56 {
		t.Fatalf("expected 56-hex cursor, got len=%d (%q)", len(*p1.HitPage.NextCursor), *p1.HitPage.NextCursor)
	}

	p2, err := env.svc.Search(ctx, HumanSearchRequest{
		Text:      "部署 pipeline",
		Selection: MemoryScopeSelection{Kind: ScopeSelectionAll},
		Limit:     10,
		Paging:    &HumanSearchPaging{Limit: 2, After: p1.HitPage.NextCursor},
	})
	if err != nil {
		t.Fatalf("Search page2: %v", err)
	}
	if len(p2.HitWindow) != 1 || p2.HitPage.NextCursor != nil {
		t.Fatalf("expected 1 hit + nil NextCursor on page2, got hits=%d next=%v", len(p2.HitWindow), p2.HitPage.NextCursor)
	}

	// Tampered cursor syntax -> invalid_input.
	badCursor := "zzzz"
	_, err = env.svc.Search(ctx, HumanSearchRequest{
		Text:      "部署 pipeline",
		Selection: MemoryScopeSelection{Kind: ScopeSelectionAll},
		Limit:     10,
		Paging:    &HumanSearchPaging{Limit: 2, After: &badCursor},
	})
	opsAssertDomainErr(t, err, model.ErrorInvalidInput)

	// Record-state filtering: authority=user_explicit + Kleene applicability toolchain=go-linux -> excludes a2 (agent_inferred & swift-macos).
	authExplicit := model.AuthorityUserExplicit
	filtered, err := env.svc.Search(ctx, HumanSearchRequest{
		Text:      "部署 pipeline",
		Selection: MemoryScopeSelection{Kind: ScopeSelectionAll},
		Facets: HumanSearchFacets{
			RecordStates: &SearchRecordStates{
				Authority: &authExplicit,
				ApplicabilityContext: &ApplicabilityContextInput{
					Current: model.ConstraintState{
						Bindings: []model.ConstraintBinding{
							{Field: model.FieldToolchain, Value: model.TextValue("go-linux")},
						},
					},
				},
			},
		},
		Limit: 10,
	})
	if err != nil {
		t.Fatalf("Search filtered: %v", err)
	}
	if len(filtered.Result.Candidates) != 2 {
		t.Fatalf("expected 2 matching user_explicit go-linux/always atoms, got %d", len(filtered.Result.Candidates))
	}
	for _, c := range filtered.Result.Candidates {
		if c.CandidateID == a2.RevisionID {
			t.Fatal("excluded swift-macos/agent_inferred atom leaked past RecordStates filter")
		}
	}

	// Advance frontier by writing a new atom -> old cursor MUST report search_cursor_conflict!
	opsSeedAtom(t, env.store, opsMustAtomID(t), opsMustRevisionID(t), "global", nil, "user_explicit", "bump", "bump frontier", "", nowUS+3000)
	conflictPage, err := env.svc.Search(ctx, HumanSearchRequest{
		Text:      "部署 pipeline",
		Selection: MemoryScopeSelection{Kind: ScopeSelectionAll},
		Limit:     10,
		Paging:    &HumanSearchPaging{Limit: 2, After: p1.HitPage.NextCursor},
	})
	if err != nil {
		t.Fatalf("Search cursor conflict: %v", err)
	}
	if _, conflict := conflictPage.CursorConflictFrontier(); !conflict {
		t.Fatalf("expected search_cursor_conflict after frontier advance, got %+v", conflictPage.Result)
	}
}

func TestSearchFacadeTemporalValidationAndPostBackendEnforcement(t *testing.T) {
	env := newOpsTestEnv(t)
	ctx := context.Background()
	tOld := int64(1_700_000_000_000_000)
	tNew := int64(1_750_000_000_000_000)

	aOld := opsSeedAtom(t, env.store, opsMustAtomID(t), opsMustRevisionID(t), "global", nil, "user_explicit", "old", "temporal_guard old", "", tOld)
	aNew := opsSeedAtom(t, env.store, opsMustAtomID(t), opsMustRevisionID(t), "global", nil, "user_explicit", "new", "temporal_guard new", "", tNew)
	opsSeedSearchDocForAtom(t, env.store, aOld)
	opsSeedSearchDocForAtom(t, env.store, aNew)

	// Invalid temporal combinations rejected with ErrorInvalidInput.
	neg := int64(-1)
	s200 := int64(200)
	e100 := int64(100)
	for _, badFacets := range []HumanSearchFacets{
		{TemporalMode: "after", TemporalQualifiers: []SearchTemporalQualifier{{Kind: "event_time_after", AtUS: &neg}}},
		{TemporalMode: "interval", TemporalQualifiers: []SearchTemporalQualifier{{Kind: "event_time_interval", StartUS: &s200, EndUS: &e100}}},
		{TemporalMode: "sequence", TemporalQualifiers: []SearchTemporalQualifier{{Kind: "source_sequence_at_most", SourceRef: "bad-obs"}}},
		{StatementRole: "not_a_role"},
	} {
		_, err := env.svc.Search(ctx, HumanSearchRequest{
			Text:      "temporal_guard",
			Selection: MemoryScopeSelection{Kind: ScopeSelectionAll},
			Facets:    badFacets,
			Limit:     10,
		})
		opsAssertDomainErr(t, err, model.ErrorInvalidInput)
	}

	// Even if a custom SearchBackend ignores TemporalQualifiers and returns both candidates,
	// OpsService.Search MUST still enforce event_time_after without setting source_read_restricted.
	env.svc.SetSearchBackend(&opsStubSearchBackend{
		candidates: []HumanSearchCandidate{
			{CandidateID: aOld.RevisionID, RowVariant: SearchVariantObject, SourceRef: aOld.AtomID, ObjectKind: opsPtr("atom"), Text: aOld.Text},
			{CandidateID: aNew.RevisionID, RowVariant: SearchVariantObject, SourceRef: aNew.AtomID, ObjectKind: opsPtr("atom"), Text: aNew.Text},
		},
	})
	cut := tOld + 1
	page, err := env.svc.Search(ctx, HumanSearchRequest{
		Text:      "temporal_guard",
		Selection: MemoryScopeSelection{Kind: ScopeSelectionAll},
		Facets: HumanSearchFacets{
			TemporalMode: "after",
			TemporalQualifiers: []SearchTemporalQualifier{
				{Kind: "event_time_after", AtUS: &cut},
			},
		},
		Limit: 10,
	})
	if err != nil {
		t.Fatalf("Search with event_time_after: %v", err)
	}
	if len(page.Result.Candidates) != 1 || page.Result.Candidates[0].CandidateID != aNew.RevisionID {
		t.Fatalf("expected ONLY aNew (%s), got %+v", aNew.RevisionID, page.Result.Candidates)
	}
	if page.Result.Completeness != RetrievalComplete || len(page.Result.DegradedReasons) != 0 {
		t.Fatalf("temporal filtering must not mark source_read_restricted: comp=%s reasons=%v",
			page.Result.Completeness, page.Result.DegradedReasons)
	}
}

func TestSearchFacadeBlocksEvidenceSurfaceTaskAndWorktreeBlockedRepos(t *testing.T) {
	env := newOpsTestEnv(t)
	ctx := context.Background()
	nowUS := env.nowUS()

	repoOK := opsMustRepoID(t)
	repoDisabled := opsMustRepoID(t)
	repoRevoked := opsMustRepoID(t)
	repoPurged := opsMustRepoID(t)
	repoOKStr := repoOK.String()
	repoDisStr := repoDisabled.String()
	repoRevStr := repoRevoked.String()
	repoPurStr := repoPurged.String()

	opsSeedRepo(t, env.store, repoOK, "/workspace/ev-ok", 1, false, false, nowUS)
	opsSeedRepo(t, env.store, repoDisabled, "/workspace/ev-disabled", 1, true, false, nowUS)
	opsSeedRepo(t, env.store, repoRevoked, "/workspace/ev-revoked", 1, false, true, nowUS)
	opsSeedRepo(t, env.store, repoPurged, "/workspace/ev-purged", 1, false, false, nowUS)

	pPrev, err := env.svc.PurgePreview(ctx, repoPurged, 1)
	if err != nil {
		t.Fatalf("PurgePreview: %v", err)
	}
	if _, err := env.svc.PurgeRepository(ctx, PurgeRepositoryRequest{
		RepositoryID:               repoPurged,
		RepositoryConfirmation:     repoPurStr,
		ExpectedRepositoryRevision: 1,
		ExpectedDeletionGeneration: pPrev.Preview.DeletionGeneration,
		ExpectedFrontier:           pPrev.Frontier,
		RequestID:                  opsMustRequestID(t),
	}); err != nil {
		t.Fatalf("PurgeRepository: %v", err)
	}

	taskOK := "task:" + opsMustUUIDv7(t)
	taskDis := "task:" + opsMustUUIDv7(t)
	taskRev := "task:" + opsMustUUIDv7(t)
	taskPur := "task:" + opsMustUUIDv7(t)
	wtDis := "wt:" + opsMustUUIDv7(t)

	obsOK := "obs:" + strings.Repeat("a", 64)
	obsDisWS := "obs:" + strings.Repeat("b", 64)
	obsRevEp := "obs:" + strings.Repeat("c", 64)
	obsPurWS := "obs:" + strings.Repeat("d", 64)
	obsDisWT := "obs:" + strings.Repeat("e", 64)

	if err := env.store.WithWriteTx(ctx, func(tx *store.Tx) error {
		// Workstream bindings: taskOK -> repoOK, taskDis -> repoDisabled, taskPur -> repoPurged.
		for _, ws := range []struct {
			taskID string
			repoID string
		}{
			{taskOK, repoOKStr},
			{taskDis, repoDisStr},
			{taskPur, repoPurStr},
		} {
			r := ws.repoID
			if err := tx.UpsertWorkstream(store.Workstream{
				RevisionID: opsMustUUIDv7(t), WorkstreamID: "ws:" + opsMustUUIDv7(t),
				IsCurrent: true, TaskID: ws.taskID, RepositoryID: &r,
				Status: "active", PayloadJSON: `{}`,
			}); err != nil {
				return err
			}
		}
		// WorkEpisode binding: taskRev -> repoRevoked.
		if err := tx.UpsertWorkEpisode(store.WorkEpisode{
			RevisionID: opsMustUUIDv7(t), EpisodeID: "ep:" + opsMustUUIDv7(t),
			IsCurrent: true, TaskID: taskRev, WorkstreamID: "ws:" + opsMustUUIDv7(t),
			RepositoryID: &repoRevStr, LifecycleStatus: "closed", BoundaryStatus: "confirmed",
			SourceWatermark: 1, SemanticWatermark: 1, OccurredAtUS: nowUS, PayloadJSON: `{}`,
		}, "sess-rev"); err != nil {
			return err
		}
		// Worktree belonging to repoDisabled (even when evidence_surface also carries repoOK).
		if err := tx.UpsertWorktree(store.Worktree{
			WorktreeID: wtDis, WorktreeRevision: 1, IsCurrent: true,
			RepositoryID: repoDisStr, Kind: "linked", Lifecycle: "active",
			RecordedAtUS: nowUS, PayloadJSON: `{}`,
		}); err != nil {
			return err
		}

		seedSurf := func(obs string, seq int64, repoID, wtID, taskID *string, text string) error {
			txt := text
			if err := tx.UpsertSourceRecord(store.SourceRecord{
				SourceObservationID: obs, SourceReceiptID: "src:" + strings.TrimPrefix(obs, "obs:"),
				SourceInstanceID: "si:ev", SourceRevision: "r1", SourceRecordIdentity: obs,
				SourceSessionRef: "sess-ev", SourceKind: "codex_session", ObservationRole: "user",
				ArchiveMode: "exact", SourceSequence: seq, CasRef: "blake3:" + strings.Repeat("1", 64),
				EventTimeUS: nowUS + seq, RecordedAtUS: nowUS + seq, SurfaceText: &txt,
				RepositoryID: repoID, WorktreeID: wtID, TaskID: taskID,
				ReceiptJSON: `{}`, ObservationJSON: `{}`,
			}); err != nil {
				return err
			}
			cand := obs
			srcKind := "evidence_surface"
			role := "user"
			_, err := tx.UpsertSearchDoc(store.SearchDoc{
				DocID: "surf:" + obs, RowVariant: "evidence_surface",
				CandidateID: &cand, SourceRef: &cand, SourceKind: &srcKind,
				SourceRole: &role, InstructionAuthority: string(model.InstructionAuthorityNone),
				RepositoryID: repoID, WorktreeID: wtID, TaskID: taskID,
				EventTimeUS: nowUS + seq, RecordedAtUS: nowUS + seq, SourceSequence: seq,
				TimeDomain: "event_time", RetrievalCompleteness: "complete", Text: text,
			})
			return err
		}

		if err := seedSurf(obsOK, 1, nil, nil, &taskOK, "surface_closure_token allowed_task_surface"); err != nil {
			return err
		}
		if err := seedSurf(obsDisWS, 2, nil, nil, &taskDis, "surface_closure_token disabled_task_surface"); err != nil {
			return err
		}
		if err := seedSurf(obsRevEp, 3, nil, nil, &taskRev, "surface_closure_token revoked_task_surface"); err != nil {
			return err
		}
		if err := seedSurf(obsPurWS, 4, nil, nil, &taskPur, "surface_closure_token purged_task_surface"); err != nil {
			return err
		}
		return seedSurf(obsDisWT, 5, &repoOKStr, &wtDis, nil, "surface_closure_token disabled_wt_surface")
	}); err != nil {
		t.Fatalf("seed evidence_surface closure fixtures: %v", err)
	}

	var rerankSaw []string
	env.svc.SetRerankFunc(func(_ context.Context, _ string, cands []HumanSearchCandidate) ([]HumanSearchCandidate, error) {
		for _, c := range cands {
			rerankSaw = append(rerankSaw, c.CandidateID)
		}
		return cands, nil
	})

	page, err := env.svc.Search(ctx, HumanSearchRequest{
		Text:      "surface_closure_token",
		Selection: MemoryScopeSelection{Kind: ScopeSelectionAll},
		Limit:     10,
	})
	if err != nil {
		t.Fatalf("Search: %v", err)
	}
	if len(page.Result.Candidates) != 1 || page.Result.Candidates[0].CandidateID != obsOK {
		t.Fatalf("expected ONLY obsOK (%s), got %+v", obsOK, page.Result.Candidates)
	}
	if len(rerankSaw) != 1 || rerankSaw[0] != obsOK {
		t.Fatalf("RerankFunc MUST only see authorized obsOK, got %v", rerankSaw)
	}
	if page.Result.Completeness != RetrievalPartial ||
		!strings.Contains(strings.Join(page.Result.DegradedReasons, ","), "source_read_restricted") {
		t.Fatalf("expected partial + source_read_restricted, got comp=%s reasons=%v",
			page.Result.Completeness, page.Result.DegradedReasons)
	}
}

func TestSearchFacadeBlocksWorktreeOnlyTaskClosure(t *testing.T) {
	env := newOpsTestEnv(t)
	ctx := context.Background()
	nowUS := env.nowUS()

	repoOK := opsMustRepoID(t)
	repoDis := opsMustRepoID(t)
	repoRev := opsMustRepoID(t)
	repoPur := opsMustRepoID(t)
	opsSeedRepo(t, env.store, repoOK, "/workspace/wt-ok", 1, false, false, nowUS)
	opsSeedRepo(t, env.store, repoDis, "/workspace/wt-dis", 1, true, false, nowUS)
	opsSeedRepo(t, env.store, repoRev, "/workspace/wt-rev", 1, false, true, nowUS)
	opsSeedRepo(t, env.store, repoPur, "/workspace/wt-pur", 1, false, false, nowUS)

	wtOK := opsMustWorktreeID(t)
	wtDis := opsMustWorktreeID(t)
	wtRev := opsMustWorktreeID(t)
	wtPur := opsMustWorktreeID(t)
	opsSeedWorktree(t, env.store, wtOK, repoOK, "active", "/workspace/wt-ok", 1, nowUS)
	opsSeedWorktree(t, env.store, wtDis, repoDis, "active", "/workspace/wt-dis", 1, nowUS)
	opsSeedWorktree(t, env.store, wtRev, repoRev, "active", "/workspace/wt-rev", 1, nowUS)
	opsSeedWorktree(t, env.store, wtPur, repoPur, "active", "/workspace/wt-pur", 1, nowUS)

	pPrev, err := env.svc.PurgePreview(ctx, repoPur, 1)
	if err != nil {
		t.Fatalf("PurgePreview: %v", err)
	}
	if _, err := env.svc.PurgeRepository(ctx, PurgeRepositoryRequest{
		RepositoryID:               repoPur,
		RepositoryConfirmation:     repoPur.String(),
		ExpectedRepositoryRevision: 1,
		ExpectedDeletionGeneration: pPrev.Preview.DeletionGeneration,
		ExpectedFrontier:           pPrev.Frontier,
		RequestID:                  opsMustRequestID(t),
	}); err != nil {
		t.Fatalf("PurgeRepository: %v", err)
	}

	taskOK := "task:" + opsMustUUIDv7(t)
	taskDisWS := "task:" + opsMustUUIDv7(t)
	taskRevPayload := "task:" + opsMustUUIDv7(t)
	taskPurUnresolved := "task:" + opsMustUUIDv7(t)

	seedTaskAtom := func(tx *store.Tx, tid, subj, text string) (store.Atom, error) {
		a := store.Atom{
			RevisionID: opsMustRevisionID(t).String(), AtomID: opsMustAtomID(t).String(),
			IsCurrent: true, Kind: "fact", ScopeKind: "task", TaskID: &tid,
			LifecycleStatus: "active", EpistemicStatus: "confirmed", Authority: "user_explicit",
			Subject: subj, Predicate: "states", Text: text,
			CreatedAtUS: nowUS, OccurredAtUS: nowUS, IngestedAtUS: nowUS,
			PayloadJSON: `{"subject":"` + subj + `"}`,
		}
		if err := tx.UpsertAtom(a); err != nil {
			return a, err
		}
		_, err := tx.UpsertSearchDoc(store.SearchDoc{
			DocID: a.RevisionID, RowVariant: "object",
			CandidateID: opsPtr(a.RevisionID), SourceRef: opsPtr(a.AtomID),
			ObjectKind: opsPtr("atom"), Currentness: opsPtr("current"),
			Lifecycle: opsPtr("active"), Epistemic: opsPtr("confirmed"),
			Authority: opsPtr("user_explicit"), InstructionAuthority: "user_explicit",
			TaskID: &tid, EventTimeUS: nowUS, RecordedAtUS: nowUS,
			TimeDomain: "event_time", RetrievalCompleteness: "complete",
			Text: subj + " " + text,
		})
		return a, err
	}

	var aOK store.Atom
	if err := env.store.WithWriteTx(ctx, func(tx *store.Tx) error {
		// 1. taskOK -> worktree-only workstream pointing to active repoOK.
		wtOKStr := wtOK.String()
		if err := tx.UpsertWorkstream(store.Workstream{
			RevisionID: opsMustUUIDv7(t), WorkstreamID: "ws:" + opsMustUUIDv7(t),
			IsCurrent: true, TaskID: taskOK, WorktreeID: &wtOKStr,
			Status: "active", PayloadJSON: `{}`,
		}); err != nil {
			return err
		}
		// 2. taskDisWS -> worktree-only workstream (repository_id NULL) pointing to disabled repoDis.
		wtDisStr := wtDis.String()
		if err := tx.UpsertWorkstream(store.Workstream{
			RevisionID: opsMustUUIDv7(t), WorkstreamID: "ws:" + opsMustUUIDv7(t),
			IsCurrent: true, TaskID: taskDisWS, WorktreeID: &wtDisStr,
			Status: "active", PayloadJSON: `{}`,
		}); err != nil {
			return err
		}
		// 3. taskRevPayload -> tasks.payload_json scope_memberships with ONLY worktree_instance_ids -> repoRev.
		if err := tx.UpsertTask(store.Task{
			RevisionID: opsMustUUIDv7(t), TaskID: taskRevPayload, IsCurrent: true,
			CanonicalGoal: "rev-wt-task", Lifecycle: "active", OccurredAtUS: nowUS,
			PayloadJSON: `{"scope_memberships":[{"worktree_instance_ids":[` + `"` + wtRev.String() + `"` + `]}]}`,
		}); err != nil {
			return err
		}
		// 4. taskPurUnresolved -> worktree-only ref to purged wtPur (deleted from worktrees by purge).
		if err := tx.UpsertTask(store.Task{
			RevisionID: opsMustUUIDv7(t), TaskID: taskPurUnresolved, IsCurrent: true,
			CanonicalGoal: "pur-wt-task", Lifecycle: "active", OccurredAtUS: nowUS,
			PayloadJSON: `{"scope_memberships":[{"worktree_ids":[` + `"` + wtPur.String() + `"` + `]}]}`,
		}); err != nil {
			return err
		}

		var err error
		if aOK, err = seedTaskAtom(tx, taskOK, "ok", "wt_closure_canary allowed"); err != nil {
			return err
		}
		if _, err = seedTaskAtom(tx, taskDisWS, "dis", "wt_closure_canary disabled_ws_wt"); err != nil {
			return err
		}
		if _, err = seedTaskAtom(tx, taskRevPayload, "rev", "wt_closure_canary revoked_payload_wt"); err != nil {
			return err
		}
		_, err = seedTaskAtom(tx, taskPurUnresolved, "pur", "wt_closure_canary purged_unresolved_wt")
		return err
	}); err != nil {
		t.Fatalf("seed worktree-only task closure fixtures: %v", err)
	}

	page, err := env.svc.Search(ctx, HumanSearchRequest{
		Text:      "wt_closure_canary",
		Selection: MemoryScopeSelection{Kind: ScopeSelectionAll},
		Limit:     10,
	})
	if err != nil {
		t.Fatalf("Search: %v", err)
	}
	if len(page.Result.Candidates) != 1 || page.Result.Candidates[0].CandidateID != aOK.RevisionID {
		t.Fatalf("expected ONLY aOK (%s), got %+v", aOK.RevisionID, page.Result.Candidates)
	}
	if page.Result.Completeness != RetrievalPartial ||
		!strings.Contains(strings.Join(page.Result.DegradedReasons, ","), "source_read_restricted") {
		t.Fatalf("expected partial + source_read_restricted, got comp=%s reasons=%v",
			page.Result.Completeness, page.Result.DegradedReasons)
	}
}
