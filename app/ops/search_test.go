package ops

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"evertrace/core/model"
	"evertrace/hosts/repo"
	"evertrace/storage/sqlite"
	"evertrace/storage/store"
)

func TestSearchFacadePostAuthRerankIsolationAndSecretRedaction(t *testing.T) {
	codexDir := filepath.Join(t.TempDir(), ".codex")
	if err := os.MkdirAll(codexDir, 0o700); err != nil {
		t.Fatalf("mkdir codexDir: %v", err)
	}
	codexTOML := "[projects.\"/workspace/trusted\"]\ntrust_level = \"trusted\"\n\n[projects.\"/workspace/untrusted\"]\ntrust_level = \"untrusted\"\n"
	if err := os.WriteFile(filepath.Join(codexDir, "config.toml"), []byte(codexTOML), 0o600); err != nil {
		t.Fatalf("write codex config: %v", err)
	}

	var (
		rerankSeenIDs   []string
		rerankSeenTexts []string
		rerankQuery     string
		rerankCalled    bool
		disabledRevID   string
	)
	env := newOpsTestEnv(t, func(o *Options) {
		o.ReadAuthority = repo.NewCurrentConfigAuthority(codexDir, "", "")
		o.RerankFunc = func(_ context.Context, query string, cands []HumanSearchCandidate) ([]HumanSearchCandidate, error) {
			rerankCalled = true
			rerankQuery = query
			for _, c := range cands {
				rerankSeenIDs = append(rerankSeenIDs, c.CandidateID)
				rerankSeenTexts = append(rerankSeenTexts, c.Text)
			}
			if len(cands) < 2 {
				return cands, nil
			}
			return []HumanSearchCandidate{
				{CandidateID: disabledRevID, Text: "INJECTED_UNAUTHORIZED"},
				cands[1],
				cands[0],
			}, nil
		}
	})
	ctx := context.Background()
	nowUS := env.nowUS()

	repoTrusted := model.NewRepositoryID()
	repoDisabled := model.NewRepositoryID()
	repoRevoked := model.NewRepositoryID()
	repoUntrusted := model.NewRepositoryID()
	repoPurged := model.NewRepositoryID()
	repoTrustedStr := repoTrusted.String()

	opsSeedRepo(t, env.store, repoTrusted, "/workspace/trusted", 1, false, false, nowUS)
	opsSeedRepo(t, env.store, repoDisabled, "/workspace/trusted", 1, true, false, nowUS)
	opsSeedRepo(t, env.store, repoRevoked, "/workspace/trusted", 1, false, true, nowUS)
	opsSeedRepo(t, env.store, repoUntrusted, "/workspace/untrusted", 1, false, false, nowUS)
	opsSeedRepo(t, env.store, repoPurged, "/workspace/trusted", 1, false, false, nowUS)

	pPrev, err := env.svc.PurgePreview(ctx, repoPurged, 1)
	if err != nil {
		t.Fatalf("PurgePreview: %v", err)
	}
	if _, err := env.svc.PurgeRepository(ctx, PurgeRepositoryRequest{
		RepositoryID: repoPurged, RepositoryConfirmation: repoPurged.String(),
		ExpectedRepositoryRevision: 1, ExpectedDeletionGeneration: pPrev.Preview.DeletionGeneration,
		ExpectedFrontier: pPrev.Frontier, RequestID: model.NewRequestID(),
	}); err != nil {
		t.Fatalf("PurgeRepository: %v", err)
	}

	rawSecretVal := "SECRET1234567890ABCDEFGHIJKLMNOP"
	rawSecret := "api_key=" + rawSecretVal
	seedRepoAtom := func(repoID *model.RepositoryID, subj, text string) store.Atom {
		return opsSeedAtom(t, env.store, model.NewAtomID(), model.NewRevisionID(), "repository", repoID, "user_explicit", subj, text, "", nowUS)
	}
	aAuth1 := seedRepoAtom(&repoTrusted, "auth-1", "authorized_token alpha "+rawSecret)
	aAuth2 := seedRepoAtom(&repoTrusted, "auth-2", "authorized_token beta")
	aDisabled := seedRepoAtom(&repoDisabled, "dis", "authorized_token SECRET_DISABLED_CONTENT")
	aRevoked := seedRepoAtom(&repoRevoked, "rev", "authorized_token SECRET_REVOKED_CONTENT")
	aUntrusted := seedRepoAtom(&repoUntrusted, "untrust", "authorized_token SECRET_UNTRUSTED_CONTENT")
	disabledRevID = aDisabled.RevisionID
	for _, a := range []store.Atom{aAuth1, aAuth2, aDisabled, aRevoked, aUntrusted} {
		opsSeedSearchDocForAtom(t, env.store, a)
	}

	forgottenID := model.NewAtomID()
	opsSeedSearchDocForAtom(t, env.store, opsSeedAtom(
		t, env.store, forgottenID, model.NewRevisionID(), "repository", &repoTrusted,
		"user_explicit", "forg", "authorized_token SECRET_FORGOTTEN_CONTENT", "", nowUS,
	))
	fTarget := model.ObjectDeletionTarget{Kind: model.ProposalTargetAtom, AtomID: forgottenID}
	fPrev, err := env.svc.ForgetPreview(ctx, fTarget)
	if err != nil {
		t.Fatalf("ForgetPreview: %v", err)
	}
	if _, err := env.svc.ForgetObject(ctx, ForgetObjectRequest{
		Target: fTarget, ExpectedRevisionIDs: fPrev.Preview.ExactRevisionIDs,
		ExpectedDeletionGeneration: fPrev.Preview.DeletionGeneration,
		ExpectedFrontier: fPrev.Frontier, RequestID: model.NewRequestID(),
	}); err != nil {
		t.Fatalf("ForgetObject: %v", err)
	}

	obsSupp := "obs:" + opsMustUUIDv7(t)
	opsWriteTx(t, env.store, func(tx *store.Tx) error {
		if err := seedSourceRecord(
			tx, obsSupp, "rec:"+opsMustUUIDv7(t), "si:s", "s1", "s1", "blake3:aa", 1, &repoTrustedStr, opsPtr("supp-hash-1"), nowUS,
		); err != nil {
			return err
		}
		if _, err := tx.UpsertSearchDoc(store.SearchDoc{
			DocID: "surf:" + obsSupp, RowVariant: "evidence_surface", CandidateID: opsPtr(obsSupp), SourceRef: opsPtr(obsSupp),
			SourceKind: opsPtr("evidence_surface"), SourceRole: opsPtr("user"), InstructionAuthority: "none",
			RepositoryID: &repoTrustedStr, SuppressionRefHash: opsPtr("supp-hash-1"),
			EventTimeUS: nowUS, RecordedAtUS: nowUS, SourceSequence: 1, TimeDomain: "event_time",
			RetrievalCompleteness: "complete", Text: "authorized_token SUPPRESSED_SURFACE",
		}); err != nil {
			return err
		}
		return sqlite.Exec(tx.Conn(), `INSERT INTO suppression_hashes (ref_hash, target_kind, target_id) VALUES ('supp-hash-1', 'atom', 'atom:dead')`)
	})

	page, err := env.svc.Search(ctx, HumanSearchRequest{
		Text:      "authorized_token " + rawSecret,
		Selection: MemoryScopeSelection{Kind: ScopeSelectionAll},
		Limit:     10,
	})
	if err != nil {
		t.Fatalf("Search: %v", err)
	}

	if len(rerankSeenIDs) != 2 ||
		!((rerankSeenIDs[0] == aAuth1.RevisionID && rerankSeenIDs[1] == aAuth2.RevisionID) ||
			(rerankSeenIDs[0] == aAuth2.RevisionID && rerankSeenIDs[1] == aAuth1.RevisionID)) {
		t.Fatalf("POST-GATE ISOLATION VIOLATION: RerankFunc received %v, expected ONLY {%s, %s}", rerankSeenIDs, aAuth1.RevisionID, aAuth2.RevisionID)
	}
	if strings.Contains(rerankQuery, rawSecretVal) {
		t.Fatalf("SECRET LEAK: raw secret reached RerankFunc query: %q", rerankQuery)
	}
	for _, txt := range rerankSeenTexts {
		if strings.Contains(txt, rawSecretVal) {
			t.Fatalf("SECRET LEAK: raw secret reached RerankFunc candidate text: %q", txt)
		}
	}
	if len(page.Result.Candidates) != 2 ||
		page.Result.Candidates[0].CandidateID != rerankSeenIDs[1] ||
		page.Result.Candidates[1].CandidateID != rerankSeenIDs[0] {
		t.Fatalf("unexpected final candidates: %+v", page.Result.Candidates)
	}
	if page.Result.Completeness != RetrievalPartial {
		t.Fatalf("expected partial completeness, got %s", page.Result.Completeness)
	}
	reasons := strings.Join(page.Result.DegradedReasons, ",")
	if !strings.Contains(reasons, "source_read_restricted") || !strings.Contains(reasons, "query_redacted") {
		t.Fatalf("expected source_read_restricted and query_redacted, got %v", page.Result.DegradedReasons)
	}

	opsReadTx(t, env.store, func(rx *store.ReadTx) error {
		r, err := rx.GetRepository(repoUntrusted.String())
		if err != nil {
			return err
		}
		if !r.TrustRevoked {
			t.Fatal("expected sticky trust_revoked=true persisted for untrusted repo")
		}
		return nil
	})

	rerankCalled = false
	blockedPage, err := env.svc.Search(ctx, HumanSearchRequest{
		Text:      "anything",
		Selection: MemoryScopeSelection{Kind: ScopeSelectionRepository, RepositoryID: &repoDisabled},
		Limit:     10,
	})
	if err != nil {
		t.Fatalf("Search blocked repo scope: %v", err)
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

	marshalApp := func(expr model.ApplicabilityExpr) string {
		b, err := json.Marshal(map[string]any{"applicability_expr": expr})
		if err != nil {
			t.Fatalf("marshal applicability: %v", err)
		}
		return string(b)
	}

	a1 := opsSeedAtom(t, env.store, model.NewAtomID(), model.NewRevisionID(), "global", nil, "user_explicit", "deploy-1", "部署 pipeline linux rule alpha",
		marshalApp(model.ApplicabilityConstraint(model.ConstraintEq(model.FieldPhase, model.TextValue("go-linux")))), nowUS)
	a2 := opsSeedAtom(t, env.store, model.NewAtomID(), model.NewRevisionID(), "global", nil, "agent_inferred", "deploy-2", "部署 pipeline macos rule beta",
		marshalApp(model.ApplicabilityConstraint(model.ConstraintEq(model.FieldPhase, model.TextValue("swift-macos")))), nowUS+1000)
	a3 := opsSeedAtom(t, env.store, model.NewAtomID(), model.NewRevisionID(), "global", nil, "user_explicit", "deploy-3", "部署 pipeline general gamma",
		marshalApp(model.ApplicabilityAlways()), nowUS+2000)
	for _, a := range []store.Atom{a1, a2, a3} {
		opsSeedSearchDocForAtom(t, env.store, a)
	}

	p1, err := env.svc.Search(ctx, HumanSearchRequest{
		Text: "部署 pipeline", Selection: MemoryScopeSelection{Kind: ScopeSelectionAll},
		Limit: 10, Paging: &HumanSearchPaging{Limit: 2},
	})
	if err != nil || len(p1.HitWindow) != 2 || p1.HitPage == nil || p1.HitPage.NextCursor == nil || len(*p1.HitPage.NextCursor) != 56 {
		t.Fatalf("unexpected page1: page=%+v err=%v", p1, err)
	}

	p2, err := env.svc.Search(ctx, HumanSearchRequest{
		Text: "部署 pipeline", Selection: MemoryScopeSelection{Kind: ScopeSelectionAll},
		Limit: 10, Paging: &HumanSearchPaging{Limit: 2, After: p1.HitPage.NextCursor},
	})
	if err != nil || len(p2.HitWindow) != 1 || p2.HitPage.NextCursor != nil {
		t.Fatalf("unexpected page2: page=%+v err=%v", p2, err)
	}

	_, err = env.svc.Search(ctx, HumanSearchRequest{
		Text: "部署 pipeline", Selection: MemoryScopeSelection{Kind: ScopeSelectionAll},
		Limit: 10, Paging: &HumanSearchPaging{Limit: 2, After: opsPtr("zzzz")},
	})
	opsAssertDomainErr(t, err, model.ErrorInvalidInput)

	authExplicit := model.AuthorityUserExplicit
	filtered, err := env.svc.Search(ctx, HumanSearchRequest{
		Text: "部署 pipeline", Selection: MemoryScopeSelection{Kind: ScopeSelectionAll},
		Facets: HumanSearchFacets{
			RecordStates: &SearchRecordStates{
				Authority: &authExplicit,
				ApplicabilityContext: &ApplicabilityContextInput{
					Current: model.ConstraintState{
						Bindings: []model.ConstraintBinding{{Field: model.FieldPhase, Value: model.TextValue("go-linux")}},
					},
				},
			},
		},
		Limit: 10,
	})
	if err != nil || len(filtered.Result.Candidates) != 2 {
		t.Fatalf("expected 2 matching user_explicit go-linux/always atoms, got (%+v, %v)", filtered, err)
	}
	for _, c := range filtered.Result.Candidates {
		if c.CandidateID == a2.RevisionID {
			t.Fatal("excluded swift-macos/agent_inferred atom leaked past RecordStates filter")
		}
	}

	opsSeedAtom(t, env.store, model.NewAtomID(), model.NewRevisionID(), "global", nil, "user_explicit", "bump", "bump frontier", "", nowUS+3000)
	conflictPage, err := env.svc.Search(ctx, HumanSearchRequest{
		Text: "部署 pipeline", Selection: MemoryScopeSelection{Kind: ScopeSelectionAll},
		Limit: 10, Paging: &HumanSearchPaging{Limit: 2, After: p1.HitPage.NextCursor},
	})
	if err != nil {
		t.Fatalf("Search cursor conflict: %v", err)
	}
	if _, conflict := conflictPage.CursorConflictFrontier(); !conflict {
		t.Fatalf("expected search_cursor_conflict after frontier advance, got %+v", conflictPage.Result)
	}
}

func TestSearchFacadeTemporalValidationAndEnforcement(t *testing.T) {
	env := newOpsTestEnv(t)
	ctx := context.Background()
	tOld := int64(1_700_000_000_000_000)
	tNew := int64(1_750_000_000_000_000)

	aOld := opsSeedAtom(t, env.store, model.NewAtomID(), model.NewRevisionID(), "global", nil, "user_explicit", "old", "temporal_guard old", "", tOld)
	aNew := opsSeedAtom(t, env.store, model.NewAtomID(), model.NewRevisionID(), "global", nil, "user_explicit", "new", "temporal_guard new", "", tNew)
	opsSeedSearchDocForAtom(t, env.store, aOld)
	opsSeedSearchDocForAtom(t, env.store, aNew)

	for _, badFacets := range []HumanSearchFacets{
		{TemporalMode: "after", TemporalQualifiers: []SearchTemporalQualifier{{Kind: "event_time_after", AtUS: opsPtr(int64(-1))}}},
		{TemporalMode: "interval", TemporalQualifiers: []SearchTemporalQualifier{{Kind: "event_time_interval", StartUS: opsPtr(int64(200)), EndUS: opsPtr(int64(100))}}},
		{TemporalMode: "sequence", TemporalQualifiers: []SearchTemporalQualifier{{Kind: "source_sequence_at_most", SourceRef: "bad-obs"}}},
		{StatementRole: "not_a_role"},
	} {
		_, err := env.svc.Search(ctx, HumanSearchRequest{
			Text: "temporal_guard", Selection: MemoryScopeSelection{Kind: ScopeSelectionAll}, Facets: badFacets, Limit: 10,
		})
		opsAssertDomainErr(t, err, model.ErrorInvalidInput)
	}

	page, err := env.svc.Search(ctx, HumanSearchRequest{
		Text: "temporal_guard", Selection: MemoryScopeSelection{Kind: ScopeSelectionAll},
		Facets: HumanSearchFacets{
			TemporalMode:       "after",
			TemporalQualifiers: []SearchTemporalQualifier{{Kind: "event_time_after", AtUS: opsPtr(tOld + 1)}},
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
	var rerankSaw []string
	env := newOpsTestEnv(t, func(o *Options) {
		o.RerankFunc = func(_ context.Context, _ string, cands []HumanSearchCandidate) ([]HumanSearchCandidate, error) {
			for _, c := range cands {
				rerankSaw = append(rerankSaw, c.CandidateID)
			}
			return cands, nil
		}
	})
	ctx := context.Background()
	nowUS := env.nowUS()

	repoOK, repoDis, repoRev, repoPur := model.NewRepositoryID(), model.NewRepositoryID(), model.NewRepositoryID(), model.NewRepositoryID()
	opsSeedRepo(t, env.store, repoOK, "/workspace/ev-ok", 1, false, false, nowUS)
	opsSeedRepo(t, env.store, repoDis, "/workspace/ev-disabled", 1, true, false, nowUS)
	opsSeedRepo(t, env.store, repoRev, "/workspace/ev-revoked", 1, false, true, nowUS)
	opsSeedRepo(t, env.store, repoPur, "/workspace/ev-purged", 1, false, false, nowUS)

	pPrev, err := env.svc.PurgePreview(ctx, repoPur, 1)
	if err != nil {
		t.Fatalf("PurgePreview: %v", err)
	}
	mustPurgeRepo(t, env.svc, repoPur, 1, pPrev.Preview.DeletionGeneration, pPrev.Frontier, "applied")

	taskOK, taskDis := "task:"+opsMustUUIDv7(t), "task:"+opsMustUUIDv7(t)
	taskRev, taskPur := "task:"+opsMustUUIDv7(t), "task:"+opsMustUUIDv7(t)
	wtDis := "wt:" + opsMustUUIDv7(t)
	obsOK := "obs:" + strings.Repeat("a", 64)
	rOK, rDis, rRev, rPur := repoOK.String(), repoDis.String(), repoRev.String(), repoPur.String()

	opsWriteTx(t, env.store, func(tx *store.Tx) error {
		for _, ws := range []struct{ taskID, repoID string }{{taskOK, rOK}, {taskDis, rDis}, {taskPur, rPur}} {
			if err := tx.UpsertWorkstream(store.Workstream{
				RevisionID: opsMustUUIDv7(t), WorkstreamID: "ws:" + opsMustUUIDv7(t),
				IsCurrent: true, TaskID: ws.taskID, RepositoryID: opsPtr(ws.repoID), Status: "active", PayloadJSON: `{}`,
			}); err != nil {
				return err
			}
		}
		if err := tx.UpsertWorkEpisode(store.WorkEpisode{
			RevisionID: opsMustUUIDv7(t), EpisodeID: "ep:" + opsMustUUIDv7(t),
			IsCurrent: true, TaskID: taskRev, WorkstreamID: "ws:" + opsMustUUIDv7(t),
			RepositoryID: &rRev, LifecycleStatus: "closed", BoundaryStatus: "confirmed",
			SourceWatermark: 1, SemanticWatermark: 1, OccurredAtUS: nowUS, PayloadJSON: `{}`,
		}, "sess-rev"); err != nil {
			return err
		}
		if err := tx.UpsertWorktree(store.Worktree{
			WorktreeID: wtDis, WorktreeRevision: 1, IsCurrent: true,
			RepositoryID: rDis, Kind: "linked", Lifecycle: "active", RecordedAtUS: nowUS, PayloadJSON: `{}`,
		}); err != nil {
			return err
		}
		for i, sf := range []struct {
			obs          string
			repo, wt, tk *string
			text         string
		}{
			{obsOK, nil, nil, &taskOK, "surface_closure_token allowed_task_surface"},
			{"obs:" + strings.Repeat("b", 64), nil, nil, &taskDis, "surface_closure_token disabled_task_surface"},
			{"obs:" + strings.Repeat("c", 64), nil, nil, &taskRev, "surface_closure_token revoked_task_surface"},
			{"obs:" + strings.Repeat("d", 64), nil, nil, &taskPur, "surface_closure_token purged_task_surface"},
			{"obs:" + strings.Repeat("e", 64), &rOK, &wtDis, nil, "surface_closure_token disabled_wt_surface"},
		} {
			seq := int64(i + 1)
			if err := tx.UpsertSourceRecord(store.SourceRecord{
				SourceObservationID: sf.obs, SourceReceiptID: "src:" + strings.TrimPrefix(sf.obs, "obs:"),
				SourceInstanceID: "si:ev", SourceRevision: "r1", SourceRecordIdentity: sf.obs,
				SourceSessionRef: "sess-ev", SourceKind: "codex_session", ObservationRole: "user",
				ArchiveMode: "exact", SourceSequence: seq, CasRef: "blake3:" + strings.Repeat("1", 64),
				EventTimeUS: nowUS + seq, RecordedAtUS: nowUS + seq, SurfaceText: opsPtr(sf.text),
				RepositoryID: sf.repo, WorktreeID: sf.wt, TaskID: sf.tk, ReceiptJSON: `{}`, ObservationJSON: `{}`,
			}); err != nil {
				return err
			}
			if _, err := tx.UpsertSearchDoc(store.SearchDoc{
				DocID: "surf:" + sf.obs, RowVariant: "evidence_surface",
				CandidateID: opsPtr(sf.obs), SourceRef: opsPtr(sf.obs), SourceKind: opsPtr("evidence_surface"),
				SourceRole: opsPtr("user"), InstructionAuthority: string(model.InstructionAuthorityNone),
				RepositoryID: sf.repo, WorktreeID: sf.wt, TaskID: sf.tk,
				EventTimeUS: nowUS + seq, RecordedAtUS: nowUS + seq, SourceSequence: seq,
				TimeDomain: "event_time", RetrievalCompleteness: "complete", Text: sf.text,
			}); err != nil {
				return err
			}
		}
		return nil
	})

	page, err := env.svc.Search(ctx, HumanSearchRequest{
		Text: "surface_closure_token", Selection: MemoryScopeSelection{Kind: ScopeSelectionAll}, Limit: 10,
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
	if page.Result.Completeness != RetrievalPartial || !strings.Contains(strings.Join(page.Result.DegradedReasons, ","), "source_read_restricted") {
		t.Fatalf("expected partial + source_read_restricted, got comp=%s reasons=%v", page.Result.Completeness, page.Result.DegradedReasons)
	}
}

func TestSearchFacadeBlocksWorktreeOnlyTaskClosure(t *testing.T) {
	env := newOpsTestEnv(t)
	ctx := context.Background()
	nowUS := env.nowUS()

	repoOK, repoDis, repoRev, repoPur := model.NewRepositoryID(), model.NewRepositoryID(), model.NewRepositoryID(), model.NewRepositoryID()
	wtOK, wtDis, wtRev, wtPur := model.NewWorktreeID(), model.NewWorktreeID(), model.NewWorktreeID(), model.NewWorktreeID()
	for _, r := range []struct {
		id       model.RepositoryID
		wt       model.WorktreeID
		path     string
		dis, rev bool
	}{
		{repoOK, wtOK, "/workspace/wt-ok", false, false},
		{repoDis, wtDis, "/workspace/wt-dis", true, false},
		{repoRev, wtRev, "/workspace/wt-rev", false, true},
		{repoPur, wtPur, "/workspace/wt-pur", false, false},
	} {
		opsSeedRepo(t, env.store, r.id, r.path, 1, r.dis, r.rev, nowUS)
		opsSeedWorktree(t, env.store, r.wt, r.id, "active", r.path, 1, nowUS)
	}
	pPrev, err := env.svc.PurgePreview(ctx, repoPur, 1)
	if err != nil {
		t.Fatalf("PurgePreview: %v", err)
	}
	mustPurgeRepo(t, env.svc, repoPur, 1, pPrev.Preview.DeletionGeneration, pPrev.Frontier, "applied")

	taskOK, taskDisWS := "task:"+opsMustUUIDv7(t), "task:"+opsMustUUIDv7(t)
	taskRevPayload, taskPurUnresolved := "task:"+opsMustUUIDv7(t), "task:"+opsMustUUIDv7(t)
	var aOK store.Atom
	opsWriteTx(t, env.store, func(tx *store.Tx) error {
		for _, ws := range []struct{ tid, wtid string }{{taskOK, wtOK.String()}, {taskDisWS, wtDis.String()}} {
			if err := tx.UpsertWorkstream(store.Workstream{
				RevisionID: opsMustUUIDv7(t), WorkstreamID: "ws:" + opsMustUUIDv7(t),
				IsCurrent: true, TaskID: ws.tid, WorktreeID: opsPtr(ws.wtid), Status: "active", PayloadJSON: `{}`,
			}); err != nil {
				return err
			}
		}
		for _, tk := range []struct{ tid, goal, payload string }{
			{taskRevPayload, "rev-wt-task", `{"scope_memberships":[{"worktree_instance_ids":["` + wtRev.String() + `"]}]}`},
			{taskPurUnresolved, "pur-wt-task", `{"scope_memberships":[{"worktree_ids":["` + wtPur.String() + `"]}]}`},
		} {
			if err := tx.UpsertTask(store.Task{
				RevisionID: opsMustUUIDv7(t), TaskID: tk.tid, IsCurrent: true,
				CanonicalGoal: tk.goal, Lifecycle: "active", OccurredAtUS: nowUS, PayloadJSON: tk.payload,
			}); err != nil {
				return err
			}
		}
		for i, tc := range []struct{ tid, subj, text string }{
			{taskOK, "ok", "wt_closure_canary allowed"},
			{taskDisWS, "dis", "wt_closure_canary disabled_ws_wt"},
			{taskRevPayload, "rev", "wt_closure_canary revoked_payload_wt"},
			{taskPurUnresolved, "pur", "wt_closure_canary purged_unresolved_wt"},
		} {
			a := store.Atom{
				RevisionID: model.NewRevisionID().String(), AtomID: model.NewAtomID().String(),
				IsCurrent: true, Kind: "fact", ScopeKind: "task", TaskID: opsPtr(tc.tid),
				LifecycleStatus: "active", EpistemicStatus: "confirmed", Authority: "user_explicit",
				Subject: tc.subj, Predicate: "states", Text: tc.text,
				CreatedAtUS: nowUS, OccurredAtUS: nowUS, IngestedAtUS: nowUS, PayloadJSON: `{"subject":"` + tc.subj + `"}`,
			}
			if err := tx.UpsertAtom(a); err != nil {
				return err
			}
			if _, err := tx.UpsertSearchDoc(store.SearchDoc{
				DocID: a.RevisionID, RowVariant: "object", CandidateID: opsPtr(a.RevisionID), SourceRef: opsPtr(a.AtomID),
				ObjectKind: opsPtr("atom"), Currentness: opsPtr("current"), Lifecycle: opsPtr("active"),
				Epistemic: opsPtr("confirmed"), Authority: opsPtr("user_explicit"), InstructionAuthority: "user_explicit",
				TaskID: opsPtr(tc.tid), EventTimeUS: nowUS, RecordedAtUS: nowUS,
				TimeDomain: "event_time", RetrievalCompleteness: "complete", Text: tc.subj + " " + tc.text,
			}); err != nil {
				return err
			}
			if i == 0 {
				aOK = a
			}
		}
		return nil
	})

	page, err := env.svc.Search(ctx, HumanSearchRequest{
		Text: "wt_closure_canary", Selection: MemoryScopeSelection{Kind: ScopeSelectionAll}, Limit: 10,
	})
	if err != nil {
		t.Fatalf("Search: %v", err)
	}
	if len(page.Result.Candidates) != 1 || page.Result.Candidates[0].CandidateID != aOK.RevisionID {
		t.Fatalf("expected ONLY aOK (%s), got %+v", aOK.RevisionID, page.Result.Candidates)
	}
	if page.Result.Completeness != RetrievalPartial || !strings.Contains(strings.Join(page.Result.DegradedReasons, ","), "source_read_restricted") {
		t.Fatalf("expected partial + source_read_restricted, got comp=%s reasons=%v", page.Result.Completeness, page.Result.DegradedReasons)
	}
}
