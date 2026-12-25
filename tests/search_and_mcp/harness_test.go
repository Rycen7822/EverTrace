//go:build linux

package search_and_mcp_test

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"evertrace/internal/codec"
	"evertrace/internal/config"
	"evertrace/internal/forgetting"
	"evertrace/internal/governance"
	"evertrace/internal/hostwire"
	"evertrace/internal/ipc"
	"evertrace/internal/llm"
	"evertrace/internal/mcpsvc"
	"evertrace/internal/model"
	"evertrace/internal/procedure"
	"evertrace/internal/recall"
	"evertrace/internal/repo"
	"evertrace/internal/search"
	"evertrace/internal/security"
	"evertrace/internal/store"
	"evertrace/internal/testkit"
	"evertrace/internal/vector"
)

func TestMain(m *testing.M) {
	code := m.Run()
	testkit.CleanupBinaries()
	os.Exit(code)
}

const testVecDims = 64

func unitVec(dims, axis int) []float32 {
	v := make([]float32, dims)
	if axis >= 0 && axis < dims {
		v[axis] = 1.0
	}
	return v
}

func strPtr(s string) *string { return &s }

func writeCodexTrustConfig(t *testing.T, codexDir string, entries map[string]string) {
	t.Helper()
	var b strings.Builder
	for p, level := range entries {
		b.WriteString("[projects.\"")
		b.WriteString(p)
		b.WriteString("\"]\ntrust_level = \"")
		b.WriteString(level)
		b.WriteString("\"\n\n")
	}
	testkit.WriteFile600(t, filepath.Join(codexDir, "config.toml"), []byte(b.String()))
	repo.ResetTrustCaches()
}

type searchHarness struct {
	t         *testing.T
	env       *testkit.TestEnv
	codexDir  string
	repoAPath string
	repoBPath string
	repoA     model.RepositoryID
	wtA       model.WorktreeID
	repoB     model.RepositoryID
	wtB       model.WorktreeID
	vecIdx    *vector.SQ8Index
	st        *store.Store
	key       *security.DeviceKey
	clk       *testkit.FakeClock
	bindings  *mcpsvc.McpBindingAuthority
	forg      *forgetting.Engine
	auth      *repo.ReadAuthority
}

func newSearchHarness(t *testing.T) *searchHarness {
	t.Helper()
	env := testkit.NewEnv(t)
	codexDir := filepath.Join(env.Root, "codex")
	repoAPath := filepath.Join(env.Root, "repo-a")
	repoBPath := filepath.Join(env.Root, "repo-b")
	for _, d := range []string{codexDir, repoAPath, repoBPath} {
		testkit.Mkdir700(t, d)
	}
	writeCodexTrustConfig(t, codexDir, map[string]string{
		repoAPath: "trusted",
		repoBPath: "trusted",
	})

	clk := testkit.NewFakeClock(time.Now().UTC())
	vecIdx := vector.NewIndex(vector.WithClock(clk.Now))
	st, err := store.Open(env.DataDir, store.WithVectorIndex(vecIdx), store.WithClock(clk.Now))
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })

	key, err := security.NewDeviceKeyStore(env.KeysDir).LoadOrCreate()
	if err != nil {
		t.Fatalf("LoadOrCreate key: %v", err)
	}
	bindings, err := mcpsvc.NewBindingAuthority(key, mcpsvc.WithBindingClock(clk.Now))
	if err != nil {
		t.Fatalf("NewBindingAuthority: %v", err)
	}
	forg, err := forgetting.New(st, forgetting.WithClock(clk.Now))
	if err != nil {
		t.Fatalf("forgetting.New: %v", err)
	}

	repoA := model.NewRepositoryID()
	wtA := model.NewWorktreeID()
	repoB := model.NewRepositoryID()
	wtB := model.NewWorktreeID()

	ctx := context.Background()
	nowUS := clk.NowUS()
	if err := st.WithWriteTx(ctx, func(tx *store.Tx) error {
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

	return &searchHarness{
		t:         t,
		env:       env,
		codexDir:  codexDir,
		repoAPath: repoAPath,
		repoBPath: repoBPath,
		repoA:     repoA,
		wtA:       wtA,
		repoB:     repoB,
		wtB:       wtB,
		vecIdx:    vecIdx,
		st:        st,
		key:       key,
		clk:       clk,
		bindings:  bindings,
		forg:      forg,
		auth:      repo.NewCurrentConfigAuthority(codexDir, "", ""),
	}
}

func (h *searchHarness) seedRepoAtom(
	repoID model.RepositoryID,
	subject, predicate, text string,
	kind model.AtomKind,
	authority model.AtomAuthority,
	createdAtUS int64,
	suppressionHash *string,
) (model.AtomID, model.RevisionID, string) {
	h.t.Helper()
	atomID := model.NewAtomID()
	revID := model.NewRevisionID()
	obsID, err := model.DeriveSourceObservationID("si:test", "rev:1", revID.String())
	if err != nil {
		h.t.Fatalf("DeriveSourceObservationID: %v", err)
	}
	epistemic := model.EpistemicUnverified
	if kind.IsNormative() {
		epistemic = model.EpistemicNotApplicable
	}
	var userAuth *model.UserAuthorizationProvenance
	if authority == model.AuthorityUserExplicit {
		evRef := "accept:test:" + revID.String()
		userAuth = &model.UserAuthorizationProvenance{
			Mode:                     model.UserAuthWebAcceptance,
			UserSourceObservationRef: obsID,
			AuthorizedScopeCeiling:   model.RepositoryScope(repoID),
			AcceptanceEventRef:       &evRef,
		}
	}
	atom := model.Atom{
		AtomID:          atomID,
		RevisionID:      revID,
		Kind:            kind,
		EpistemicStatus: epistemic,
		Value: model.AtomValue{
			Text:                 text,
			Subject:              subject,
			Predicate:            predicate,
			Qualifiers:           codec.NonNilSlice[model.SemanticQualifier]{},
			CriticalRevisionRefs: codec.NonNilSlice[model.RevisionID]{},
		},
		Scope:                       model.RepositoryScope(repoID),
		ApplicabilityExpr:           model.ApplicabilityAlways(),
		ValidityInterval:            model.ValidityInterval{ValidFromUS: createdAtUS},
		LifecycleStatus:             model.AtomLifecycleActive,
		Authority:                   authority,
		Provenance:                  codec.NonNilSlice[model.AtomProvenance]{model.ProvenanceUserAsserted},
		UserAuthorizationProvenance: userAuth,
		SourceObservationRefs:       codec.NonNilSlice[model.SourceObservationID]{obsID},
		EvidenceRefs:                codec.NonNilSlice[string]{obsID.String()},
		SupersedesRevisionRefs:      codec.NonNilSlice[model.RevisionID]{},
		SupportsRevisionRefs:        codec.NonNilSlice[model.RevisionID]{},
		ContradictsRevisionRefs:     codec.NonNilSlice[model.RevisionID]{},
		CreatedAtUS:                 createdAtUS,
	}
	payloadBytes, err := codec.MarshalCanonical(atom)
	if err != nil {
		h.t.Fatalf("marshal atom: %v", err)
	}
	repoStr := repoID.String()
	docID := "doc:atom:" + revID.String()
	cur := "current"
	life := "active"
	kindStr := "atom_revision"
	authStr := string(authority)
	trust := string(model.ContentTrustObserved)
	comp := "complete"

	if err := h.st.WithWriteTx(context.Background(), func(tx *store.Tx) error {
		if err := tx.UpsertAtom(store.Atom{
			RevisionID:      revID.String(),
			AtomID:          atomID.String(),
			IsCurrent:       true,
			Kind:            string(kind),
			ScopeKind:       string(model.ScopeRepository),
			RepositoryID:    &repoStr,
			LifecycleStatus: string(model.AtomLifecycleActive),
			EpistemicStatus: string(epistemic),
			Authority:       authStr,
			Subject:         subject,
			Predicate:       predicate,
			Text:            text,
			CreatedAtUS:     createdAtUS,
			OccurredAtUS:    createdAtUS,
			IngestedAtUS:    createdAtUS,
			PayloadJSON:     string(payloadBytes),
		}); err != nil {
			return err
		}
		candStr := revID.String()
		srcStr := atomID.String()
		epStr := string(epistemic)
		_, err := tx.UpsertSearchDoc(store.SearchDoc{
			DocID:                 docID,
			RowVariant:            "object",
			CandidateID:           &candStr,
			SourceRef:             &srcStr,
			ObjectKind:            &kindStr,
			Currentness:           &cur,
			Lifecycle:             &life,
			Epistemic:             &epStr,
			Authority:             &authStr,
			InstructionAuthority:  string(model.InstructionAuthorityNone),
			ContentTrust:          &trust,
			CaptureCompleteness:   &comp,
			RepositoryID:          &repoStr,
			EventTimeUS:           createdAtUS,
			RecordedAtUS:          createdAtUS,
			TimeDomain:            "event_time",
			RetrievalCompleteness: "complete",
			SuppressionRefHash:    suppressionHash,
			Text:                  text,
		})
		return err
	}); err != nil {
		h.t.Fatalf("seedRepoAtom: %v", err)
	}
	return atomID, revID, docID
}

func (h *searchHarness) seedEvidenceSurface(
	repoID *model.RepositoryID,
	wtID *model.WorktreeID,
	recKey string,
	seq int64,
	text string,
	eventTimeUS int64,
	suppressionHash *string,
) (model.SourceObservationID, string) {
	h.t.Helper()
	obsID, err := model.DeriveSourceObservationID("si:test", "rev:1", recKey)
	if err != nil {
		h.t.Fatalf("DeriveSourceObservationID: %v", err)
	}
	recID, err := model.DeriveSourceReceiptID("si:test", "rev:1", recKey)
	if err != nil {
		h.t.Fatalf("DeriveSourceReceiptID: %v", err)
	}
	var repoStr, wtStr *string
	if repoID != nil {
		s := repoID.String()
		repoStr = &s
	}
	if wtID != nil {
		s := wtID.String()
		wtStr = &s
	}
	surfText := text
	docID := "doc:ev:" + obsID.String()
	cur := "current"
	life := "active"
	kindStr := search.SearchEvidenceSurface
	roleStr := string(model.SourceRoleTool)
	trust := string(model.ContentTrustObserved)
	comp := "complete"

	if err := h.st.WithWriteTx(context.Background(), func(tx *store.Tx) error {
		if err := tx.UpsertSourceRecord(store.SourceRecord{
			SourceObservationID:  obsID.String(),
			SourceReceiptID:      recID.String(),
			SourceInstanceID:     "si:test",
			SourceRevision:       "rev:1",
			SourceRecordIdentity: recKey,
			SourceSessionRef:     "sess-test",
			SourceKind:           "codex_session",
			ObservationRole:      "tool",
			ArchiveMode:          "external_indexed",
			SourceSequence:       seq,
			CasRef:               "cas:" + hex.EncodeToString(make([]byte, 32)),
			ProtectedLength:      int64(len(text)),
			OriginalLength:       int64(len(text)),
			EventTimeUS:          eventTimeUS,
			RecordedAtUS:         eventTimeUS,
			RepositoryID:         repoStr,
			WorktreeID:           wtStr,
			SurfaceText:          &surfText,
			SuppressionRefHash:   suppressionHash,
			ReceiptJSON:          `{"source_receipt_id":"` + recID.String() + `"}`,
			ObservationJSON:      `{"source_observation_id":"` + obsID.String() + `","source_role":"tool"}`,
		}); err != nil {
			return err
		}
		obsStr := obsID.String()
		_, err := tx.UpsertSearchDoc(store.SearchDoc{
			DocID:                 docID,
			RowVariant:            "evidence_surface",
			CandidateID:           &obsStr,
			SourceRef:             &obsStr,
			ObjectKind:            &kindStr,
			Currentness:           &cur,
			Lifecycle:             &life,
			InstructionAuthority:  string(model.InstructionAuthorityNone),
			SourceRole:            &roleStr,
			ContentTrust:          &trust,
			CaptureCompleteness:   &comp,
			RepositoryID:          repoStr,
			WorktreeID:            wtStr,
			SourceSequence:        seq,
			EventTimeUS:           eventTimeUS,
			RecordedAtUS:          eventTimeUS,
			TimeDomain:            "event_time",
			RetrievalCompleteness: "complete",
			SuppressionRefHash:    suppressionHash,
			Text:                  text,
		})
		return err
	}); err != nil {
		h.t.Fatalf("seedEvidenceSurface: %v", err)
	}
	return obsID, docID
}

type activeWorkFixture struct {
	sessionID string
	agentID   string
	laneID    model.ExecutionLaneID
	taskID    model.TaskID
	wsID      model.WorkstreamID
	epID      model.WorkEpisodeID
	epRevID   model.RevisionID
	cpKey     string
	cp        procedure.WorkCheckpointRecord
	ep        model.WorkEpisode
}

func (h *searchHarness) seedActiveWorkChain(
	sessionID, agentID string,
	repoID *model.RepositoryID,
	wtID *model.WorktreeID,
	cpReason model.CheckpointReason,
	contCand bool,
	openLoops []string,
) activeWorkFixture {
	h.t.Helper()
	laneID := model.NewExecutionLaneID()
	taskID := model.NewTaskID()
	taskRev := model.NewRevisionID()
	wsID := model.NewWorkstreamID()
	wsRev := model.NewRevisionID()
	epID := model.NewWorkEpisodeID()
	epRev := model.NewRevisionID()
	opID := model.NewOperationID()
	bindID := model.NewWorkBindingRevisionID()
	nowUS := h.clk.NowUS()

	phase := model.PhaseContract{
		LocalGoal:               "implement feature",
		PhaseKind:               model.PhaseImplement,
		PhaseLabel:              "implement",
		PrimaryTargets:          codec.NonNilSlice[string]{"internal/search"},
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
		"adapter_manifest_ids": []string{"native-hook-v1-generation-1"},
		"operation_ids":        []string{opID.String()},
	})
	wsMap := map[string]any{
		"workstream_id":      wsID.String(),
		"task_id":            taskID.String(),
		"status":             "active",
		"execution_lane_ids": []string{laneID.String()},
		"active_episode_id":  epID.String(),
	}
	var repoStr, wtStr *string
	if repoID != nil {
		s := repoID.String()
		repoStr = &s
		wsMap["repository_instance_id"] = s
	}
	if wtID != nil {
		s := wtID.String()
		wtStr = &s
		wsMap["active_worktree_instance_id"] = s
	}
	wsJSON, _ := json.Marshal(wsMap)
	epJSON, _ := json.Marshal(ep)
	cpJSON, _ := json.Marshal(cp)
	taskJSON, _ := json.Marshal(map[string]any{
		"task_id":           taskID.String(),
		"revision_id":       taskRev.String(),
		"lifecycle_status":  "active",
		"canonical_goal":    "implement feature",
		"scope_memberships": []any{},
	})
	bindJSON, _ := json.Marshal(map[string]any{
		"work_binding_revision_id": bindID.String(),
		"operation_id":             opID.String(),
		"execution_lane_id":        laneID.String(),
		"primary_task_id":          taskID.String(),
		"primary_workstream_id":    wsID.String(),
		"episode_id":               epID.String(),
		"resolution_state":         "resolved",
	})

	taskStr := taskID.String()
	wsStr := wsID.String()
	epStr := epID.String()
	if err := h.st.WithWriteTx(context.Background(), func(tx *store.Tx) error {
		if err := tx.UpsertCaptureLane(store.CaptureLane{
			ExecutionLaneID: laneID.String(),
			LaneRevision:    1,
			Status:          "active",
			Actionable:      true,
			LaneJSON:        string(laneJSON),
		}); err != nil {
			return err
		}
		if err := tx.UpsertTask(store.Task{
			RevisionID:    taskRev.String(),
			TaskID:        taskStr,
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
			WorkstreamID: wsStr,
			IsCurrent:    true,
			TaskID:       taskStr,
			RepositoryID: repoStr,
			WorktreeID:   wtStr,
			Status:       "active",
			PayloadJSON:  string(wsJSON),
		}); err != nil {
			return err
		}
		if err := tx.UpsertWorkEpisode(store.WorkEpisode{
			RevisionID:      epRev.String(),
			EpisodeID:       epStr,
			IsCurrent:       true,
			TaskID:          taskStr,
			WorkstreamID:    wsStr,
			RepositoryID:    repoStr,
			WorktreeID:      wtStr,
			LifecycleStatus: "open",
			BoundaryStatus:  "provisional",
			SourceWatermark: 10,
			HasOpenLoops:    len(openLoops) > 0,
			OpenLoopCount:   int64(len(openLoops)),
			Actionable:      true,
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
		h.t.Fatalf("seedActiveWorkChain: %v", err)
	}

	return activeWorkFixture{
		sessionID: sessionID,
		agentID:   agentID,
		laneID:    laneID,
		taskID:    taskID,
		wsID:      wsID,
		epID:      epID,
		epRevID:   epRev,
		cpKey:     cpKey,
		cp:        cp,
		ep:        ep,
	}
}

// hybridOpsSearchBackend bridges internal/search.Service (FTS5 + SQ8 vector,
// WITHOUT rerank) into governance.SearchBackend so OpsService.Search runs its
// own fail-closed authorization gate followed by post-authorization RerankFunc.
type hybridOpsSearchBackend struct {
	st        *store.Store
	cfg       config.Config
	embClient llm.EmbeddingClient
	clk       search.Clock
}

func (b *hybridOpsSearchBackend) Search(ctx context.Context, req governance.SearchBackendRequest) (*governance.SearchBackendResult, error) {
	deadline := b.clk.Now().Add(5 * time.Second)
	if dl, ok := ctx.Deadline(); ok && dl.Before(deadline) {
		deadline = dl
	}
	qEmb := search.EmbedSearchQuery(ctx, b.embClient, b.cfg.Embedding, req.ProtectedQuery, deadline, b.clk)
	rem := deadline.Sub(b.clk.Now())
	if rem <= 0 {
		return &governance.SearchBackendResult{
			Layer:        "A",
			Completeness: governance.RetrievalPartial,
		}, nil
	}

	facets := search.DefaultQueryFacetSet()
	facets.QuantityConstraints = []search.QuantityConstraint{
		{Kind: search.QuantityResultLimit, Limit: uint32(max(req.Limit, 8))},
	}
	var repoID *model.RepositoryID
	var wtID *model.WorktreeID
	var taskID *model.TaskID
	switch req.Selection.Kind {
	case governance.ScopeSelectionRepository:
		repoID = req.Selection.RepositoryID
		if repoID != nil {
			sb := search.ScopeBoundary{Kind: search.ScopeBoundaryRepository, RepositoryID: *repoID}
			facets.ScopeBoundary = &sb
		}
	case governance.ScopeSelectionWorktree:
		wtID = req.Selection.WorktreeID
		if wtID != nil {
			sb := search.ScopeBoundary{Kind: search.ScopeBoundaryWorktree, WorktreeID: *wtID}
			facets.ScopeBoundary = &sb
		}
	case governance.ScopeSelectionTask:
		taskID = req.Selection.TaskID
		if taskID != nil {
			sb := search.ScopeBoundary{Kind: search.ScopeBoundaryTask, TaskID: *taskID}
			facets.ScopeBoundary = &sb
		}
	}

	engine := search.NewProductionSearch()
	engine.Clock = b.clk
	engine.IncludeRawSources = true

	var engRes *search.EngineResult
	err := b.st.WithReadTx(ctx, func(rx *store.ReadTx) error {
		supp, sErr := search.LoadCurrentSuppression(rx)
		if sErr != nil {
			return sErr
		}
		var eErr error
		engRes, eErr = engine.SearchWithEmbedding(ctx, rx, search.SearchContext{
			Anchor: search.QueryAnchor{
				Strength:     search.BindingExactClaim,
				RepositoryID: repoID,
				WorktreeID:   wtID,
				TaskID:       taskID,
			},
			Intent:         search.IntentStageAssistance,
			RawQuery:       req.ProtectedQuery,
			ProtectedQuery: req.ProtectedQuery,
			QueryFacets:    facets,
			RepositoryID:   repoID,
			WorktreeID:     wtID,
			TaskID:         taskID,
			Suppression:    supp,
			Budget: search.RetrievalBudget{
				CandidatesRemaining: uint32(max(req.Limit, 8)),
				TokensRemaining:     4096,
				LatencyUSRemaining:  uint64(max(rem/time.Microsecond, 1)),
				HopsRemaining:       1,
			},
		}, b.cfg.Embedding.Model, qEmb)
		return eErr
	})
	if err != nil {
		return nil, err
	}

	cands := make([]governance.HumanSearchCandidate, 0, len(engRes.Candidates))
	for _, c := range engRes.Candidates {
		variant := governance.SearchVariantObject
		if c.RowVariant == search.CandidateEvidenceSurface {
			variant = governance.SearchVariantEvidenceSurface
		}
		var kindPtr, repoPtr, wtPtr, taskPtr, suppPtr *string
		if c.ObjectKind != "" {
			k := c.ObjectKind
			if k == "atom_revision" {
				k = "atom"
			} else if k == "procedure_revision" {
				k = "procedure"
			}
			kindPtr = &k
		}
		if c.RepositoryID != "" {
			r := c.RepositoryID
			repoPtr = &r
		}
		if c.WorktreeID != "" {
			w := c.WorktreeID
			wtPtr = &w
		}
		if c.TaskID != "" {
			tid := c.TaskID
			taskPtr = &tid
		}
		if c.SuppressionRefHash != "" {
			sh := c.SuppressionRefHash
			suppPtr = &sh
		}
		cands = append(cands, governance.HumanSearchCandidate{
			CandidateID:          c.CandidateID,
			SourceRef:            c.SourceRef,
			RowVariant:           variant,
			ObjectKind:           kindPtr,
			Text:                 c.Text,
			RepositoryID:         repoPtr,
			WorktreeID:           wtPtr,
			TaskID:               taskPtr,
			SuppressionRefHash:   suppPtr,
			RetrievalOrigins:     []string{"hybrid"},
			InstructionAuthority: string(model.InstructionAuthorityNone),
			Score:                float64(len(engRes.Candidates) - len(cands)),
		})
	}
	return &governance.SearchBackendResult{
		Layer:              "A",
		ProjectionFrontier: uint64(max(engRes.ProjectionFrontier, 0)),
		Candidates:         cands,
		Completeness:       governance.RetrievalComplete,
	}, nil
}

func makeRerankFunc(rc llm.RerankClient) governance.RerankFunc {
	return func(ctx context.Context, protectedQuery string, authorized []governance.HumanSearchCandidate) ([]governance.HumanSearchCandidate, error) {
		if rc == nil || len(authorized) < 2 {
			return authorized, nil
		}
		docs := make([]string, len(authorized))
		for i, c := range authorized {
			docs[i] = c.Text
		}
		scores, err := rc.Rerank(ctx, protectedQuery, docs, rc.TopN())
		if err != nil || len(scores) == 0 {
			return authorized, nil
		}
		reordered := make([]governance.HumanSearchCandidate, 0, len(authorized))
		seen := make(map[int]bool, len(authorized))
		for _, sc := range scores {
			if sc.Index >= 0 && sc.Index < len(authorized) && !seen[sc.Index] {
				seen[sc.Index] = true
				reordered = append(reordered, authorized[sc.Index])
			}
		}
		for i, c := range authorized {
			if !seen[i] {
				reordered = append(reordered, c)
			}
		}
		return reordered, nil
	}
}

func collectEnvelopeRevs(env *ipc.McpResultEnvelope) []string {
	if env == nil {
		return nil
	}
	var out []string
	for _, list := range [][]ipc.McpItem{
		env.Items.NormativeConstraints,
		env.Items.Procedures,
		env.Items.Evidence,
	} {
		for _, it := range list {
			if it.ObjectRevisionRef != nil && *it.ObjectRevisionRef != "" {
				out = append(out, *it.ObjectRevisionRef)
			}
		}
	}
	return out
}

func collectEnvelopeTexts(env *ipc.McpResultEnvelope) []string {
	if env == nil {
		return nil
	}
	var out []string
	for _, list := range [][]ipc.McpItem{
		env.Items.NormativeConstraints,
		env.Items.Procedures,
		env.Items.Evidence,
	} {
		for _, it := range list {
			if it.Text != nil && *it.Text != "" {
				out = append(out, *it.Text)
			}
		}
	}
	return out
}

func sanitizeSnapshotForBackup(raw []byte) ([]byte, error) {
	snap, err := hostwire.DecodeSnapshot(raw)
	if err != nil {
		return nil, err
	}
	san, err := snap.SanitizedForBackup()
	if err != nil {
		return nil, err
	}
	return san.Encode()
}

func validateSnapshotForBackup(raw []byte) error {
	snap, err := hostwire.DecodeSnapshot(raw)
	if err != nil {
		return err
	}
	if len(snap.RecallCues) > 0 {
		return recall.ErrInvalidInput
	}
	return nil
}

func mustDurationSec(sec uint64) config.DurationValue {
	d, ok := config.DurationFromSeconds(sec)
	if !ok {
		panic("invalid duration")
	}
	return d
}

func mustBaseURL(raw string) config.ValidatedBaseUrl {
	u, err := config.ParseBaseURL(raw)
	if err != nil {
		panic(err)
	}
	return u
}

type funcCommandHandler struct {
	fn func(ctx context.Context, cc *ipc.ConnContext, reqID model.RequestID, cmd ipc.Command) (ipc.Response, error)
}

func (f funcCommandHandler) HandleCommand(ctx context.Context, cc *ipc.ConnContext, reqID model.RequestID, cmd ipc.Command) (ipc.Response, error) {
	return f.fn(ctx, cc, reqID, cmd)
}

func (f funcCommandHandler) OnMcpReturned(_ context.Context, _ *ipc.ConnContext, _ model.RequestID, _ model.RequestID, _ []model.RevisionID) error {
	return nil
}

func (f funcCommandHandler) OnWebLease(_ context.Context, _ *ipc.ConnContext, _ ipc.WebLeaseCommand, _ <-chan struct{}) (ipc.WebLeaseReadyResponse, error) {
	return ipc.WebLeaseReadyResponse{}, model.NewError(model.ErrorInvalidInput, "unsupported")
}
